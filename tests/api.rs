use std::collections::HashSet;

use totem_sigil as sigil;
use totem_sigil::{ErrorKind, Password, Secret, Token, TokenEncoding};

#[test]
fn generators_and_secrets_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<Secret>();
    assert_send_sync::<Password>();
    assert_send_sync::<Token>();
}

#[test]
fn top_level_one_liners_work_and_are_unique() {
    let mut seen = HashSet::new();
    for _ in 0..32 {
        let pw = sigil::password().unwrap();
        assert_eq!(pw.expose().chars().count(), 24);
        assert!(pw.entropy_bits() > 154.5);
        assert!(seen.insert(pw.expose().to_owned()));

        let tok = sigil::token().unwrap();
        assert_eq!(tok.len(), 43);
        assert_eq!(tok.entropy_bits(), 256.0);
        assert!(seen.insert(tok.expose().to_owned()));
    }
}

#[test]
fn compiled_generators_are_reusable_across_threads() {
    let policy = std::sync::Arc::new(
        Password::builder()
            .length(24)
            .symbols(false)
            .exclude_ambiguous(true)
            .build()
            .unwrap(),
    );
    let expected_entropy = policy.entropy_bits();

    let handles: Vec<_> = (0..4)
        .map(|_| {
            let policy = std::sync::Arc::clone(&policy);
            std::thread::spawn(move || {
                let pw = policy.generate().unwrap();
                assert_eq!(pw.expose().chars().count(), 24);
                assert!((pw.entropy_bits() - expected_entropy).abs() < 1e-12);
                pw.expose().to_owned()
            })
        })
        .collect();

    let outputs: HashSet<String> =
        handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(outputs.len(), 4);
}

#[test]
fn policy_entropy_matches_generated_secret_entropy() {
    let mut builder = Password::builder();
    builder.length(24).symbols(false).exclude_ambiguous(true);

    let expected = builder.entropy_bits().unwrap();
    let secret = builder.generate().unwrap();
    assert!((secret.entropy_bits() - expected).abs() < 1e-12);

    let tok_gen = Token::builder()
        .bytes(24)
        .encoding(TokenEncoding::Base32)
        .prefix("agent_")
        .build()
        .unwrap();
    assert_eq!(tok_gen.entropy_bits(), 192.0);
    let tok = tok_gen.generate().unwrap();
    assert_eq!(tok.entropy_bits(), 192.0);
    assert!(tok.expose().starts_with("agent_"));
}

#[test]
fn digit_chi_squared_uniformity_sanity_check() {
    // Draw 10,000 digits uniformly (5 x 2,000); expected count per digit is
    // 1,000. A generous threshold (df=9, p < 1e-6 => ~41.8) catches gross
    // modulo bias without introducing test flakiness.
    let policy = Password::builder()
        .length(2_000)
        .uppercase(false)
        .lowercase(false)
        .symbols(false)
        .digits(true)
        .require_each_class(false)
        .build()
        .unwrap();
    let mut counts = [0usize; 10];
    for _ in 0..5 {
        let secret = policy.generate().unwrap();
        for b in secret.expose_bytes() {
            let digit = (b - b'0') as usize;
            counts[digit] += 1;
        }
    }

    let expected = 1000.0;
    let chi_sq: f64 = counts
        .iter()
        .map(|&c| {
            let diff = c as f64 - expected;
            (diff * diff) / expected
        })
        .sum();
    assert!(
        chi_sq < 45.0,
        "unexpectedly skewed digit distribution: chi_sq={chi_sq}, \
         counts={counts:?}",
    );
}

#[test]
fn error_kind_and_display_are_clear() {
    let err = Token::builder().bytes(0).build().unwrap_err();
    assert_eq!(
        err.kind(),
        &ErrorKind::LengthTooShort { requested: 0, minimum: 1 },
    );
    assert!(err.to_string().contains("minimum 1"));
}
