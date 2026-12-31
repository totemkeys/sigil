use std::collections::HashSet;

use totem_sigil as sigil;
use totem_sigil::{Password, Secret, Token, TokenEncoding, TypeablePassword};

#[test]
fn generators_and_secrets_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<Secret>();
    assert_send_sync::<Password>();
    assert_send_sync::<TypeablePassword>();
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

        let typed = sigil::typeable_password().unwrap();
        assert_eq!(typed.len(), 31);
        assert!(typed.entropy_bits() > 137.5);
        let groups: Vec<&str> = typed.expose().split('-').collect();
        assert_eq!(groups.len(), 4);
        assert!(groups.iter().all(|g| g.len() == 7));
        assert!(seen.insert(typed.expose().to_owned()));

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

    let typeable = std::sync::Arc::new(
        TypeablePassword::builder().groups(&[6, 6, 7, 7]).build().unwrap(),
    );
    let expected_typeable_entropy = typeable.entropy_bits();
    let typeable_handles: Vec<_> = (0..4)
        .map(|_| {
            let policy = std::sync::Arc::clone(&typeable);
            std::thread::spawn(move || {
                let pw = policy.generate().unwrap();
                assert_eq!(pw.len(), 29);
                assert!(
                    (pw.entropy_bits() - expected_typeable_entropy).abs()
                        < 1e-12
                );
                pw.expose().to_owned()
            })
        })
        .collect();
    let typeable_outputs: HashSet<String> =
        typeable_handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(typeable_outputs.len(), 4);
}

#[test]
fn policy_entropy_matches_generated_secret_entropy() {
    let mut builder = Password::builder();
    builder.length(24).symbols(false).exclude_ambiguous(true);

    let expected = builder.entropy_bits().unwrap();
    let secret = builder.generate().unwrap();
    assert!((secret.entropy_bits() - expected).abs() < 1e-12);

    let mut typed_builder = TypeablePassword::builder();
    typed_builder.groups(&[6, 6, 7, 7]).uppercase(2).digits(1);
    let expected_typed = typed_builder.entropy_bits().unwrap();
    let typed = typed_builder.generate().unwrap();
    assert!((typed.entropy_bits() - expected_typed).abs() < 1e-12);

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
fn default_pool_chi_squared_uniformity_sanity_check() {
    // Draw 88,000 characters uniformly from the default 88-character pool
    // (22 x 4,000; expected count per character is 1,000). A single-byte
    // modulo bug (`value & 0xff` mod 88) leaves 80 characters at 3/256 and 8
    // at 2/256, giving E[chi_sq] ≈ 946 (std ≈ 60).
    // For df = 87, threshold 175.0 has false-failure probability P ≈ 7.1e-8
    // (< 1e-6; the exact 1e-6 critical value is 164.64).
    const POOL_LEN: usize = 88;
    const PASSWORDS: usize = 22;
    const LENGTH: usize = 4_000;
    const EXPECTED: f64 = (PASSWORDS * LENGTH) as f64 / POOL_LEN as f64;
    const THRESHOLD: f64 = 175.0;

    let policy = Password::builder()
        .length(LENGTH)
        .require_each_class(false)
        .build()
        .unwrap();
    let mut counts = [0usize; 128];
    for _ in 0..PASSWORDS {
        let secret = policy.generate().unwrap();
        for &b in secret.expose_bytes() {
            counts[usize::from(b)] += 1;
        }
    }

    let observed: Vec<usize> =
        counts.iter().copied().filter(|&c| c > 0).collect();
    assert_eq!(observed.len(), POOL_LEN);

    let chi_sq: f64 = observed
        .iter()
        .map(|&c| {
            let diff = c as f64 - EXPECTED;
            (diff * diff) / EXPECTED
        })
        .sum();
    assert!(
        chi_sq < THRESHOLD,
        "unexpectedly skewed character distribution: chi_sq={chi_sq:.2} \
         >= {THRESHOLD} (df={})",
        POOL_LEN - 1,
    );
}
