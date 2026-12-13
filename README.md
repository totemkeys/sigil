# totem-sigil

Cryptographically strong password and token generator built for **Totem** and
AI agents.

Dead-simple one-liners with 128-bit+ defaults for the 90% case, reusable
compiled builders when you need custom policies, formally verified core
invariants via Verus, and leak-resistant secrets that redact themselves in logs
and zeroize memory on drop.

## Install

```toml
[dependencies]
totem-sigil = "0.1"
```

## Quick Start

```rust
use totem_sigil as sigil;

fn main() -> Result<(), sigil::Error> {
    // One-liners with strong defaults
    let pw = sigil::password()?; // 24 chars, all classes (~154.9 bits)
    let token = sigil::token()?; // 32 random bytes, Base64Url (256 bits)

    // Safe by default: never leaks into logs or agent transcripts
    assert_eq!(format!("{pw}"), "[REDACTED]");
    assert_eq!(format!("{pw:?}"), "Secret([REDACTED])");

    // Explicitly expose when handing to a vault or form
    println!("length={} entropy={:.1} bits", pw.len(), pw.entropy_bits());
    let _raw: &str = pw.expose();
    Ok(())
}
```

## Custom Policies & Reusable Generators

Call `.generate()?` directly for one-off secrets, or `.build()?` to compile an
immutable, thread-safe (`Send + Sync`) generator validated once:

```rust
use totem_sigil::{Password, Token, TokenEncoding};

fn main() -> Result<(), totem_sigil::Error> {
    let pw_gen = Password::builder()
        .length(32)
        .exclude_ambiguous(true)       // omits 0, O, 1, l, I, |
        .custom_symbols("!@#$%&*")     // printable ASCII symbols only
        .build()?;

    let pw = pw_gen.generate()?;

    let api_key = Token::builder()
        .prefix("ttm_")
        .bytes(32)
        .encoding(TokenEncoding::Base64Url)
        .generate()?;

    assert_eq!(pw.expose().len(), 32);
    assert!(api_key.expose().starts_with("ttm_"));
    Ok(())
}
```

### Legacy Platforms & Entropy Floors

Both `PasswordBuilder` and `TokenBuilder` enforce a **128-bit default entropy
floor**, aligned with long-term cryptographic security-strength targets in NIST
SP 800-57, so callers and agents cannot accidentally generate weak secrets.

- **Legacy / constrained platforms (opt-down)**: Older sites sometimes cap
  passwords at 12–16 characters (~77–103 bits max). Call
  `.minimum_entropy_bits(...)` explicitly to document the exception in code and
  policy audits (zero-entropy policies are always rejected):

  ```rust
  use totem_sigil::Password;

  fn main() -> Result<(), totem_sigil::Error> {
      let legacy_pw = Password::builder()
          .length(16)
          .minimum_entropy_bits(80)
          .generate()?;
      assert_eq!(legacy_pw.len(), 16);
      Ok(())
  }
  ```

- **High-value secrets (opt-up)**: Raise the floor above 128 bits (e.g.,
  `.minimum_entropy_bits(256)`) to ensure root keys or signing tokens can never
  be accidentally shortened.

## Security Properties

- **OS CSPRNG only**: Entropy comes exclusively from the operating system via
  [`getrandom`](https://crates.io/crates/getrandom), buffered in zeroized
  memory.
- **No modulo bias**: Character selection uses unbiased OpenBSD-style rejection
  sampling (`2^64 mod n`).
- **Strictly uniform class guarantees**: Requiring at least one character per
  enabled class samples uniformly over valid passwords via rejection sampling
  (with pre-flight feasibility validation) rather than skewing character
  frequencies or positions.
- **Strict input validation & allocation caps**: Passwords only allow printable
  non-whitespace ASCII (`0x21..=0x7E`), token prefixes only allow up to `12`
  bytes of `[A-Za-z0-9_-]`, and builders enforce hard ceilings (`4096` password
  chars, `1024` token bytes) with zero-allocation builder configs so
  untrusted/agent inputs cannot trigger OOM aborts or inject NUL/control/bidi
  characters.
- **Best-effort branchless core**: Password character selection, class-mask
  checks, permutation swaps, and RFC 4648 token encoders avoid secret-dependent
  branches and secret-indexed table lookups in Rust source. *(Note: this is
  best-effort in portable Rust without compiler barriers, and `value % bound`
  uses hardware division.)*
- **Leak-resistant `Secret`**: Wraps `Zeroizing<String>`, redacts `Debug` and
  `Display`, compares equal-length secrets in constant time (`subtle`,
  short-circuiting on differing lengths), pre-allocates exact buffer capacity
  (zero secret reallocations), and scrubs memory on drop.
- **Zero `unsafe`**: Enforced crate-wide via `#![forbid(unsafe_code)]`.
- **Minimal dependencies**: Only `getrandom`, `zeroize`, and `subtle`.

## Formal Verification

Core arithmetic, indexing, bijection, and encoding primitives are formally
verified with [Verus](https://verus-lang.github.io/verus/guide/) (Z3 SMT)
directly on the production functions via `#[verus_spec]`:

- **Exact unbiased rejection sampling** (`src/rng.rs`): `rejection_threshold`
  equals `2^64 mod bound`, `(2^64 - threshold) % bound == 0`, an explicit
  1-to-1 bijection (`lemma_rejection_sampling_forward` +
  `lemma_rejection_sampling_inverse`) proves every bucket in `0..bound` has
  exact preimage count `floor(2^64 / bound)`, powers of two have zero
  rejections, and `copy_buffered_chunk` proves RNG buffer slicing stays in
  bounds.
- **Branchless selection & permutation** (`src/ct.rs`): Linear scans
  (`ct_select_u8`, `ct_swap_u8`) used throughout `Password` generation are
  proven functionally identical to direct indexing and swap while preserving
  slice length and element multiset.
- **Exact big-integer arithmetic** (`src/bigint.rs`): `mul_u64_limbs`,
  `add_limbs`, `sub_limbs`, `trim_leading_zeros`, `u64_bit_len`, and
  `limbs_bit_len` used for boundary entropy-floor enforcement are proven exact
  over arbitrary multi-limb values (`limbs_val`) with exact `2^(bits - 1) <=
  val < 2^bits` bit-length bounds.
- **Character-class & inclusion-exclusion primitives** (`src/password.rs`):
  `collect_class_mask` sets bit `b` if and only if at least one candidate
  character belongs to required class `b`, `count_excluded_by_subset` computes
  the exact mathematical count of excluded pool entries, and
  `lemma_default_password_meets_default_floor` proves in exact integer
  arithmetic directly from the production constants (tied to the default
  alphabets by compile-time disjointness assertions) that the default password
  policy exceeds `2^DEFAULT_MIN_ENTROPY_BITS` valid passwords.
- **Token entropy floor & RFC 4648 injectivity** (`src/token.rs`,
  `src/encoding.rs`): `token_meets_min_entropy` and
  `lemma_default_token_meets_default_floor` verify exact byte-to-bit entropy
  bounds directly from the production constants; branchless `Base64Url`, `Hex`,
  and `Base32` encoders are proven panic-free, overflow-free, exact-length,
  strictly within their RFC 4648 ASCII alphabets, and injective (`encode(a) ==
  encode(b) ==> a == b`, zero entropy loss).

**Outside Verus's scope** (verified via tests and trusted dependencies instead):
end-to-end sampling distribution over full `Password::generate`, `build()`
policy compilation, `f64` entropy approximation, `getrandom` OS entropy
quality, `zeroize` compiler lowering, `subtle` equality assembly, and hardware
constant-time execution.

Run verification locally or in CI via the unpublished harness manifest (the
published crate has no dependency on Verus or `vstd`):

```bash
cargo verus verify --manifest-path verify/Cargo.toml
```

## License

Licensed under the [MIT License](LICENSE).
