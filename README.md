totem-sigil
-----------
`totem-sigil` is a cryptographically strong password and token generator in
Rust, built for **Totem** and AI agents. By default, it generates 24-character
ASCII passwords (~154.9 bits of entropy) and 32-byte URL-safe Base64 tokens
(256 bits) directly from the operating system CSPRNG, enforces a 128-bit
default entropy floor, redacts secrets automatically in logs, and scrubs memory
on drop. Core arithmetic, uniformity, and encoding primitives are formally
verified with [Verus](https://verus-lang.github.io/verus/guide/).

[![Build status](https://github.com/totemkeys/sigil/actions/workflows/ci.yml/badge.svg)](https://github.com/totemkeys/sigil/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/totem-sigil.svg)](https://crates.io/crates/totem-sigil)
[![Documentation](https://docs.rs/totem-sigil/badge.svg)](https://docs.rs/totem-sigil)

Licensed under the [MIT License](LICENSE).

### CHANGELOG

Please see the [CHANGELOG](https://github.com/totemkeys/sigil/blob/main/CHANGELOG.md)
for release history.

### Documentation quick links

* [Usage](#usage)
* [API Documentation (docs.rs)](https://docs.rs/totem-sigil)
* [User Guide](https://github.com/totemkeys/sigil/blob/main/GUIDE.md)
* [Frequently Asked Questions](https://github.com/totemkeys/sigil/blob/main/FAQ.md)
* [Security & Formal Verification](#security--formal-verification)
* [Performance](#performance)
* [Building & Testing](#building--testing)

### Usage

Add `totem-sigil` to your `Cargo.toml` (MSRV: Rust 1.85):

```toml
[dependencies]
totem-sigil = "0.1"
```

### Example: dead-simple defaults

```rust
use totem_sigil as sigil;

fn main() -> Result<(), sigil::Error> {
    let pw = sigil::password()?; // 24 chars, all classes (~154.9 bits)
    let token = sigil::token()?; // 32 random bytes, Base64Url (256 bits)

    // Safe by default: never leaks into logs or agent transcripts.
    assert_eq!(format!("{pw}"), "[REDACTED]");
    assert_eq!(format!("{pw:?}"), "Secret([REDACTED])");

    // Explicitly expose when handing to a vault or form.
    println!("length={} entropy={:.1} bits", pw.len(), pw.entropy_bits());
    let _raw: &str = pw.expose();
    Ok(())
}
```

### Example: custom policies and reusable generators

Call `.generate()?` directly for one-off secrets, or `.build()?` to compile an
immutable, thread-safe (`Send + Sync`) generator validated once:

```rust
use totem_sigil::{Password, Token, TokenEncoding};

fn main() -> Result<(), totem_sigil::Error> {
    let pw_gen = Password::builder()
        .length(32)
        .exclude_ambiguous(true)   // omits 0, O, 1, l, I, |
        .custom_symbols("!@#$%&*") // printable ASCII symbols only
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

### Example: legacy platforms and entropy floors

Both builders enforce a **128-bit default entropy floor**, aligned with
long-term cryptographic security-strength targets in NIST SP 800-57, so callers
and agents cannot accidentally generate weak secrets. Opt down explicitly for
legacy forms (e.g. 16-character limits), or opt up for high-value keys:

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

### Why should I use `totem-sigil`?

* **Ergonomic defaults, strict safety:** One-line `password()` and `token()`
  calls produce 154.9-bit and 256-bit secrets with zero configuration, while
  builders reject accidental weak policies (<128 bits), control/bidi/non-ASCII
  characters, and oversized allocations up front.
* **Mathematically uniform sampling:** Uses OpenBSD-style `2^64 mod n`
  rejection sampling (zero modulo bias) and whole-password rejection sampling
  for character-class requirements (never biased inject-and-shuffle), with
  exact arbitrary-precision integer cardinality enforcement at entropy
  boundaries.
* **Built for AI agents and vaults:** `Secret` redacts `Display` and `Debug`
  so secrets cannot accidentally slip into logs or LLM transcripts, scrubs
  memory on drop (`zeroize`), and compares equal-length secrets in constant
  time (`subtle`).
* **Auditable and minimal:** `#![forbid(unsafe_code)]`, only three runtime
  dependencies (`getrandom`, `zeroize`, `subtle`), and core invariants
  formally verified with Verus.
* **International-keyboard-friendly ASCII defaults:** Excludes quotes,
  backticks, backslashes, and common dead keys (`^`, `~`) so generated
  passwords don't trigger dead-key composition on European or US-International
  keyboards.

### Why shouldn't I use `totem-sigil`?

* **You want human-memorized passphrases or PINs:** `totem-sigil` intentionally
  targets high-entropy machine/vault secrets. Reaching 128 bits with Diceware
  requires 10 words (~79 bytes), which defeats memorability and overflows
  bcrypt's 72-byte limit. See the [FAQ](https://github.com/totemkeys/sigil/blob/main/FAQ.md#why-no-passphrases-or-pins).
* **You need hardware-proven constant-time execution (e.g. SGX enclaves):**
  Core selection, swaps, and RFC 4648 encoders are written in best-effort
  branchless Rust without secret-indexed tables, but Verus verifies functional
  correctness rather than machine-code timing, and portable Rust has no
  LLVM timing guarantees.
* **You want a standalone CLI binary right now:** `0.1.0` ships as a pure Rust
  library crate.

### Security & Formal Verification

Core arithmetic, indexing, bijection, and encoding primitives are formally
verified with [Verus](https://verus-lang.github.io/verus/guide/) (Z3 SMT)
directly on the production functions via `#[verus_spec]` (135 verified proof
obligations, 0 errors):

* **Exact unbiased rejection sampling (`src/rng.rs`):** `rejection_threshold`
  equals `2^64 mod bound`, `(2^64 - threshold) % bound == 0`, an explicit
  1-to-1 bijection (`lemma_rejection_sampling_forward` +
  `lemma_rejection_sampling_inverse`) proves every bucket in `0..bound` has
  exact preimage count `floor(2^64 / bound)`, powers of two have zero
  rejections, and `copy_buffered_chunk` proves RNG buffer slicing stays in
  bounds.
* **Branchless selection & permutation (`src/ct.rs`):** Linear scans
  (`ct_select_u8`, `ct_swap_u8`) used throughout `Password` generation are
  proven functionally identical to direct indexing and swap while preserving
  slice length and element multiset.
* **Exact big-integer arithmetic (`src/bigint.rs`):** `mul_u64_limbs`,
  `add_limbs`, `sub_limbs`, `trim_leading_zeros`, `u64_bit_len`, and
  `limbs_bit_len` used for boundary entropy-floor enforcement are proven exact
  over arbitrary multi-limb values (`limbs_val`) with exact `2^(bits - 1) <=
  val < 2^bits` bit-length bounds.
* **Character-class & inclusion-exclusion primitives (`src/password.rs`):**
  `collect_class_mask` sets bit `b` if and only if at least one candidate
  character belongs to required class `b`, `count_excluded_by_subset` computes
  the exact mathematical count of excluded pool entries, and
  `lemma_default_password_meets_default_floor` proves in exact integer
  arithmetic directly from the production constants (tied to the default
  alphabets by compile-time disjointness assertions) that the default password
  policy exceeds `2^DEFAULT_MIN_ENTROPY_BITS` valid passwords.
* **Token entropy floor & RFC 4648 injectivity (`src/token.rs`,
  `src/encoding.rs`):** `token_meets_min_entropy` and
  `lemma_default_token_meets_default_floor` verify exact byte-to-bit entropy
  bounds directly from the production constants; branchless `Base64Url`, `Hex`,
  and `Base32` encoders are proven panic-free, overflow-free, exact-length,
  strictly within their RFC 4648 ASCII alphabets, and injective (`encode(a) ==
  encode(b) ==> a == b`, zero entropy loss).

**Outside Verus's scope** (verified via tests and trusted dependencies
instead): end-to-end sampling distribution over full `Password::generate`,
`build()` policy compilation, `f64` entropy approximation, `getrandom` OS
entropy quality, `zeroize` compiler lowering, `subtle` equality assembly, and
hardware constant-time execution.

### Performance

Measured in `--release` mode on Apple Silicon (compiling reusable generators
once, generating 100,000 secrets):

| Workload | Throughput | Latency |
| -------- | ---------- | ------- |
| Default `Password` (24 chars, all classes) | ~850,000 / sec | ~1.18 µs / password |
| Default `Password` (8 threads) | ~1,360,000 / sec | — |
| Prefixed `Token` (32 bytes, `ttm_` Base64Url) | ~2,340,000 / sec | ~0.43 µs / token |

### Building & Testing

```bash
# Format, lint, test (debug + release), and docs
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --release
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

# Formal verification (unpublished harness; published crate does not depend on vstd)
cargo verus verify --manifest-path verify/Cargo.toml --locked
```

### License

Licensed under the [MIT License](LICENSE).
