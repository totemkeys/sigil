User Guide
==========

This guide walks through configuring `totem-sigil` for common application,
vault, and AI-agent workflows.

Table of contents
-----------------

* [Defaults](#defaults)
* [Password policies](#password-policies)
* [Entropy floors and legacy platforms](#entropy-floors-and-legacy-platforms)
* [Tokens and service prefixes](#tokens-and-service-prefixes)
* [Handling secrets safely](#handling-secrets-safely)
* [Error handling and localization](#error-handling-and-localization)
* [Reusing generators across threads](#reusing-generators-across-threads)

---

### Defaults

For most callers, the top-level functions are all you need:

```rust
use totem_sigil as sigil;

fn main() -> Result<(), sigil::Error> {
    let pw = sigil::password()?;
    let tok = sigil::token()?;
    assert_eq!(pw.len(), 24);
    assert_eq!(tok.len(), 43); // 32 random bytes, unpadded Base64Url
    Ok(())
}
```

What the defaults produce:

* **`password()`**: 24 printable ASCII characters drawn uniformly from an
  88-character alphabet (26 uppercase, 26 lowercase, 10 digits, 26 symbols),
  guaranteed to contain at least one character from each of the four classes
  (~154.9 bits of combinatorial min-entropy). Length 24 sits well above 128
  bits while staying comfortably under common 64-character form caps and
  bcrypt's 72-byte input limit.
* **`token()`**: 32 cryptographically random bytes (256 bits) encoded as
  unpadded RFC 4648 URL-safe Base64 (43 ASCII characters).

---

### Password policies

Use `Password::builder()` when a target service requires custom rules:

```rust
use totem_sigil::Password;

fn main() -> Result<(), totem_sigil::Error> {
    let policy = Password::builder()
        .length(32)
        .uppercase(true)
        .lowercase(true)
        .digits(true)
        .custom_symbols("!@#$%&*")
        .exclude_ambiguous(true)
        .exclude("Zz")
        .build()?;

    let pw = policy.generate()?;
    assert_eq!(pw.len(), 32);
    Ok(())
}
```

Key options:

* **Character classes**: `.uppercase(bool)`, `.lowercase(bool)`,
  `.digits(bool)`, `.symbols(bool)` (all enabled by default).
* **Default symbols**: `!@#$%&*()-_=+[]{}|;:,.<>?/` (26 characters). Quotes
  (`'`, `"`), backticks (`` ` ``), backslashes (`\`), whitespace, and common
  international dead keys (`^`, `~`) are excluded by default.
* **Custom symbols**: `.custom_symbols(...)` enables the symbols class and
  replaces the symbol set. Every character must be printable non-whitespace
  ASCII (`0x21..=0x7E`); control characters, whitespace, bidi overrides, and
  non-ASCII characters are rejected with `ErrorKind::InvalidSymbol`.
* **Exclusions**: `.exclude_ambiguous(true)` removes `0`, `O`, `1`, `l`, `I`,
  and `|`. `.exclude(...)` appends ASCII characters to an internal fixed bitmap
  (calling it multiple times accumulates exclusions without allocating heap
  memory; non-ASCII characters are silently ignored since password alphabets
  are strictly printable ASCII).
* **Class guarantees**: `.require_each_class(true)` (default) guarantees at
  least one character from every enabled class via uniform whole-password
  rejection sampling (never inject-and-shuffle). Disable with
  `.require_each_class(false)` for unconstrained draws.
* **Length limits**: Maximum length is `4096` characters to prevent excessive
  allocations from untrusted inputs.

---

### Entropy floors and legacy platforms

Both `PasswordBuilder` and `TokenBuilder` enforce a **128-bit default minimum
entropy floor** during `build()` and `generate()`, aligned with long-term
cryptographic security-strength targets in NIST SP 800-57.

* **Measuring strength before building**: Calling `builder.entropy_bits()`
  validates policy structure (alphabet, length, prefix, sampling feasibility)
  **without** enforcing the minimum floor, so UIs and agents can inspect the
  strength of weak configurations before deciding whether to increase length or
  opt down:

  ```rust
  use totem_sigil::Password;

  fn main() -> Result<(), totem_sigil::Error> {
      let bits = Password::builder().length(16).entropy_bits()?;
      assert!(bits > 103.0 && bits < 104.0);
      Ok(())
  }
  ```

* **Opting down for legacy sites**: Older forms sometimes cap passwords at
  12–16 characters (~77–103 bits). Declare the exception explicitly:

  ```rust
  use totem_sigil::Password;

  fn main() -> Result<(), totem_sigil::Error> {
      let pw = Password::builder()
          .length(16)
          .minimum_entropy_bits(80)
          .generate()?;
      assert_eq!(pw.len(), 16);
      Ok(())
  }
  ```

* **Opting up for high-value secrets**: Raise the floor (e.g.,
  `.minimum_entropy_bits(256)`) to ensure a configuration cannot accidentally
  be shortened below 256 bits.
* **Zero-entropy is always rejected**: Even `.minimum_entropy_bits(0)` enforces
  at least 1 bit of entropy; single-output deterministic policies always fail.

---

### Tokens and service prefixes

Use `Token::builder()` for API keys, webhook signing secrets, session tokens,
and agent credentials:

```rust
use totem_sigil::{Token, TokenEncoding};

fn main() -> Result<(), totem_sigil::Error> {
    let api_key = Token::builder()
        .prefix("ttm_")
        .bytes(32)
        .encoding(TokenEncoding::Base64Url)
        .generate()?;

    let webhook_secret = Token::builder()
        .prefix("whsec_")
        .bytes(24)
        .encoding(TokenEncoding::Hex)
        .generate()?;

    let recovery_key = Token::builder()
        .bytes(20)
        .encoding(TokenEncoding::Base32)
        .generate()?;

    assert!(api_key.expose().starts_with("ttm_"));
    assert!(webhook_secret.expose().starts_with("whsec_"));
    assert_eq!(recovery_key.len(), 32);
    Ok(())
}
```

* **Encodings**: `TokenEncoding::Base64Url` (default, unpadded RFC 4648
  URL-safe Base64), `TokenEncoding::Hex` (lowercase RFC 4648 hex), and
  `TokenEncoding::Base32` (unpadded uppercase RFC 4648 Base32).
* **Prefixes**: Up to `12` bytes of `[A-Za-z0-9_-]`. Passing `""` clears a
  previously set prefix. Prefixes do not add entropy; `entropy_bits()` reports
  only `bytes * 8`.
* **Byte limits**: `1..=1024` bytes (`16` bytes minimum under the default
  128-bit floor).

---

### Handling secrets safely

Every generator returns a `Secret`:

* **Redacted formatting**: `format!("{secret}")` prints `[REDACTED]` and
  `format!("{secret:?}")` prints `Secret([REDACTED])`. `Secret` intentionally
  does not implement `Deref<Target = str>` or `AsRef<str>`.
* **Explicit exposure**: Call `.expose() -> &str`, `.expose_bytes() -> &[u8]`,
  or `.into_zeroizing() -> Zeroizing<String>` only at the boundary where the
  secret is written to a vault, form, or encrypted payload.
* **Memory scrubbing**: Backed by `Zeroizing<String>` so heap bytes are wiped
  on drop.
* **Equality**: `PartialEq` uses `subtle::ConstantTimeEq` for equal-length
  secrets and returns `false` immediately when lengths differ.

---

### Error handling and localization

`Error` exposes a structured `ErrorKind` via `err.kind()`, allowing apps and
agents to branch cleanly or render localized messages without parsing English
error strings:

```rust
use totem_sigil::{ErrorKind, Password};

fn main() {
    let err = Password::builder().length(12).build().unwrap_err();
    match err.kind() {
        ErrorKind::InsufficientEntropy { actual_bits, minimum_bits } => {
            eprintln!("too weak: {actual_bits} < {minimum_bits}");
        }
        ErrorKind::EmptyRequiredClass(class) => {
            eprintln!("class emptied by exclusions: {class}");
        }
        ErrorKind::InvalidSymbol(ch) => {
            eprintln!("disallowed symbol: {ch:?}");
        }
        _ => eprintln!("{err}"),
    }
}
```

---

### Reusing generators across threads

Calling `.build()?` compiles and validates a policy once into an immutable
`Password` or `Token` generator that implements `Send + Sync`:

```rust
use std::sync::Arc;
use totem_sigil::Password;

fn main() -> Result<(), totem_sigil::Error> {
    let policy = Arc::new(Password::builder().length(32).build()?);
    let mut handles = Vec::new();
    for _ in 0..4 {
        let p = Arc::clone(&policy);
        handles.push(std::thread::spawn(move || p.generate()));
    }
    for h in handles {
        let secret = h.join().unwrap()?;
        assert_eq!(secret.len(), 32);
    }
    Ok(())
}
```
