User Guide
==========

This guide walks through configuring `totem-sigil` for common application,
vault, and AI-agent workflows.

Table of contents
-----------------

* [Defaults](#defaults)
* [Password policies](#password-policies)
* [Typeable passwords](#typeable-passwords)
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
    let typed = sigil::typeable_password()?;
    let tok = sigil::token()?;
    assert_eq!(pw.len(), 24);
    assert_eq!(typed.len(), 31); // 4x7 grouped with '-', ~137.9 bits
    assert_eq!(tok.len(), 43);   // 32 random bytes, unpadded Base64Url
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
* **`typeable_password()`**: 31 ASCII characters arranged as four 7-character
  groups joined by `'-'` (for example `vtawsjk-thu2jDq-fbtfoyh-ogeajrn`),
  mostly lowercase with exactly 1 uppercase letter and 1 digit placed at
  uniformly random letter positions and look-alike characters (`0`, `O`, `1`,
  `l`, `I`) excluded (~137.9 bits).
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

### Typeable passwords

Use `password()` for website logins; it packs more entropy into fewer
characters and adapts to site symbol rules. Use `typeable_password()` or
`TypeablePassword::builder()` for passwords humans must type by hand on
devices (Wi-Fi screens, TVs, game consoles, or another person's device) —
still >= 128 bits, not meant to be memorized:

```rust
use totem_sigil::TypeablePassword;

fn main() -> Result<(), totem_sigil::Error> {
    // 29 characters total (26 random slots + 3 hyphens), ~128.4 bits.
    let policy = TypeablePassword::builder()
        .groups(&[6, 6, 7, 7])
        .separator('-')
        .uppercase(1)
        .digits(1)
        .exclude_ambiguous(true)
        .build()?;

    let pw = policy.generate()?;
    assert_eq!(pw.len(), 29);
    assert!(pw.entropy_bits() > 128.0);
    Ok(())
}
```

Key options and rules:

* **Groups**: `.groups(&[...])` accepts `1..=16` groups, each of size `>= 1`,
  stored in a fixed stack table. Total output length including separators is
  capped at `4096`. Separators sit at fixed boundaries and add zero entropy:
  `&[6, 6, 7, 7]` (26 letter slots, 29 characters, ~128.4 bits) clears the
  128-bit default floor, while `&[5, 5, 5, 5, 5]` (25 letter slots, also 29
  characters, ~123.6 bits) is rejected unless you lower `minimum_entropy_bits`.
* **Separator**: `.separator(char)` (default: `'-'`) must be printable
  non-whitespace ASCII (`0x21..=0x7E`) and not alphanumeric, so separators
  never collide with slot characters. When `exclude_ambiguous(true)` (default),
  ambiguous punctuation (`|`) is also rejected with
  `ErrorKind::InvalidSeparator`.
* **Exact class counts**: `.uppercase(usize)` (default: `1`) and
  `.digits(usize)` (default: `1`) set exact counts across all groups; the
  remaining slots are lowercase. Positions are shuffled uniformly over all
  slots, and `uppercase + digits` cannot exceed the total number of slots.
* **Look-alike exclusion**: `.exclude_ambiguous(bool)` defaults to `true`,
  removing `0`, `O`, `1`, `l`, `I`, and `|` (leaving 25 lowercase, 24
  uppercase, and 8 digits).
* **Exact entropy**: Every valid output is equally likely, with exact count
  `C(N, u) * C(N - u, d) * U^u * D^d * L^(N - u - d)`.
* **Repeated-character limits**: Some sites cap consecutive identical
  characters (`max-consecutive: 2` rejects about 2.4% of default typeable
  passwords; `max-consecutive: 3` rejects about 0.07%). If a site rejects a
  generated password for consecutive repeats, simply generate another — the
  resulting distribution stays uniform over the passwords that site accepts.

---

### Entropy floors and legacy platforms

`PasswordBuilder`, `TypeablePasswordBuilder`, and `TokenBuilder` all enforce a
**128-bit default minimum entropy floor** during `build()` and `generate()`,
aligned with long-term cryptographic security-strength targets in NIST SP
800-57.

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
  URL-safe Base64), `TokenEncoding::Hex` (lowercase hexadecimal), and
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
        ErrorKind::InvalidSeparator(ch) => {
            eprintln!("disallowed separator: {ch:?}");
        }
        ErrorKind::NoGroups => eprintln!("at least one group is required"),
        ErrorKind::EmptyGroup { index } => {
            eprintln!("group {index} cannot be empty");
        }
        ErrorKind::TooManyGroups { requested, maximum } => {
            eprintln!("too many groups: {requested} > {maximum}");
        }
        ErrorKind::TooManyRequiredCharacters { required, slots } => {
            eprintln!("required characters {required} exceed {slots} slots");
        }
        _ => eprintln!("{err}"),
    }
}
```

---

### Reusing generators across threads

Calling `.build()?` compiles and validates a policy once into an immutable
`Password`, `TypeablePassword`, or `Token` generator that implements
`Send + Sync`:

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
