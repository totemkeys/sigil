/*!
Cryptographically strong password and token generator built for **Totem** and
AI agents.

Call [`password()`], [`typeable_password()`], or [`token()`] for a strong
secret with no setup. When a site has its own password rules, or you want a
different format, use [`Password::builder()`], [`TypeablePassword::builder()`],
or [`Token::builder()`].

# Example: one-liners

This example generates a password, a human-typeable password, and an opaque
cryptographic token using strong defaults. Returned [`Secret`] values redact
themselves in logs and scrub memory on drop.

```
use totem_sigil as sigil;

let pw = sigil::password()?;             // 24 chars, all classes (~154.9 bits)
let typed = sigil::typeable_password()?; // 31 chars, 4x7 grouped (~137.9 bits)
let token = sigil::token()?;             // 32 random bytes, Base64Url (256 bits)

assert_eq!(format!("{pw}"), "[REDACTED]");
assert_eq!(format!("{pw:?}"), "Secret([REDACTED])");
assert_eq!(pw.expose().chars().count(), 24);
assert_eq!(typed.len(), 31);
assert_eq!(token.entropy_bits(), 256.0);
# Ok::<(), totem_sigil::Error>(())
```

# Example: custom policies and reusable generators

Builders support both one-shot `.generate()?` calls and `.build()?` to compile
an immutable, thread-safe generator that validates its policy once.

```
use totem_sigil::{Password, Token, TokenEncoding};

let policy = Password::builder()
    .length(32)
    .exclude_ambiguous(true)
    .custom_symbols("!@#$%&*")
    .build()?;

let pw = policy.generate()?;
assert_eq!(pw.expose().chars().count(), 32);

let api_key = Token::builder()
    .prefix("ttm_")
    .bytes(32)
    .encoding(TokenEncoding::Base64Url)
    .generate()?;

assert!(api_key.expose().starts_with("ttm_"));

// All builders enforce a 128-bit default floor, aligned with long-term
// security-strength targets in NIST SP 800-57. For legacy platforms that cap
// password length (e.g. 16 chars), opt down explicitly; for crown-jewel keys,
// opt up (e.g. 256 bits).
let legacy_pw = Password::builder()
    .length(16)
    .minimum_entropy_bits(80)
    .generate()?;

assert_eq!(legacy_pw.len(), 16);
# Ok::<(), totem_sigil::Error>(())
```

# Security guarantees

* **OS CSPRNG only**: All randomness comes directly from the operating system
  via [`getrandom`], buffered in zeroized memory.
* **No modulo bias**: Character indices use unbiased OpenBSD-style rejection
  sampling (`2^64 mod n`).
* **Strictly uniform class guarantees**: Requiring at least one character from
  each enabled class uses uniform rejection sampling over the full password
  space, with pre-flight validation rejecting policies that cannot be sampled
  reliably instead of falling back to biased heuristics.
* **Best-effort branchless core**: Password character selection, class-mask
  checks, permutation swaps, and token encoders avoid secret-dependent branches
  and secret-indexed table lookups in Rust source (note that LLVM is not
  barrier-constrained and hardware integer division in `value % bound` may vary
  in latency on some CPUs).
* **Leak-resistant secrets**: [`Secret`] wraps `Zeroizing<String>`, redacts
  both `Debug` and `Display`, compares equal-length secrets in constant time
  via `subtle`, and scrubs memory on drop.
* **Zero `unsafe` code**: Enforced crate-wide with `#![forbid(unsafe_code)]`.
*/

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(verus_only, feature(proc_macro_hygiene))]

#[cfg(verus_only)]
use vstd::prelude::*;

pub use crate::{
    error::{Error, ErrorKind},
    password::{Password, PasswordBuilder},
    secret::Secret,
    token::{Token, TokenBuilder, TokenEncoding},
    typeable::{TypeablePassword, TypeablePasswordBuilder},
};

mod bigint;
mod ct;
mod encoding;
mod error;
mod password;
mod rng;
mod secret;
mod token;
mod typeable;

/// Generate a strong 24-character password containing uppercase letters,
/// lowercase letters, digits, and symbols (~154.9 bits of entropy).
///
/// For custom lengths or character policies, use [`Password::builder`].
///
/// # Errors
///
/// Returns an error if the OS CSPRNG fails.
///
/// # Example
///
/// ```
/// let pw = totem_sigil::password()?;
/// assert_eq!(pw.expose().chars().count(), 24);
/// # Ok::<(), totem_sigil::Error>(())
/// ```
pub fn password() -> Result<Secret, Error> {
    Password::new().generate()
}

/// Generate a strong 31-character human-typeable password (`[7, 7, 7, 7]`
/// joined by `'-'`, mostly lowercase with 1 uppercase letter and 1 digit at
/// uniformly random positions, look-alikes excluded; ~137.9 bits of entropy).
///
/// Designed for secrets humans must type on Wi-Fi screens, TVs, consoles, or
/// other people's devices — not for memorization. For custom group sizes,
/// separators, or class counts, use [`TypeablePassword::builder`].
///
/// # Errors
///
/// Returns an error if the OS CSPRNG fails.
///
/// # Example
///
/// ```
/// let pw = totem_sigil::typeable_password()?;
/// assert_eq!(pw.len(), 31);
/// assert!(pw.entropy_bits() > 137.0);
/// # Ok::<(), totem_sigil::Error>(())
/// ```
pub fn typeable_password() -> Result<Secret, Error> {
    TypeablePassword::new().generate()
}

/// Generate a 256-bit (32-byte) cryptographic token encoded as unpadded
/// URL-safe Base64.
///
/// Ideal for API keys, session tokens, and agent credentials. For custom
/// lengths, prefixes, or hex/Base32 encodings, use [`Token::builder`].
///
/// # Errors
///
/// Returns an error if the OS CSPRNG fails.
///
/// # Example
///
/// ```
/// let tok = totem_sigil::token()?;
/// assert_eq!(tok.entropy_bits(), 256.0);
/// # Ok::<(), totem_sigil::Error>(())
/// ```
pub fn token() -> Result<Secret, Error> {
    Token::new().generate()
}
