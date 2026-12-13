0.1.0 (unreleased)
==================
Initial release of `totem-sigil`, a cryptographically strong password and token
generator built for Totem and AI agents.

Highlights:

* Top-level one-liners with strong defaults: `totem_sigil::password()` (24
  printable ASCII characters, ~154.9 bits) and `totem_sigil::token()` (32
  random bytes, unpadded URL-safe Base64, 256 bits).
* Reusable, immutable, thread-safe (`Send + Sync`) compiled generators via
  `Password::builder()` and `Token::builder()` with zero-allocation builder
  configuration.
* Default 128-bit minimum entropy floor aligned with long-term cryptographic
  security-strength targets in NIST SP 800-57, enforced with exact
  arbitrary-precision integer cardinality near boundaries, with explicit
  `.minimum_entropy_bits(...)` opt-down for legacy platforms and opt-up for
  high-value secrets. Zero-entropy policies are always rejected.
* Unbiased OpenBSD-style `2^64 mod n` OS CSPRNG rejection sampling (`getrandom`
  with a zeroized 256-byte buffer), uniform whole-password rejection sampling
  for character-class requirements, and pre-flight feasibility validation
  (never falling back to biased inject-and-shuffle).
* Strict input validation and allocation caps: printable non-whitespace ASCII
  (`0x21..=0x7E`) for custom symbols, dead-key-free default symbols (`^`, `~`,
  quotes, backticks, and backslashes excluded), token prefixes of up to 12
  bytes of `[A-Za-z0-9_-]`, and hard caps of 4,096 password characters and
  1,024 token bytes.
* Leak-resistant `Secret` wrapper with redacted `Display`/`Debug`, automatic
  memory zeroization on drop (`zeroize`), and constant-time equal-length
  comparison (`subtle`).
* Best-effort branchless RFC 4648 encoders (`Base64Url`, `Hex`, `Base32`) and
  selection/swap primitives.
* 135 Verus-verified functions and lemmas covering rejection sampling,
  big-integer arithmetic, branchless selection/swaps, class masks, default
  entropy bounds, and RFC 4648 encoders in the unpublished `verify/` harness
  (zero `vstd` dependency in the published crate).
* `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, MSRV 1.85, and only
  three runtime dependencies (`getrandom`, `zeroize`, `subtle`).
