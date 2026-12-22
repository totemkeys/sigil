Unreleased
==========

Added:

* Human-typeable random passwords via `totem_sigil::typeable_password()`,
  `TypeablePassword`, and `TypeablePasswordBuilder`. Defaults to four
  7-character groups joined by `'-'` with 1 uppercase letter and 1 digit at
  uniformly random positions and look-alike characters (`0`, `O`, `1`, `l`,
  `I`, `|`) excluded (31 characters, ~137.9 bits).
* Structured `ErrorKind` variants for typeable-password validation:
  `InvalidSeparator`, `NoGroups`, `EmptyGroup`, `TooManyGroups`, and
  `TooManyRequiredCharacters`.
* Exact cardinality counting (`C(N, u) * C(N - u, d) * U^u * D^d * L^(N - u - d)`)
  and uniform slot-kind shuffle sampling with unconditional three-alphabet
  draws into a zeroized buffer and branchless character selection, enforcing
  the same 128-bit default entropy floor as `Password` and `Token`.
* Verus proofs for `BigUint` `u64` division (`div_rem_u64_limbs`), saturating
  group-length summing, and the arithmetic that evaluates the
  `TypeablePassword` count (binomial coefficients, powers, and exact
  divisibility of every binomial step).
* Typeable mode in the site-compatibility harness
  (`make site-compat FORMAT=typeable`).


0.2.0 (2026-12-15)
==================
A hardening release. The public API and the format of generated passwords and
tokens are unchanged. It closes gaps between what the tests and proofs guarded
and what the documentation claimed.

Sampling:

* The accept-or-reject decision of the rejection sampler is now a
  Verus-verified function. It used to sit in an unverified loop, where
  removing the comparison passed both the tests and the proofs.
* The rejection threshold is computed inside that function on every draw, so
  the only branch on a draw is the accept-or-reject decision itself.

Proofs:

* Removed five lemmas that guarded nothing: three were never invoked, and two
  were arithmetic on constants that `Password::new()` and `Token::new()`
  already check.

Tests:

* The random number generator can be driven by a scripted byte source in
  tests, which pins exact draws, the shuffle permutation, and the buffer
  refill boundary.
* New tests cover the randomness of every token position, the exact password
  count and failure-budget boundaries, and entropy and uniform sampling
  against brute-force enumeration of small policies.
* The chi-squared uniformity test now has the power to detect an index
  computed from a single byte.

Documentation:

* Corrected claims about what the proofs cover: the rejection threshold, the
  accept-or-reject decision and the mapping of accepted draws are verified;
  the loop that draws from the operating system is not.
* `{:?}` on a `Secret` prints `Secret([REDACTED])`, and `TokenEncoding::Hex`
  is lowercase hexadecimal rather than the RFC 4648 Base16 alphabet.
* Rewrote the README for readability.

Packaging:

* Anchored the `include` patterns to the crate root, so files of the same
  name in other directories are no longer published with the crate.


0.1.0 (2026-12-13)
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
* Best-effort branchless encoders (RFC 4648 `Base64Url` and `Base32`, plus
  lowercase hexadecimal `Hex`) and selection/swap primitives.
* Verus proofs covering rejection sampling, big-integer arithmetic, branchless
  selection/swaps, class masks, and token encoders in the unpublished `verify/`
  harness (zero `vstd` dependency in the published crate).
* `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, MSRV 1.85, and only
  three runtime dependencies (`getrandom`, `zeroize`, `subtle`).
