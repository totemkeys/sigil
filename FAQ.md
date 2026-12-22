Frequently Asked Questions
==========================

### Why is the crate called `totem-sigil` instead of `sigil`?

`sigil` was already registered on crates.io by an unrelated crate. The GitHub
repository lives at `totemkeys/sigil` and publishes as `totem-sigil` (Rust
import name `totem_sigil`). If you prefer a short import in your code, alias
it with `use totem_sigil as sigil;`.

### Why typeable passwords, and what formats are out of scope?

Every format `totem-sigil` ships must meet two requirements: it must reach the
128-bit default floor at sane lengths, and the number of equally likely outputs
must be countable exactly.

`typeable_password()` exists for secrets humans have to type once (Wi-Fi
screens, TVs, consoles, or other people's devices) — not memorize. Keeping
almost every character lowercase, splitting into short hyphenated groups, and
removing look-alikes (`0`, `O`, `1`, `l`, `I`) minimizes keyboard-mode switches
and transcription errors while still giving an exact count of
`C(N, u) * C(N - u, d) * U^u * D^d * L^(N - u - d)` (~137.9 bits in 31
characters by default).

The same guardrail and scope constraints keep four common password-generator
features out of this crate:

* **Pronounceable syllables**: CVC syllables (`19 * 6 * 19` = 2,166 per
  3-letter syllable, ~3.7 bits/letter) need ~35 letters to reach 128 bits —
  longer than the ~30-character range typed passwords target. That is a
  length and usability trade-off rather than an uncountable format.
* **Wordlists / passphrases**: see below — 128 bits of Diceware takes 10 EFF
  words (~79 characters), which exceeds bcrypt's 72-byte limit and isn't
  memorizable, and shipping a wordlist adds third-party CC-BY data.
* **PINs**: 4–6 digits (13–20 bits) rely on server or hardware throttling
  rather than cryptographic strength.
* **Offensive-word filters**: a fixed blocklist can be counted exactly and
  rejection sampling would remain uniform, but counting over overlapping
  forbidden substrings and shipping curated blocklists adds complexity and
  data we deliberately keep out of scope.

### Why no passphrases or PINs?

`totem-sigil` focuses on 128-bit+ cryptographic secrets for password managers
and AI agents:

* **Passphrases**: With the 7,776-word EFF large wordlist (~12.92 bits/word),
  reaching 128 bits takes **10 words** (~79 characters). Almost nobody can
  memorize 10 random words, and 79 bytes overflows bcrypt's 72-byte truncation
  limit as well as many 64-character form caps. By contrast, a 24-character
  ASCII password gives ~154.9 bits in a third of the length. Dropping built-in
  wordlists also keeps the crate pure MIT with no third-party CC-BY data files
  and a minimal package footprint.
* **PINs**: Short numeric PINs (4–6 digits, 13–20 bits) rely entirely on
  hardware/server throttling and have nowhere near cryptographic entropy.

### Why does `build()` enforce a 128-bit default entropy floor? What about older sites?

128 bits is aligned with long-term symmetric security-strength targets in NIST
SP 800-57, ensuring callers and autonomous agents cannot accidentally generate
weak secrets (such as an 8-byte token or a 12-character password).

For legacy websites that cap passwords at 12–16 characters (~77–103 bits), opt
down explicitly with `.minimum_entropy_bits(80)`. That keeps legacy support
working while making every downgraded policy explicit in code review and audit
logs. Zero-entropy policies (only 1 possible password) are always rejected.

### Why are passwords ASCII-only, and why are `^` and `~` excluded by default?

* **ASCII-only (`0x21..=0x7E`)**: Every keyboard layout can reach ASCII, sites
  handle it reliably without Unicode normalization (NFC vs. NFD) lockouts, and
  every character is 1 byte (avoiding premature bcrypt 72-byte truncation from
  multi-byte UTF-8). Increasing length by 3 ASCII characters adds ~19 bits of
  entropy — far more than expanding to Unicode ever could.
* **Dead keys (`^`, `~`)**: On US-International, French, German, Portuguese,
  and other layouts, `^` and `~` wait for the next key and compose accented
  characters (`^` + `a` → `â`). Leaving them out of `DEFAULT_SYMBOLS` alongside
  quotes, backticks, and backslashes avoids typing lockouts at a cost of less
  than 1 bit (155.7 → 154.9 bits). Callers who explicitly want `^` or `~` can
  still include them via `.custom_symbols(...)`.

### Why does `Password::generate` use rejection sampling instead of injecting one character per class and shuffling?

Picking one character from each required class, filling the remaining slots
from the full pool, and shuffling **does not** produce a uniform distribution
over valid passwords: each password's probability is proportional to the
product of its per-class character counts (for disjoint classes), so passwords
that spread characters evenly across classes are over-weighted.

`totem-sigil` instead draws full candidate passwords uniformly from the entire
pool and rejects candidates missing any required class (with an exact closed
form when `length == required_classes` and classes are disjoint, where
permutation *is* mathematically uniform). Before compiling a policy, `build()`
computes the single-trial success probability via non-recursive $O(2^k)$
inclusion–exclusion and rejects policies that cannot succeed reliably within
4,096 trials (`(1 - p)^4096 <= 1e-9`) instead of ever falling back to a biased
heuristic.

### What does Verus verify — and what doesn't it verify?

Verus formally verifies core production primitives directly using Z3 SMT:

* Exact unbiased `2^64 mod n` rejection threshold, the accept-or-reject
  decision, and the mapping of accepted draws: a full 1-to-1 bijection proves
  every bucket in `0..bound` has exact preimage count `floor(2^64 / bound)`.
* Bounds and exact copying of buffered RNG chunks (`copy_buffered_chunk`).
* Functional equivalence and multiset preservation of branchless selection and
  swaps (`ct_select_u8`, `ct_swap_u8`).
* Exact multi-limb `BigUint` arithmetic (`mul`, `div_rem`, `add`, `sub`,
  `bit_len`) used for boundary entropy enforcement.
* The arithmetic that evaluates the `TypeablePassword` count
  (`C(n, u) * C(n - u, d) * U^u * D^d * L^(n - u - d)`, including proving
  every binomial division step leaves remainder `0`) and saturating
  group-length summing (`compute_group_lengths`).
* Exact character-class bitmask iff soundness (`collect_class_mask`) and exact
  excluded-character counting (`count_excluded_by_subset`).
* Exact output lengths, alphabet membership (RFC 4648 `Base64Url` and
  `Base32`, and lowercase hexadecimal for `Hex`), and full **injectivity**
  (`encode(a) == encode(b) ==> a == b`).

Verus does **not** verify: that the `TypeablePassword` cardinality formula
equals the number of distinct outputs `TypeablePassword::generate` can produce
(which rests on the disjoint-alphabet invariant and brute-force enumeration
tests of tiny formats), the rejection-sampling loop that draws from the OS
CSPRNG, end-to-end sampling distributions over full `Password::generate` or
`TypeablePassword::generate`, default password and token policies, `build()`
policy compilation, `f64` entropy approximation, OS CSPRNG cryptographic
quality (`getrandom`), compiler volatile lowering (`zeroize`), `subtle`
assembly, or hardware constant-time execution. Those are covered by our
unit/integration tests and widely used upstream crates (`getrandom` from
rust-random, `zeroize` from RustCrypto, and `subtle` from dalek-cryptography).

### Is `totem-sigil` constant-time?

* `Secret::eq` uses `subtle::ConstantTimeEq` (constant-time for equal-length
  secrets; returns `false` immediately on differing lengths).
* Password character selection, class-mask checks, permutation swaps,
  typeable-password slot selection (branchless shuffle of the public-length
  slot-kind array, three unconditional per-slot draws using public alphabet
  bounds, and linear-scan constant-time selection of the slot character), and
  token encoders are written in **best-effort branchless** Rust with zero
  secret-indexed lookup tables.
* Because portable Rust has no LLVM timing guarantees and `value % bound` uses
  hardware division, `totem-sigil` does **not** claim formal hardware
  constant-time guarantees (e.g., against hostile co-resident SGX enclave
  attackers).

### Why are `PasswordBuilder`, `TypeablePasswordBuilder`, and `TokenBuilder` `Clone` instead of `Copy`?

Even though all three builders use fixed zero-allocation stack tables
internally, omitting `Copy` from the public API avoids a SemVer lock-in:
future minor versions can add builder fields that allocate if ever needed
without breaking downstream callers.
