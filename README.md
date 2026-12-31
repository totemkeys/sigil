# totem-sigil

[![CI](https://img.shields.io/github/actions/workflow/status/totemkeys/sigil/ci.yml?branch=main&label=CI)](https://github.com/totemkeys/sigil/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/totem-sigil)](https://crates.io/crates/totem-sigil)
[![docs.rs](https://img.shields.io/docsrs/totem-sigil)](https://docs.rs/totem-sigil)
[![MSRV](https://img.shields.io/crates/msrv/totem-sigil)](https://github.com/totemkeys/sigil/blob/main/Cargo.toml)
[![License: MIT](https://img.shields.io/crates/l/totem-sigil)](LICENSE)

Passwords and API tokens that are genuinely random, hard to leak, and refuse
to be weak. Built for [Totem](https://github.com/totemkeys) and for AI agents
that create credentials on your behalf.

```rust
let pw = totem_sigil::password()?;             // 24 characters, ~155 bits
let typed = totem_sigil::typeable_password()?; // 31 characters, 4x7 grouped, ~138 bits
let key = totem_sigil::token()?;               // 32 random bytes, URL-safe Base64

println!("{pw}");                              // prints "[REDACTED]"
vault.store(pw.expose());                      // you have to ask for the real value
```

**Links:** [API docs](https://docs.rs/totem-sigil) ·
[Guide](https://github.com/totemkeys/sigil/blob/main/GUIDE.md) ·
[FAQ](https://github.com/totemkeys/sigil/blob/main/FAQ.md) ·
[Changelog](https://github.com/totemkeys/sigil/blob/main/CHANGELOG.md)

## Install

```toml
[dependencies]
totem-sigil = "0.2"
```

Requires Rust 1.85 or newer. There are three runtime dependencies
(`getrandom`, `zeroize`, `subtle`) and no `unsafe` code.

## Usage

The defaults are good enough for most cases. When a site has rules, or you
want branded API keys, use a builder:

```rust
use totem_sigil::{Password, Token, TokenEncoding, TypeablePassword};

fn main() -> Result<(), totem_sigil::Error> {
    // A password policy for a picky site. `build()` checks the policy once and
    // returns a reusable, thread-safe generator.
    let policy = Password::builder()
        .length(32)
        .exclude_ambiguous(true)    // no 0/O, 1/l/I, or |
        .custom_symbols("!@#$%&*")  // only the symbols the site accepts
        .build()?;
    let pw = policy.generate()?;

    // A grouped password for typing on Wi-Fi, TVs, or consoles, like
    // `vtawsj-thu2jD-fbtfoyh-ogeajrn`.
    let wifi_pw = TypeablePassword::builder()
        .groups(&[6, 6, 7, 7])
        .build()?
        .generate()?;

    // A prefixed API key, like `ttm_Qx3...`
    let api_key = Token::builder()
        .prefix("ttm_")
        .bytes(32)
        .encoding(TokenEncoding::Base64Url)
        .generate()?;

    assert_eq!(pw.len(), 32);
    assert_eq!(wifi_pw.len(), 29);
    assert!(api_key.expose().starts_with("ttm_"));
    Ok(())
}
```

If a policy is too weak, you get an error instead of a weak password. Some
older sites cap passwords at 16 characters. For those, you lower the bar
explicitly:

```rust
let legacy = Password::builder()
    .length(16)
    .minimum_entropy_bits(80)  // the default floor is 128
    .generate()?;
```

## How it works

You don't need this section to use the crate. It explains the design choices,
and each one is a common way that password generators go subtly wrong.

### Entropy: measuring strength in bits

A secret has *n* bits of entropy when an attacker has to make about 2ⁿ
guesses to be sure of finding it. The default password draws 24 characters
from a pool of 88 (letters, digits and 26 symbols), so there are 88²⁴ possible
passwords, or about 2¹⁵⁵. Each extra character adds about 6.5 bits. Adding
character types adds far less.

The crate rejects anything under **128 bits** unless you lower the limit
yourself. That matches NIST's guidance for secrets that need to stay safe for
decades (SP 800-57). Checking 2¹²⁸ guesses at a trillion a second would take
about 10¹⁹ years.

### Picking a random character without bias

The usual way to choose one of 88 characters is `random_number % 88`, and it
is slightly unfair. Suppose the random number is a byte (0–255). Because 256
isn't a multiple of 88, the remainders 0–79 each come up three times while
80–87 come up only twice, so some characters appear more often than others.

This crate draws 64-bit numbers, so the skew is tiny, but it removes the skew
anyway. It discards the few leftover values that would make the remainders
uneven and draws again. OpenBSD's `arc4random_uniform` uses the same
technique, called *rejection sampling*.

### Requiring each character type, fairly

Sites often require at least one uppercase letter, one digit and one symbol.
A common shortcut places one of each and then shuffles. That shortcut skews
the output: it favors passwords whose characters are spread evenly across
the types.

This crate generates the whole password at random and starts over if a
required type is missing. Every valid password is equally likely. Before it
generates anything, `build()` calculates how often a retry will be needed and
rejects policies that would almost never succeed.

### Grouped, typeable passwords

Passwords you have to type by hand (Wi-Fi screens, TVs, consoles, another
person's device) are awkward when every other character needs Shift or a symbol
layer. `typeable_password()` produces four 7-character groups joined by `-`,
mostly lowercase, with one uppercase letter and one digit at uniformly random
positions and look-alike characters (`0`, `O`, `1`, `l`, `I`) removed — for
example `vtawsjk-thu2jDq-fbtfoyh-ogeajrn`.

Fixed separators add zero entropy and are excluded from the count. Because the
uppercase, lowercase, and digit alphabets are disjoint, each placement of `u`
uppercase slots and `d` digit slots across `N` letter slots corresponds to a
disjoint set of `U^u * D^d * L^(N - u - d)` outputs. Across all
`C(N, u) * C(N - u, d)` placements, there are
`C(N, u) * C(N - u, d) * U^u * D^d * L^(N - u - d)` equally likely passwords.
The default 31-character format provides about 137.9 bits of entropy (139.8
with ambiguous characters allowed), clearing the 128-bit floor.

### Secrets that don't end up in logs

Everything the crate generates is returned as a `Secret`:

* **Redacted when printed.** `{}` prints `[REDACTED]` and `{:?}` prints
  `Secret([REDACTED])`, so a stray `println!`, panic message or agent
  transcript can't reveal it. Call `.expose()` to get the real value.
* **Wiped on drop.** The memory is overwritten with zeros (`zeroize`) when the
  `Secret` goes out of scope.
* **Compared in constant time.** `==` uses `subtle`, so the time a comparison
  takes doesn't reveal how many leading characters matched.

The default symbols also leave out quotes, backslashes, `^` and `~`. On many
European keyboard layouts, `^` and `~` are "dead keys" that combine with the
next key to make accented letters, which makes a password hard to type.

### Proven, not just tested

Tests check examples. A proof covers every input. The core arithmetic is
formally verified with [Verus](https://verus-lang.github.io/verus/guide/),
which checks mathematical claims about the actual production functions. The
proofs establish that:

* the rejection threshold, the accept-or-reject decision, and the mapping of
  accepted draws give every outcome the same number of chances,
* the big-integer math used to enforce the 128-bit limit, and the arithmetic
  that evaluates the typeable-password count, are exact,
* the Base64Url, Hex and Base32 encoders never panic, stay within their
  alphabets, and never map two different inputs to the same output.

The proofs don't cover the operating system's random number generator, the loop
that draws from it, compiler behavior, or timing at the hardware level. The
[FAQ](https://github.com/totemkeys/sigil/blob/main/FAQ.md#what-does-verus-verify--and-what-doesnt-it-verify)
describes exactly what is and isn't proven.

## When not to use it

* **You want something people memorize,** like passphrases or PINs. Reaching
  128 bits with Diceware takes about 10 words, which is too long to remember
  and longer than bcrypt's 72-byte limit. (If you need a secret people type
  once from a password manager rather than memorize, use
  `typeable_password()`.)
  [More in the FAQ](https://github.com/totemkeys/sigil/blob/main/FAQ.md#why-typeable-passwords-and-what-formats-are-out-of-scope).
* **You need guaranteed constant-time execution,** for example inside an SGX
  enclave facing a hostile neighbor. The code avoids branches and lookup
  tables that depend on secret values, but portable Rust can't guarantee
  timing at the machine-code level.
* **You want a command-line tool.** 0.2 is a library only.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test && cargo test --release
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

# Formal proofs. This harness is separate from the crate, which doesn't depend on Verus.
cargo verus verify --manifest-path verify/Cargo.toml --locked
```

## License

[MIT](LICENSE)
