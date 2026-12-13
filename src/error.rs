/// An error that can occur while configuring or generating a secret.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    pub(crate) fn rng(err: getrandom::Error) -> Error {
        Error { kind: ErrorKind::Rng(err.to_string()) }
    }

    pub(crate) fn empty_charset() -> Error {
        Error { kind: ErrorKind::EmptyCharset }
    }

    pub(crate) fn empty_required_class(class: &'static str) -> Error {
        Error { kind: ErrorKind::EmptyRequiredClass(class) }
    }

    pub(crate) fn invalid_symbol(ch: char) -> Error {
        Error { kind: ErrorKind::InvalidSymbol(ch) }
    }

    pub(crate) fn invalid_prefix(ch: char) -> Error {
        Error { kind: ErrorKind::InvalidPrefix(ch) }
    }

    pub(crate) fn prefix_too_long(requested: usize, maximum: usize) -> Error {
        Error { kind: ErrorKind::PrefixTooLong { requested, maximum } }
    }

    pub(crate) fn length_too_short(requested: usize, minimum: usize) -> Error {
        Error { kind: ErrorKind::LengthTooShort { requested, minimum } }
    }

    pub(crate) fn length_too_large(requested: usize, maximum: usize) -> Error {
        Error { kind: ErrorKind::LengthTooLarge { requested, maximum } }
    }

    pub(crate) fn unsatisfiable_policy() -> Error {
        Error { kind: ErrorKind::UnsatisfiablePolicy }
    }

    pub(crate) fn insufficient_entropy(
        actual_bits: u32,
        minimum_bits: u32,
    ) -> Error {
        Error {
            kind: ErrorKind::InsufficientEntropy { actual_bits, minimum_bits },
        }
    }

    /// Return the specific kind of this error.
    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }
}

/// The kind of an error that can occur in this crate.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The operating system's cryptographic random number generator returned
    /// an error.
    ///
    /// The string contains the underlying error message.
    Rng(String),
    /// No characters remain in the candidate alphabet after applying
    /// configuration and exclusions.
    EmptyCharset,
    /// A specific enabled required character class (`"uppercase"`,
    /// `"lowercase"`, `"digits"`, or `"symbols"`) became empty after applying
    /// exclusions.
    EmptyRequiredClass(&'static str),
    /// A custom symbol is not a printable non-whitespace ASCII character
    /// (`0x21..=0x7E`).
    InvalidSymbol(char),
    /// A token prefix contains a character outside `[A-Za-z0-9_-]`.
    InvalidPrefix(char),
    /// A token prefix exceeds the maximum allowed length.
    PrefixTooLong {
        /// The byte length of the prefix passed by the caller.
        requested: usize,
        /// The maximum supported prefix length in bytes.
        maximum: usize,
    },
    /// The requested length or byte count is below the required minimum for
    /// the configured policy.
    LengthTooShort {
        /// The length requested by the caller.
        requested: usize,
        /// The minimum valid length for this configuration.
        minimum: usize,
    },
    /// The requested length or byte count exceeds the maximum supported cap.
    LengthTooLarge {
        /// The length requested by the caller.
        requested: usize,
        /// The maximum valid length for this configuration.
        maximum: usize,
    },
    /// Uniform rejection sampling cannot satisfy the configured character
    /// class requirements reliably within the trial budget.
    UnsatisfiablePolicy,
    /// The configured policy's combinatorial min-entropy is below the required
    /// floor (default: `128` bits; zero-entropy policies are always rejected).
    InsufficientEntropy {
        /// Floor of the policy's estimated entropy in bits.
        actual_bits: u32,
        /// The minimum entropy in bits required by this builder.
        minimum_bits: u32,
    },
}

impl std::error::Error for Error {}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            ErrorKind::Rng(ref msg) => write!(f, "OS CSPRNG error: {msg}"),
            ErrorKind::EmptyCharset => {
                write!(f, "character pool is empty after applying exclusions")
            }
            ErrorKind::EmptyRequiredClass(class) => {
                write!(
                    f,
                    "required character class '{class}' is empty after \
                     applying exclusions",
                )
            }
            ErrorKind::InvalidSymbol(ch) => {
                write!(
                    f,
                    "custom symbol {ch:?} is not a printable non-whitespace \
                     ASCII character (0x21..=0x7E)",
                )
            }
            ErrorKind::InvalidPrefix(ch) => {
                write!(
                    f,
                    "token prefix character {ch:?} is not allowed \
                     (expected [A-Za-z0-9_-])",
                )
            }
            ErrorKind::PrefixTooLong { requested, maximum } => {
                write!(
                    f,
                    "token prefix length {requested} exceeds maximum \
                     {maximum} bytes",
                )
            }
            ErrorKind::LengthTooShort { requested, minimum } => {
                write!(
                    f,
                    "requested length {requested} is smaller than the \
                     required minimum {minimum}",
                )
            }
            ErrorKind::LengthTooLarge { requested, maximum } => {
                write!(
                    f,
                    "requested length {requested} exceeds the maximum \
                     supported length {maximum}",
                )
            }
            ErrorKind::UnsatisfiablePolicy => {
                write!(
                    f,
                    "password policy cannot be sampled uniformly within the \
                     trial budget",
                )
            }
            ErrorKind::InsufficientEntropy { actual_bits, minimum_bits } => {
                write!(
                    f,
                    "policy provides ~{actual_bits} bits of entropy, below \
                     the required minimum of {minimum_bits} bits",
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_messages_cover_all_error_kinds() {
        assert!(Error::empty_charset().to_string().contains("empty"));
        assert!(
            Error::empty_required_class("digits")
                .to_string()
                .contains("digits")
        );
        assert!(Error::invalid_symbol('\0').to_string().contains("\\0"));
        assert!(Error::invalid_prefix(' ').to_string().contains("' '"));
        assert!(
            Error::prefix_too_long(20, 12).to_string().contains("12 bytes")
        );
        assert!(
            Error::length_too_short(2, 4).to_string().contains("minimum 4")
        );
        assert!(
            Error::length_too_large(5000, 4096).to_string().contains("4096")
        );
        assert!(
            Error::unsatisfiable_policy().to_string().contains("trial budget")
        );
        assert!(
            Error::insufficient_entropy(64, 128)
                .to_string()
                .contains("128 bits")
        );
    }
}
