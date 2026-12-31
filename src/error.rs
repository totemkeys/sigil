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

    pub(crate) fn invalid_separator(ch: char) -> Error {
        Error { kind: ErrorKind::InvalidSeparator(ch) }
    }

    pub(crate) fn no_groups() -> Error {
        Error { kind: ErrorKind::NoGroups }
    }

    pub(crate) fn empty_group(index: usize) -> Error {
        Error { kind: ErrorKind::EmptyGroup { index } }
    }

    pub(crate) fn too_many_groups(requested: usize, maximum: usize) -> Error {
        Error { kind: ErrorKind::TooManyGroups { requested, maximum } }
    }

    pub(crate) fn too_many_required_characters(
        required: usize,
        slots: usize,
    ) -> Error {
        Error {
            kind: ErrorKind::TooManyRequiredCharacters { required, slots },
        }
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
    /// A typeable-password separator is not a printable non-whitespace
    /// non-alphanumeric ASCII character (`0x21..=0x7E`), or is an ambiguous
    /// character (such as `'|'`) while `exclude_ambiguous` is enabled.
    InvalidSeparator(char),
    /// No character groups were provided for a typeable password.
    NoGroups,
    /// A typeable-password group has size `0`.
    EmptyGroup {
        /// Zero-based index of the empty group.
        index: usize,
    },
    /// The number of typeable-password groups exceeds the supported cap.
    TooManyGroups {
        /// The number of groups passed by the caller.
        requested: usize,
        /// The maximum supported number of groups.
        maximum: usize,
    },
    /// The sum of required uppercase and digit counts exceeds the total number
    /// of letter slots in a typeable password.
    TooManyRequiredCharacters {
        /// The sum of requested uppercase and digit counts (saturating at
        /// `usize::MAX`).
        required: usize,
        /// The total number of letter slots across all configured groups.
        slots: usize,
    },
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
            ErrorKind::InvalidSeparator(ch) => {
                write!(
                    f,
                    "typeable password separator {ch:?} is not allowed \
                     (expected printable non-whitespace non-alphanumeric \
                     ASCII, excluding ambiguous characters when enabled)",
                )
            }
            ErrorKind::NoGroups => {
                write!(f, "typeable password must have at least one group")
            }
            ErrorKind::EmptyGroup { index } => {
                write!(
                    f,
                    "typeable password group at index {index} must have size \
                     at least 1",
                )
            }
            ErrorKind::TooManyGroups { requested, maximum } => {
                write!(
                    f,
                    "requested {requested} groups, exceeding the maximum \
                     supported {maximum}",
                )
            }
            ErrorKind::TooManyRequiredCharacters { required, slots } => {
                write!(
                    f,
                    "required character count {required} exceeds the {slots} \
                     available letter slots",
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
        assert!(
            Error::invalid_separator('a')
                .to_string()
                .contains("non-alphanumeric")
        );
        assert!(Error::no_groups().to_string().contains("at least one group"));
        assert!(Error::empty_group(2).to_string().contains("index 2"));
        assert!(
            Error::too_many_groups(17, 16)
                .to_string()
                .contains("maximum supported 16")
        );
        assert!(
            Error::too_many_required_characters(29, 28)
                .to_string()
                .contains("28 available")
        );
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
