use {subtle::ConstantTimeEq, zeroize::Zeroizing};

/// A generated secret string that redacts itself when formatted and scrubs its
/// memory on drop.
///
/// `Secret` intentionally does not implement `Deref<Target = str>` or
/// `AsRef<str>` so secrets cannot silently slip into logs, format strings, or
/// agent transcripts. Call [`Secret::expose`] when you need the raw value.
///
/// # Example
///
/// ```
/// let pw = totem_sigil::password()?;
/// assert_eq!(format!("{pw}"), "[REDACTED]");
/// assert_eq!(format!("{pw:?}"), "Secret([REDACTED])");
/// assert_eq!(pw.expose().len(), 24);
/// # Ok::<(), totem_sigil::Error>(())
/// ```
#[derive(Clone)]
pub struct Secret {
    value: Zeroizing<String>,
    entropy_bits: f64,
}

impl Secret {
    pub(crate) fn new(value: Zeroizing<String>, entropy_bits: f64) -> Secret {
        Secret { value, entropy_bits }
    }

    /// Return the raw secret as a string slice.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.value.as_str()
    }

    /// Return the raw secret as a byte slice.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        self.value.as_bytes()
    }

    /// Consume this `Secret` and return the underlying [`Zeroizing<String>`].
    #[must_use]
    pub fn into_zeroizing(self) -> Zeroizing<String> {
        self.value
    }

    /// Return the combinatorial min-entropy, in bits (computed in `f64`), of
    /// the generator policy that produced this secret.
    #[must_use]
    pub fn entropy_bits(&self) -> f64 {
        self.entropy_bits
    }

    /// Return the length of the secret in bytes (equal to the ASCII character
    /// count for all passwords and tokens produced by this crate).
    #[must_use]
    pub fn len(&self) -> usize {
        self.value.len()
    }

    /// Return `true` if the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Compares secrets in constant time when their byte lengths match (via
/// [`subtle::ConstantTimeEq`]); returns `false` immediately when lengths
/// differ.
impl PartialEq for Secret {
    fn eq(&self, other: &Secret) -> bool {
        bool::from(self.value.as_bytes().ct_eq(other.value.as_bytes()))
    }
}

impl Eq for Secret {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_debug_and_display() {
        let s = Secret::new(Zeroizing::new("hunter2".to_owned()), 42.0);
        assert_eq!(format!("{s}"), "[REDACTED]");
        assert_eq!(format!("{s:?}"), "Secret([REDACTED])");
        assert_eq!(s.expose(), "hunter2");
        assert_eq!(s.expose_bytes(), b"hunter2");
        assert_eq!(s.len(), 7);
        assert!(!s.is_empty());
        assert_eq!(s.entropy_bits(), 42.0);
    }

    #[test]
    fn constant_time_equality_compares_values_only() {
        let a = Secret::new(Zeroizing::new("same-secret".to_owned()), 100.0);
        let b = Secret::new(Zeroizing::new("same-secret".to_owned()), 50.0);
        let c = Secret::new(Zeroizing::new("diff-secret".to_owned()), 100.0);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn into_zeroizing_preserves_value() {
        let s = Secret::new(Zeroizing::new("alpha".to_owned()), 10.0);
        let z = s.into_zeroizing();
        assert_eq!(z.as_str(), "alpha");
    }

    #[test]
    fn different_lengths_clone_and_empty_secret_work() {
        let short = Secret::new(Zeroizing::new("abc".to_owned()), 10.0);
        let long = Secret::new(Zeroizing::new("abcdef".to_owned()), 10.0);
        assert_ne!(short, long);
        assert_eq!(short.clone(), short);

        let empty = Secret::new(Zeroizing::new(String::new()), 0.0);
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
    }
}
