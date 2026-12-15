#[cfg(verus_only)]
use vstd::prelude::*;
use zeroize::Zeroizing;

use crate::{
    bigint::BigUint, ct::ct_select_u8, error::Error, rng::Csprng,
    secret::Secret,
};

const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
/// Default printable ASCII symbols excluding quotes, backticks, backslashes,
/// common international dead keys (`^`, `~`), and whitespace to avoid common
/// quoting, escaping, and dead-key issues.
const DEFAULT_SYMBOLS: &str = "!@#$%&*()-_=+[]{}|;:,.<>?/";
/// Characters commonly confused visually across fonts (`0`, `O`, `1`, `l`,
/// `I`, `|`).
const AMBIGUOUS: &str = "0O1lI|";

#[cfg_attr(verus_only, verus_verify)]
const UPPERCASE_LEN: usize = 26;
#[cfg_attr(verus_only, verus_verify)]
const LOWERCASE_LEN: usize = 26;
#[cfg_attr(verus_only, verus_verify)]
const DIGITS_LEN: usize = 10;
#[cfg_attr(verus_only, verus_verify)]
const DEFAULT_SYMBOLS_LEN: usize = 26;
#[cfg_attr(verus_only, verus_verify)]
const DEFAULT_POOL_LEN: usize =
    UPPERCASE_LEN + LOWERCASE_LEN + DIGITS_LEN + DEFAULT_SYMBOLS_LEN;

// Compile-time proof tying the production default string constants to the
// exact lengths, printable-ASCII, duplicate-free, and disjointness invariants
// assumed by `lemma_default_password_meets_default_floor`.
const _: () = {
    assert!(UPPERCASE.len() == UPPERCASE_LEN);
    assert!(LOWERCASE.len() == LOWERCASE_LEN);
    assert!(DIGITS.len() == DIGITS_LEN);
    assert!(DEFAULT_SYMBOLS.len() == DEFAULT_SYMBOLS_LEN);
    assert!(
        UPPERCASE_LEN + LOWERCASE_LEN + DIGITS_LEN + DEFAULT_SYMBOLS_LEN
            == DEFAULT_POOL_LEN
    );
    let classes: [&[u8]; 4] = [
        UPPERCASE.as_bytes(),
        LOWERCASE.as_bytes(),
        DIGITS.as_bytes(),
        DEFAULT_SYMBOLS.as_bytes(),
    ];
    let mut seen = [false; 128];
    let mut ci = 0;
    while ci < classes.len() {
        let bytes = classes[ci];
        assert!(!bytes.is_empty());
        let mut bi = 0;
        while bi < bytes.len() {
            let b = bytes[bi];
            assert!(b >= 0x21 && b <= 0x7e);
            assert!(!seen[b as usize]);
            seen[b as usize] = true;
            bi += 1;
        }
        ci += 1;
    }
};

#[cfg_attr(verus_only, verus_verify)]
const DEFAULT_LENGTH: usize = 24;
/// Default minimum entropy floor in bits, aligned with long-term cryptographic
/// security-strength targets in NIST SP 800-57.
#[cfg_attr(verus_only, verus_verify)]
const DEFAULT_MIN_ENTROPY_BITS: u32 = 128;
/// Upper safety cap on password length so untrusted or agent-supplied lengths
/// cannot trigger excessive allocations or OOM aborts.
const MAX_PASSWORD_LENGTH: usize = 4096;
const MAX_REJECTION_TRIALS: usize = 4_096;
const MAX_FAILURE_PROB: f64 = 1e-9;

/// A compiled, immutable random password generator.
///
/// A `Password` validates its character sets, required classes, and uniform
/// sampling feasibility once at construction time, making it cheap to reuse
/// across many [`Password::generate`] calls and safe to share across threads.
///
/// All generated password characters are printable non-whitespace ASCII
/// (`0x21..=0x7E`), so byte length always equals character count.
///
/// For the common case with strong defaults (24 characters, uppercase,
/// lowercase, digits, and symbols), call [`crate::password`]. To customize
/// the policy, use [`Password::builder`].
///
/// # Example
///
/// ```
/// use totem_sigil::Password;
///
/// let policy = Password::builder()
///     .length(32)
///     .symbols(false)
///     .exclude_ambiguous(true)
///     .build()?;
///
/// let pw1 = policy.generate()?;
/// let pw2 = policy.generate()?;
/// assert_ne!(pw1, pw2);
/// assert_eq!(pw1.expose().len(), 32);
/// assert!(policy.entropy_bits() > 170.0);
/// # Ok::<(), totem_sigil::Error>(())
/// ```
#[derive(Clone, Debug)]
pub struct Password {
    length: usize,
    pool_bytes: Vec<u8>,
    pool_masks: Vec<u8>,
    required_classes: Vec<Vec<u8>>,
    strategy: SamplingStrategy,
    entropy_bits: f64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SamplingStrategy {
    /// Draw each character independently and uniformly from `pool_bytes`.
    Unconstrained,
    /// `length == required_classes.len()` with mutually disjoint classes:
    /// picking one uniform character from each class and applying a CSPRNG
    /// Fisher-Yates shuffle is mathematically identical to uniform rejection
    /// sampling over all valid passwords, with zero rejections.
    ExactPermutation,
    /// Uniform rejection sampling over full candidate passwords.
    Rejection { target_mask: u8 },
}

impl Default for Password {
    fn default() -> Password {
        Password::new()
    }
}

impl Password {
    /// Create a compiled `Password` generator with secure defaults (24
    /// characters, all four character classes enabled, at least one character
    /// required from each class).
    #[must_use]
    pub fn new() -> Password {
        PasswordBuilder::new()
            .build()
            .expect("default password policy is always valid")
    }

    /// Create a [`PasswordBuilder`] initialized with secure defaults.
    #[must_use]
    pub fn builder() -> PasswordBuilder {
        PasswordBuilder::new()
    }

    /// Return the estimated combinatorial min-entropy, in bits (computed in
    /// `f64`), of passwords generated by this policy.
    ///
    /// This value is a floating-point estimate intended for reporting; policy
    /// floor enforcement in [`PasswordBuilder::build`] uses exact integer
    /// cardinality near the threshold.
    #[must_use]
    pub fn entropy_bits(&self) -> f64 {
        self.entropy_bits
    }

    /// Generate a new password using the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns an error if the OS CSPRNG fails or if rejection sampling
    /// exhausts its trial budget (pre-flight validated to probability
    /// `<= 1e-9`).
    pub fn generate(&self) -> Result<Secret, Error> {
        let mut rng = Csprng::new();
        let bytes = match self.strategy {
            SamplingStrategy::Unconstrained => {
                self.sample_unconstrained(&mut rng)?
            }
            SamplingStrategy::ExactPermutation => {
                self.sample_exact_permutation(&mut rng)?
            }
            SamplingStrategy::Rejection { target_mask } => {
                self.sample_rejection(&mut rng, target_mask)?
            }
        };
        let value = ascii_bytes_into_zeroizing_string(bytes);
        Ok(Secret::new(value, self.entropy_bits))
    }

    fn sample_unconstrained(
        &self,
        rng: &mut Csprng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.length));
        for _ in 0..self.length {
            let idx = rng.gen_range(self.pool_bytes.len())?;
            out.push(ct_select_u8(&self.pool_bytes, idx));
        }
        Ok(out)
    }

    fn sample_exact_permutation(
        &self,
        rng: &mut Csprng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(self.length));
        for class in &self.required_classes {
            let idx = rng.gen_range(class.len())?;
            bytes.push(ct_select_u8(class, idx));
        }
        rng.ct_shuffle_u8(bytes.as_mut_slice())?;
        Ok(bytes)
    }

    fn sample_rejection(
        &self,
        rng: &mut Csprng,
        target_mask: u8,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut indices = Zeroizing::new(vec![0usize; self.length]);
        for _ in 0..MAX_REJECTION_TRIALS {
            for slot in indices.iter_mut() {
                *slot = rng.gen_range(self.pool_bytes.len())?;
            }
            let seen_mask = collect_class_mask(&indices, &self.pool_masks);
            if seen_mask == target_mask {
                let mut out = Zeroizing::new(Vec::with_capacity(self.length));
                for &idx in indices.iter() {
                    out.push(ct_select_u8(&self.pool_bytes, idx));
                }
                return Ok(out);
            }
        }
        Err(Error::unsatisfiable_policy())
    }
}

/// Convert a zeroized buffer of printable ASCII bytes into a
/// `Zeroizing<String>` without copying or reallocating.
fn ascii_bytes_into_zeroizing_string(
    mut bytes: Zeroizing<Vec<u8>>,
) -> Zeroizing<String> {
    let raw = std::mem::take(&mut *bytes);
    let s = String::from_utf8(raw)
        .expect("all password pool bytes are validated printable ASCII");
    Zeroizing::new(s)
}

#[derive(Clone, Copy, Debug)]
enum CustomSymbols {
    Default,
    Custom([bool; 128]),
    Invalid(char),
}

/// A builder for configuring a [`Password`] generator.
///
/// # Example
///
/// ```
/// use totem_sigil::Password;
///
/// let pw = Password::builder()
///     .length(28)
///     .custom_symbols("!@#$%&*")
///     .exclude_ambiguous(true)
///     .generate()?;
///
/// assert_eq!(pw.expose().len(), 28);
/// # Ok::<(), totem_sigil::Error>(())
/// ```
#[derive(Clone, Debug)]
pub struct PasswordBuilder {
    length: usize,
    uppercase: bool,
    lowercase: bool,
    digits: bool,
    symbols: bool,
    custom_symbols: CustomSymbols,
    exclude_ambiguous: bool,
    excluded: [bool; 128],
    require_each_class: bool,
    min_entropy_bits: u32,
}

impl Default for PasswordBuilder {
    fn default() -> PasswordBuilder {
        PasswordBuilder::new()
    }
}

impl PasswordBuilder {
    /// Create a new builder initialized with secure defaults (24 characters,
    /// all four character classes enabled, at least one character required
    /// from each enabled class).
    #[must_use]
    pub fn new() -> PasswordBuilder {
        PasswordBuilder {
            length: DEFAULT_LENGTH,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            custom_symbols: CustomSymbols::Default,
            exclude_ambiguous: false,
            excluded: [false; 128],
            require_each_class: true,
            min_entropy_bits: DEFAULT_MIN_ENTROPY_BITS,
        }
    }

    /// Set the number of characters in each generated password.
    ///
    /// Default is `24` (~154.9 bits), which exceeds 128-bit cryptographic
    /// strength while staying well within common 64-character form caps and
    /// bcrypt's 72-byte input limit. Maximum is `4096`.
    ///
    /// [`PasswordBuilder::build`] enforces a 128-bit default entropy floor;
    /// use [`PasswordBuilder::minimum_entropy_bits`] to raise it or explicitly
    /// opt down for legacy platforms.
    pub fn length(&mut self, length: usize) -> &mut PasswordBuilder {
        self.length = length;
        self
    }

    /// Enable or disable uppercase ASCII letters `A-Z` (default: `true`).
    pub fn uppercase(&mut self, yes: bool) -> &mut PasswordBuilder {
        self.uppercase = yes;
        self
    }

    /// Enable or disable lowercase ASCII letters `a-z` (default: `true`).
    pub fn lowercase(&mut self, yes: bool) -> &mut PasswordBuilder {
        self.lowercase = yes;
        self
    }

    /// Enable or disable ASCII digits `0-9` (default: `true`).
    pub fn digits(&mut self, yes: bool) -> &mut PasswordBuilder {
        self.digits = yes;
        self
    }

    /// Enable or disable symbol characters (default: `true`).
    pub fn symbols(&mut self, yes: bool) -> &mut PasswordBuilder {
        self.symbols = yes;
        self
    }

    /// Set a custom symbol alphabet and enable the symbols class.
    ///
    /// Every character must be a printable non-whitespace ASCII character
    /// (`0x21..=0x7E`); control characters, whitespace, and non-ASCII
    /// characters are rejected with [`crate::ErrorKind::InvalidSymbol`] during
    /// [`PasswordBuilder::build`]. Parsed in place into a fixed ASCII bitmap
    /// with zero heap allocation.
    pub fn custom_symbols(
        &mut self,
        symbols: impl AsRef<str>,
    ) -> &mut PasswordBuilder {
        let mut allowed = [false; 128];
        for c in symbols.as_ref().chars() {
            if !c.is_ascii_graphic() {
                self.custom_symbols = CustomSymbols::Invalid(c);
                self.symbols = true;
                return self;
            }
            allowed[c as usize] = true;
        }
        self.custom_symbols = CustomSymbols::Custom(allowed);
        self.symbols = true;
        self
    }

    /// When enabled, remove visually ambiguous characters (`0`, `O`, `1`, `l`,
    /// `I`, `|`) from the candidate pool (default: `false`).
    pub fn exclude_ambiguous(&mut self, yes: bool) -> &mut PasswordBuilder {
        self.exclude_ambiguous = yes;
        self
    }

    /// Exclude every ASCII character in `chars` from the candidate pool.
    ///
    /// Calling `exclude` multiple times accumulates exclusions into a fixed
    /// ASCII bitmap with zero heap allocation.
    pub fn exclude(&mut self, chars: impl AsRef<str>) -> &mut PasswordBuilder {
        for c in chars.as_ref().chars() {
            if c.is_ascii() {
                self.excluded[c as usize] = true;
            }
        }
        self
    }

    /// When enabled (default), guarantee at least one character from every
    /// enabled character class while sampling uniformly over all valid
    /// passwords.
    pub fn require_each_class(&mut self, yes: bool) -> &mut PasswordBuilder {
        self.require_each_class = yes;
        self
    }

    /// Set the minimum combinatorial entropy floor in bits enforced by
    /// [`PasswordBuilder::build`] (default: `128`, aligned with long-term
    /// security-strength targets in NIST SP 800-57).
    ///
    /// Use a higher value (e.g., `256`) to enforce extra strength, or a lower
    /// positive value (e.g., `80`) to explicitly opt down for legacy sites
    /// with short maximum password lengths. Zero-entropy policies (`0` bits)
    /// are always rejected regardless of this setting.
    pub fn minimum_entropy_bits(&mut self, bits: u32) -> &mut PasswordBuilder {
        self.min_entropy_bits = bits;
        self
    }

    /// Validate this policy and compile it into a reusable [`Password`]
    /// generator.
    ///
    /// # Errors
    ///
    /// Returns an error if any custom symbol is not printable non-whitespace
    /// ASCII, if the candidate pool or a required class is empty, if the
    /// length is below the required minimum or exceeds `4096`, if uniform
    /// rejection sampling cannot satisfy the policy reliably, or if the
    /// policy's entropy falls below the configured minimum (default: `128`
    /// bits; zero-entropy is always rejected).
    pub fn build(&self) -> Result<Password, Error> {
        self.compile(true)
    }

    fn compile(&self, enforce_min_entropy: bool) -> Result<Password, Error> {
        if let CustomSymbols::Invalid(ch) = self.custom_symbols {
            return Err(Error::invalid_symbol(ch));
        }

        let mut excluded = self.excluded;
        if self.exclude_ambiguous {
            for b in AMBIGUOUS.bytes() {
                excluded[b as usize] = true;
            }
        }

        let mut classes: Vec<(&'static str, Vec<u8>)> = Vec::with_capacity(4);
        let mut add_class = |name: &'static str, source: &str| {
            let mut seen = [false; 128];
            let mut bytes = Vec::new();
            for b in source.bytes() {
                let idx = b as usize;
                if !excluded[idx] && !seen[idx] {
                    seen[idx] = true;
                    bytes.push(b);
                }
            }
            classes.push((name, bytes));
        };

        if self.uppercase {
            add_class("uppercase", UPPERCASE);
        }
        if self.lowercase {
            add_class("lowercase", LOWERCASE);
        }
        if self.digits {
            add_class("digits", DIGITS);
        }
        if self.symbols {
            match self.custom_symbols {
                CustomSymbols::Default => {
                    add_class("symbols", DEFAULT_SYMBOLS)
                }
                CustomSymbols::Custom(allowed) => {
                    let mut bytes = Vec::new();
                    for b in 0x21u8..=0x7eu8 {
                        let idx = b as usize;
                        if allowed[idx] && !excluded[idx] {
                            bytes.push(b);
                        }
                    }
                    classes.push(("symbols", bytes));
                }
                CustomSymbols::Invalid(ch) => {
                    return Err(Error::invalid_symbol(ch));
                }
            }
        }

        if classes.is_empty() {
            return Err(Error::empty_charset());
        }
        if self.require_each_class {
            for (name, bytes) in &classes {
                if bytes.is_empty() {
                    return Err(Error::empty_required_class(name));
                }
            }
        }

        let mut in_pool = [false; 128];
        let mut byte_masks = [0u8; 128];
        let mut pool_bytes: Vec<u8> = Vec::new();
        for (class_idx, (_, class)) in classes.iter().enumerate() {
            let bit =
                if self.require_each_class { 1u8 << class_idx } else { 0 };
            for &b in class {
                let idx = b as usize;
                byte_masks[idx] |= bit;
                if !in_pool[idx] {
                    in_pool[idx] = true;
                    pool_bytes.push(b);
                }
            }
        }
        if pool_bytes.is_empty() {
            return Err(Error::empty_charset());
        }

        let required_classes: Vec<Vec<u8>> = if self.require_each_class {
            classes.into_iter().map(|(_, bytes)| bytes).collect()
        } else {
            Vec::new()
        };

        let pool_masks: Vec<u8> =
            pool_bytes.iter().map(|&b| byte_masks[b as usize]).collect();
        let k = required_classes.len();
        let minimum = min_covering_length(&pool_masks, k);
        if self.length < minimum {
            return Err(Error::length_too_short(self.length, minimum));
        }
        if self.length > MAX_PASSWORD_LENGTH {
            return Err(Error::length_too_large(
                self.length,
                MAX_PASSWORD_LENGTH,
            ));
        }

        let classes_disjoint = pool_masks.iter().all(|m| m.count_ones() <= 1);
        let n = pool_bytes.len() as f64;
        let unconstrained = (self.length as f64) * n.log2();

        let (strategy, mut entropy_bits) = if k == 0 {
            (SamplingStrategy::Unconstrained, unconstrained)
        } else if self.length == k && classes_disjoint {
            // Exact closed form: k! * prod(|class_i|), avoiding floating-point
            // cancellation in inclusion-exclusion.
            let fact_log2: f64 = (1..=k).map(|i| (i as f64).log2()).sum();
            let prod_log2: f64 =
                required_classes.iter().map(|c| (c.len() as f64).log2()).sum();
            (SamplingStrategy::ExactPermutation, fact_log2 + prod_log2)
        } else {
            // Non-recursive inclusion-exclusion over all 2^k subsets of
            // required classes. Handles both disjoint and overlapping classes:
            //   P(valid) = sum_S (-1)^|S| * (|pool \ union(S)| / |pool|)^L
            let p_valid =
                inclusion_exclusion_prob(self.length, &pool_masks, k);
            if !rejection_is_reliable(p_valid) {
                return Err(Error::unsatisfiable_policy());
            }
            let target_mask = (1u8 << k) - 1;
            let entropy = (unconstrained + p_valid.log2()).max(0.0);
            (SamplingStrategy::Rejection { target_mask }, entropy)
        };

        // Enforce the minimum entropy floor. Fast-fail when the `f64` estimate
        // is more than 1 bit below `min_bits`, using exact integer cardinality
        // only near the enforcement boundary or near an integer bit boundary
        // (so `actual_bits` metadata never disagrees across floors).
        if enforce_min_entropy {
            let min_bits = self.min_entropy_bits.max(1);
            let min_f64 = f64::from(min_bits);
            if entropy_bits < min_f64 - 1.0 {
                let actual = if entropy_bits <= 0.0 {
                    0
                } else if (entropy_bits - entropy_bits.round()).abs() < 1e-6 {
                    exact_valid_count(
                        self.length,
                        pool_bytes.len(),
                        &pool_masks,
                        k,
                        &required_classes,
                        classes_disjoint,
                    )
                    .bit_len()
                    .saturating_sub(1) as u32
                } else {
                    entropy_bits.floor() as u32
                };
                return Err(Error::insufficient_entropy(actual, min_bits));
            }
            if entropy_bits <= min_f64 + 1.0 {
                let exact_count = exact_valid_count(
                    self.length,
                    pool_bytes.len(),
                    &pool_masks,
                    k,
                    &required_classes,
                    classes_disjoint,
                );
                let bit_len = exact_count.bit_len();
                // `C >= 2^min_bits` iff `bit_len(C) > min_bits`.
                if bit_len <= (min_bits as usize) {
                    let actual = bit_len.saturating_sub(1) as u32;
                    return Err(Error::insufficient_entropy(actual, min_bits));
                }
                // Exact cardinality proved true entropy >= min_bits, so never
                // report a rounded float below the enforced floor.
                if entropy_bits < min_f64 {
                    entropy_bits = min_f64;
                }
            }
        }

        Ok(Password {
            length: self.length,
            pool_bytes,
            pool_masks,
            required_classes,
            strategy,
            entropy_bits,
        })
    }

    /// Compute the combinatorial min-entropy in bits (computed in `f64`) for
    /// this configuration without generating a password or enforcing
    /// [`PasswordBuilder::minimum_entropy_bits`].
    ///
    /// # Errors
    ///
    /// Returns structural validation errors (invalid symbols, empty charset or
    /// required class, out-of-range length, or unsatisfiable policy), but does
    /// not return [`crate::ErrorKind::InsufficientEntropy`].
    pub fn entropy_bits(&self) -> Result<f64, Error> {
        Ok(self.compile(false)?.entropy_bits())
    }

    /// Build the policy and immediately generate one password.
    ///
    /// For generating many passwords with the same policy, prefer
    /// [`PasswordBuilder::build`] so validation runs only once.
    ///
    /// # Errors
    ///
    /// Returns any validation error from [`PasswordBuilder::build`] or an OS
    /// CSPRNG error from [`Password::generate`].
    pub fn generate(&self) -> Result<Secret, Error> {
        self.build()?.generate()
    }
}

/// Compute the union of character-class bitmasks across a candidate password's
/// pool indices.
///
/// Formally verified to set bit `b` if and only if at least one position in
/// `indices` maps to a character belonging to class `b`.
#[cfg_attr(verus_only, verus_spec(seen_mask =>
    requires
        pool_masks@.len() <= u32::MAX as int,
        forall|p: int| 0 <= p < indices@.len() ==> indices@[p] < pool_masks@.len(),
    ensures
        forall|bit: u8| #![auto] bit < 8 ==> (
            ((seen_mask & (1u8 << bit)) != 0)
            <==> exists|p: int| #![auto] 0 <= p < indices@.len()
                && (pool_masks@[indices@[p] as int] & (1u8 << bit)) != 0
        ),
))]
fn collect_class_mask(indices: &[usize], pool_masks: &[u8]) -> u8 {
    let mut seen_mask: u8 = 0;
    let mut i: usize = 0;
    #[cfg(verus_only)]
    proof! {
        assert forall|bit: u8| #![auto] bit < 8 implies (seen_mask & (1u8 << bit)) == 0 by {
            assert((0u8 & (1u8 << bit)) == 0) by (bit_vector)
                requires bit < 8;
        }
    }
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= indices@.len(),
            pool_masks@.len() <= u32::MAX as int,
            forall|p: int| 0 <= p < indices@.len() ==> indices@[p] < pool_masks@.len(),
            forall|bit: u8| #![auto] bit < 8 ==> (
                ((seen_mask & (1u8 << bit)) != 0)
                <==> exists|p: int| #![auto] 0 <= p < i as int
                    && (pool_masks@[indices@[p] as int] & (1u8 << bit)) != 0
            ),
        decreases indices@.len() - i,
    ))]
    while i < indices.len() {
        let m = ct_select_u8(pool_masks, indices[i]);
        let prev = seen_mask;
        seen_mask = prev | m;
        #[cfg(verus_only)]
        proof! {
            assert forall|bit: u8| #![auto] bit < 8 implies (
                (((prev | m) & (1u8 << bit)) != 0)
                <==> (((prev & (1u8 << bit)) != 0) || ((m & (1u8 << bit)) != 0))
            ) by {
                assert((((prev | m) & (1u8 << bit)) != 0)
                    <==> (((prev & (1u8 << bit)) != 0) || ((m & (1u8 << bit)) != 0)))
                    by (bit_vector)
                    requires bit < 8;
            }
            assert forall|bit: u8| #![auto] bit < 8 implies (
                ((seen_mask & (1u8 << bit)) != 0)
                <==> exists|p: int| #![auto] 0 <= p < (i + 1) as int
                    && (pool_masks@[indices@[p] as int] & (1u8 << bit)) != 0
            ) by {
                if (seen_mask & (1u8 << bit)) != 0 {
                    if (m & (1u8 << bit)) != 0 {
                        assert((pool_masks@[indices@[i as int] as int] & (1u8 << bit)) != 0);
                    } else {
                        let p = choose|p: int| #![auto] 0 <= p < i as int
                            && (pool_masks@[indices@[p] as int] & (1u8 << bit)) != 0;
                        assert(0 <= p < (i + 1) as int);
                    }
                }
                if exists|p: int| #![auto] 0 <= p < (i + 1) as int
                    && (pool_masks@[indices@[p] as int] & (1u8 << bit)) != 0
                {
                    let p = choose|p: int| #![auto] 0 <= p < (i + 1) as int
                        && (pool_masks@[indices@[p] as int] & (1u8 << bit)) != 0;
                    if p == i as int {
                        assert((m & (1u8 << bit)) != 0);
                    } else {
                        assert(0 <= p < i as int);
                        assert((prev & (1u8 << bit)) != 0);
                    }
                }
            }
        }
        i += 1;
    }
    seen_mask
}

#[cfg(verus_only)]
verus! {

/// Exact mathematical count of elements `m` in `masks` with `(m & subset) == 0`.
spec fn count_excluded_spec(masks: Seq<u8>, subset: u8) -> nat
    decreases masks.len(),
{
    if masks.len() == 0 {
        0
    } else {
        let rest = masks.drop_last();
        let last = masks.last();
        count_excluded_spec(rest, subset)
            + if (last & subset) == 0 { 1nat } else { 0nat }
    }
}

} // verus!

/// Count how many pool characters belong to none of the required classes in
/// `subset`.
#[cfg_attr(verus_only, verus_spec(count =>
    ensures
        count == count_excluded_spec(pool_masks@, subset),
        count <= pool_masks@.len(),
))]
fn count_excluded_by_subset(pool_masks: &[u8], subset: u8) -> usize {
    let mut count: usize = 0;
    let mut i: usize = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= pool_masks@.len(),
            count == count_excluded_spec(pool_masks@.subrange(0, i as int), subset),
            count <= i,
        decreases pool_masks@.len() - i,
    ))]
    while i < pool_masks.len() {
        #[cfg(verus_only)]
        proof! {
            let prefix_next = pool_masks@.subrange(0, (i + 1) as int);
            assert(prefix_next.drop_last() =~= pool_masks@.subrange(0, i as int));
            assert(prefix_next.last() == pool_masks@[i as int]);
        }
        if (pool_masks[i] & subset) == 0 {
            count += 1;
        }
        i += 1;
    }
    #[cfg(verus_only)]
    proof! {
        assert(pool_masks@.subrange(0, pool_masks@.len() as int) =~= pool_masks@);
    }
    count
}

#[cfg(verus_only)]
verus! {

/// Proves that matching `target_mask = (1u8 << k) - 1` guarantees every
/// required class `0..k` has its bit set.
proof fn lemma_target_mask_covers_all_classes(k: u8, bit: u8)
    requires
        1 <= k <= 4,
        bit < k,
    ensures
        ((((1u8 << k) - 1u8) as u8) & (1u8 << bit)) != 0,
{
    let mask: u8 = ((1u8 << k) - 1u8) as u8;
    assert((mask & (1u8 << bit)) != 0) by (bit_vector)
        requires
            1 <= k <= 4,
            bit < k,
            mask == sub(1u8 << k, 1u8);
}

/// Exact integer power helper for Verus proofs of default entropy floors.
spec fn pow_int(base: int, exp: nat) -> int
    decreases exp,
{
    if exp == 0 {
        1
    } else {
        base * pow_int(base, (exp - 1) as nat)
    }
}

/// Proves via the 1st-order Bonferroni lower bound in exact integer arithmetic
/// (zero floats) that the default password policy (`DEFAULT_LENGTH`,
/// `DEFAULT_POOL_LEN`, and the four disjoint default class lengths checked at
/// compile time) has strictly more than `2^DEFAULT_MIN_ENTROPY_BITS` valid
/// passwords.
proof fn lemma_default_password_meets_default_floor()
    ensures
        pow_int(DEFAULT_POOL_LEN as int, DEFAULT_LENGTH as nat)
            - pow_int(
                (DEFAULT_POOL_LEN - UPPERCASE_LEN) as int,
                DEFAULT_LENGTH as nat,
            )
            - pow_int(
                (DEFAULT_POOL_LEN - LOWERCASE_LEN) as int,
                DEFAULT_LENGTH as nat,
            )
            - pow_int(
                (DEFAULT_POOL_LEN - DIGITS_LEN) as int,
                DEFAULT_LENGTH as nat,
            )
            - pow_int(
                (DEFAULT_POOL_LEN - DEFAULT_SYMBOLS_LEN) as int,
                DEFAULT_LENGTH as nat,
            )
            >= pow_int(2, DEFAULT_MIN_ENTROPY_BITS as nat),
{
    assert(
        pow_int(DEFAULT_POOL_LEN as int, DEFAULT_LENGTH as nat)
            - pow_int(
                (DEFAULT_POOL_LEN - UPPERCASE_LEN) as int,
                DEFAULT_LENGTH as nat,
            )
            - pow_int(
                (DEFAULT_POOL_LEN - LOWERCASE_LEN) as int,
                DEFAULT_LENGTH as nat,
            )
            - pow_int(
                (DEFAULT_POOL_LEN - DIGITS_LEN) as int,
                DEFAULT_LENGTH as nat,
            )
            - pow_int(
                (DEFAULT_POOL_LEN - DEFAULT_SYMBOLS_LEN) as int,
                DEFAULT_LENGTH as nat,
            )
            >= pow_int(2, DEFAULT_MIN_ENTROPY_BITS as nat)
    ) by (compute);
}

} // verus!

fn exact_valid_count(
    length: usize,
    pool_len: usize,
    pool_masks: &[u8],
    k: usize,
    required_classes: &[Vec<u8>],
    classes_disjoint: bool,
) -> BigUint {
    if k == 0 {
        return BigUint::pow(pool_len, length);
    }
    if length == k && classes_disjoint {
        let mut count = BigUint::from_u64(1);
        for i in 1..=k {
            count.mul_u64(i as u64);
        }
        for class in required_classes {
            count.mul_u64(class.len() as u64);
        }
        return count;
    }

    let subsets = 1u8 << k;
    let mut pos = BigUint::from_u64(0);
    let mut neg = BigUint::from_u64(0);
    for subset in 0..subsets {
        let excluded_count = count_excluded_by_subset(pool_masks, subset);
        let term = BigUint::pow(excluded_count, length);
        if subset.count_ones() % 2 == 0 {
            pos.add_assign(&term);
        } else {
            neg.add_assign(&term);
        }
    }
    pos.sub_assign(&neg);
    pos
}

/// Compute the exact minimum number of characters needed to cover all `k`
/// required classes (handling characters that belong to multiple classes).
fn min_covering_length(pool_masks: &[u8], k: usize) -> usize {
    if k == 0 {
        return 1;
    }
    let target = ((1u8 << k) - 1) as usize;
    let mut has_mask = [false; 16];
    for &m in pool_masks {
        let idx = (m as usize) & target;
        if idx != 0 {
            has_mask[idx] = true;
        }
    }

    let mut dist = [usize::MAX; 16];
    dist[0] = 0;
    for state in 0..=target {
        let cur = dist[state];
        if cur == usize::MAX {
            continue;
        }
        for (m, &present) in has_mask.iter().enumerate() {
            if !present {
                continue;
            }
            let next = state | m;
            if cur + 1 < dist[next] {
                dist[next] = cur + 1;
            }
        }
    }
    dist[target].max(1)
}

fn inclusion_exclusion_prob(
    length: usize,
    pool_masks: &[u8],
    k: usize,
) -> f64 {
    let n = pool_masks.len() as f64;
    let subsets = 1u8 << k;
    let mut p_valid = 0.0f64;
    for subset in 0..subsets {
        let excluded_count = count_excluded_by_subset(pool_masks, subset);
        let ratio = excluded_count as f64 / n;
        let term = ratio.powf(length as f64);
        if subset.count_ones() % 2 == 0 {
            p_valid += term;
        } else {
            p_valid -= term;
        }
    }
    p_valid.clamp(0.0, 1.0)
}

fn rejection_is_reliable(p_valid: f64) -> bool {
    if p_valid >= 1.0 {
        return true;
    }
    if p_valid <= 0.0 {
        return false;
    }
    let log_fail = (MAX_REJECTION_TRIALS as f64) * (-p_valid).ln_1p();
    log_fail <= MAX_FAILURE_PROB.ln()
}

#[cfg(test)]
mod tests {
    use crate::error::ErrorKind;

    use super::*;

    #[test]
    fn unconstrained_sampling_and_default_trait_work() {
        let default_gen = Password::default();
        assert_eq!(default_gen.generate().unwrap().len(), 24);

        let policy = Password::builder()
            .length(24)
            .symbols(false)
            .require_each_class(false)
            .build()
            .unwrap();
        let expected = 24.0 * 62.0f64.log2();
        assert!((policy.entropy_bits() - expected).abs() < 1e-10);
        for _ in 0..20 {
            let pw = policy.generate().unwrap();
            assert_eq!(pw.len(), 24);
            assert!(pw.expose().chars().all(|c| c.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn default_password_meets_all_classes_and_length() {
        let policy = Password::new();
        for _ in 0..50 {
            let pw = policy.generate().unwrap();
            let s = pw.expose();
            assert_eq!(s.len(), 24);
            assert!(s.chars().any(|c| UPPERCASE.contains(c)));
            assert!(s.chars().any(|c| LOWERCASE.contains(c)));
            assert!(s.chars().any(|c| DIGITS.contains(c)));
            assert!(s.chars().any(|c| DEFAULT_SYMBOLS.contains(c)));
            assert!(pw.entropy_bits() > 154.5);
        }
    }

    #[test]
    fn repeated_custom_symbols_and_excludes_deduplicate_without_growth() {
        let huge = "!".repeat(100_000);
        let mut builder = Password::builder();
        builder.length(24).custom_symbols(&huge);
        for _ in 0..1_000 {
            builder.exclude("0O1lI");
        }
        let copied = builder.clone();
        let policy = copied.build().unwrap();
        let pw = policy.generate().unwrap();
        assert_eq!(pw.len(), 24);
        assert!(pw.expose().contains('!'));
        for bad in "0O1lI".chars() {
            assert!(!pw.expose().contains(bad));
        }
    }

    #[test]
    fn default_symbols_exclude_dead_keys_and_quote_escapes() {
        for bad in ['^', '~', '`', '\'', '"', '\\', ' '] {
            assert!(
                !DEFAULT_SYMBOLS.contains(bad),
                "unexpected dead-key or quote char {bad:?} in DEFAULT_SYMBOLS",
            );
        }
        assert_eq!(DEFAULT_SYMBOLS.len(), 26);
    }

    #[test]
    fn exclude_ambiguous_and_cumulative_exclude_respected() {
        const AMBIGUOUS_LITERAL: &str = "0O1lI|";

        for ch in AMBIGUOUS_LITERAL.chars() {
            let err = Password::builder()
                .uppercase(false)
                .lowercase(false)
                .digits(false)
                .custom_symbols(ch.to_string())
                .exclude_ambiguous(true)
                .build()
                .unwrap_err();
            assert_eq!(
                err.kind(),
                &ErrorKind::EmptyRequiredClass("symbols"),
                "ambiguous char {ch:?} was not excluded",
            );
        }

        let policy = Password::builder()
            .length(40)
            .exclude_ambiguous(true)
            .exclude("abc")
            .exclude("XYZ")
            .build()
            .unwrap();
        for _ in 0..50 {
            let pw = policy.generate().unwrap();
            let s = pw.expose();
            for bad in AMBIGUOUS_LITERAL.chars().chain("abcXYZ".chars()) {
                assert!(
                    !s.contains(bad),
                    "unexpected excluded char {bad:?} in {s}",
                );
            }
        }
    }

    #[test]
    fn custom_symbols_used_exclusively_for_symbol_class() {
        let policy = Password::builder()
            .length(24)
            .custom_symbols("!@")
            .build()
            .unwrap();
        for _ in 0..30 {
            let pw = policy.generate().unwrap();
            let s = pw.expose();
            assert!(s.chars().any(|c| c == '!' || c == '@'));
            for c in s.chars() {
                assert!(
                    UPPERCASE.contains(c)
                        || LOWERCASE.contains(c)
                        || DIGITS.contains(c)
                        || c == '!'
                        || c == '@',
                );
            }
        }
    }

    #[test]
    fn custom_symbols_enables_symbols_class() {
        let policy = Password::builder()
            .length(24)
            .symbols(false)
            .custom_symbols("!@")
            .build()
            .unwrap();
        for _ in 0..20 {
            let pw = policy.generate().unwrap();
            let s = pw.expose();
            assert!(
                s.chars().any(|c| c == '!' || c == '@'),
                "expected custom symbol in {s}",
            );
        }
    }

    #[test]
    fn rejects_invalid_configurations() {
        assert_eq!(
            Password::builder().length(0).build().unwrap_err().kind(),
            &ErrorKind::LengthTooShort { requested: 0, minimum: 4 },
        );
        assert_eq!(
            Password::builder().length(3).build().unwrap_err().kind(),
            &ErrorKind::LengthTooShort { requested: 3, minimum: 4 },
        );
        assert_eq!(
            Password::builder().length(4097).build().unwrap_err().kind(),
            &ErrorKind::LengthTooLarge { requested: 4097, maximum: 4096 },
        );
        assert_eq!(
            Password::builder()
                .length(usize::MAX / 4)
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::LengthTooLarge {
                requested: usize::MAX / 4,
                maximum: 4096,
            },
        );
        assert_eq!(
            Password::builder()
                .uppercase(false)
                .lowercase(false)
                .digits(false)
                .symbols(false)
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::EmptyCharset,
        );
        assert_eq!(
            Password::builder()
                .digits(true)
                .exclude(DIGITS)
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::EmptyRequiredClass("digits"),
        );
        assert_eq!(
            Password::builder()
                .custom_symbols("|")
                .exclude_ambiguous(true)
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::EmptyRequiredClass("symbols"),
        );
    }

    #[test]
    fn rejects_control_whitespace_and_non_ascii_custom_symbols() {
        for bad in ['\0', '\n', ' ', '\u{0301}', '\u{202E}', '€'] {
            let err = Password::builder()
                .custom_symbols(format!("!{bad}"))
                .build()
                .unwrap_err();
            assert_eq!(err.kind(), &ErrorKind::InvalidSymbol(bad));
        }

        // Invalid custom symbols are rejected even if symbols are later
        // disabled.
        let err = Password::builder()
            .custom_symbols("\n")
            .symbols(false)
            .build()
            .unwrap_err();
        assert_eq!(err.kind(), &ErrorKind::InvalidSymbol('\n'));
    }

    #[test]
    fn exact_length_equals_required_classes_works() {
        let policy = Password::builder()
            .length(4)
            .minimum_entropy_bits(1)
            .build()
            .unwrap();
        for _ in 0..50 {
            let pw = policy.generate().unwrap();
            let s = pw.expose();
            assert_eq!(s.len(), 4);
            assert!(s.chars().any(|c| UPPERCASE.contains(c)));
            assert!(s.chars().any(|c| LOWERCASE.contains(c)));
            assert!(s.chars().any(|c| DIGITS.contains(c)));
            assert!(s.chars().any(|c| DEFAULT_SYMBOLS.contains(c)));
        }
    }

    #[test]
    fn exact_length_equals_classes_entropy_floor_is_exact() {
        // Default 4 disjoint classes at length 4 have exactly
        // 4! * 26 * 26 * 10 * 26 = 4,218,240 valid passwords (~22.008 bits).
        assert!(
            Password::builder()
                .length(4)
                .minimum_entropy_bits(22)
                .build()
                .is_ok()
        );
        let err = Password::builder()
            .length(4)
            .minimum_entropy_bits(23)
            .build()
            .unwrap_err();
        assert_eq!(
            err.kind(),
            &ErrorKind::InsufficientEntropy {
                actual_bits: 22,
                minimum_bits: 23,
            },
        );
    }

    #[test]
    fn count_excluded_by_subset_handles_disjoint_and_overlapping_masks() {
        // Masks: class 0 only, class 1 only, both classes (0|1), neither (0).
        let masks = [0b01, 0b10, 0b11, 0b00];
        assert_eq!(count_excluded_by_subset(&masks, 0b00), 4);
        assert_eq!(count_excluded_by_subset(&masks, 0b01), 2); // 0b10, 0b00
        assert_eq!(count_excluded_by_subset(&masks, 0b10), 2); // 0b01, 0b00
        assert_eq!(count_excluded_by_subset(&masks, 0b11), 1); // 0b00 only
        assert_eq!(count_excluded_by_subset(&[], 0b11), 0);
    }

    fn enumerate_valid_passwords(
        pool: &[u8],
        classes: &[Vec<u8>],
        len: usize,
    ) -> Vec<String> {
        let n = pool.len();
        let total = n.pow(len as u32);
        let mut valid = Vec::new();
        for mut code in 0..total {
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                buf.push(pool[code % n]);
                code /= n;
            }
            if classes.iter().all(|c| buf.iter().any(|b| c.contains(b))) {
                valid.push(String::from_utf8(buf).unwrap());
            }
        }
        valid
    }

    #[test]
    fn entropy_and_uniformity_match_brute_force() {
        use std::collections::HashMap;

        struct PolicySpec {
            upper: &'static str,
            lower: &'static str,
            digits: &'static str,
            symbols: Option<&'static str>,
        }

        // Covers disjoint classes, length == k (exact-permutation path),
        // partial overlap, subset overlap, and identical classes.
        let specs = [
            PolicySpec {
                upper: "",
                lower: "",
                digits: "01",
                symbols: Some("!@#"),
            },
            PolicySpec {
                upper: "AB",
                lower: "a",
                digits: "01",
                symbols: Some("!"),
            },
            PolicySpec {
                upper: "AB",
                lower: "a",
                digits: "01",
                symbols: Some("1!A"),
            },
            PolicySpec {
                upper: "A",
                lower: "",
                digits: "012",
                symbols: Some("0!"),
            },
            PolicySpec {
                upper: "",
                lower: "",
                digits: "01",
                symbols: Some("1!"),
            },
            PolicySpec {
                upper: "ABC",
                lower: "ab",
                digits: "",
                symbols: None,
            },
            PolicySpec {
                upper: "A",
                lower: "a",
                digits: "0",
                symbols: Some("!"),
            },
            PolicySpec {
                upper: "AB",
                lower: "ab",
                digits: "01",
                symbols: Some("!@"),
            },
            PolicySpec {
                upper: "",
                lower: "",
                digits: "0123",
                symbols: Some("0123"),
            },
            PolicySpec {
                upper: "",
                lower: "abc",
                digits: "",
                symbols: Some("abc#"),
            },
        ];

        // Laurent-Massart tail bound for chi^2(df):
        //   P(X >= df + 2*sqrt(df*t) + 2*t) <= exp(-t).
        // With t = 19.0, exp(-19.0) <= 5.6e-9 per policy; across 18 sampled
        // policies (valid.len() <= 100) the union bound is <= 1.1e-7 < 1e-6.
        // With 100 draws per valid password, P(any valid password unseen)
        // <= 656 * exp(-100) < 1e-40.
        const SAMPLES_PER_VALID: usize = 100;
        const MAX_SAMPLED_VALID: usize = 100;
        const TAIL_T: f64 = 19.0;

        let mut entropy_checked = 0usize;
        let mut uniformity_checked = 0usize;

        for spec in &specs {
            for len in 1..=5usize {
                let mut builder = Password::builder();
                builder.length(len).minimum_entropy_bits(1);

                let mut excluded = String::new();
                for (all, keep, idx) in [
                    (UPPERCASE, spec.upper, 0u8),
                    (LOWERCASE, spec.lower, 1),
                    (DIGITS, spec.digits, 2),
                ] {
                    if keep.is_empty() {
                        match idx {
                            0 => {
                                builder.uppercase(false);
                            }
                            1 => {
                                builder.lowercase(false);
                            }
                            _ => {
                                builder.digits(false);
                            }
                        }
                    } else {
                        for c in all.chars() {
                            if !keep.contains(c) {
                                excluded.push(c);
                            }
                        }
                    }
                }
                // Keep characters that also appear in `custom_symbols` so
                // `exclude` does not strip them from the symbol class.
                let sym_str = spec.symbols.unwrap_or("");
                let excluded: String = excluded
                    .chars()
                    .filter(|c| !sym_str.contains(*c))
                    .collect();
                builder.exclude(&excluded);

                let mut classes: Vec<Vec<u8>> = Vec::new();
                for (all, keep) in [
                    (UPPERCASE, spec.upper),
                    (LOWERCASE, spec.lower),
                    (DIGITS, spec.digits),
                ] {
                    if !keep.is_empty() {
                        classes.push(
                            all.bytes()
                                .filter(|b| !excluded.as_bytes().contains(b))
                                .collect(),
                        );
                    }
                }
                match spec.symbols {
                    Some(s) => {
                        builder.custom_symbols(s);
                        classes.push(s.bytes().collect());
                    }
                    None => {
                        builder.symbols(false);
                    }
                }

                let mut pool: Vec<u8> = Vec::new();
                for class in &classes {
                    for &b in class {
                        if !pool.contains(&b) {
                            pool.push(b);
                        }
                    }
                }

                let valid = enumerate_valid_passwords(&pool, &classes, len);
                match builder.build() {
                    Ok(policy) => {
                        assert!(valid.len() >= 2);
                        let expected_bits = (valid.len() as f64).log2();
                        assert!(
                            (policy.entropy_bits() - expected_bits).abs()
                                < 1e-9,
                            "entropy {} vs {expected_bits} for len={len}",
                            policy.entropy_bits(),
                        );
                        entropy_checked += 1;

                        if valid.len() <= MAX_SAMPLED_VALID {
                            let expected = SAMPLES_PER_VALID as f64;
                            let total = valid.len() * SAMPLES_PER_VALID;
                            let mut counts: HashMap<&str, usize> = valid
                                .iter()
                                .map(|s| (s.as_str(), 0))
                                .collect();
                            for _ in 0..total {
                                let pw = policy.generate().unwrap();
                                let entry = counts
                                    .get_mut(pw.expose())
                                    .unwrap_or_else(|| {
                                        panic!(
                                            "generated invalid password {:?}",
                                            pw.expose(),
                                        )
                                    });
                                *entry += 1;
                            }
                            assert!(counts.values().all(|&c| c > 0));
                            let chi_sq: f64 = counts
                                .values()
                                .map(|&c| {
                                    let d = c as f64 - expected;
                                    (d * d) / expected
                                })
                                .sum();
                            let df = (valid.len() - 1) as f64;
                            let threshold =
                                df + 2.0 * (df * TAIL_T).sqrt() + 2.0 * TAIL_T;
                            assert!(
                                chi_sq < threshold,
                                "non-uniform sampling: chi_sq={chi_sq:.2} \
                                 >= {threshold:.2} (df={df}, len={len})",
                            );
                            uniformity_checked += 1;
                        }
                    }
                    Err(err) => match err.kind() {
                        ErrorKind::LengthTooShort { .. } => {
                            assert!(valid.is_empty());
                        }
                        ErrorKind::InsufficientEntropy {
                            actual_bits, ..
                        } => {
                            assert_eq!(valid.len(), 1);
                            assert_eq!(*actual_bits, 0);
                        }
                        ErrorKind::UnsatisfiablePolicy => {
                            let p = (valid.len() as f64)
                                / (pool.len() as f64).powi(len as i32);
                            assert!(
                                (1.0 - p).powi(MAX_REJECTION_TRIALS as i32)
                                    > MAX_FAILURE_PROB,
                            );
                        }
                        other => panic!("unexpected error: {other:?}"),
                    },
                }
            }
        }
        assert!(entropy_checked >= 30);
        assert!(uniformity_checked >= 15);
    }

    #[test]
    fn entropy_and_sampling_handle_overlapping_required_sets() {
        // Class A (digits): {'0', '1'}, Class B (custom_symbols): {'1', '!'}
        // Pool = {'0', '1', '!'} (size 3), length = 2.
        // Exact valid count = 7 (note: '1' satisfies both classes at once).
        let policy = Password::builder()
            .length(2)
            .uppercase(false)
            .lowercase(false)
            .digits(true)
            .custom_symbols("1!")
            .exclude("23456789")
            .require_each_class(true)
            .minimum_entropy_bits(1)
            .build()
            .unwrap();

        let expected = 7.0f64.log2();
        assert!(
            (policy.entropy_bits() - expected).abs() < 1e-10,
            "{} vs {expected}",
            policy.entropy_bits(),
        );
        for _ in 0..50 {
            let pw = policy.generate().unwrap();
            let s = pw.expose();
            assert_eq!(s.len(), 2);
            assert!(s.chars().any(|c| c == '0' || c == '1'));
            assert!(s.chars().any(|c| c == '1' || c == '!'));
        }
    }

    #[test]
    fn overlapping_classes_allow_true_minimum_length() {
        // Digits satisfy both `digits` and `custom_symbols("0123456789")`, so
        // 3 characters (upper + lower + digit) cover all 4 required classes.
        let policy = Password::builder()
            .length(3)
            .custom_symbols("0123456789")
            .minimum_entropy_bits(1)
            .build()
            .unwrap();
        for _ in 0..30 {
            let pw = policy.generate().unwrap();
            let s = pw.expose();
            assert_eq!(s.len(), 3);
            assert!(s.chars().any(|c| UPPERCASE.contains(c)));
            assert!(s.chars().any(|c| LOWERCASE.contains(c)));
            assert!(s.chars().any(|c| DIGITS.contains(c)));
        }
        assert_eq!(
            Password::builder()
                .length(2)
                .custom_symbols("0123456789")
                .minimum_entropy_bits(1)
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::LengthTooShort { requested: 2, minimum: 3 },
        );
    }

    #[test]
    fn builder_entropy_bits_reports_weak_policies_without_floor_error() {
        let bits = Password::builder().length(12).entropy_bits().unwrap();
        assert!(
            (bits - 77.05).abs() < 0.05,
            "unexpected 12-char bits: {bits}"
        );

        let zero = Password::builder()
            .uppercase(false)
            .lowercase(false)
            .digits(false)
            .custom_symbols("!")
            .entropy_bits()
            .unwrap();
        assert_eq!(zero, 0.0);
    }

    #[test]
    fn enforces_default_128_bit_floor_with_opt_down_and_opt_up() {
        // Default 128-bit floor blocks accidental short passwords.
        let err = Password::builder().length(16).build().unwrap_err();
        assert_eq!(
            err.kind(),
            &ErrorKind::InsufficientEntropy {
                actual_bits: 103,
                minimum_bits: 128,
            },
        );

        // Explicit opt-down works for legacy 16-char sites.
        let legacy = Password::builder()
            .length(16)
            .minimum_entropy_bits(80)
            .generate()
            .unwrap();
        assert_eq!(legacy.len(), 16);

        // Explicit opt-up catches policies below 256 bits.
        let err = Password::builder()
            .length(24)
            .minimum_entropy_bits(256)
            .build()
            .unwrap_err();
        assert_eq!(
            err.kind(),
            &ErrorKind::InsufficientEntropy {
                actual_bits: 154,
                minimum_bits: 256,
            },
        );

        // Zero-entropy (single-char pool) is always rejected, even with 0.
        let err = Password::builder()
            .uppercase(false)
            .lowercase(false)
            .digits(false)
            .custom_symbols("!")
            .minimum_entropy_bits(0)
            .build()
            .unwrap_err();
        assert_eq!(
            err.kind(),
            &ErrorKind::InsufficientEntropy {
                actual_bits: 0,
                minimum_bits: 1,
            },
        );

        // Single valid overlapping string ("1") is also 0-entropy -> rejected.
        let err = Password::builder()
            .length(1)
            .uppercase(false)
            .lowercase(false)
            .digits(true)
            .custom_symbols("1!")
            .exclude("23456789")
            .minimum_entropy_bits(0)
            .build()
            .unwrap_err();
        assert_eq!(
            err.kind(),
            &ErrorKind::InsufficientEntropy {
                actual_bits: 0,
                minimum_bits: 1,
            },
        );

        // Obviously impossible floor on max length fast-fails cleanly.
        let err = Password::builder()
            .length(4096)
            .minimum_entropy_bits(u32::MAX)
            .build()
            .unwrap_err();
        assert!(matches!(
            err.kind(),
            ErrorKind::InsufficientEntropy { minimum_bits: u32::MAX, .. },
        ));
    }

    #[test]
    fn exact_integer_entropy_floor_handles_f64_rounding_boundaries() {
        // Exactly 2 valid passwords ("0" and "1") => exact 1.0 bit of entropy.
        // In f64, `1.0 - 0.8` rounds down by 1 ULP and previously caused a
        // false rejection at `minimum_entropy_bits(1)`.
        let policy = Password::builder()
            .length(1)
            .uppercase(false)
            .lowercase(false)
            .custom_symbols("01")
            .minimum_entropy_bits(1)
            .build()
            .unwrap();
        let pw = policy.generate().unwrap();
        assert!(pw.expose() == "0" || pw.expose() == "1");
        assert!(pw.entropy_bits() >= 1.0);

        // Even when rejected against a higher floor, `actual_bits` stays exact.
        let err = Password::builder()
            .length(1)
            .uppercase(false)
            .lowercase(false)
            .custom_symbols("01")
            .minimum_entropy_bits(2)
            .build()
            .unwrap_err();
        assert_eq!(
            err.kind(),
            &ErrorKind::InsufficientEntropy {
                actual_bits: 1,
                minimum_bits: 2
            },
        );

        // 2-char alphabet {'0', '!'} requiring both at length 128 has exactly
        // 2^128 - 2 valid passwords (< 2^128). Even though f64 rounds log2 to
        // 128.0, exact integer enforcement must reject consistently with
        // `actual_bits: 127` across floors 128, 129, and 130, and accept at 127.
        for floor in [128u32, 129, 130] {
            let err = Password::builder()
                .length(128)
                .uppercase(false)
                .lowercase(false)
                .digits(true)
                .exclude("123456789")
                .custom_symbols("!")
                .require_each_class(true)
                .minimum_entropy_bits(floor)
                .build()
                .unwrap_err();
            assert_eq!(
                err.kind(),
                &ErrorKind::InsufficientEntropy {
                    actual_bits: 127,
                    minimum_bits: floor,
                },
            );
        }

        assert!(
            Password::builder()
                .length(128)
                .uppercase(false)
                .lowercase(false)
                .digits(true)
                .exclude("123456789")
                .custom_symbols("!")
                .require_each_class(true)
                .minimum_entropy_bits(127)
                .build()
                .is_ok()
        );

        // Unconstrained 2-char alphabet at length 128 has exact count 2^128
        // and must pass at 128 bits.
        assert!(
            Password::builder()
                .length(128)
                .uppercase(false)
                .lowercase(false)
                .digits(true)
                .exclude("123456789")
                .custom_symbols("!")
                .require_each_class(false)
                .minimum_entropy_bits(128)
                .build()
                .is_ok()
        );
    }

    #[test]
    fn rejects_unsatisfiable_low_probability_policy_up_front() {
        // Length = 5, 4 disjoint printable-ASCII classes of sizes 1, 1, 1, and
        // 32 (pool = 35). Hitting all three 1-char classes in 5 draws from 35
        // has P(valid) ≈ 1.28e-3, failing the (1 - p)^4096 <= 1e-9 check.
        let all_ascii_symbols: String = (0x21u8..=0x7eu8)
            .map(char::from)
            .filter(|c| !c.is_ascii_alphanumeric())
            .collect();

        let err = Password::builder()
            .length(5)
            .exclude(
                "BCDEFGHIJKLMNOPQRSTUVWXYZbcdefghijklmnopqrstuvwxyz123456789",
            )
            .custom_symbols(all_ascii_symbols)
            .build()
            .unwrap_err();
        assert_eq!(err.kind(), &ErrorKind::UnsatisfiablePolicy);
    }

    #[test]
    fn failure_budget_boundary_rejects_len_7_and_accepts_len_8() {
        // Same 35-char pool (class sizes 1, 1, 1, 32). The rejection budget
        // (1 - p)^4096 <= 1e-9 requires p >= 0.005047:
        // - length 7: p ≈ 0.00412 => (1 - p)^4096 ≈ 4.60e-8 > 1e-9 (reject)
        // - length 8: p ≈ 0.00631 => (1 - p)^4096 ≈ 5.51e-12 <= 1e-9 (accept)
        let all_ascii_symbols: String = (0x21u8..=0x7eu8)
            .map(char::from)
            .filter(|c| !c.is_ascii_alphanumeric())
            .collect();
        let excluded =
            "BCDEFGHIJKLMNOPQRSTUVWXYZbcdefghijklmnopqrstuvwxyz123456789";

        let err = Password::builder()
            .length(7)
            .exclude(excluded)
            .custom_symbols(&all_ascii_symbols)
            .minimum_entropy_bits(1)
            .build()
            .unwrap_err();
        assert_eq!(err.kind(), &ErrorKind::UnsatisfiablePolicy);

        assert!(
            Password::builder()
                .length(8)
                .exclude(excluded)
                .custom_symbols(&all_ascii_symbols)
                .minimum_entropy_bits(1)
                .build()
                .is_ok()
        );
    }
}
