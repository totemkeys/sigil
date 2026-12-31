#[cfg(verus_only)]
use vstd::prelude::*;
use zeroize::Zeroizing;

#[cfg(verus_only)]
use crate::bigint::{is_normalized, limbs_val, pow2_nat};
use crate::{
    bigint::{BigUint, div_rem_u64_limbs, mul_u64_limbs},
    ct::ct_select_u8,
    error::Error,
    password::{
        AMBIGUOUS, DEFAULT_MIN_ENTROPY_BITS, DIGITS, LOWERCASE,
        MAX_PASSWORD_LENGTH, UPPERCASE, ascii_bytes_into_zeroizing_string,
        enforce_entropy_floor,
    },
    rng::Csprng,
    secret::Secret,
};

const DEFAULT_GROUPS: [usize; 4] = [7, 7, 7, 7];
const DEFAULT_SEPARATOR: char = '-';
const DEFAULT_UPPERCASE: usize = 1;
const DEFAULT_DIGITS: usize = 1;
const MAX_GROUPS: usize = 16;

const KIND_LOWER: u8 = 0;
const KIND_UPPER: u8 = 1;
const KIND_DIGIT: u8 = 2;

/// Uppercase ASCII letters with [`AMBIGUOUS`] characters (`I`, `O`) removed.
const UPPER_UNAMBIGUOUS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
/// Lowercase ASCII letters with [`AMBIGUOUS`] characters (`l`) removed.
const LOWER_UNAMBIGUOUS: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
/// ASCII digits with [`AMBIGUOUS`] characters (`0`, `1`) removed.
const DIGITS_UNAMBIGUOUS: &[u8] = b"23456789";

// Compile-time check that the unambiguous slices match `UPPERCASE`,
// `LOWERCASE`, and `DIGITS` filtered by `AMBIGUOUS` byte-for-byte.
const _: () = {
    const fn contains_byte(haystack: &[u8], needle: u8) -> bool {
        let mut i = 0;
        while i < haystack.len() {
            if haystack[i] == needle {
                return true;
            }
            i += 1;
        }
        false
    }

    const fn check_filtered(full: &[u8], expected: &[u8], ambig: &[u8]) {
        let mut ei = 0;
        let mut fi = 0;
        while fi < full.len() {
            let b = full[fi];
            if !contains_byte(ambig, b) {
                assert!(ei < expected.len());
                assert!(expected[ei] == b);
                ei += 1;
            }
            fi += 1;
        }
        assert!(ei == expected.len());
    }

    let ambig = AMBIGUOUS.as_bytes();
    check_filtered(UPPERCASE.as_bytes(), UPPER_UNAMBIGUOUS, ambig);
    check_filtered(LOWERCASE.as_bytes(), LOWER_UNAMBIGUOUS, ambig);
    check_filtered(DIGITS.as_bytes(), DIGITS_UNAMBIGUOUS, ambig);
    assert!(UPPER_UNAMBIGUOUS.len() == 24);
    assert!(LOWER_UNAMBIGUOUS.len() == 25);
    assert!(DIGITS_UNAMBIGUOUS.len() == 8);
    assert!(DEFAULT_GROUPS.len() <= MAX_GROUPS);
};

#[derive(Clone, Copy, Debug)]
enum GroupsState {
    Valid { sizes: [usize; MAX_GROUPS], count: usize },
    Empty,
    TooMany(usize),
    ZeroSize(usize),
}

impl GroupsState {
    const fn default_groups() -> GroupsState {
        let mut sizes = [0usize; MAX_GROUPS];
        let mut i = 0;
        while i < DEFAULT_GROUPS.len() {
            sizes[i] = DEFAULT_GROUPS[i];
            i += 1;
        }
        GroupsState::Valid { sizes, count: DEFAULT_GROUPS.len() }
    }
}

/// A compiled, immutable generator for human-typeable random passwords.
///
/// Generates grouped, mostly-lowercase ASCII passwords separated by a fixed
/// punctuation character, with an exact count of uppercase letters and digits
/// placed at uniformly random letter positions across all groups.
///
/// For the common case with strong defaults (`[7, 7, 7, 7]`, separator `'-'`,
/// 1 uppercase, 1 digit, look-alikes excluded; 31 characters, ~137.9 bits),
/// call [`crate::typeable_password`]. To customize the format, use
/// [`TypeablePassword::builder`].
///
/// # Example
///
/// ```
/// use totem_sigil::TypeablePassword;
///
/// let policy = TypeablePassword::builder()
///     .groups(&[6, 6, 7, 7])
///     .separator('-')
///     .uppercase(1)
///     .digits(1)
///     .build()?;
///
/// let pw1 = policy.generate()?;
/// let pw2 = policy.generate()?;
/// assert_ne!(pw1, pw2);
/// assert_eq!(pw1.len(), 29);
/// assert!(policy.entropy_bits() > 128.0);
/// # Ok::<(), totem_sigil::Error>(())
/// ```
#[derive(Clone, Debug)]
pub struct TypeablePassword {
    groups: [usize; MAX_GROUPS],
    group_count: usize,
    total_slots: usize,
    total_len: usize,
    separator: u8,
    uppercase: usize,
    digits: usize,
    upper_alphabet: &'static [u8],
    lower_alphabet: &'static [u8],
    digit_alphabet: &'static [u8],
    entropy_bits: f64,
}

impl Default for TypeablePassword {
    fn default() -> TypeablePassword {
        TypeablePassword::new()
    }
}

impl TypeablePassword {
    /// Create a compiled `TypeablePassword` generator with secure defaults
    /// (four 7-character groups joined by `'-'`, 1 uppercase letter, 1 digit,
    /// ambiguous characters excluded; ~137.9 bits).
    #[must_use]
    pub fn new() -> TypeablePassword {
        TypeablePasswordBuilder::new()
            .build()
            .expect("default typeable password policy is always valid")
    }

    /// Create a [`TypeablePasswordBuilder`] initialized with secure defaults.
    #[must_use]
    pub fn builder() -> TypeablePasswordBuilder {
        TypeablePasswordBuilder::new()
    }

    /// Return the estimated combinatorial min-entropy, in bits (computed in
    /// `f64`), of passwords generated by this policy.
    ///
    /// Floor enforcement in [`TypeablePasswordBuilder::build`] uses exact
    /// arbitrary-precision integer cardinality near the threshold.
    #[must_use]
    pub fn entropy_bits(&self) -> f64 {
        self.entropy_bits
    }

    /// Generate a new typeable password using the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns an error if the OS CSPRNG fails.
    pub fn generate(&self) -> Result<Secret, Error> {
        let mut rng = Csprng::new();
        let bytes = self.sample(&mut rng)?;
        let value = ascii_bytes_into_zeroizing_string(bytes);
        Ok(Secret::new(value, self.entropy_bits))
    }

    fn sample(&self, rng: &mut Csprng) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut slot_kinds =
            Zeroizing::new(vec![KIND_LOWER; self.total_slots]);
        for slot in &mut slot_kinds[..self.uppercase] {
            *slot = KIND_UPPER;
        }
        for slot in
            &mut slot_kinds[self.uppercase..self.uppercase + self.digits]
        {
            *slot = KIND_DIGIT;
        }
        // Fisher-Yates over a multiset yields a uniform arrangement over all
        // C(N, u) * C(N - u, d) distinct placements.
        rng.ct_shuffle_u8(slot_kinds.as_mut_slice())?;

        let mut out = Zeroizing::new(Vec::with_capacity(self.total_len));
        let mut slot_idx = 0usize;
        for (group_idx, &group_size) in
            self.groups[..self.group_count].iter().enumerate()
        {
            if group_idx > 0 {
                out.push(self.separator);
            }
            for _ in 0..group_size {
                let kind = slot_kinds[slot_idx];
                slot_idx += 1;
                // Draw from all three alphabets directly into a zeroized
                // buffer so the CSPRNG bound never depends on the secret slot
                // kind and partial draws are wiped on an RNG error.
                let mut candidates = Zeroizing::new([0u8; 3]);
                candidates[usize::from(KIND_LOWER)] = ct_select_u8(
                    self.lower_alphabet,
                    rng.gen_range(self.lower_alphabet.len())?,
                );
                candidates[usize::from(KIND_UPPER)] = ct_select_u8(
                    self.upper_alphabet,
                    rng.gen_range(self.upper_alphabet.len())?,
                );
                candidates[usize::from(KIND_DIGIT)] = ct_select_u8(
                    self.digit_alphabet,
                    rng.gen_range(self.digit_alphabet.len())?,
                );
                out.push(ct_select_u8(
                    candidates.as_slice(),
                    usize::from(kind),
                ));
            }
        }
        Ok(out)
    }
}

/// A builder for configuring a [`TypeablePassword`] generator.
///
/// # Example
///
/// ```
/// use totem_sigil::TypeablePassword;
///
/// let pw = TypeablePassword::builder()
///     .groups(&[7, 7, 7, 7])
///     .separator('_')
///     .uppercase(2)
///     .digits(2)
///     .generate()?;
///
/// assert_eq!(pw.len(), 31);
/// assert_eq!(pw.expose().matches('_').count(), 3);
/// # Ok::<(), totem_sigil::Error>(())
/// ```
#[derive(Clone, Debug)]
pub struct TypeablePasswordBuilder {
    groups: GroupsState,
    separator: char,
    uppercase: usize,
    digits: usize,
    exclude_ambiguous: bool,
    min_entropy_bits: u32,
}

impl Default for TypeablePasswordBuilder {
    fn default() -> TypeablePasswordBuilder {
        TypeablePasswordBuilder::new()
    }
}

impl TypeablePasswordBuilder {
    /// Create a new builder initialized with secure defaults (groups
    /// `[7, 7, 7, 7]`, separator `'-'`, 1 uppercase, 1 digit, ambiguous
    /// characters excluded, 128-bit minimum entropy floor).
    #[must_use]
    pub fn new() -> TypeablePasswordBuilder {
        TypeablePasswordBuilder {
            groups: GroupsState::default_groups(),
            separator: DEFAULT_SEPARATOR,
            uppercase: DEFAULT_UPPERCASE,
            digits: DEFAULT_DIGITS,
            exclude_ambiguous: true,
            min_entropy_bits: DEFAULT_MIN_ENTROPY_BITS,
        }
    }

    /// Set the sizes of the character groups (default: `&[7, 7, 7, 7]`).
    ///
    /// Up to `16` groups are supported, each of size at least `1`, with total
    /// output length (including separators) capped at `4096`. Stored in a
    /// fixed stack table with zero heap allocation.
    pub fn groups(
        &mut self,
        groups: &[usize],
    ) -> &mut TypeablePasswordBuilder {
        if groups.is_empty() {
            self.groups = GroupsState::Empty;
            return self;
        }
        if groups.len() > MAX_GROUPS {
            self.groups = GroupsState::TooMany(groups.len());
            return self;
        }
        let mut sizes = [0usize; MAX_GROUPS];
        for (idx, &size) in groups.iter().enumerate() {
            if size == 0 {
                self.groups = GroupsState::ZeroSize(idx);
                return self;
            }
            sizes[idx] = size;
        }
        self.groups = GroupsState::Valid { sizes, count: groups.len() };
        self
    }

    /// Set the separator character inserted between groups (default: `'-'`).
    ///
    /// Must be a printable non-whitespace ASCII character (`0x21..=0x7E`) that
    /// is not alphanumeric so separators never collide with slot characters.
    /// When [`TypeablePasswordBuilder::exclude_ambiguous`] is enabled,
    /// ambiguous characters (such as `'|'`) are also rejected with
    /// [`crate::ErrorKind::InvalidSeparator`].
    pub fn separator(
        &mut self,
        separator: char,
    ) -> &mut TypeablePasswordBuilder {
        self.separator = separator;
        self
    }

    /// Set the exact number of uppercase letters across all groups
    /// (default: `1`).
    pub fn uppercase(&mut self, count: usize) -> &mut TypeablePasswordBuilder {
        self.uppercase = count;
        self
    }

    /// Set the exact number of digits across all groups (default: `1`).
    pub fn digits(&mut self, count: usize) -> &mut TypeablePasswordBuilder {
        self.digits = count;
        self
    }

    /// When enabled (default: `true`), exclude visually ambiguous characters
    /// (`0`, `O`, `1`, `l`, `I`, `|`) from the alphabets and disallow
    /// ambiguous separators such as `'|'`.
    pub fn exclude_ambiguous(
        &mut self,
        yes: bool,
    ) -> &mut TypeablePasswordBuilder {
        self.exclude_ambiguous = yes;
        self
    }

    /// Set the minimum combinatorial entropy floor in bits enforced by
    /// [`TypeablePasswordBuilder::build`] (default: `128`, aligned with
    /// long-term security-strength targets in NIST SP 800-57).
    ///
    /// Zero-entropy policies (`0` bits) are always rejected regardless of this
    /// setting.
    pub fn minimum_entropy_bits(
        &mut self,
        bits: u32,
    ) -> &mut TypeablePasswordBuilder {
        self.min_entropy_bits = bits;
        self
    }

    /// Validate this policy and compile it into a reusable
    /// [`TypeablePassword`] generator.
    ///
    /// # Errors
    ///
    /// Returns an error if the separator is invalid, if the group list is
    /// empty, has more than `16` groups, contains a zero-sized group, or
    /// produces a total length exceeding `4096`, if `uppercase + digits`
    /// exceeds the total number of letter slots, or if the policy's entropy
    /// falls below the configured minimum (default: `128` bits; zero-entropy
    /// is always rejected).
    pub fn build(&self) -> Result<TypeablePassword, Error> {
        self.compile(true)
    }

    /// Compute the combinatorial min-entropy in bits (computed in `f64`) for
    /// this configuration without generating a password or enforcing
    /// [`TypeablePasswordBuilder::minimum_entropy_bits`].
    ///
    /// # Errors
    ///
    /// Returns structural validation errors, but does not return
    /// [`crate::ErrorKind::InsufficientEntropy`].
    pub fn entropy_bits(&self) -> Result<f64, Error> {
        Ok(self.compile(false)?.entropy_bits())
    }

    /// Build the policy and immediately generate one typeable password.
    ///
    /// For generating many passwords with the same policy, prefer
    /// [`TypeablePasswordBuilder::build`] so validation runs only once.
    ///
    /// # Errors
    ///
    /// Returns any validation error from [`TypeablePasswordBuilder::build`] or
    /// an OS CSPRNG error from [`TypeablePassword::generate`].
    pub fn generate(&self) -> Result<Secret, Error> {
        self.build()?.generate()
    }

    fn compile(
        &self,
        enforce_min_entropy: bool,
    ) -> Result<TypeablePassword, Error> {
        let (upper, digit, lower) = if self.exclude_ambiguous {
            (UPPER_UNAMBIGUOUS, DIGITS_UNAMBIGUOUS, LOWER_UNAMBIGUOUS)
        } else {
            (UPPERCASE.as_bytes(), DIGITS.as_bytes(), LOWERCASE.as_bytes())
        };
        self.compile_with_alphabets(enforce_min_entropy, upper, digit, lower)
    }

    fn compile_with_alphabets(
        &self,
        enforce_min_entropy: bool,
        upper_alphabet: &'static [u8],
        digit_alphabet: &'static [u8],
        lower_alphabet: &'static [u8],
    ) -> Result<TypeablePassword, Error> {
        if !self.separator.is_ascii_graphic()
            || self.separator.is_ascii_alphanumeric()
            || (self.exclude_ambiguous
                && AMBIGUOUS.as_bytes().contains(&(self.separator as u8)))
        {
            return Err(Error::invalid_separator(self.separator));
        }

        let (groups, group_count) = match self.groups {
            GroupsState::Empty => return Err(Error::no_groups()),
            GroupsState::ZeroSize(index) => {
                return Err(Error::empty_group(index));
            }
            GroupsState::TooMany(n) => {
                return Err(Error::too_many_groups(n, MAX_GROUPS));
            }
            GroupsState::Valid { sizes, count } => (sizes, count),
        };

        let (total_slots, total_len) =
            compute_group_lengths(&groups[..group_count]);
        if total_len > MAX_PASSWORD_LENGTH {
            return Err(Error::length_too_large(
                total_len,
                MAX_PASSWORD_LENGTH,
            ));
        }

        let required_non_lower = self.uppercase.saturating_add(self.digits);
        if required_non_lower > total_slots {
            return Err(Error::too_many_required_characters(
                required_non_lower,
                total_slots,
            ));
        }

        let mut entropy_bits = log2_typeable_count(
            total_slots,
            self.uppercase,
            self.digits,
            upper_alphabet.len(),
            digit_alphabet.len(),
            lower_alphabet.len(),
        );

        if enforce_min_entropy {
            entropy_bits = enforce_entropy_floor(
                entropy_bits,
                self.min_entropy_bits,
                || {
                    exact_typeable_count(
                        total_slots,
                        self.uppercase,
                        self.digits,
                        upper_alphabet.len(),
                        digit_alphabet.len(),
                        lower_alphabet.len(),
                    )
                },
            )?;
        }

        Ok(TypeablePassword {
            groups,
            group_count,
            total_slots,
            total_len,
            separator: self.separator as u8,
            uppercase: self.uppercase,
            digits: self.digits,
            upper_alphabet,
            lower_alphabet,
            digit_alphabet,
            entropy_bits,
        })
    }
}

#[cfg(verus_only)]
verus! {

spec fn sum_usize_spec(s: Seq<usize>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        sum_usize_spec(s.drop_last()) + s.last() as nat
    }
}

spec fn pow_nat(base: nat, exp: nat) -> nat
    decreases exp,
{
    if exp == 0 {
        1
    } else {
        pow_nat(base, (exp - 1) as nat) * base
    }
}

spec fn choose_spec(n: nat, k: nat) -> nat
    decreases n,
{
    if k == 0 {
        1
    } else if k > n {
        0
    } else if k == n {
        1
    } else {
        choose_spec((n - 1) as nat, (k - 1) as nat)
            + choose_spec((n - 1) as nat, k)
    }
}

proof fn lemma_choose_one(n: nat)
    requires
        n >= 1,
    ensures
        choose_spec(n, 1) == n,
    decreases n,
{
    if n > 1 {
        assert(choose_spec((n - 1) as nat, 0) == 1);
        lemma_choose_one((n - 1) as nat);
    }
}

proof fn lemma_choose_sym(n: nat, k: nat)
    requires
        k <= n,
    ensures
        choose_spec(n, k) == choose_spec(n, (n - k) as nat),
    decreases n,
{
    if k == 0 || k == n {
    } else {
        lemma_choose_sym((n - 1) as nat, (k - 1) as nat);
        lemma_choose_sym((n - 1) as nat, k);
    }
}

proof fn lemma_choose_step(n: nat, i: nat)
    requires
        i < n,
    ensures
        choose_spec(n, i) * ((n - i) as nat)
            == choose_spec(n, i + 1) * (i + 1),
    decreases n,
{
    if i == 0 {
        assert(choose_spec(n, 0) == 1);
        lemma_choose_one(n);
        assert(1nat * n == n * 1nat) by (nonlinear_arith);
    } else if i + 1 == n {
        lemma_choose_sym(n, i);
        lemma_choose_one(n);
        assert(choose_spec(n, n) == 1);
        assert(((n - i) as nat) == 1);
        assert(n * 1nat == 1nat * n) by (nonlinear_arith);
    } else {
        let n1 = (n - 1) as nat;
        let i1 = (i - 1) as nat;
        lemma_choose_step(n1, i1);
        lemma_choose_step(n1, i);
        let a = choose_spec(n1, i1);
        let b = choose_spec(n1, i);
        let c = choose_spec(n1, i + 1);
        assert(choose_spec(n, i) == a + b);
        assert(choose_spec(n, i + 1) == b + c);
        assert(
            (a + b) * ((n - i) as nat) == (b + c) * (i + 1)
        ) by (nonlinear_arith)
            requires
                i >= 1,
                i + 1 < n,
                n1 == n - 1,
                i1 == i - 1,
                a * ((n1 - i1) as nat) == b * (i1 + 1),
                b * ((n1 - i) as nat) == c * (i + 1);
    }
}

} // verus!

/// Sum group sizes and add `groups.len() - 1` separators using saturating
/// arithmetic so arbitrarily large caller-supplied group sizes cannot overflow
/// before the length cap check.
#[cfg_attr(verus_only, verus_spec(res =>
    requires
        groups@.len() >= 1,
    ensures
        res.0 as nat == (
            if sum_usize_spec(groups@) <= usize::MAX as nat {
                sum_usize_spec(groups@)
            } else {
                usize::MAX as nat
            }
        ),
        res.1 as nat == (
            if sum_usize_spec(groups@) + ((groups@.len() - 1) as nat) <= usize::MAX as nat {
                sum_usize_spec(groups@) + ((groups@.len() - 1) as nat)
            } else {
                usize::MAX as nat
            }
        ),
))]
fn compute_group_lengths(groups: &[usize]) -> (usize, usize) {
    let mut total_slots: usize = 0;
    let mut i: usize = 0;
    #[cfg(verus_only)]
    proof! {
        assert(groups@.subrange(0, 0) =~= Seq::<usize>::empty());
    }
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= groups@.len(),
            total_slots as nat == (
                if sum_usize_spec(groups@.subrange(0, i as int)) <= usize::MAX as nat {
                    sum_usize_spec(groups@.subrange(0, i as int))
                } else {
                    usize::MAX as nat
                }
            ),
        decreases groups@.len() - i,
    ))]
    while i < groups.len() {
        let g = groups[i];
        #[cfg(verus_only)]
        proof! {
            let next = groups@.subrange(0, (i + 1) as int);
            assert(next.drop_last() =~= groups@.subrange(0, i as int));
            assert(next.last() == g);
        }
        total_slots = if total_slots <= usize::MAX - g {
            total_slots + g
        } else {
            usize::MAX
        };
        i += 1;
    }
    #[cfg(verus_only)]
    proof! {
        assert(groups@.subrange(0, groups@.len() as int) =~= groups@);
    }
    let seps = groups.len() - 1;
    let total_len = if total_slots <= usize::MAX - seps {
        total_slots + seps
    } else {
        usize::MAX
    };
    (total_slots, total_len)
}

/// Multiply a normalized `BigUint` limb vector in place by `C(n, k)`.
#[cfg_attr(verus_only, verus_spec(
    requires
        is_normalized(old(limbs)@),
        k <= n,
    ensures
        is_normalized(final(limbs)@),
        limbs_val(final(limbs)@)
            == limbs_val(old(limbs)@) * choose_spec(n as nat, k as nat),
))]
fn mul_choose_limbs(limbs: &mut Vec<u64>, n: usize, k: usize) {
    let r = if k <= n - k { k } else { n - k };
    let mut i: usize = 0;
    #[cfg(verus_only)]
    proof_decl! { let ghost base = limbs_val(old(limbs)@); }
    #[cfg(verus_only)]
    proof! {
        assert(choose_spec(n as nat, 0) == 1nat);
        assert(limbs_val(limbs@) == base * choose_spec(n as nat, 0));
    }
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= r,
            r <= n,
            r as nat == (if k <= n - k { k as nat } else { (n - k) as nat }),
            is_normalized(limbs@),
            limbs_val(limbs@) == base * choose_spec(n as nat, i as nat),
        decreases r - i,
    ))]
    while i < r {
        #[cfg(verus_only)]
        proof_decl! { let ghost pre_val = limbs_val(limbs@); }
        mul_u64_limbs(limbs, (n - i) as u64);
        let div = (i + 1) as u64;
        let rem = div_rem_u64_limbs(limbs, div);
        #[cfg(verus_only)]
        proof! {
            lemma_choose_step(n as nat, i as nat);
            let target = base * choose_spec(n as nat, (i + 1) as nat);
            assert(
                pre_val * ((n - i) as nat) == target * (div as nat)
            ) by (nonlinear_arith)
                requires
                    pre_val == base * choose_spec(n as nat, i as nat),
                    target == base * choose_spec(n as nat, (i + 1) as nat),
                    choose_spec(n as nat, i as nat) * ((n - i) as nat)
                        == choose_spec(n as nat, (i + 1) as nat) * ((i + 1) as nat),
                    div as nat == (i + 1) as nat;
            assert(rem == 0 && limbs_val(limbs@) == target)
                by (nonlinear_arith)
                requires
                    limbs_val(limbs@) * (div as nat) + (rem as nat)
                        == target * (div as nat),
                    (rem as nat) < (div as nat),
                    (div as nat) >= 1;
        }
        assert!(rem == 0, "binomial coefficient step must divide evenly");
        i += 1;
    }
    #[cfg(verus_only)]
    proof! {
        if k > n - k {
            lemma_choose_sym(n as nat, k as nat);
        }
    }
}

/// Multiply a normalized `BigUint` limb vector in place by `base^exp`.
#[cfg_attr(verus_only, verus_spec(
    requires
        is_normalized(old(limbs)@),
    ensures
        is_normalized(final(limbs)@),
        limbs_val(final(limbs)@)
            == limbs_val(old(limbs)@) * pow_nat(base as nat, exp as nat),
))]
fn mul_pow_limbs(limbs: &mut Vec<u64>, base: usize, exp: usize) {
    let b = base as u64;
    let mut i: usize = 0;
    #[cfg(verus_only)]
    proof_decl! { let ghost orig = limbs_val(old(limbs)@); }
    #[cfg(verus_only)]
    proof! {
        assert(pow_nat(base as nat, 0) == 1nat);
        assert(limbs_val(limbs@) == orig * pow_nat(base as nat, 0));
    }
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= exp,
            b == base as u64,
            is_normalized(limbs@),
            limbs_val(limbs@) == orig * pow_nat(base as nat, i as nat),
        decreases exp - i,
    ))]
    while i < exp {
        #[cfg(verus_only)]
        proof_decl! { let ghost pre = limbs_val(limbs@); }
        mul_u64_limbs(limbs, b);
        #[cfg(verus_only)]
        proof! {
            let p_i = pow_nat(base as nat, i as nat);
            let p_next = pow_nat(base as nat, (i + 1) as nat);
            assert(p_next == p_i * (base as nat));
            assert(limbs_val(limbs@) == orig * p_next) by (nonlinear_arith)
                requires
                    pre == orig * p_i,
                    limbs_val(limbs@) == pre * (base as nat),
                    p_next == p_i * (base as nat);
        }
        i += 1;
    }
}

/// Exact cardinality `C(n, u) * C(n - u, d) * U^u * D^d * L^(n - u - d)` as a
/// normalized base-`2^64` limb vector.
#[cfg_attr(verus_only, verus_spec(limbs =>
    requires
        u <= n,
        d <= n - u,
    ensures
        is_normalized(limbs@),
        limbs_val(limbs@)
            == ((((choose_spec(n as nat, u as nat)
                * choose_spec((n - u) as nat, d as nat))
                * pow_nat(upper_len as nat, u as nat))
                * pow_nat(digit_len as nat, d as nat))
                * pow_nat(lower_len as nat, (n - u - d) as nat)),
))]
fn exact_typeable_count_limbs(
    n: usize,
    u: usize,
    d: usize,
    upper_len: usize,
    digit_len: usize,
    lower_len: usize,
) -> Vec<u64> {
    let l = n - u - d;
    let mut limbs: Vec<u64> = Vec::new();
    limbs.push(1u64);
    #[cfg(verus_only)]
    proof! {
        assert(limbs@.drop_last() =~= Seq::<u64>::empty());
        assert(limbs@.last() == 1u64);
        assert(pow2_nat(0) == 1nat);
        assert(limbs_val(Seq::<u64>::empty()) == 0nat);
        assert(limbs_val(limbs@) == 1nat);
        assert(is_normalized(limbs@));
    }
    mul_choose_limbs(&mut limbs, n, u);
    mul_choose_limbs(&mut limbs, n - u, d);
    mul_pow_limbs(&mut limbs, upper_len, u);
    mul_pow_limbs(&mut limbs, digit_len, d);
    mul_pow_limbs(&mut limbs, lower_len, l);
    limbs
}

fn exact_typeable_count(
    n: usize,
    u: usize,
    d: usize,
    upper_len: usize,
    digit_len: usize,
    lower_len: usize,
) -> BigUint {
    BigUint::from_normalized_limbs(exact_typeable_count_limbs(
        n, u, d, upper_len, digit_len, lower_len,
    ))
}

fn log2_choose(n: usize, k: usize) -> f64 {
    let r = k.min(n - k);
    let mut sum = 0.0f64;
    for i in 0..r {
        sum += (((n - i) as f64) / ((i + 1) as f64)).log2();
    }
    sum
}

fn log2_typeable_count(
    n: usize,
    u: usize,
    d: usize,
    upper_len: usize,
    digit_len: usize,
    lower_len: usize,
) -> f64 {
    let l = n - u - d;
    log2_choose(n, u)
        + log2_choose(n - u, d)
        + (u as f64) * (upper_len as f64).log2()
        + (d as f64) * (digit_len as f64).log2()
        + (l as f64) * (lower_len as f64).log2()
}

#[cfg(test)]
mod tests {
    use crate::error::ErrorKind;

    use super::*;

    /// Brute-force enumerate every valid output for a tiny typeable format.
    fn enumerate_typeable_outputs(
        groups: &[usize],
        sep: u8,
        u: usize,
        d: usize,
        upper: &[u8],
        digit: &[u8],
        lower: &[u8],
    ) -> Vec<String> {
        let total_slots: usize = groups.iter().sum();
        let mut pool: Vec<u8> = Vec::new();
        pool.extend_from_slice(lower);
        pool.extend_from_slice(upper);
        pool.extend_from_slice(digit);
        let base = pool.len();
        let total = base.pow(total_slots as u32);
        let mut out = Vec::new();

        for mut code in 0..total {
            let mut slots = Vec::with_capacity(total_slots);
            let mut u_count = 0usize;
            let mut d_count = 0usize;
            for _ in 0..total_slots {
                let ch = pool[code % base];
                code /= base;
                if upper.contains(&ch) {
                    u_count += 1;
                } else if digit.contains(&ch) {
                    d_count += 1;
                }
                slots.push(ch);
            }
            if u_count == u && d_count == d {
                let mut formatted =
                    Vec::with_capacity(total_slots + groups.len() - 1);
                let mut pos = 0;
                for (gi, &gs) in groups.iter().enumerate() {
                    if gi > 0 {
                        formatted.push(sep);
                    }
                    formatted.extend_from_slice(&slots[pos..pos + gs]);
                    pos += gs;
                }
                out.push(String::from_utf8(formatted).unwrap());
            }
        }
        out
    }

    #[test]
    fn exact_count_and_log2_match_brute_force_enumeration() {
        struct Case {
            groups: &'static [usize],
            u: usize,
            d: usize,
            upper: &'static [u8],
            digit: &'static [u8],
            lower: &'static [u8],
        }

        let cases = [
            Case {
                groups: &[2, 2],
                u: 1,
                d: 1,
                upper: b"AB",
                digit: b"23",
                lower: b"ab",
            },
            Case {
                groups: &[1, 2],
                u: 1,
                d: 1,
                upper: b"A",
                digit: b"23",
                lower: b"abc",
            },
            Case {
                groups: &[3],
                u: 0,
                d: 0,
                upper: b"AB",
                digit: b"23",
                lower: b"abc",
            },
            Case {
                groups: &[2, 1],
                u: 3,
                d: 0,
                upper: b"AB",
                digit: b"23",
                lower: b"ab",
            },
            Case {
                groups: &[2, 2],
                u: 0,
                d: 4,
                upper: b"AB",
                digit: b"23",
                lower: b"ab",
            },
            Case {
                groups: &[1, 1, 2],
                u: 2,
                d: 1,
                upper: b"ABC",
                digit: b"23",
                lower: b"ab",
            },
            Case {
                groups: &[2, 2],
                u: 2,
                d: 2,
                upper: b"AB",
                digit: b"23",
                lower: b"ab",
            },
            Case {
                groups: &[1],
                u: 1,
                d: 0,
                upper: b"A",
                digit: b"2",
                lower: b"a",
            },
            Case {
                groups: &[2, 1],
                u: 1,
                d: 1,
                upper: b"A",
                digit: b"2",
                lower: b"a",
            },
        ];

        for c in &cases {
            let valid = enumerate_typeable_outputs(
                c.groups, b'-', c.u, c.d, c.upper, c.digit, c.lower,
            );
            let n: usize = c.groups.iter().sum();
            let exact = exact_typeable_count(
                n,
                c.u,
                c.d,
                c.upper.len(),
                c.digit.len(),
                c.lower.len(),
            );
            assert_eq!(
                exact,
                BigUint::from_u64(valid.len() as u64),
                "mismatch for groups={:?} u={} d={}",
                c.groups,
                c.u,
                c.d,
            );

            let bits = log2_typeable_count(
                n,
                c.u,
                c.d,
                c.upper.len(),
                c.digit.len(),
                c.lower.len(),
            );
            let expected_bits = (valid.len() as f64).log2();
            assert!(
                (bits - expected_bits).abs() < 1e-10,
                "entropy {bits} vs {expected_bits} for groups={:?}",
                c.groups,
            );

            let mut builder = TypeablePassword::builder();
            builder
                .groups(c.groups)
                .uppercase(c.u)
                .digits(c.d)
                .minimum_entropy_bits(1);
            let compiled = builder
                .compile_with_alphabets(true, c.upper, c.digit, c.lower);
            if valid.len() <= 1 {
                assert_eq!(
                    compiled.unwrap_err().kind(),
                    &ErrorKind::InsufficientEntropy {
                        actual_bits: 0,
                        minimum_bits: 1,
                    },
                );
            } else {
                let policy = compiled.unwrap();
                assert!((policy.entropy_bits() - expected_bits).abs() < 1e-10);
            }
        }
    }

    #[test]
    fn default_and_reference_vectors_match_expected_entropy_and_floor() {
        // Default: [7, 7, 7, 7], 1u/1d, exclude_ambiguous = true => ~137.9 bits.
        let default_policy = TypeablePassword::new();
        assert_eq!(default_policy.total_len, 31);
        assert!(
            (default_policy.entropy_bits() - 137.887).abs() < 0.01,
            "unexpected default entropy: {}",
            default_policy.entropy_bits(),
        );

        // Default with ambiguous characters allowed => ~139.8 bits.
        let with_ambig = TypeablePassword::builder()
            .exclude_ambiguous(false)
            .build()
            .unwrap();
        assert!(
            (with_ambig.entropy_bits() - 139.796).abs() < 0.01,
            "unexpected non-filtered entropy: {}",
            with_ambig.entropy_bits(),
        );

        // 6-6-7-7 (26 slots, 29 chars) with look-alikes excluded => ~128.4 bits, passes 128 floor.
        let passing_29 =
            TypeablePassword::builder().groups(&[6, 6, 7, 7]).build().unwrap();
        assert_eq!(passing_29.total_len, 29);
        assert!(
            (passing_29.entropy_bits() - 128.382).abs() < 0.01,
            "unexpected 6-6-7-7 entropy: {}",
            passing_29.entropy_bits(),
        );

        // 5x5 (25 slots, 29 chars) with 1u/1d and look-alikes excluded => ~123.6 bits, fails 128 floor.
        let mut failing_builder = TypeablePassword::builder();
        failing_builder.groups(&[5, 5, 5, 5, 5]);
        let bits = failing_builder.entropy_bits().unwrap();
        assert!(
            (bits - 123.622).abs() < 0.01,
            "unexpected 5x5 entropy: {bits}",
        );
        let err = failing_builder.build().unwrap_err();
        assert_eq!(
            err.kind(),
            &ErrorKind::InsufficientEntropy {
                actual_bits: 123,
                minimum_bits: 128,
            },
        );

        // Explicit opt-down allows 5x5.
        let opted_down =
            failing_builder.minimum_entropy_bits(123).build().unwrap();
        assert_eq!(opted_down.total_len, 29);
    }

    #[test]
    fn exact_integer_entropy_floor_handles_power_of_two_boundaries() {
        // 43 unambiguous digits (alphabet size 8 = 2^3) => exact 8^43 = 2^129.
        assert!(
            TypeablePassword::builder()
                .groups(&[43])
                .uppercase(0)
                .digits(43)
                .minimum_entropy_bits(129)
                .build()
                .is_ok()
        );
        let err = TypeablePassword::builder()
            .groups(&[43])
            .uppercase(0)
            .digits(43)
            .minimum_entropy_bits(130)
            .build()
            .unwrap_err();
        assert_eq!(
            err.kind(),
            &ErrorKind::InsufficientEntropy {
                actual_bits: 129,
                minimum_bits: 130,
            },
        );

        // Zero-entropy (1-char alphabets) always rejected even with min=0.
        let mut zero_builder = TypeablePassword::builder();
        zero_builder
            .groups(&[4])
            .uppercase(0)
            .digits(0)
            .minimum_entropy_bits(0);
        let err = zero_builder
            .compile_with_alphabets(true, b"A", b"2", b"a")
            .unwrap_err();
        assert_eq!(
            err.kind(),
            &ErrorKind::InsufficientEntropy {
                actual_bits: 0,
                minimum_bits: 1,
            },
        );

        // Exact 2^128 boundary with a 2-char alphabet at N=128 (u=0, d=0).
        let mut pow128 = TypeablePassword::builder();
        pow128.groups(&[64, 64]).uppercase(0).digits(0);
        assert!(
            pow128.compile_with_alphabets(true, b"AB", b"23", b"ab").is_ok()
        );
        pow128.minimum_entropy_bits(129);
        assert_eq!(
            pow128
                .compile_with_alphabets(true, b"AB", b"23", b"ab")
                .unwrap_err()
                .kind(),
            &ErrorKind::InsufficientEntropy {
                actual_bits: 128,
                minimum_bits: 129,
            },
        );
    }

    #[test]
    fn rejects_invalid_configurations() {
        assert_eq!(
            TypeablePassword::builder()
                .groups(&[])
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::NoGroups,
        );

        assert_eq!(
            TypeablePassword::builder()
                .groups(&[7, 0, 7, 7])
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::EmptyGroup { index: 1 },
        );

        let too_many = [2usize; 17];
        assert_eq!(
            TypeablePassword::builder()
                .groups(&too_many)
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::TooManyGroups { requested: 17, maximum: 16 },
        );

        let sixteen = [2usize; 16];
        assert!(TypeablePassword::builder().groups(&sixteen).build().is_ok());

        // Total output length cap counts separators (2048 + 1 + 2048 = 4097).
        assert_eq!(
            TypeablePassword::builder()
                .groups(&[2048, 2048])
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::LengthTooLarge { requested: 4097, maximum: 4096 },
        );
        assert!(
            TypeablePassword::builder().groups(&[2048, 2047]).build().is_ok()
        );
        assert_eq!(
            TypeablePassword::builder()
                .groups(&[usize::MAX, 1])
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::LengthTooLarge {
                requested: usize::MAX,
                maximum: 4096,
            },
        );

        assert_eq!(
            TypeablePassword::builder()
                .groups(&[7, 7, 7, 7])
                .uppercase(20)
                .digits(9)
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::TooManyRequiredCharacters { required: 29, slots: 28 },
        );
        assert_eq!(
            TypeablePassword::builder()
                .groups(&[7, 7, 7, 7])
                .uppercase(usize::MAX)
                .digits(1)
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::TooManyRequiredCharacters {
                required: usize::MAX,
                slots: 28,
            },
        );

        for bad in [' ', '\t', '\n', '\0', 'a', 'Z', '0', '9', '€', '\u{202E}']
        {
            assert_eq!(
                TypeablePassword::builder()
                    .separator(bad)
                    .build()
                    .unwrap_err()
                    .kind(),
                &ErrorKind::InvalidSeparator(bad),
                "expected InvalidSeparator for {bad:?}",
            );
            // Rejected even with a single group where no separator is emitted.
            assert_eq!(
                TypeablePassword::builder()
                    .groups(&[28])
                    .separator(bad)
                    .build()
                    .unwrap_err()
                    .kind(),
                &ErrorKind::InvalidSeparator(bad),
            );
        }

        // `|` is in AMBIGUOUS: rejected whenever `exclude_ambiguous` is true
        // regardless of builder call order, and allowed when false.
        assert_eq!(
            TypeablePassword::builder()
                .separator('|')
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::InvalidSeparator('|'),
        );
        assert_eq!(
            TypeablePassword::builder()
                .exclude_ambiguous(false)
                .separator('|')
                .exclude_ambiguous(true)
                .build()
                .unwrap_err()
                .kind(),
            &ErrorKind::InvalidSeparator('|'),
        );
        assert!(
            TypeablePassword::builder()
                .separator('|')
                .exclude_ambiguous(false)
                .build()
                .is_ok()
        );

        for ok_sep in ['-', '_', '.', ':', '!', '/', '~'] {
            assert!(
                TypeablePassword::builder().separator(ok_sep).build().is_ok(),
                "expected valid separator {ok_sep:?}",
            );
        }

        // `entropy_bits()` still validates structure without enforcing the floor.
        assert_eq!(
            TypeablePassword::builder()
                .separator('a')
                .entropy_bits()
                .unwrap_err()
                .kind(),
            &ErrorKind::InvalidSeparator('a'),
        );
    }

    fn assert_matches_structure(
        secret: &str,
        groups: &[usize],
        sep: char,
        expected_u: usize,
        expected_d: usize,
        exclude_ambiguous: bool,
    ) {
        let (upper, digit, lower) = if exclude_ambiguous {
            (UPPER_UNAMBIGUOUS, DIGITS_UNAMBIGUOUS, LOWER_UNAMBIGUOUS)
        } else {
            (UPPERCASE.as_bytes(), DIGITS.as_bytes(), LOWERCASE.as_bytes())
        };
        let parts: Vec<&str> = if groups.len() == 1 {
            vec![secret]
        } else {
            secret.split(sep).collect()
        };
        assert_eq!(
            parts.len(),
            groups.len(),
            "group count mismatch: {secret}"
        );
        for (part, &expected_len) in parts.iter().zip(groups.iter()) {
            assert_eq!(
                part.len(),
                expected_len,
                "group length mismatch in {secret}",
            );
        }

        let mut u_count = 0usize;
        let mut d_count = 0usize;
        let mut l_count = 0usize;
        for part in &parts {
            for &b in part.as_bytes() {
                if upper.contains(&b) {
                    u_count += 1;
                } else if digit.contains(&b) {
                    d_count += 1;
                } else if lower.contains(&b) {
                    l_count += 1;
                } else {
                    panic!("unexpected byte {:?} in {secret}", b as char);
                }
            }
        }
        let total_slots: usize = groups.iter().sum();
        assert_eq!(u_count, expected_u, "uppercase count in {secret}");
        assert_eq!(d_count, expected_d, "digit count in {secret}");
        assert_eq!(
            l_count,
            total_slots - expected_u - expected_d,
            "lowercase count in {secret}",
        );
    }

    #[test]
    fn default_generation_matches_structure_and_excludes_ambiguous() {
        let policy = TypeablePassword::default();
        let mut upper_groups_seen = [false; 4];
        let mut digit_groups_seen = [false; 4];

        for _ in 0..80 {
            let pw = policy.generate().unwrap();
            let s = pw.expose();
            assert_eq!(s.len(), 31);
            assert!((pw.entropy_bits() - policy.entropy_bits()).abs() < 1e-12);
            assert_matches_structure(s, &[7, 7, 7, 7], '-', 1, 1, true);
            for bad in AMBIGUOUS.chars() {
                assert!(!s.contains(bad), "ambiguous {bad:?} in {s}");
            }
            for (gi, part) in s.split('-').enumerate() {
                if part.bytes().any(|b| UPPER_UNAMBIGUOUS.contains(&b)) {
                    upper_groups_seen[gi] = true;
                }
                if part.bytes().any(|b| DIGITS_UNAMBIGUOUS.contains(&b)) {
                    digit_groups_seen[gi] = true;
                }
            }
        }
        // Across 80 draws, P(any group never gets the uppercase or digit)
        // <= 8 * (3/4)^80 < 8.2e-10.
        assert!(upper_groups_seen.iter().all(|&seen| seen));
        assert!(digit_groups_seen.iter().all(|&seen| seen));
    }

    #[test]
    fn custom_groups_separators_and_edge_class_counts_generate_validly() {
        // Unequal groups, custom separator, ambiguous allowed.
        let pw = TypeablePassword::builder()
            .groups(&[6, 6, 7, 7])
            .separator('_')
            .uppercase(2)
            .digits(3)
            .exclude_ambiguous(false)
            .generate()
            .unwrap();
        assert_matches_structure(pw.expose(), &[6, 6, 7, 7], '_', 2, 3, false);

        // Single group: no separator emitted.
        let single = TypeablePassword::builder()
            .groups(&[28])
            .separator('.')
            .generate()
            .unwrap();
        assert!(!single.expose().contains('.'));
        assert_matches_structure(single.expose(), &[28], '.', 1, 1, true);

        // All lowercase (u=0, d=0).
        let all_lower = TypeablePassword::builder()
            .groups(&[7, 7, 7, 7])
            .uppercase(0)
            .digits(0)
            .generate()
            .unwrap();
        assert_matches_structure(
            all_lower.expose(),
            &[7, 7, 7, 7],
            '-',
            0,
            0,
            true,
        );

        // Zero lowercase (u + d == N).
        let no_lower = TypeablePassword::builder()
            .groups(&[16, 16])
            .uppercase(24)
            .digits(8)
            .generate()
            .unwrap();
        assert_matches_structure(
            no_lower.expose(),
            &[16, 16],
            '-',
            24,
            8,
            true,
        );
    }

    #[test]
    fn tiny_format_sampling_is_statistically_uniform() {
        use std::collections::HashMap;

        struct UniformCase {
            groups: &'static [usize],
            sep: char,
            u: usize,
            d: usize,
            upper: &'static [u8],
            digit: &'static [u8],
            lower: &'static [u8],
        }

        let cases = [
            UniformCase {
                groups: &[2, 1],
                sep: '-',
                u: 1,
                d: 1,
                upper: b"AB",
                digit: b"23",
                lower: b"ab",
            },
            UniformCase {
                groups: &[1, 2],
                sep: '_',
                u: 1,
                d: 1,
                upper: b"A",
                digit: b"23",
                lower: b"abc",
            },
            UniformCase {
                groups: &[2, 2],
                sep: '-',
                u: 1,
                d: 1,
                upper: b"A",
                digit: b"2",
                lower: b"ab",
            },
            UniformCase {
                groups: &[3],
                sep: '-',
                u: 0,
                d: 0,
                upper: b"AB",
                digit: b"23",
                lower: b"abc",
            },
            UniformCase {
                groups: &[2, 1],
                sep: '.',
                u: 2,
                d: 1,
                upper: b"AB",
                digit: b"23",
                lower: b"ab",
            },
            UniformCase {
                groups: &[1, 1, 2],
                sep: '-',
                u: 2,
                d: 0,
                upper: b"AB",
                digit: b"23",
                lower: b"ab",
            },
        ];

        // Conservative smoke-test threshold using the Laurent-Massart tail
        // bound for an approximating chi^2(df) distribution (Pearson's
        // statistic is only approximately chi^2(df) at finite sample size).
        const SAMPLES_PER_VALID: usize = 100;
        const TAIL_T: f64 = 19.0;

        for c in &cases {
            let valid = enumerate_typeable_outputs(
                c.groups,
                c.sep as u8,
                c.u,
                c.d,
                c.upper,
                c.digit,
                c.lower,
            );
            let mut builder = TypeablePassword::builder();
            builder
                .groups(c.groups)
                .separator(c.sep)
                .uppercase(c.u)
                .digits(c.d)
                .minimum_entropy_bits(1);
            let policy = builder
                .compile_with_alphabets(true, c.upper, c.digit, c.lower)
                .unwrap();

            let expected = SAMPLES_PER_VALID as f64;
            let total = valid.len() * SAMPLES_PER_VALID;
            let mut counts: HashMap<&str, usize> =
                valid.iter().map(|s| (s.as_str(), 0)).collect();
            for _ in 0..total {
                let pw = policy.generate().unwrap();
                let entry = counts.get_mut(pw.expose()).unwrap_or_else(|| {
                    panic!("generated invalid output {:?}", pw.expose())
                });
                *entry += 1;
            }
            assert!(counts.values().all(|&cnt| cnt > 0));
            let chi_sq: f64 = counts
                .values()
                .map(|&cnt| {
                    let diff = cnt as f64 - expected;
                    (diff * diff) / expected
                })
                .sum();
            let df = (valid.len() - 1) as f64;
            let threshold = df + 2.0 * (df * TAIL_T).sqrt() + 2.0 * TAIL_T;
            assert!(
                chi_sq < threshold,
                "non-uniform sampling for groups={:?}: chi_sq={chi_sq:.2} \
                 >= {threshold:.2} (df={df})",
                c.groups,
            );
        }
    }
}
