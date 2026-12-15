#[cfg(verus_only)]
use vstd::prelude::*;
use zeroize::Zeroizing;

use crate::{ct::ct_swap_u8, error::Error};

const BUFFER_SIZE: usize = 256;

/// Compute the OpenBSD `arc4random_uniform` rejection threshold `2^64 mod bound`.
///
/// Discarding draws strictly below this threshold leaves `2^64 - threshold`
/// accepted values, which is an exact integer multiple of `bound`. Powers of
/// two yield `0` (zero rejections).
#[cfg_attr(verus_only, verus_spec(threshold =>
    requires
        bound >= 1,
    ensures
        threshold < bound,
        threshold as int == 0x1_0000_0000_0000_0000int % (bound as int),
        (0x1_0000_0000_0000_0000int - threshold as int) % (bound as int) == 0,
))]
pub(crate) fn rejection_threshold(bound: u64) -> u64 {
    if bound == 1 {
        return 0;
    }
    let neg = (u64::MAX - bound) + 1;
    let threshold = neg % bound;
    #[cfg(verus_only)]
    proof! {
        let two64: int = 0x1_0000_0000_0000_0000int;
        let b: int = bound as int;
        assert(neg as int == two64 - b);
        // (2^64 - b) % b == 2^64 % b.
        vstd::arithmetic::div_mod::lemma_mod_sub_multiples_vanish(two64, b);
        assert(threshold as int == two64 % b);
        // 2^64 - (2^64 % b) == (2^64 / b) * b, so its remainder mod b is 0.
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(two64, b);
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(two64 / b, b);
    }
    threshold
}

/// Decide whether the `u64` draw `value` is accepted for `0..bound`, and if
/// so return the index it maps to.
///
/// Draws strictly below `rejection_threshold(bound)` are rejected; accepted
/// draws map to `value % bound`.
#[cfg_attr(verus_only, verus_spec(ret =>
    requires
        bound >= 1,
    ensures
        ret.is_some()
            <==> value as int >= 0x1_0000_0000_0000_0000int % (bound as int),
        ret matches Some(r)
            ==> r < bound && r as u64 == value % (bound as u64),
))]
pub(crate) fn accept_draw(value: u64, bound: usize) -> Option<usize> {
    let bound = bound as u64;
    let index = value % bound;
    // The threshold is always below `bound`, so only draws below `bound` pay
    // for the threshold division.
    if value >= bound {
        #[cfg(verus_only)]
        proof! {
            vstd::arithmetic::div_mod::lemma_mod_pos_bound(
                0x1_0000_0000_0000_0000int,
                bound as int,
            );
        }
        return Some(index as usize);
    }
    if value >= rejection_threshold(bound) {
        Some(index as usize)
    } else {
        None
    }
}

#[cfg(verus_only)]
verus! {

spec fn accepted_value(bound: u64, r: int, k: int) -> int {
    let two64: int = 0x1_0000_0000_0000_0000int;
    let b: int = bound as int;
    let threshold: int = two64 % b;
    let offset: int = if r >= threshold { r - threshold } else { r + b - threshold };
    threshold + k * b + offset
}

/// Forward + left-inverse half of the bijection between accepted `u64` draws
/// `[threshold, 2^64)` and `(bucket, index)` pairs `(0..bound) x (0..q)` where
/// `q = floor(2^64 / bound)`.
proof fn lemma_rejection_sampling_forward(bound: u64, r: int, k: int)
    requires
        bound >= 1,
        0 <= r < bound as int,
        0 <= k < 0x1_0000_0000_0000_0000int / (bound as int),
    ensures
        ({
            let two64: int = 0x1_0000_0000_0000_0000int;
            let b: int = bound as int;
            let threshold: int = two64 % b;
            let v: int = accepted_value(bound, r, k);
            threshold <= v < two64
                && v % b == r
                && (v - threshold) / b == k
        }),
{
    let two64: int = 0x1_0000_0000_0000_0000int;
    let b: int = bound as int;
    let threshold: int = two64 % b;
    let q: int = two64 / b;
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(two64, b);
    let offset: int = if r >= threshold { r - threshold } else { r + b - threshold };
    assert(0 <= offset < b);
    let v: int = threshold + k * b + offset;
    assert(threshold <= v && v < two64) by (nonlinear_arith)
        requires
            b >= 1,
            0 <= k < q,
            0 <= offset < b,
            two64 == q * b + threshold,
            v == threshold + k * b + offset;
    let q_v: int = if r >= threshold { k } else { k + 1 };
    assert(v == b * q_v + r) by (nonlinear_arith)
        requires
            b >= 1,
            offset == (if r >= threshold { r - threshold } else { r + b - threshold }),
            v == threshold + k * b + offset,
            q_v == (if r >= threshold { k } else { k + 1 });
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse_mod(v, b, q_v, r);
    // Also prove the left-inverse for `k`: `(v - threshold) / b == k`.
    assert(v - threshold == b * k + offset) by (nonlinear_arith)
        requires v == threshold + k * b + offset;
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse_div(
        v - threshold,
        b,
        k,
        offset,
    );
}

/// Surjectivity / right-inverse half of the bijection: every accepted draw
/// `v` in `[threshold, 2^64)` maps back to a unique `(r, k)` in
/// `(0..bound) x (0..floor(2^64 / bound))` with `accepted_value(bound, r, k) == v`.
///
/// Together with `lemma_rejection_sampling_forward`, this establishes an exact
/// 1-to-1 bijection proving every bucket `r` in `0..bound` has **exact**
/// preimage count `floor(2^64 / bound)` (zero modulo bias).
proof fn lemma_rejection_sampling_inverse(bound: u64, v: int)
    requires
        bound >= 1,
        0x1_0000_0000_0000_0000int % (bound as int) <= v < 0x1_0000_0000_0000_0000int,
    ensures
        ({
            let two64: int = 0x1_0000_0000_0000_0000int;
            let b: int = bound as int;
            let threshold: int = two64 % b;
            let r: int = v % b;
            let k: int = (v - threshold) / b;
            0 <= r < b
                && 0 <= k < two64 / b
                && accepted_value(bound, r, k) == v
        }),
{
    let two64: int = 0x1_0000_0000_0000_0000int;
    let b: int = bound as int;
    let threshold: int = two64 % b;
    let q: int = two64 / b;
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(two64, b);
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(v - threshold, b);
    let k: int = (v - threshold) / b;
    let rem: int = (v - threshold) % b;
    assert(0 <= rem < b);
    assert(0 <= k < q) by (nonlinear_arith)
        requires
            b >= 1,
            0 <= rem < b,
            two64 == b * q + threshold,
            v - threshold == b * k + rem,
            threshold <= v < two64;

    let r: int = v % b;
    let expected_r: int = if threshold + rem < b {
        threshold + rem
    } else {
        threshold + rem - b
    };
    let q_v: int = if threshold + rem < b { k } else { k + 1 };
    assert(0 <= expected_r < b);
    assert(v == q_v * b + expected_r) by (nonlinear_arith)
        requires
            b >= 1,
            v - threshold == b * k + rem,
            expected_r == (if threshold + rem < b { threshold + rem } else { threshold + rem - b }),
            q_v == (if threshold + rem < b { k } else { k + 1 });
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse_mod(v, b, q_v, expected_r);
    assert(r == expected_r);
    let offset: int = if r >= threshold { r - threshold } else { r + b - threshold };
    assert(offset == rem);
    assert(accepted_value(bound, r, k) == v) by (nonlinear_arith)
        requires
            v - threshold == b * k + rem,
            offset == rem,
            accepted_value(bound, r, k) == threshold + k * b + offset;
}

} // verus!

/// Copy as many buffered RNG bytes as available from `src[pos..]` into
/// `dest[written..]`, returning the updated `(pos, written)` cursors.
///
/// Formally verified to keep both cursors in bounds, make strict progress on
/// every call, and copy exact bytes with zero out-of-bounds accesses.
#[cfg_attr(verus_only, verus_spec(next =>
    requires
        pos < src@.len(),
        written < old(dest)@.len(),
    ensures
        final(dest)@.len() == old(dest)@.len(),
        next.0 <= src@.len(),
        next.1 <= final(dest)@.len(),
        next.0 > pos,
        next.1 > written,
        next.0 - pos == next.1 - written,
        forall|idx: int| written as int <= idx < next.1 as int ==>
            #[trigger] final(dest)@[idx] == src@[pos as int + (idx - written as int)],
))]
pub(crate) fn copy_buffered_chunk(
    src: &[u8],
    pos: usize,
    dest: &mut [u8],
    written: usize,
) -> (usize, usize) {
    let available = src.len() - pos;
    let needed = dest.len() - written;
    let take = if available < needed { available } else { needed };
    let mut k: usize = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            k <= take,
            take > 0,
            src@.len() <= usize::MAX as int,
            dest@.len() <= usize::MAX as int,
            pos + take <= src@.len(),
            written + take <= dest@.len(),
            dest@.len() == old(dest)@.len(),
            forall|idx: int| written as int <= idx < (written + k) as int ==>
                #[trigger] dest@[idx] == src@[pos as int + (idx - written as int)],
        decreases take - k,
    ))]
    while k < take {
        dest[written + k] = src[pos + k];
        k += 1;
    }
    (pos + take, written + take)
}

/// Where a [`Csprng`] draws its raw random bytes from.
pub(crate) trait ByteSource {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), getrandom::Error>;
}

/// The operating system CSPRNG, via [`getrandom::fill`].
pub(crate) struct OsSource;

impl ByteSource for OsSource {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), getrandom::Error> {
        getrandom::fill(dest)
    }
}

/// A buffered CSPRNG whose internal byte buffer is zeroized on drop.
pub(crate) struct Csprng<S: ByteSource = OsSource> {
    source: S,
    buf: Zeroizing<[u8; BUFFER_SIZE]>,
    pos: usize,
}

impl Csprng {
    pub(crate) fn new() -> Csprng {
        Csprng::from_source(OsSource)
    }
}

impl<S: ByteSource> Csprng<S> {
    fn from_source(source: S) -> Csprng<S> {
        Csprng {
            source,
            buf: Zeroizing::new([0u8; BUFFER_SIZE]),
            pos: BUFFER_SIZE,
        }
    }

    pub(crate) fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        if dest.is_empty() {
            return Ok(());
        }
        if dest.len() >= BUFFER_SIZE {
            return self.source.fill(dest).map_err(Error::rng);
        }

        let mut written = 0;
        while written < dest.len() {
            if self.pos == BUFFER_SIZE {
                self.source.fill(self.buf.as_mut()).map_err(Error::rng)?;
                self.pos = 0;
            }
            let (next_pos, next_written) = copy_buffered_chunk(
                self.buf.as_slice(),
                self.pos,
                dest,
                written,
            );
            self.pos = next_pos;
            written = next_written;
        }
        Ok(())
    }

    pub(crate) fn next_u64(&mut self) -> Result<u64, Error> {
        let mut bytes = Zeroizing::new([0u8; 8]);
        self.fill_bytes(bytes.as_mut())?;
        Ok(u64::from_le_bytes(*bytes))
    }

    /// Generate an unbiased uniform integer in `0..upper` using OpenBSD-style
    /// rejection sampling (`threshold = 2^64 mod upper`).
    ///
    /// Powers of two yield `threshold == 0` and accept on the first draw with
    /// zero rejections.
    pub(crate) fn gen_range(&mut self, upper: usize) -> Result<usize, Error> {
        if upper == 0 {
            return Err(Error::empty_charset());
        }
        if upper == 1 {
            return Ok(0);
        }

        loop {
            let value = self.next_u64()?;
            if let Some(index) = accept_draw(value, upper) {
                return Ok(index);
            }
        }
    }

    /// Perform an in-place branchless CSPRNG Fisher-Yates shuffle over `u8`
    /// elements using linear-scan swaps.
    pub(crate) fn ct_shuffle_u8(
        &mut self,
        slice: &mut [u8],
    ) -> Result<(), Error> {
        for i in (1..slice.len()).rev() {
            let j = self.gen_range(i + 1)?;
            ct_swap_u8(slice, i, j);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::error::ErrorKind;

    use super::*;

    #[test]
    fn gen_range_rejects_zero_and_stays_within_bounds() {
        let mut rng = Csprng::new();
        assert_eq!(
            rng.gen_range(0).unwrap_err().kind(),
            &ErrorKind::EmptyCharset,
        );
        assert_eq!(rng.gen_range(1).unwrap(), 0);
        for upper in [2, 3, 10, 62, 94] {
            for _ in 0..200 {
                let v = rng.gen_range(upper).unwrap();
                assert!(v < upper);
            }
        }
    }

    #[test]
    fn fill_bytes_handles_small_and_large_buffers() {
        let mut rng = Csprng::new();
        let mut small = [0u8; 17];
        rng.fill_bytes(&mut small).unwrap();
        assert!(small.iter().any(|&b| b != 0));

        let mut large = [0u8; 512];
        rng.fill_bytes(&mut large).unwrap();
        assert!(large.iter().any(|&b| b != 0));
    }

    #[test]
    fn rejection_threshold_and_map_accepted_are_exact() {
        let two64: u128 = 1u128 << 64;
        for bound in [1u64, 2, 3, 7, 10, 16, 26, 62, 88, 94, 256, 1024] {
            let threshold = rejection_threshold(bound);
            assert!(threshold < bound);
            assert_eq!(u128::from(threshold), two64 % u128::from(bound));
            assert_eq!((two64 - u128::from(threshold)) % u128::from(bound), 0);
            if bound.is_power_of_two() {
                assert_eq!(threshold, 0);
            }
        }

        // Exhaustively verify uniform bucket counts on the reduced u8 domain
        // (all 256 inputs) for every bound 1..=255.
        for bound in 1u8..=255 {
            let threshold =
                if bound == 1 { 0 } else { ((u8::MAX - bound) + 1) % bound };
            let mut counts = vec![0usize; usize::from(bound)];
            for v in threshold..=u8::MAX {
                counts[usize::from(v % bound)] += 1;
            }
            let expected = 256 / usize::from(bound);
            assert!(counts.iter().all(|&c| c == expected));
        }
    }

    #[test]
    fn fill_bytes_crosses_buffer_refill_boundary() {
        let mut rng = Csprng::new();
        let mut first = [0u8; 250];
        let mut second = [0u8; 20];
        rng.fill_bytes(&mut first).unwrap();
        rng.fill_bytes(&mut second).unwrap();
        assert!(first.iter().any(|&b| b != 0));
        assert!(second.iter().any(|&b| b != 0));

        // Deterministic cursor test for `copy_buffered_chunk`.
        let src = [10u8, 20, 30, 40];
        let mut dest = [0u8; 5];
        let (p1, w1) = copy_buffered_chunk(&src, 2, &mut dest, 0);
        assert_eq!((p1, w1), (4, 2));
        assert_eq!(&dest[..2], &[30, 40]);
        let (p2, w2) = copy_buffered_chunk(&src, 0, &mut dest, w1);
        assert_eq!((p2, w2), (3, 5));
        assert_eq!(dest, [30, 40, 10, 20, 30]);
    }

    #[test]
    fn shuffle_preserves_multiset() {
        let mut rng = Csprng::new();
        let mut items: Vec<u8> = (0..32).collect();
        rng.ct_shuffle_u8(&mut items).unwrap();
        let mut sorted = items.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..32).collect::<Vec<u8>>());
    }
}
