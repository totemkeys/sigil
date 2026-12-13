//! Best-effort branchless selection and swap primitives with Verus proofs of
//! functional equivalence and multiset preservation.

#[cfg(verus_only)]
use vstd::prelude::*;

/// Branchless equality mask: returns `0xff` if `a == b`, else `0`.
#[cfg_attr(verus_only, verus_spec(mask =>
    ensures
        mask == (if a == b { 0xffu8 } else { 0u8 }),
))]
#[inline]
pub(crate) fn ct_eq_mask_u32_to_u8(a: u32, b: u32) -> u8 {
    let x: u32 = a ^ b;
    let nz: u64 = ((x as u64) + 0xffff_ffffu64) >> 32;
    #[cfg(verus_only)]
    proof! {
        assert(nz <= 1u64) by (bit_vector)
            requires nz == (add(x as u64, 0xffff_ffffu64) >> 32);
    }
    let eq_bit: u8 = 1u8 - (nz as u8);
    let mask: u8 = eq_bit * 0xffu8;
    #[cfg(verus_only)]
    proof! {
        assert(mask == (if a == b { 0xffu8 } else { 0u8 })) by (bit_vector)
            requires
                x == (a ^ b),
                nz == (add(x as u64, 0xffff_ffffu64) >> 32),
                eq_bit == sub(1u8, nz as u8),
                mask == mul(eq_bit, 0xffu8);
    }
    mask
}

/// Select `slice[target]` by scanning every element with branchless masks,
/// avoiding secret-indexed memory reads in Rust source.
#[cfg_attr(verus_only, verus_spec(ret =>
    requires
        target < slice@.len(),
        slice@.len() <= u32::MAX as int,
    ensures
        ret == slice@[target as int],
))]
pub(crate) fn ct_select_u8(slice: &[u8], target: usize) -> u8 {
    let target_u32 = target as u32;
    let mut acc: u8 = 0;
    let mut i: usize = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= slice@.len(),
            target < slice@.len(),
            slice@.len() <= u32::MAX as int,
            target_u32 == target as u32,
            acc == (if i <= target { 0u8 } else { slice@[target as int] }),
        decreases slice@.len() - i,
    ))]
    while i < slice.len() {
        let mask = ct_eq_mask_u32_to_u8(i as u32, target_u32);
        let v = slice[i];
        let prev = acc;
        acc = prev | (v & mask);
        #[cfg(verus_only)]
        proof! {
            if i == target {
                assert((0u8 | (v & 0xffu8)) == v) by (bit_vector);
            } else {
                assert((prev | (v & 0u8)) == prev) by (bit_vector);
            }
        }
        i += 1;
    }
    acc
}

/// Swap `slice[i]` and `slice[j]` using a full linear scan with branchless
/// masks, avoiding secret-indexed reads and writes while preserving the
/// slice's length and element multiset.
#[cfg_attr(verus_only, verus_spec(
    requires
        i < old(slice)@.len(),
        j < old(slice)@.len(),
        old(slice)@.len() <= u32::MAX as int,
    ensures
        final(slice)@.len() == old(slice)@.len(),
        final(slice)@ =~= old(slice)@
            .update(i as int, old(slice)@[j as int])
            .update(j as int, old(slice)@[i as int]),
        final(slice)@.to_multiset() =~= old(slice)@.to_multiset(),
))]
pub(crate) fn ct_swap_u8(slice: &mut [u8], i: usize, j: usize) {
    let val_i = ct_select_u8(slice, i);
    let val_j = ct_select_u8(slice, j);
    let i_u32 = i as u32;
    let j_u32 = j as u32;
    let len = slice.len();
    let mut k: usize = 0;

    #[cfg_attr(verus_only, verus_spec(
        invariant
            k <= len,
            len == slice@.len(),
            len == old(slice)@.len(),
            len <= u32::MAX as int,
            i < len,
            j < len,
            i_u32 == i as u32,
            j_u32 == j as u32,
            val_i == old(slice)@[i as int],
            val_j == old(slice)@[j as int],
            forall|p: int| #![auto] 0 <= p < k as int ==> (
                slice@[p] == (
                    if p == j as int { val_i }
                    else if p == i as int { val_j }
                    else { old(slice)@[p] }
                )
            ),
            forall|p: int| #![auto] k as int <= p < len as int ==> (
                slice@[p] == old(slice)@[p]
            ),
        decreases len - k,
    ))]
    while k < len {
        let eq_i = ct_eq_mask_u32_to_u8(k as u32, i_u32);
        let eq_j = ct_eq_mask_u32_to_u8(k as u32, j_u32);
        let cur = slice[k];
        let step1 = (cur & !eq_i) | (val_j & eq_i);
        let step2 = (step1 & !eq_j) | (val_i & eq_j);
        slice[k] = step2;
        #[cfg(verus_only)]
        proof! {
            if k == j {
                assert(step2 == val_i) by (bit_vector)
                    requires
                        eq_j == 0xffu8,
                        step2 == ((step1 & !eq_j) | (val_i & eq_j));
            } else if k == i {
                assert(step1 == val_j) by (bit_vector)
                    requires
                        eq_i == 0xffu8,
                        step1 == ((cur & !eq_i) | (val_j & eq_i));
                assert(step2 == step1) by (bit_vector)
                    requires
                        eq_j == 0u8,
                        step2 == ((step1 & !eq_j) | (val_i & eq_j));
            } else {
                assert(step1 == cur) by (bit_vector)
                    requires
                        eq_i == 0u8,
                        step1 == ((cur & !eq_i) | (val_j & eq_i));
                assert(step2 == step1) by (bit_vector)
                    requires
                        eq_j == 0u8,
                        step2 == ((step1 & !eq_j) | (val_i & eq_j));
            }
        }
        k += 1;
    }

    #[cfg(verus_only)]
    proof! {
        let s0 = old(slice)@;
        let s_mid = s0.update(i as int, s0[j as int]);
        let s1 = s_mid.update(j as int, s0[i as int]);
        assert(slice@ =~= s1);
        if i != j {
            vstd::seq_lib::to_multiset_contains(s0, s0[i as int]);
            vstd::seq_lib::to_multiset_contains(s0, s0[j as int]);
            vstd::seq_lib::to_multiset_update(s0, i as int, s0[j as int]);
            vstd::seq_lib::to_multiset_update(s_mid, j as int, s0[i as int]);
            assert(s_mid[j as int] == s0[j as int]);
            assert(s1.to_multiset() =~= s0.to_multiset());
        } else {
            assert(slice@ =~= s0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_mask_boundary_values() {
        for v in [0u32, 1, 2, 127, 128, u32::MAX - 1, u32::MAX] {
            assert_eq!(ct_eq_mask_u32_to_u8(v, v), 0xff);
            assert_eq!(ct_eq_mask_u32_to_u8(v, v.wrapping_add(1)), 0x00);
        }
    }

    #[test]
    fn ct_select_matches_direct_indexing() {
        let bytes = [10u8, 20, 30, 40, 50];
        for (idx, &expected) in bytes.iter().enumerate() {
            assert_eq!(ct_select_u8(&bytes, idx), expected);
        }
    }

    #[test]
    fn ct_swap_handles_distinct_and_identical_indices() {
        let mut data = [1u8, 2, 3, 4];
        ct_swap_u8(&mut data, 1, 3);
        assert_eq!(data, [1, 4, 3, 2]);
        ct_swap_u8(&mut data, 2, 2);
        assert_eq!(data, [1, 4, 3, 2]);
    }
}
