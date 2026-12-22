//! Minimal arbitrary-precision unsigned integer (base `2^64`, little-endian)
//! used for exact integer cardinality checks at entropy-floor boundaries,
//! with Verus proofs of exact arithmetic and bit-length invariants.

#[cfg(verus_only)]
use vstd::prelude::*;

#[cfg(verus_only)]
verus! {

pub(crate) open spec fn pow2_nat(e: nat) -> nat
    decreases e,
{
    if e == 0 {
        1
    } else {
        2 * pow2_nat((e - 1) as nat)
    }
}

pub(crate) open spec fn limbs_val(s: Seq<u64>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        limbs_val(s.drop_last())
            + (s.last() as nat) * pow2_nat(64 * ((s.len() - 1) as nat))
    }
}

pub(crate) open spec fn is_normalized(s: Seq<u64>) -> bool {
    s.len() == 0 || s.last() != 0
}

proof fn lemma_pow2_pos(e: nat)
    ensures
        pow2_nat(e) >= 1,
    decreases e,
{
    if e > 0 {
        lemma_pow2_pos((e - 1) as nat);
    }
}

proof fn lemma_pow2_64()
    ensures
        pow2_nat(64) == 0x1_0000_0000_0000_0000nat,
{
    assert(pow2_nat(64) == 0x1_0000_0000_0000_0000nat) by (compute);
}

proof fn lemma_pow2_add(a: nat, b: nat)
    ensures
        pow2_nat(a + b) == pow2_nat(a) * pow2_nat(b),
    decreases a,
{
    if a == 0 {
        assert(pow2_nat(0) == 1);
    } else {
        let a1 = (a - 1) as nat;
        lemma_pow2_add(a1, b);
        assert(a1 + b == ((a + b) - 1) as nat);
        assert(pow2_nat(a + b) == 2 * pow2_nat(a1 + b));
        assert(pow2_nat(a) == 2 * pow2_nat(a1));
        assert(2 * (pow2_nat(a1) * pow2_nat(b))
            == (2 * pow2_nat(a1)) * pow2_nat(b))
            by (nonlinear_arith);
    }
}

proof fn lemma_limbs_val_upper_bound(s: Seq<u64>)
    ensures
        limbs_val(s) < pow2_nat(64 * s.len()),
    decreases s.len(),
{
    if s.len() == 0 {
    } else {
        let rest = s.drop_last();
        let k = rest.len();
        lemma_limbs_val_upper_bound(rest);
        lemma_pow2_64();
        lemma_pow2_add(64 * k, 64);
        assert(64 * k + 64 == 64 * s.len());
        let p = pow2_nat(64 * k);
        assert(limbs_val(rest) + (s.last() as nat) * p
            < p * 0x1_0000_0000_0000_0000nat) by (nonlinear_arith)
            requires
                limbs_val(rest) < p,
                (s.last() as nat) <= 0xffff_ffff_ffff_ffffnat;
    }
}

proof fn lemma_limbs_val_push(s: Seq<u64>, x: u64)
    ensures
        limbs_val(s.push(x)) == limbs_val(s) + (x as nat) * pow2_nat(64 * s.len()),
{
    let sp = s.push(x);
    assert(sp.drop_last() =~= s);
    assert(sp.last() == x);
}

proof fn lemma_limbs_val_zero_iff_empty(s: Seq<u64>)
    requires
        is_normalized(s),
    ensures
        (limbs_val(s) == 0) <==> (s.len() == 0),
{
    if s.len() > 0 {
        lemma_pow2_pos(64 * ((s.len() - 1) as nat));
        let p = pow2_nat(64 * ((s.len() - 1) as nat));
        assert((s.last() as nat) * p >= 1) by (nonlinear_arith)
            requires s.last() >= 1, p >= 1;
    }
}

proof fn lemma_limbs_val_split(s: Seq<u64>, i: int)
    requires
        0 <= i <= s.len(),
    ensures
        limbs_val(s)
            == limbs_val(s.subrange(0, i))
                + limbs_val(s.subrange(i, s.len() as int))
                    * pow2_nat(64 * (i as nat)),
    decreases s.len() - i,
{
    if i == s.len() {
        assert(s.subrange(0, i) =~= s);
        assert(s.subrange(i, s.len() as int) =~= Seq::<u64>::empty());
        assert(limbs_val(Seq::<u64>::empty()) == 0nat);
    } else {
        let rest = s.drop_last();
        let last = s.last();
        lemma_limbs_val_split(rest, i);
        assert(rest.subrange(0, i) =~= s.subrange(0, i));
        let hi = s.subrange(i, s.len() as int);
        let hi_rest = rest.subrange(i, rest.len() as int);
        assert(hi.drop_last() =~= hi_rest);
        assert(hi.last() == last);
        let k = (rest.len() - i) as nat;
        assert(hi.len() - 1 == k);
        assert(64 * (i as nat) + 64 * k == 64 * rest.len());
        lemma_pow2_add(64 * (i as nat), 64 * k);
        let p_i = pow2_nat(64 * (i as nat));
        let p_k = pow2_nat(64 * k);
        assert(
            limbs_val(s)
                == limbs_val(s.subrange(0, i)) + limbs_val(hi) * p_i
        ) by (nonlinear_arith)
            requires
                limbs_val(s) == limbs_val(rest) + (last as nat) * (p_i * p_k),
                limbs_val(rest)
                    == limbs_val(s.subrange(0, i)) + limbs_val(hi_rest) * p_i,
                limbs_val(hi) == limbs_val(hi_rest) + (last as nat) * p_k;
    }
}

} // verus!

#[cfg_attr(verus_only, verus_spec(
    ensures
        is_normalized(final(limbs)@),
        limbs_val(final(limbs)@) == limbs_val(old(limbs)@),
))]
fn trim_leading_zeros(limbs: &mut Vec<u64>) {
    #[cfg_attr(verus_only, verus_spec(
        invariant
            limbs_val(limbs@) == limbs_val(old(limbs)@),
        decreases limbs@.len(),
    ))]
    while !limbs.is_empty() && limbs[limbs.len() - 1] == 0 {
        #[cfg(verus_only)]
        proof! {
            let s = limbs@;
            assert(s.last() == 0u64);
            assert(0nat * pow2_nat(64 * ((s.len() - 1) as nat)) == 0nat);
            assert(limbs_val(s) == limbs_val(s.drop_last()));
        }
        limbs.pop();
    }
}

/// Multiply a normalized little-endian base-`2^64` limb vector in place by
/// `factor`.
#[cfg_attr(verus_only, verus_spec(
    requires
        is_normalized(old(limbs)@),
    ensures
        is_normalized(final(limbs)@),
        limbs_val(final(limbs)@) == limbs_val(old(limbs)@) * (factor as nat),
))]
pub(crate) fn mul_u64_limbs(limbs: &mut Vec<u64>, factor: u64) {
    if factor == 0 || limbs.is_empty() {
        limbs.clear();
        #[cfg(verus_only)]
        proof! {
            assert(limbs_val(limbs@) == 0nat);
            if factor == 0 {
                assert(limbs_val(old(limbs)@) * 0nat == 0nat);
            } else {
                assert(limbs_val(old(limbs)@) == 0nat);
                assert(0nat * (factor as nat) == 0nat);
            }
        }
        return;
    }
    let f = u128::from(factor);
    let len = limbs.len();
    let mut carry: u128 = 0;
    let mut i: usize = 0;

    #[cfg(verus_only)]
    proof! {
        assert(limbs@.subrange(0, 0) =~= Seq::<u64>::empty());
        assert(old(limbs)@.subrange(0, 0) =~= Seq::<u64>::empty());
        assert(limbs_val(Seq::<u64>::empty()) == 0nat);
        assert(0nat * (factor as nat) == 0nat);
    }

    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= len,
            len == limbs@.len(),
            len == old(limbs)@.len(),
            len > 0,
            factor > 0,
            f == factor as u128,
            f <= 0xffff_ffff_ffff_ffffu128,
            carry <= 0xffff_ffff_ffff_ffffu128,
            forall|j: int| #![auto] i as int <= j < len as int ==>
                limbs@[j] == old(limbs)@[j],
            limbs_val(limbs@.subrange(0, i as int))
                + (carry as nat) * pow2_nat(64 * (i as nat))
                == limbs_val(old(limbs)@.subrange(0, i as int)) * (factor as nat),
        decreases len - i,
    ))]
    while i < len {
        let cur = limbs[i];
        let cur128 = u128::from(cur);
        #[cfg(verus_only)]
        proof! {
            assert(
                (cur128 as nat) * (f as nat) + (carry as nat)
                    <= 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffffnat
            ) by (nonlinear_arith)
                requires
                    (cur128 as nat) <= 0xffff_ffff_ffff_ffffnat,
                    (f as nat) <= 0xffff_ffff_ffff_ffffnat,
                    (carry as nat) <= 0xffff_ffff_ffff_ffffnat;
        }
        let prod = cur128 * f + carry;
        let lo = (prod & 0xffff_ffff_ffff_ffffu128) as u64;
        let hi = prod >> 64;
        #[cfg(verus_only)]
        proof! {
            assert(
                (lo as u128) + (hi * 0x1_0000_0000_0000_0000u128) == prod
                && hi <= 0xffff_ffff_ffff_ffffu128
            ) by (bit_vector)
                requires
                    lo == ((prod & 0xffff_ffff_ffff_ffffu128) as u64),
                    hi == (prod >> 64);
        }
        #[cfg(verus_only)]
        proof_decl! { let ghost prev_limbs = limbs@; }
        limbs[i] = lo;
        #[cfg(verus_only)]
        proof! {
            let p_i = pow2_nat(64 * (i as nat));
            lemma_pow2_64();
            lemma_pow2_add(64 * (i as nat), 64);
            assert(64 * (i as nat) + 64 == 64 * ((i + 1) as nat));

            let old_pref = old(limbs)@.subrange(0, i as int);
            let old_next = old(limbs)@.subrange(0, (i + 1) as int);
            assert(old_next =~= old_pref.push(cur));
            lemma_limbs_val_push(old_pref, cur);

            let new_pref = prev_limbs.subrange(0, i as int);
            let new_next = limbs@.subrange(0, (i + 1) as int);
            assert(new_next =~= new_pref.push(lo));
            lemma_limbs_val_push(new_pref, lo);

            let two64: nat = 0x1_0000_0000_0000_0000nat;
            assert(
                limbs_val(new_next) + (hi as nat) * pow2_nat(64 * ((i + 1) as nat))
                    == limbs_val(old_next) * (factor as nat)
            ) by (nonlinear_arith)
                requires
                    limbs_val(new_next) == limbs_val(new_pref) + (lo as nat) * p_i,
                    limbs_val(old_next) == limbs_val(old_pref) + (cur as nat) * p_i,
                    limbs_val(new_pref) + (carry as nat) * p_i
                        == limbs_val(old_pref) * (factor as nat),
                    (lo as nat) + (hi as nat) * two64
                        == (cur as nat) * (factor as nat) + (carry as nat),
                    pow2_nat(64 * ((i + 1) as nat)) == p_i * two64;
        }
        carry = hi;
        i += 1;
    }

    #[cfg(verus_only)]
    proof! {
        assert(limbs@.subrange(0, len as int) =~= limbs@);
        assert(old(limbs)@.subrange(0, len as int) =~= old(limbs)@);
    }

    if carry > 0 {
        #[cfg(verus_only)]
        proof_decl! { let ghost pre_push = limbs@; }
        limbs.push(carry as u64);
        #[cfg(verus_only)]
        proof! {
            lemma_limbs_val_push(pre_push, carry as u64);
            assert(limbs@.last() == carry as u64);
            assert(limbs@.last() != 0);
        }
    } else {
        trim_leading_zeros(limbs);
    }
}

/// Divide a normalized little-endian base-`2^64` limb vector in place by
/// `divisor > 0`, returning the remainder.
#[cfg_attr(verus_only, verus_spec(rem =>
    requires
        is_normalized(old(limbs)@),
        divisor > 0,
    ensures
        is_normalized(final(limbs)@),
        rem < divisor,
        limbs_val(final(limbs)@) * (divisor as nat) + (rem as nat)
            == limbs_val(old(limbs)@),
))]
pub(crate) fn div_rem_u64_limbs(limbs: &mut Vec<u64>, divisor: u64) -> u64 {
    assert!(divisor > 0, "BigUint division by zero");
    let d = u128::from(divisor);
    let len = limbs.len();
    let mut rem: u128 = 0;
    let mut i: usize = len;

    #[cfg(verus_only)]
    proof! {
        assert(limbs@.subrange(len as int, len as int) =~= Seq::<u64>::empty());
        assert(old(limbs)@.subrange(len as int, len as int) =~= Seq::<u64>::empty());
        assert(limbs_val(Seq::<u64>::empty()) == 0nat);
        assert(0nat * (divisor as nat) == 0nat);
    }

    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= len,
            len == limbs@.len(),
            len == old(limbs)@.len(),
            divisor > 0,
            d == divisor as u128,
            (rem as nat) < (divisor as nat),
            forall|j: int| #![auto] 0 <= j < i as int ==>
                limbs@[j] == old(limbs)@[j],
            limbs_val(limbs@.subrange(i as int, len as int)) * (divisor as nat)
                + (rem as nat)
                == limbs_val(old(limbs)@.subrange(i as int, len as int)),
        decreases i,
    ))]
    while i > 0 {
        i -= 1;
        let limb = limbs[i];
        #[cfg(verus_only)]
        proof! {
            assert(
                (rem as nat) * 0x1_0000_0000_0000_0000nat + (limb as nat)
                    <= 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffffnat
            ) by (nonlinear_arith)
                requires
                    (rem as nat) < (divisor as nat),
                    (divisor as nat) <= 0xffff_ffff_ffff_ffffnat,
                    (limb as nat) <= 0xffff_ffff_ffff_ffffnat;
        }
        let cur = rem * 0x1_0000_0000_0000_0000u128 + u128::from(limb);
        let q = cur / d;
        let r = cur % d;
        #[cfg(verus_only)]
        proof! {
            let two64: nat = 0x1_0000_0000_0000_0000nat;
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(
                cur as int,
                d as int,
            );
            assert((r as nat) < (divisor as nat));
            assert((q as nat) * (divisor as nat) + (r as nat) == (cur as nat))
                by (nonlinear_arith)
                requires
                    (cur as int) == (d as int) * (q as int) + (r as int),
                    (d as nat) == (divisor as nat);
            assert((q as nat) < two64) by (nonlinear_arith)
                requires
                    (q as nat) * (divisor as nat) + (r as nat)
                        == (rem as nat) * two64 + (limb as nat),
                    (rem as nat) + 1 <= (divisor as nat),
                    (limb as nat) < two64,
                    (divisor as nat) >= 1;
        }
        #[cfg(verus_only)]
        proof_decl! { let ghost prev_limbs = limbs@; }
        limbs[i] = q as u64;
        #[cfg(verus_only)]
        proof! {
            let two64: nat = 0x1_0000_0000_0000_0000nat;
            lemma_pow2_64();
            assert(pow2_nat(0) == 1nat);
            assert(limbs_val(Seq::<u64>::empty()) == 0nat);

            let old_hi_prev = old(limbs)@.subrange((i + 1) as int, len as int);
            let old_hi_next = old(limbs)@.subrange(i as int, len as int);
            lemma_limbs_val_split(old_hi_next, 1);
            assert(old_hi_next.subrange(1, old_hi_next.len() as int) =~= old_hi_prev);
            let old_head = old_hi_next.subrange(0, 1);
            assert(old_head.drop_last() =~= Seq::<u64>::empty());
            assert(old_head.last() == limb);
            assert((limb as nat) * 1nat == limb as nat);
            assert(limbs_val(old_head) == limb as nat);

            let new_hi_prev = prev_limbs.subrange((i + 1) as int, len as int);
            let new_hi_next = limbs@.subrange(i as int, len as int);
            lemma_limbs_val_split(new_hi_next, 1);
            assert(new_hi_next.subrange(1, new_hi_next.len() as int) =~= new_hi_prev);
            let new_head = new_hi_next.subrange(0, 1);
            assert(new_head.drop_last() =~= Seq::<u64>::empty());
            assert(new_head.last() == q as u64);
            assert((q as nat) * 1nat == q as nat);
            assert(limbs_val(new_head) == q as nat);

            assert(
                limbs_val(new_hi_next) * (divisor as nat) + (r as nat)
                    == limbs_val(old_hi_next)
            ) by (nonlinear_arith)
                requires
                    limbs_val(old_hi_next)
                        == (limb as nat) + limbs_val(old_hi_prev) * two64,
                    limbs_val(new_hi_next)
                        == (q as nat) + limbs_val(new_hi_prev) * two64,
                    limbs_val(new_hi_prev) * (divisor as nat) + (rem as nat)
                        == limbs_val(old_hi_prev),
                    (q as nat) * (divisor as nat) + (r as nat)
                        == (rem as nat) * two64 + (limb as nat);
        }
        rem = r;
    }

    #[cfg(verus_only)]
    proof! {
        assert(limbs@.subrange(0, len as int) =~= limbs@);
        assert(old(limbs)@.subrange(0, len as int) =~= old(limbs)@);
    }
    trim_leading_zeros(limbs);
    rem as u64
}

/// Add `b` into `a` in place.
#[cfg_attr(verus_only, verus_spec(
    requires
        is_normalized(old(a)@),
        is_normalized(b@),
    ensures
        is_normalized(final(a)@),
        limbs_val(final(a)@) == limbs_val(old(a)@) + limbs_val(b@),
))]
fn add_limbs(a: &mut Vec<u64>, b: &[u64]) {
    let a_orig_len = a.len();
    let b_len = b.len();
    let len = if a_orig_len > b_len { a_orig_len } else { b_len };
    #[cfg(verus_only)]
    proof_decl! { let ghost orig_a = a@; }

    #[cfg_attr(verus_only, verus_spec(
        invariant
            a@.len() <= len,
            a@.len() >= a_orig_len,
            limbs_val(a@) == limbs_val(orig_a),
        decreases len - a@.len(),
    ))]
    while a.len() < len {
        #[cfg(verus_only)]
        proof_decl! { let ghost pre = a@; }
        a.push(0);
        #[cfg(verus_only)]
        proof! {
            lemma_limbs_val_push(pre, 0u64);
        }
    }

    #[cfg(verus_only)]
    proof_decl! { let ghost padded_a = a@; }
    let mut carry: u128 = 0;
    let mut i: usize = 0;

    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= len,
            len == a@.len(),
            len == padded_a.len(),
            b_len == b@.len(),
            len >= b_len,
            carry <= 1u128,
            limbs_val(padded_a) == limbs_val(orig_a),
            forall|j: int| #![auto] i as int <= j < len as int ==>
                a@[j] == padded_a[j],
            limbs_val(a@.subrange(0, i as int))
                + (carry as nat) * pow2_nat(64 * (i as nat))
                == limbs_val(padded_a.subrange(0, i as int))
                    + limbs_val(b@.subrange(0, if i < b_len { i as int } else { b_len as int })),
        decreases len - i,
    ))]
    while i < len {
        let av = a[i];
        let bv = if i < b_len { b[i] } else { 0 };
        let sum = u128::from(av) + u128::from(bv) + carry;
        let lo = (sum & 0xffff_ffff_ffff_ffffu128) as u64;
        let hi = sum >> 64;
        #[cfg(verus_only)]
        proof! {
            assert(
                (lo as u128) + (hi * 0x1_0000_0000_0000_0000u128) == sum
                && hi <= 1u128
            ) by (bit_vector)
                requires
                    carry <= 1u128,
                    sum == add(add(av as u128, bv as u128), carry),
                    lo == ((sum & 0xffff_ffff_ffff_ffffu128) as u64),
                    hi == (sum >> 64);
        }
        #[cfg(verus_only)]
        proof_decl! { let ghost prev_a = a@; }
        a[i] = lo;
        #[cfg(verus_only)]
        proof! {
            let p_i = pow2_nat(64 * (i as nat));
            lemma_pow2_64();
            lemma_pow2_add(64 * (i as nat), 64);
            assert(64 * (i as nat) + 64 == 64 * ((i + 1) as nat));

            let pa_pref = padded_a.subrange(0, i as int);
            let pa_next = padded_a.subrange(0, (i + 1) as int);
            assert(pa_next =~= pa_pref.push(av));
            lemma_limbs_val_push(pa_pref, av);

            let na_pref = prev_a.subrange(0, i as int);
            let na_next = a@.subrange(0, (i + 1) as int);
            assert(na_next =~= na_pref.push(lo));
            lemma_limbs_val_push(na_pref, lo);

            let b_end_cur = if i < b_len { i as int } else { b_len as int };
            let b_end_next = if i + 1 < b_len { (i + 1) as int } else { b_len as int };
            let b_pref = b@.subrange(0, b_end_cur);
            let b_next = b@.subrange(0, b_end_next);
            if i < b_len {
                assert(b_next =~= b_pref.push(bv));
                lemma_limbs_val_push(b_pref, bv);
                assert(limbs_val(b_next) == limbs_val(b_pref) + (bv as nat) * p_i);
            } else {
                assert(b_next =~= b_pref);
                assert(bv == 0u64);
                assert((bv as nat) * p_i == 0nat) by (nonlinear_arith)
                    requires bv == 0u64;
                assert(limbs_val(b_next) == limbs_val(b_pref) + (bv as nat) * p_i);
            }

            let two64: nat = 0x1_0000_0000_0000_0000nat;
            assert(
                limbs_val(na_next) + (hi as nat) * pow2_nat(64 * ((i + 1) as nat))
                    == limbs_val(pa_next) + limbs_val(b_next)
            ) by (nonlinear_arith)
                requires
                    limbs_val(na_next) == limbs_val(na_pref) + (lo as nat) * p_i,
                    limbs_val(pa_next) == limbs_val(pa_pref) + (av as nat) * p_i,
                    limbs_val(b_next) == limbs_val(b_pref) + (bv as nat) * p_i,
                    limbs_val(na_pref) + (carry as nat) * p_i
                        == limbs_val(pa_pref) + limbs_val(b_pref),
                    (lo as nat) + (hi as nat) * two64
                        == (av as nat) + (bv as nat) + (carry as nat),
                    pow2_nat(64 * ((i + 1) as nat)) == p_i * two64;
        }
        carry = hi;
        i += 1;
    }

    #[cfg(verus_only)]
    proof! {
        assert(a@.subrange(0, len as int) =~= a@);
        assert(padded_a.subrange(0, len as int) =~= padded_a);
        assert(b@.subrange(0, b_len as int) =~= b@);
    }

    if carry > 0 {
        #[cfg(verus_only)]
        proof_decl! { let ghost pre_push = a@; }
        a.push(carry as u64);
        #[cfg(verus_only)]
        proof! {
            lemma_limbs_val_push(pre_push, carry as u64);
        }
    }
    trim_leading_zeros(a);
}

/// Subtract `b` from `a` in place, requiring `a >= b`.
#[cfg_attr(verus_only, verus_spec(
    requires
        is_normalized(old(a)@),
        is_normalized(b@),
        limbs_val(old(a)@) >= limbs_val(b@),
    ensures
        is_normalized(final(a)@),
        limbs_val(final(a)@) + limbs_val(b@) == limbs_val(old(a)@),
))]
fn sub_limbs(a: &mut Vec<u64>, b: &[u64]) {
    let len = a.len();
    let b_len = b.len();
    #[cfg(verus_only)]
    proof! {
        // Since `a >= b` and both are normalized, `a.len() >= b.len()`.
        if b_len > len {
            lemma_limbs_val_upper_bound(old(a)@);
            lemma_pow2_pos(64 * ((b_len - 1) as nat));
            lemma_pow2_add(64 * (len as nat), 64 * ((b_len - 1 - len) as nat));
            assert(64 * (len as nat) + 64 * ((b_len - 1 - len) as nat)
                == 64 * ((b_len - 1) as nat));
            let p_a = pow2_nat(64 * (len as nat));
            let p_diff = pow2_nat(64 * ((b_len - 1 - len) as nat));
            lemma_pow2_pos(64 * ((b_len - 1 - len) as nat));
            assert(limbs_val(b@) >= p_a) by (nonlinear_arith)
                requires
                    b@.last() >= 1,
                    limbs_val(b@) == limbs_val(b@.drop_last())
                        + (b@.last() as nat) * (p_a * p_diff),
                    p_diff >= 1;
            assert(false);
        }
    }

    let mut borrow: u128 = 0;
    let mut i: usize = 0;

    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= len,
            len == a@.len(),
            len == old(a)@.len(),
            b_len == b@.len(),
            b_len <= len,
            borrow <= 1u128,
            forall|j: int| #![auto] i as int <= j < len as int ==>
                a@[j] == old(a)@[j],
            limbs_val(a@.subrange(0, i as int))
                + limbs_val(b@.subrange(0, if i < b_len { i as int } else { b_len as int }))
                == limbs_val(old(a)@.subrange(0, i as int))
                    + (borrow as nat) * pow2_nat(64 * (i as nat)),
        decreases len - i,
    ))]
    while i < len {
        let av = a[i];
        let bv = if i < b_len { b[i] } else { 0 };
        let a128 = u128::from(av);
        let b128 = u128::from(bv) + borrow;
        let (diff, next_borrow): (u64, u128) = if a128 >= b128 {
            ((a128 - b128) as u64, 0)
        } else {
            ((0x1_0000_0000_0000_0000u128 + a128 - b128) as u64, 1)
        };
        #[cfg(verus_only)]
        proof! {
            let two64: nat = 0x1_0000_0000_0000_0000nat;
            assert(
                (diff as nat) + (bv as nat) + (borrow as nat)
                    == (av as nat) + (next_borrow as nat) * two64
            );
        }
        #[cfg(verus_only)]
        proof_decl! { let ghost prev_a = a@; }
        a[i] = diff;
        #[cfg(verus_only)]
        proof! {
            let p_i = pow2_nat(64 * (i as nat));
            lemma_pow2_64();
            lemma_pow2_add(64 * (i as nat), 64);
            assert(64 * (i as nat) + 64 == 64 * ((i + 1) as nat));

            let oa_pref = old(a)@.subrange(0, i as int);
            let oa_next = old(a)@.subrange(0, (i + 1) as int);
            assert(oa_next =~= oa_pref.push(av));
            lemma_limbs_val_push(oa_pref, av);

            let na_pref = prev_a.subrange(0, i as int);
            let na_next = a@.subrange(0, (i + 1) as int);
            assert(na_next =~= na_pref.push(diff));
            lemma_limbs_val_push(na_pref, diff);

            let b_end_cur = if i < b_len { i as int } else { b_len as int };
            let b_end_next = if i + 1 < b_len { (i + 1) as int } else { b_len as int };
            let b_pref = b@.subrange(0, b_end_cur);
            let b_next = b@.subrange(0, b_end_next);
            if i < b_len {
                assert(b_next =~= b_pref.push(bv));
                lemma_limbs_val_push(b_pref, bv);
                assert(limbs_val(b_next) == limbs_val(b_pref) + (bv as nat) * p_i);
            } else {
                assert(b_next =~= b_pref);
                assert(bv == 0u64);
                assert((bv as nat) * p_i == 0nat) by (nonlinear_arith)
                    requires bv == 0u64;
                assert(limbs_val(b_next) == limbs_val(b_pref) + (bv as nat) * p_i);
            }

            let two64: nat = 0x1_0000_0000_0000_0000nat;
            assert(
                limbs_val(na_next) + limbs_val(b_next)
                    == limbs_val(oa_next)
                        + (next_borrow as nat) * pow2_nat(64 * ((i + 1) as nat))
            ) by (nonlinear_arith)
                requires
                    limbs_val(na_next) == limbs_val(na_pref) + (diff as nat) * p_i,
                    limbs_val(oa_next) == limbs_val(oa_pref) + (av as nat) * p_i,
                    limbs_val(b_next) == limbs_val(b_pref) + (bv as nat) * p_i,
                    limbs_val(na_pref) + limbs_val(b_pref)
                        == limbs_val(oa_pref) + (borrow as nat) * p_i,
                    (diff as nat) + (bv as nat) + (borrow as nat)
                        == (av as nat) + (next_borrow as nat) * two64,
                    pow2_nat(64 * ((i + 1) as nat)) == p_i * two64;
        }
        borrow = next_borrow;
        i += 1;
    }

    #[cfg(verus_only)]
    proof! {
        assert(a@.subrange(0, len as int) =~= a@);
        assert(old(a)@.subrange(0, len as int) =~= old(a)@);
        assert(b@.subrange(0, b_len as int) =~= b@);
        // `borrow` must be 0 because `a@ < 2^(64*len)` while `old(a)@ >= b@`.
        lemma_limbs_val_upper_bound(a@);
        let p_len = pow2_nat(64 * (len as nat));
        if borrow == 1u128 {
            assert((borrow as nat) * p_len == p_len) by (nonlinear_arith)
                requires borrow == 1u128;
            assert(limbs_val(a@) + limbs_val(b@) == limbs_val(old(a)@) + p_len);
            assert(limbs_val(a@) >= p_len);
            assert(false);
        }
        assert(borrow == 0u128);
        assert((borrow as nat) * p_len == 0nat) by (nonlinear_arith)
            requires borrow == 0u128;
    }
    assert!(borrow == 0, "BigUint subtraction underflowed");
    trim_leading_zeros(a);
}

/// Exact bit length of a non-zero `u64` (`1..=64`), formally verified.
#[cfg_attr(verus_only, verus_spec(bits =>
    requires
        x > 0,
    ensures
        1 <= bits <= 64,
        pow2_nat((bits - 1) as nat) <= x as nat,
        (x as nat) < pow2_nat(bits as nat),
))]
fn u64_bit_len(x: u64) -> usize {
    let mut v = x;
    let mut bits: usize = 0;
    #[cfg(verus_only)]
    proof! {
        assert(pow2_nat(0) == 1nat);
    }
    #[cfg_attr(verus_only, verus_spec(
        invariant
            bits <= 64,
            (bits == 0) ==> v == x,
            (v as nat) * pow2_nat(bits as nat) <= x as nat,
            (x as nat) < ((v as nat) + 1) * pow2_nat(bits as nat),
            (v == 0) ==> (bits >= 1 && pow2_nat((bits - 1) as nat) <= x as nat),
        decreases v,
    ))]
    while v > 0 {
        let prev = v;
        let next = prev >> 1;
        #[cfg(verus_only)]
        proof! {
            assert(
                (next as nat) * 2 <= (prev as nat)
                && (prev as nat) <= (next as nat) * 2 + 1
                && next < prev
            ) by (bit_vector)
                requires prev > 0, next == (prev >> 1);
            let p = pow2_nat(bits as nat);
            if next == 0 {
                assert(prev == 1u64) by (bit_vector)
                    requires prev > 0, (prev >> 1) == 0u64;
                assert(p <= x as nat) by (nonlinear_arith)
                    requires prev == 1u64, (prev as nat) * p <= x as nat;
            }
            // Prove `bits < 64` so `bits + 1 <= 64`: if `bits == 64` then
            // `x >= 1 * 2^64`, impossible for `u64`.
            if bits == 64 {
                lemma_pow2_64();
                assert((prev as nat) * pow2_nat(64) <= x as nat);
                assert(false) by (nonlinear_arith)
                    requires
                        prev >= 1,
                        pow2_nat(64) == 0x1_0000_0000_0000_0000nat,
                        (x as nat) < 0x1_0000_0000_0000_0000nat,
                        (prev as nat) * pow2_nat(64) <= x as nat;
            }
            assert(pow2_nat((bits + 1) as nat) == 2 * p);
            assert(
                (next as nat) * (2 * p) <= x as nat
                && (x as nat) < ((next as nat) + 1) * (2 * p)
            ) by (nonlinear_arith)
                requires
                    (next as nat) * 2 <= (prev as nat),
                    (prev as nat) <= (next as nat) * 2 + 1,
                    (prev as nat) * p <= x as nat,
                    (x as nat) < ((prev as nat) + 1) * p;
        }
        v = next;
        bits += 1;
    }
    #[cfg(verus_only)]
    proof! {
        assert(v == 0u64);
        assert((x as nat) < pow2_nat(bits as nat)) by (nonlinear_arith)
            requires
                v == 0u64,
                (x as nat) < ((v as nat) + 1) * pow2_nat(bits as nat);
    }
    bits
}

/// Exact bit length of a normalized limb slice (`0` for zero, else
/// `floor(log2(val)) + 1`), formally verified.
#[cfg_attr(verus_only, verus_spec(bits =>
    requires
        is_normalized(limbs@),
        limbs@.len() <= usize::MAX / 64,
    ensures
        (limbs_val(limbs@) == 0) ==> bits == 0,
        (limbs_val(limbs@) > 0) ==> (
            bits >= 1
            && pow2_nat((bits - 1) as nat) <= limbs_val(limbs@)
            && limbs_val(limbs@) < pow2_nat(bits as nat)
        ),
))]
fn limbs_bit_len(limbs: &[u64]) -> usize {
    if limbs.is_empty() {
        return 0;
    }
    let top_idx = limbs.len() - 1;
    let top = limbs[top_idx];
    let top_bits = u64_bit_len(top);
    let total = top_idx * 64 + top_bits;
    #[cfg(verus_only)]
    proof! {
        let rest = limbs@.drop_last();
        lemma_limbs_val_upper_bound(rest);
        lemma_limbs_val_zero_iff_empty(limbs@);
        let shift = 64 * (top_idx as nat);
        let p_shift = pow2_nat(shift);
        lemma_pow2_pos(shift);
        lemma_pow2_add(shift, (top_bits - 1) as nat);
        lemma_pow2_add(shift, top_bits as nat);
        assert(shift + (top_bits - 1) as nat == (total - 1) as nat);
        assert(shift + (top_bits as nat) == total as nat);
        let p_lo = pow2_nat((top_bits - 1) as nat);
        let p_hi = pow2_nat(top_bits as nat);
        assert(
            p_shift * p_lo <= limbs_val(limbs@)
            && limbs_val(limbs@) < p_shift * p_hi
        ) by (nonlinear_arith)
            requires
                limbs_val(limbs@) == limbs_val(rest) + (top as nat) * p_shift,
                limbs_val(rest) < p_shift,
                p_lo <= top as nat,
                (top as nat) < p_hi,
                p_shift >= 1;
    }
    total
}

/// Arbitrary-precision unsigned integer (base `2^64`, little-endian).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BigUint {
    limbs: Vec<u64>,
}

impl BigUint {
    pub(crate) fn from_u64(v: u64) -> BigUint {
        if v == 0 {
            BigUint { limbs: Vec::new() }
        } else {
            BigUint { limbs: vec![v] }
        }
    }

    pub(crate) fn from_normalized_limbs(limbs: Vec<u64>) -> BigUint {
        debug_assert!(limbs.last().is_none_or(|&top| top != 0));
        BigUint { limbs }
    }

    pub(crate) fn mul_u64(&mut self, factor: u64) {
        mul_u64_limbs(&mut self.limbs, factor);
    }

    #[cfg(test)]
    pub(crate) fn div_rem_u64(&mut self, divisor: u64) -> u64 {
        div_rem_u64_limbs(&mut self.limbs, divisor)
    }

    pub(crate) fn pow(base: usize, exp: usize) -> BigUint {
        if exp == 0 {
            return BigUint::from_u64(1);
        }
        if base == 0 {
            return BigUint::from_u64(0);
        }
        let mut acc = BigUint::from_u64(1);
        let b = base as u64;
        for _ in 0..exp {
            acc.mul_u64(b);
        }
        acc
    }

    pub(crate) fn add_assign(&mut self, other: &BigUint) {
        add_limbs(&mut self.limbs, &other.limbs);
    }

    pub(crate) fn sub_assign(&mut self, other: &BigUint) {
        sub_limbs(&mut self.limbs, &other.limbs);
    }

    /// Return the exact bit length (`0` for `0`, otherwise `floor(log2(self)) + 1`).
    pub(crate) fn bit_len(&self) -> usize {
        limbs_bit_len(&self.limbs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carry_propagation_across_multiple_limbs() {
        // (2^128 - 1) + 1 == 2^128
        let mut a = BigUint { limbs: vec![u64::MAX, u64::MAX] };
        assert_eq!(a.bit_len(), 128);
        a.add_assign(&BigUint::from_u64(1));
        assert_eq!(a.limbs, vec![0, 0, 1]);
        assert_eq!(a.bit_len(), 129);

        // Multiplying across limb boundary: (2^64 - 1) * 2 == 2^65 - 2
        let mut b = BigUint::from_u64(u64::MAX);
        b.mul_u64(2);
        assert_eq!(b.limbs, vec![u64::MAX - 1, 1]);
        assert_eq!(b.bit_len(), 65);
    }

    #[test]
    fn borrow_propagation_and_subtraction_to_zero() {
        // 2^192 - 1 == [u64::MAX, u64::MAX, u64::MAX]
        let mut a = BigUint { limbs: vec![0, 0, 0, 1] };
        assert_eq!(a.bit_len(), 193);
        a.sub_assign(&BigUint::from_u64(1));
        assert_eq!(a.limbs, vec![u64::MAX, u64::MAX, u64::MAX]);
        assert_eq!(a.bit_len(), 192);

        // Subtracting equal value yields normalized zero (empty limbs).
        let copy = a.clone();
        a.sub_assign(&copy);
        assert!(a.limbs.is_empty());
        assert_eq!(a.bit_len(), 0);
    }

    #[test]
    fn powers_at_64_128_and_256_bit_boundaries() {
        for exp in [64usize, 128, 256] {
            let mut p = BigUint::pow(2, exp);
            assert_eq!(p.bit_len(), exp + 1);
            p.sub_assign(&BigUint::from_u64(1));
            assert_eq!(p.bit_len(), exp);
        }

        // Exact 0^0 == 1, 0^5 == 0, 10^0 == 1
        assert_eq!(BigUint::pow(0, 0).bit_len(), 1);
        assert_eq!(BigUint::pow(0, 5).bit_len(), 0);
        assert_eq!(BigUint::pow(10, 0).bit_len(), 1);
    }

    #[test]
    fn max_password_length_power_88_to_4096() {
        // 88^4096 has exact bit length floor(4096 * log2(88)) + 1 = 26,457 + 1 = 26,458.
        let p = BigUint::pow(88, 4096);
        assert_eq!(p.bit_len(), 26_458);
    }

    #[test]
    fn mul_by_zero_normalizes_to_empty() {
        let mut a = BigUint::pow(88, 24);
        a.mul_u64(0);
        assert!(a.limbs.is_empty());
        assert_eq!(a.bit_len(), 0);
    }

    #[test]
    fn div_rem_u64_handles_multi_limb_exact_and_remainder() {
        // 0 / d == 0 rem 0.
        let mut z = BigUint::from_u64(0);
        assert_eq!(z.div_rem_u64(7), 0);
        assert!(z.limbs.is_empty());

        // Exact multi-limb round-trip: (2^130 + 17) * 97 / 97.
        let mut x = BigUint::pow(2, 130);
        x.add_assign(&BigUint::from_u64(17));
        let original = x.clone();
        x.mul_u64(97);
        assert_eq!(x.div_rem_u64(97), 0);
        assert_eq!(x, original);

        // Non-zero remainder across limb boundary: (2^64 + 7) = 3 * 6148914691236517207 + 2.
        let mut y = BigUint { limbs: vec![7, 1] };
        assert_eq!(y.div_rem_u64(3), 2);
        assert_eq!(y.limbs, vec![6_148_914_691_236_517_207]);

        // Quotient shrinks to zero when dividend < divisor.
        let mut small = BigUint::from_u64(5);
        assert_eq!(small.div_rem_u64(10), 5);
        assert!(small.limbs.is_empty());
    }
}
