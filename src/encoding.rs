//! Best-effort branchless RFC 4648 encoders (Hex, URL-safe Base64, Base32)
//! with Verus proofs of exact output length, alphabet membership, and
//! injectivity (zero entropy loss).

#[cfg(verus_only)]
use vstd::prelude::*;

#[cfg(verus_only)]
verus! {

pub(crate) open spec fn is_hex_byte(b: u8) -> bool {
    (b'0' <= b <= b'9') || (b'a' <= b <= b'f')
}

pub(crate) open spec fn is_base64url_byte(b: u8) -> bool {
    (b'A' <= b <= b'Z')
        || (b'a' <= b <= b'z')
        || (b'0' <= b <= b'9')
        || b == b'-'
        || b == b'_'
}

pub(crate) open spec fn is_base32_byte(b: u8) -> bool {
    (b'A' <= b <= b'Z') || (b'2' <= b <= b'7')
}

pub(crate) open spec fn hex_char_spec(idx: u8) -> u8 {
    if idx < 10 { (b'0' + idx) as u8 } else { (b'a' + (idx - 10)) as u8 }
}

pub(crate) open spec fn base64url_char_spec(idx: u8) -> u8 {
    if idx < 26 {
        (b'A' + idx) as u8
    } else if idx < 52 {
        (b'a' + (idx - 26)) as u8
    } else if idx < 62 {
        (b'0' + (idx - 52)) as u8
    } else if idx == 62 {
        b'-'
    } else {
        b'_'
    }
}

pub(crate) open spec fn base32_char_spec(idx: u8) -> u8 {
    if idx < 26 { (b'A' + idx) as u8 } else { (b'2' + (idx - 26)) as u8 }
}

pub(crate) open spec fn hex_encoded_spec(bytes: Seq<u8>, out: Seq<u8>) -> bool {
    out.len() == bytes.len() * 2
        && forall|j: int| #![auto] 0 <= j < bytes.len() ==> (
            out[j * 2] == hex_char_spec(bytes[j] >> 4)
            && out[j * 2 + 1] == hex_char_spec(bytes[j] & 0x0fu8)
        )
}

pub(crate) open spec fn b64_group_ok(bytes: Seq<u8>, out: Seq<u8>, g: int) -> bool {
    let b0 = bytes[g * 3];
    let b1 = bytes[g * 3 + 1];
    let b2 = bytes[g * 3 + 2];
    out[g * 4] == base64url_char_spec(b0 >> 2)
        && out[g * 4 + 1] == base64url_char_spec(((b0 & 0x03u8) << 4) | (b1 >> 4))
        && out[g * 4 + 2] == base64url_char_spec(((b1 & 0x0fu8) << 2) | (b2 >> 6))
        && out[g * 4 + 3] == base64url_char_spec(b2 & 0x3fu8)
}

pub(crate) open spec fn base64url_encoded_spec(bytes: Seq<u8>, out: Seq<u8>) -> bool {
    let n: int = bytes.len() as int;
    let full: int = (n / 3) * 3;
    let rem: int = n - full;
    out.len() == (n * 4 + 2) / 3
        && (forall|g: int| 0 <= g < n / 3 ==> #[trigger] b64_group_ok(bytes, out, g))
        && (rem == 1 ==> ({
            let b0 = bytes[full];
            out[(n / 3) * 4] == base64url_char_spec(b0 >> 2)
                && out[(n / 3) * 4 + 1] == base64url_char_spec((b0 & 0x03u8) << 4)
        }))
        && (rem == 2 ==> ({
            let b0 = bytes[full];
            let b1 = bytes[full + 1];
            out[(n / 3) * 4] == base64url_char_spec(b0 >> 2)
                && out[(n / 3) * 4 + 1] == base64url_char_spec(((b0 & 0x03u8) << 4) | (b1 >> 4))
                && out[(n / 3) * 4 + 2] == base64url_char_spec((b1 & 0x0fu8) << 2)
        }))
}

pub(crate) open spec fn b32_group_ok(bytes: Seq<u8>, out: Seq<u8>, g: int) -> bool {
    let b0 = bytes[g * 5];
    let b1 = bytes[g * 5 + 1];
    let b2 = bytes[g * 5 + 2];
    let b3 = bytes[g * 5 + 3];
    let b4 = bytes[g * 5 + 4];
    out[g * 8] == base32_char_spec(b0 >> 3)
        && out[g * 8 + 1] == base32_char_spec(((b0 & 0x07u8) << 2) | (b1 >> 6))
        && out[g * 8 + 2] == base32_char_spec((b1 >> 1) & 0x1fu8)
        && out[g * 8 + 3] == base32_char_spec(((b1 & 0x01u8) << 4) | (b2 >> 4))
        && out[g * 8 + 4] == base32_char_spec(((b2 & 0x0fu8) << 1) | (b3 >> 7))
        && out[g * 8 + 5] == base32_char_spec((b3 >> 2) & 0x1fu8)
        && out[g * 8 + 6] == base32_char_spec(((b3 & 0x03u8) << 3) | (b4 >> 5))
        && out[g * 8 + 7] == base32_char_spec(b4 & 0x1fu8)
}

pub(crate) open spec fn base32_encoded_spec(bytes: Seq<u8>, out: Seq<u8>) -> bool {
    let n: int = bytes.len() as int;
    let full: int = (n / 5) * 5;
    let rem: int = n - full;
    out.len() == (n * 8 + 4) / 5
        && (forall|g: int| 0 <= g < n / 5 ==> #[trigger] b32_group_ok(bytes, out, g))
        && (rem == 1 ==> ({
            let b0 = bytes[full];
            out[(n / 5) * 8] == base32_char_spec(b0 >> 3)
                && out[(n / 5) * 8 + 1] == base32_char_spec((b0 & 0x07u8) << 2)
        }))
        && (rem == 2 ==> ({
            let b0 = bytes[full];
            let b1 = bytes[full + 1];
            out[(n / 5) * 8] == base32_char_spec(b0 >> 3)
                && out[(n / 5) * 8 + 1] == base32_char_spec(((b0 & 0x07u8) << 2) | (b1 >> 6))
                && out[(n / 5) * 8 + 2] == base32_char_spec((b1 >> 1) & 0x1fu8)
                && out[(n / 5) * 8 + 3] == base32_char_spec((b1 & 0x01u8) << 4)
        }))
        && (rem == 3 ==> ({
            let b0 = bytes[full];
            let b1 = bytes[full + 1];
            let b2 = bytes[full + 2];
            out[(n / 5) * 8] == base32_char_spec(b0 >> 3)
                && out[(n / 5) * 8 + 1] == base32_char_spec(((b0 & 0x07u8) << 2) | (b1 >> 6))
                && out[(n / 5) * 8 + 2] == base32_char_spec((b1 >> 1) & 0x1fu8)
                && out[(n / 5) * 8 + 3] == base32_char_spec(((b1 & 0x01u8) << 4) | (b2 >> 4))
                && out[(n / 5) * 8 + 4] == base32_char_spec((b2 & 0x0fu8) << 1)
        }))
        && (rem == 4 ==> ({
            let b0 = bytes[full];
            let b1 = bytes[full + 1];
            let b2 = bytes[full + 2];
            let b3 = bytes[full + 3];
            out[(n / 5) * 8] == base32_char_spec(b0 >> 3)
                && out[(n / 5) * 8 + 1] == base32_char_spec(((b0 & 0x07u8) << 2) | (b1 >> 6))
                && out[(n / 5) * 8 + 2] == base32_char_spec((b1 >> 1) & 0x1fu8)
                && out[(n / 5) * 8 + 3] == base32_char_spec(((b1 & 0x01u8) << 4) | (b2 >> 4))
                && out[(n / 5) * 8 + 4] == base32_char_spec(((b2 & 0x0fu8) << 1) | (b3 >> 7))
                && out[(n / 5) * 8 + 5] == base32_char_spec((b3 >> 2) & 0x1fu8)
                && out[(n / 5) * 8 + 6] == base32_char_spec((b3 & 0x03u8) << 3)
        }))
}

/// Proves `encode_hex_bytes` is injective: distinct byte inputs can never
/// collide, so zero bits of entropy are lost.
proof fn lemma_encode_hex_injective(
    a: Seq<u8>,
    b: Seq<u8>,
    out_a: Seq<u8>,
    out_b: Seq<u8>,
)
    requires
        hex_encoded_spec(a, out_a),
        hex_encoded_spec(b, out_b),
        out_a =~= out_b,
    ensures
        a =~= b,
{
    assert(a.len() == b.len());
    assert forall|j: int| 0 <= j < a.len() implies a[j] == b[j] by {
        let xa = a[j];
        let xb = b[j];
        assert(out_a[j * 2] == out_b[j * 2]);
        assert(out_a[j * 2 + 1] == out_b[j * 2 + 1]);
        assert((xa >> 4) < 16 && (xb >> 4) < 16) by (bit_vector);
        assert((xa & 0x0fu8) < 16 && (xb & 0x0fu8) < 16) by (bit_vector);
        assert((xa >> 4) == (xb >> 4));
        assert((xa & 0x0fu8) == (xb & 0x0fu8));
        assert(xa == xb) by (bit_vector)
            requires (xa >> 4) == (xb >> 4), (xa & 0x0fu8) == (xb & 0x0fu8);
    }
}

/// Proves `encode_base64url_bytes` is injective: distinct byte inputs can
/// never collide, so zero bits of entropy are lost.
proof fn lemma_encode_base64url_injective(
    a: Seq<u8>,
    b: Seq<u8>,
    out_a: Seq<u8>,
    out_b: Seq<u8>,
)
    requires
        base64url_encoded_spec(a, out_a),
        base64url_encoded_spec(b, out_b),
        out_a =~= out_b,
    ensures
        a =~= b,
{
    // `(n * 4 + 2) / 3` is strictly increasing for all n >= 0.
    assert(a.len() == b.len());
    let n: int = a.len() as int;
    let full: int = (n / 3) * 3;
    let rem: int = n - full;

    assert forall|j: int| 0 <= j < n implies a[j] == b[j] by {
        if j < full {
            let g = j / 3;
            assert(b64_group_ok(a, out_a, g));
            assert(b64_group_ok(b, out_b, g));
            let a0 = a[g * 3];
            let a1 = a[g * 3 + 1];
            let a2 = a[g * 3 + 2];
            let b0 = b[g * 3];
            let b1 = b[g * 3 + 1];
            let b2 = b[g * 3 + 2];
            assert(out_a[g * 4] == out_b[g * 4]);
            assert(out_a[g * 4 + 1] == out_b[g * 4 + 1]);
            assert(out_a[g * 4 + 2] == out_b[g * 4 + 2]);
            assert(out_a[g * 4 + 3] == out_b[g * 4 + 3]);
            assert(
                (a0 >> 2) < 64 && (b0 >> 2) < 64
                && (((a0 & 0x03u8) << 4) | (a1 >> 4)) < 64
                && (((b0 & 0x03u8) << 4) | (b1 >> 4)) < 64
                && (((a1 & 0x0fu8) << 2) | (a2 >> 6)) < 64
                && (((b1 & 0x0fu8) << 2) | (b2 >> 6)) < 64
                && (a2 & 0x3fu8) < 64 && (b2 & 0x3fu8) < 64
            ) by (bit_vector);
            assert((a0 >> 2) == (b0 >> 2));
            assert((((a0 & 0x03u8) << 4) | (a1 >> 4)) == (((b0 & 0x03u8) << 4) | (b1 >> 4)));
            assert((((a1 & 0x0fu8) << 2) | (a2 >> 6)) == (((b1 & 0x0fu8) << 2) | (b2 >> 6)));
            assert((a2 & 0x3fu8) == (b2 & 0x3fu8));
            assert(a0 == b0 && a1 == b1 && a2 == b2) by (bit_vector)
                requires
                    (a0 >> 2) == (b0 >> 2),
                    (((a0 & 0x03u8) << 4) | (a1 >> 4)) == (((b0 & 0x03u8) << 4) | (b1 >> 4)),
                    (((a1 & 0x0fu8) << 2) | (a2 >> 6)) == (((b1 & 0x0fu8) << 2) | (b2 >> 6)),
                    (a2 & 0x3fu8) == (b2 & 0x3fu8);
        } else if rem == 1 {
            let a0 = a[full];
            let b0 = b[full];
            assert(out_a[(n / 3) * 4] == out_b[(n / 3) * 4]);
            assert(out_a[(n / 3) * 4 + 1] == out_b[(n / 3) * 4 + 1]);
            assert(
                (a0 >> 2) < 64 && (b0 >> 2) < 64
                && ((a0 & 0x03u8) << 4) < 64 && ((b0 & 0x03u8) << 4) < 64
            ) by (bit_vector);
            assert((a0 >> 2) == (b0 >> 2));
            assert(((a0 & 0x03u8) << 4) == ((b0 & 0x03u8) << 4));
            assert(a0 == b0) by (bit_vector)
                requires
                    (a0 >> 2) == (b0 >> 2),
                    ((a0 & 0x03u8) << 4) == ((b0 & 0x03u8) << 4);
        } else {
            assert(rem == 2);
            let a0 = a[full];
            let a1 = a[full + 1];
            let b0 = b[full];
            let b1 = b[full + 1];
            assert(out_a[(n / 3) * 4] == out_b[(n / 3) * 4]);
            assert(out_a[(n / 3) * 4 + 1] == out_b[(n / 3) * 4 + 1]);
            assert(out_a[(n / 3) * 4 + 2] == out_b[(n / 3) * 4 + 2]);
            assert(
                (a0 >> 2) < 64 && (b0 >> 2) < 64
                && (((a0 & 0x03u8) << 4) | (a1 >> 4)) < 64
                && (((b0 & 0x03u8) << 4) | (b1 >> 4)) < 64
                && ((a1 & 0x0fu8) << 2) < 64 && ((b1 & 0x0fu8) << 2) < 64
            ) by (bit_vector);
            assert((a0 >> 2) == (b0 >> 2));
            assert((((a0 & 0x03u8) << 4) | (a1 >> 4)) == (((b0 & 0x03u8) << 4) | (b1 >> 4)));
            assert(((a1 & 0x0fu8) << 2) == ((b1 & 0x0fu8) << 2));
            assert(a0 == b0 && a1 == b1) by (bit_vector)
                requires
                    (a0 >> 2) == (b0 >> 2),
                    (((a0 & 0x03u8) << 4) | (a1 >> 4)) == (((b0 & 0x03u8) << 4) | (b1 >> 4)),
                    ((a1 & 0x0fu8) << 2) == ((b1 & 0x0fu8) << 2);
        }
    }
}

/// Proves `encode_base32_bytes` is injective: distinct byte inputs can never
/// collide, so zero bits of entropy are lost.
proof fn lemma_encode_base32_injective(
    a: Seq<u8>,
    b: Seq<u8>,
    out_a: Seq<u8>,
    out_b: Seq<u8>,
)
    requires
        base32_encoded_spec(a, out_a),
        base32_encoded_spec(b, out_b),
        out_a =~= out_b,
    ensures
        a =~= b,
{
    // `(n * 8 + 4) / 5` is strictly increasing for all n >= 0.
    assert(a.len() == b.len());
    let n: int = a.len() as int;
    let full: int = (n / 5) * 5;
    let rem: int = n - full;

    assert forall|j: int| 0 <= j < n implies a[j] == b[j] by {
        if j < full {
            let g = j / 5;
            assert(b32_group_ok(a, out_a, g));
            assert(b32_group_ok(b, out_b, g));
            let a0 = a[g * 5];
            let a1 = a[g * 5 + 1];
            let a2 = a[g * 5 + 2];
            let a3 = a[g * 5 + 3];
            let a4 = a[g * 5 + 4];
            let b0 = b[g * 5];
            let b1 = b[g * 5 + 1];
            let b2 = b[g * 5 + 2];
            let b3 = b[g * 5 + 3];
            let b4 = b[g * 5 + 4];
            assert(out_a[g * 8] == out_b[g * 8]);
            assert(out_a[g * 8 + 1] == out_b[g * 8 + 1]);
            assert(out_a[g * 8 + 2] == out_b[g * 8 + 2]);
            assert(out_a[g * 8 + 3] == out_b[g * 8 + 3]);
            assert(out_a[g * 8 + 4] == out_b[g * 8 + 4]);
            assert(out_a[g * 8 + 5] == out_b[g * 8 + 5]);
            assert(out_a[g * 8 + 6] == out_b[g * 8 + 6]);
            assert(out_a[g * 8 + 7] == out_b[g * 8 + 7]);
            assert(
                (a0 >> 3) < 32 && (b0 >> 3) < 32
                && (((a0 & 0x07u8) << 2) | (a1 >> 6)) < 32
                && (((b0 & 0x07u8) << 2) | (b1 >> 6)) < 32
                && ((a1 >> 1) & 0x1fu8) < 32 && ((b1 >> 1) & 0x1fu8) < 32
                && (((a1 & 0x01u8) << 4) | (a2 >> 4)) < 32
                && (((b1 & 0x01u8) << 4) | (b2 >> 4)) < 32
                && (((a2 & 0x0fu8) << 1) | (a3 >> 7)) < 32
                && (((b2 & 0x0fu8) << 1) | (b3 >> 7)) < 32
                && ((a3 >> 2) & 0x1fu8) < 32 && ((b3 >> 2) & 0x1fu8) < 32
                && (((a3 & 0x03u8) << 3) | (a4 >> 5)) < 32
                && (((b3 & 0x03u8) << 3) | (b4 >> 5)) < 32
                && (a4 & 0x1fu8) < 32 && (b4 & 0x1fu8) < 32
            ) by (bit_vector);
            assert((a0 >> 3) == (b0 >> 3));
            assert((((a0 & 0x07u8) << 2) | (a1 >> 6)) == (((b0 & 0x07u8) << 2) | (b1 >> 6)));
            assert(((a1 >> 1) & 0x1fu8) == ((b1 >> 1) & 0x1fu8));
            assert((((a1 & 0x01u8) << 4) | (a2 >> 4)) == (((b1 & 0x01u8) << 4) | (b2 >> 4)));
            assert((((a2 & 0x0fu8) << 1) | (a3 >> 7)) == (((b2 & 0x0fu8) << 1) | (b3 >> 7)));
            assert(((a3 >> 2) & 0x1fu8) == ((b3 >> 2) & 0x1fu8));
            assert((((a3 & 0x03u8) << 3) | (a4 >> 5)) == (((b3 & 0x03u8) << 3) | (b4 >> 5)));
            assert((a4 & 0x1fu8) == (b4 & 0x1fu8));
            assert(a0 == b0 && a1 == b1 && a2 == b2 && a3 == b3 && a4 == b4) by (bit_vector)
                requires
                    (a0 >> 3) == (b0 >> 3),
                    (((a0 & 0x07u8) << 2) | (a1 >> 6)) == (((b0 & 0x07u8) << 2) | (b1 >> 6)),
                    ((a1 >> 1) & 0x1fu8) == ((b1 >> 1) & 0x1fu8),
                    (((a1 & 0x01u8) << 4) | (a2 >> 4)) == (((b1 & 0x01u8) << 4) | (b2 >> 4)),
                    (((a2 & 0x0fu8) << 1) | (a3 >> 7)) == (((b2 & 0x0fu8) << 1) | (b3 >> 7)),
                    ((a3 >> 2) & 0x1fu8) == ((b3 >> 2) & 0x1fu8),
                    (((a3 & 0x03u8) << 3) | (a4 >> 5)) == (((b3 & 0x03u8) << 3) | (b4 >> 5)),
                    (a4 & 0x1fu8) == (b4 & 0x1fu8);
        } else if rem == 1 {
            let a0 = a[full];
            let b0 = b[full];
            assert(out_a[(n / 5) * 8] == out_b[(n / 5) * 8]);
            assert(out_a[(n / 5) * 8 + 1] == out_b[(n / 5) * 8 + 1]);
            assert(
                (a0 >> 3) < 32 && (b0 >> 3) < 32
                && ((a0 & 0x07u8) << 2) < 32 && ((b0 & 0x07u8) << 2) < 32
            ) by (bit_vector);
            assert((a0 >> 3) == (b0 >> 3));
            assert(((a0 & 0x07u8) << 2) == ((b0 & 0x07u8) << 2));
            assert(a0 == b0) by (bit_vector)
                requires
                    (a0 >> 3) == (b0 >> 3),
                    ((a0 & 0x07u8) << 2) == ((b0 & 0x07u8) << 2);
        } else if rem == 2 {
            let a0 = a[full];
            let a1 = a[full + 1];
            let b0 = b[full];
            let b1 = b[full + 1];
            assert(out_a[(n / 5) * 8] == out_b[(n / 5) * 8]);
            assert(out_a[(n / 5) * 8 + 1] == out_b[(n / 5) * 8 + 1]);
            assert(out_a[(n / 5) * 8 + 2] == out_b[(n / 5) * 8 + 2]);
            assert(out_a[(n / 5) * 8 + 3] == out_b[(n / 5) * 8 + 3]);
            assert(
                (a0 >> 3) < 32 && (b0 >> 3) < 32
                && (((a0 & 0x07u8) << 2) | (a1 >> 6)) < 32
                && (((b0 & 0x07u8) << 2) | (b1 >> 6)) < 32
                && ((a1 >> 1) & 0x1fu8) < 32 && ((b1 >> 1) & 0x1fu8) < 32
                && ((a1 & 0x01u8) << 4) < 32 && ((b1 & 0x01u8) << 4) < 32
            ) by (bit_vector);
            assert((a0 >> 3) == (b0 >> 3));
            assert((((a0 & 0x07u8) << 2) | (a1 >> 6)) == (((b0 & 0x07u8) << 2) | (b1 >> 6)));
            assert(((a1 >> 1) & 0x1fu8) == ((b1 >> 1) & 0x1fu8));
            assert(((a1 & 0x01u8) << 4) == ((b1 & 0x01u8) << 4));
            assert(a0 == b0 && a1 == b1) by (bit_vector)
                requires
                    (a0 >> 3) == (b0 >> 3),
                    (((a0 & 0x07u8) << 2) | (a1 >> 6)) == (((b0 & 0x07u8) << 2) | (b1 >> 6)),
                    ((a1 >> 1) & 0x1fu8) == ((b1 >> 1) & 0x1fu8),
                    ((a1 & 0x01u8) << 4) == ((b1 & 0x01u8) << 4);
        } else if rem == 3 {
            let a0 = a[full];
            let a1 = a[full + 1];
            let a2 = a[full + 2];
            let b0 = b[full];
            let b1 = b[full + 1];
            let b2 = b[full + 2];
            assert(out_a[(n / 5) * 8] == out_b[(n / 5) * 8]);
            assert(out_a[(n / 5) * 8 + 1] == out_b[(n / 5) * 8 + 1]);
            assert(out_a[(n / 5) * 8 + 2] == out_b[(n / 5) * 8 + 2]);
            assert(out_a[(n / 5) * 8 + 3] == out_b[(n / 5) * 8 + 3]);
            assert(out_a[(n / 5) * 8 + 4] == out_b[(n / 5) * 8 + 4]);
            assert(
                (a0 >> 3) < 32 && (b0 >> 3) < 32
                && (((a0 & 0x07u8) << 2) | (a1 >> 6)) < 32
                && (((b0 & 0x07u8) << 2) | (b1 >> 6)) < 32
                && ((a1 >> 1) & 0x1fu8) < 32 && ((b1 >> 1) & 0x1fu8) < 32
                && (((a1 & 0x01u8) << 4) | (a2 >> 4)) < 32
                && (((b1 & 0x01u8) << 4) | (b2 >> 4)) < 32
                && ((a2 & 0x0fu8) << 1) < 32 && ((b2 & 0x0fu8) << 1) < 32
            ) by (bit_vector);
            assert((a0 >> 3) == (b0 >> 3));
            assert((((a0 & 0x07u8) << 2) | (a1 >> 6)) == (((b0 & 0x07u8) << 2) | (b1 >> 6)));
            assert(((a1 >> 1) & 0x1fu8) == ((b1 >> 1) & 0x1fu8));
            assert((((a1 & 0x01u8) << 4) | (a2 >> 4)) == (((b1 & 0x01u8) << 4) | (b2 >> 4)));
            assert(((a2 & 0x0fu8) << 1) == ((b2 & 0x0fu8) << 1));
            assert(a0 == b0 && a1 == b1 && a2 == b2) by (bit_vector)
                requires
                    (a0 >> 3) == (b0 >> 3),
                    (((a0 & 0x07u8) << 2) | (a1 >> 6)) == (((b0 & 0x07u8) << 2) | (b1 >> 6)),
                    ((a1 >> 1) & 0x1fu8) == ((b1 >> 1) & 0x1fu8),
                    (((a1 & 0x01u8) << 4) | (a2 >> 4)) == (((b1 & 0x01u8) << 4) | (b2 >> 4)),
                    ((a2 & 0x0fu8) << 1) == ((b2 & 0x0fu8) << 1);
        } else {
            assert(rem == 4);
            let a0 = a[full];
            let a1 = a[full + 1];
            let a2 = a[full + 2];
            let a3 = a[full + 3];
            let b0 = b[full];
            let b1 = b[full + 1];
            let b2 = b[full + 2];
            let b3 = b[full + 3];
            assert(out_a[(n / 5) * 8] == out_b[(n / 5) * 8]);
            assert(out_a[(n / 5) * 8 + 1] == out_b[(n / 5) * 8 + 1]);
            assert(out_a[(n / 5) * 8 + 2] == out_b[(n / 5) * 8 + 2]);
            assert(out_a[(n / 5) * 8 + 3] == out_b[(n / 5) * 8 + 3]);
            assert(out_a[(n / 5) * 8 + 4] == out_b[(n / 5) * 8 + 4]);
            assert(out_a[(n / 5) * 8 + 5] == out_b[(n / 5) * 8 + 5]);
            assert(out_a[(n / 5) * 8 + 6] == out_b[(n / 5) * 8 + 6]);
            assert(
                (a0 >> 3) < 32 && (b0 >> 3) < 32
                && (((a0 & 0x07u8) << 2) | (a1 >> 6)) < 32
                && (((b0 & 0x07u8) << 2) | (b1 >> 6)) < 32
                && ((a1 >> 1) & 0x1fu8) < 32 && ((b1 >> 1) & 0x1fu8) < 32
                && (((a1 & 0x01u8) << 4) | (a2 >> 4)) < 32
                && (((b1 & 0x01u8) << 4) | (b2 >> 4)) < 32
                && (((a2 & 0x0fu8) << 1) | (a3 >> 7)) < 32
                && (((b2 & 0x0fu8) << 1) | (b3 >> 7)) < 32
                && ((a3 >> 2) & 0x1fu8) < 32 && ((b3 >> 2) & 0x1fu8) < 32
                && ((a3 & 0x03u8) << 3) < 32 && ((b3 & 0x03u8) << 3) < 32
            ) by (bit_vector);
            assert((a0 >> 3) == (b0 >> 3));
            assert((((a0 & 0x07u8) << 2) | (a1 >> 6)) == (((b0 & 0x07u8) << 2) | (b1 >> 6)));
            assert(((a1 >> 1) & 0x1fu8) == ((b1 >> 1) & 0x1fu8));
            assert((((a1 & 0x01u8) << 4) | (a2 >> 4)) == (((b1 & 0x01u8) << 4) | (b2 >> 4)));
            assert((((a2 & 0x0fu8) << 1) | (a3 >> 7)) == (((b2 & 0x0fu8) << 1) | (b3 >> 7)));
            assert(((a3 >> 2) & 0x1fu8) == ((b3 >> 2) & 0x1fu8));
            assert(((a3 & 0x03u8) << 3) == ((b3 & 0x03u8) << 3));
            assert(a0 == b0 && a1 == b1 && a2 == b2 && a3 == b3) by (bit_vector)
                requires
                    (a0 >> 3) == (b0 >> 3),
                    (((a0 & 0x07u8) << 2) | (a1 >> 6)) == (((b0 & 0x07u8) << 2) | (b1 >> 6)),
                    ((a1 >> 1) & 0x1fu8) == ((b1 >> 1) & 0x1fu8),
                    (((a1 & 0x01u8) << 4) | (a2 >> 4)) == (((b1 & 0x01u8) << 4) | (b2 >> 4)),
                    (((a2 & 0x0fu8) << 1) | (a3 >> 7)) == (((b2 & 0x0fu8) << 1) | (b3 >> 7)),
                    ((a3 >> 2) & 0x1fu8) == ((b3 >> 2) & 0x1fu8),
                    ((a3 & 0x03u8) << 3) == ((b3 & 0x03u8) << 3);
        }
    }
}

} // verus!

/// Branchless constant-time comparison: returns `1` if `a >= b`, else `0`.
#[cfg_attr(verus_only, verus_spec(bit =>
    ensures
        bit == (if a >= b { 1u8 } else { 0u8 }),
))]
#[inline]
fn ct_ge_bit(a: u8, b: u8) -> u8 {
    let diff: u16 = (a as u16) + 256u16 - (b as u16);
    let bit = (diff >> 8) as u8;
    #[cfg(verus_only)]
    proof! {
        assert(bit == (if a >= b { 1u8 } else { 0u8 })) by (bit_vector)
            requires diff == sub(add(a as u16, 256u16), b as u16),
                bit == (diff >> 8) as u8;
    }
    bit
}

/// Branchless constant-time RFC 4648 lowercase hex encoder for `0..16`.
#[cfg_attr(verus_only, verus_spec(b =>
    requires idx < 16,
    ensures
        b == hex_char_spec(idx),
        is_hex_byte(b),
))]
#[inline]
fn hex_char(idx: u8) -> u8 {
    b'0' + idx + ct_ge_bit(idx, 10) * 39
}

/// Branchless constant-time RFC 4648 URL-safe Base64 encoder for `0..64`.
#[cfg_attr(verus_only, verus_spec(b =>
    requires idx < 64,
    ensures
        b == base64url_char_spec(idx),
        is_base64url_byte(b),
))]
#[inline]
fn base64url_char(idx: u8) -> u8 {
    let pos = b'A' + idx + ct_ge_bit(idx, 26) * 6 + ct_ge_bit(idx, 63) * 49;
    let neg = ct_ge_bit(idx, 52) * 75 + ct_ge_bit(idx, 62) * 13;
    pos - neg
}

/// Branchless constant-time RFC 4648 Base32 encoder for `0..32`.
#[cfg_attr(verus_only, verus_spec(b =>
    requires idx < 32,
    ensures
        b == base32_char_spec(idx),
        is_base32_byte(b),
))]
#[inline]
fn base32_char(idx: u8) -> u8 {
    b'A' + idx - ct_ge_bit(idx, 26) * 41
}

/// Encode `bytes` as lowercase RFC 4648 hexadecimal using branchless
/// arithmetic.
#[cfg_attr(verus_only, verus_spec(out =>
    requires
        bytes@.len() <= usize::MAX / 2,
    ensures
        hex_encoded_spec(bytes@, out@),
        forall|k: int| #![auto] 0 <= k < out@.len() ==> is_hex_byte(out@[k]),
))]
pub(crate) fn encode_hex_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    let mut i: usize = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= bytes@.len(),
            bytes@.len() <= usize::MAX / 2,
            out@.len() == i * 2,
            forall|k: int| #![auto] 0 <= k < out@.len() ==> is_hex_byte(out@[k]),
            forall|j: int| #![auto] 0 <= j < i as int ==> (
                out@[j * 2] == hex_char_spec(bytes@[j] >> 4)
                && out@[j * 2 + 1] == hex_char_spec(bytes@[j] & 0x0fu8)
            ),
        decreases bytes@.len() - i,
    ))]
    while i < bytes.len() {
        let b = bytes[i];
        let hi = b >> 4;
        let lo = b & 0x0f;
        #[cfg(verus_only)]
        proof! {
            assert(hi < 16 && lo < 16) by (bit_vector)
                requires hi == (b >> 4), lo == (b & 0x0fu8);
        }
        out.push(hex_char(hi));
        out.push(hex_char(lo));
        i += 1;
    }
    out
}

/// Encode `bytes` as unpadded RFC 4648 URL-safe Base64 using branchless
/// arithmetic.
#[cfg_attr(verus_only, verus_spec(out =>
    requires
        bytes@.len() <= usize::MAX / 4,
    ensures
        base64url_encoded_spec(bytes@, out@),
        forall|k: int| #![auto] 0 <= k < out@.len() ==> is_base64url_byte(out@[k]),
))]
pub(crate) fn encode_base64url_bytes(bytes: &[u8]) -> Vec<u8> {
    let len = bytes.len();
    let full = (len / 3) * 3;
    // Avoid `usize::div_ceil` because `vstd` does not specify it yet.
    #[allow(clippy::manual_div_ceil)]
    let mut out = Vec::with_capacity((len * 4 + 2) / 3);
    let mut i: usize = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= full,
            full <= len,
            len == bytes@.len(),
            len <= usize::MAX / 4,
            i % 3 == 0,
            full == (len / 3) * 3,
            out@.len() == (i / 3) * 4,
            forall|k: int| #![auto] 0 <= k < out@.len() ==> is_base64url_byte(out@[k]),
            forall|g: int| 0 <= g < (i / 3) as int ==> #[trigger] b64_group_ok(bytes@, out@, g),
        decreases full - i,
    ))]
    while i < full {
        let b0 = bytes[i];
        let b1 = bytes[i + 1];
        let b2 = bytes[i + 2];
        let c0 = b0 >> 2;
        let c1 = ((b0 & 0x03) << 4) | (b1 >> 4);
        let c2 = ((b1 & 0x0f) << 2) | (b2 >> 6);
        let c3 = b2 & 0x3f;
        #[cfg(verus_only)]
        proof! {
            assert(c0 < 64 && c1 < 64 && c2 < 64 && c3 < 64) by (bit_vector)
                requires
                    c0 == (b0 >> 2),
                    c1 == (((b0 & 0x03u8) << 4) | (b1 >> 4)),
                    c2 == (((b1 & 0x0fu8) << 2) | (b2 >> 6)),
                    c3 == (b2 & 0x3fu8);
        }
        #[cfg(verus_only)]
        proof_decl! { let ghost prev_out = out@; }
        out.push(base64url_char(c0));
        out.push(base64url_char(c1));
        out.push(base64url_char(c2));
        out.push(base64url_char(c3));
        #[cfg(verus_only)]
        proof! {
            assert forall|g: int| 0 <= g < (i / 3) as int implies b64_group_ok(bytes@, out@, g) by {
                assert(b64_group_ok(bytes@, prev_out, g));
            }
            assert(b64_group_ok(bytes@, out@, (i / 3) as int));
        }
        i += 3;
    }

    #[cfg(verus_only)]
    proof_decl! { let ghost pre_rem = out@; }
    let rem = len - full;
    if rem == 1 {
        let b0 = bytes[full];
        let c0 = b0 >> 2;
        let c1 = (b0 & 0x03) << 4;
        #[cfg(verus_only)]
        proof! {
            assert(c0 < 64 && c1 < 64) by (bit_vector)
                requires c0 == (b0 >> 2), c1 == ((b0 & 0x03u8) << 4);
        }
        out.push(base64url_char(c0));
        out.push(base64url_char(c1));
    } else if rem == 2 {
        let b0 = bytes[full];
        let b1 = bytes[full + 1];
        let c0 = b0 >> 2;
        let c1 = ((b0 & 0x03) << 4) | (b1 >> 4);
        let c2 = (b1 & 0x0f) << 2;
        #[cfg(verus_only)]
        proof! {
            assert(c0 < 64 && c1 < 64 && c2 < 64) by (bit_vector)
                requires
                    c0 == (b0 >> 2),
                    c1 == (((b0 & 0x03u8) << 4) | (b1 >> 4)),
                    c2 == ((b1 & 0x0fu8) << 2);
        }
        out.push(base64url_char(c0));
        out.push(base64url_char(c1));
        out.push(base64url_char(c2));
    }
    #[cfg(verus_only)]
    proof! {
        assert forall|g: int| 0 <= g < (len / 3) as int implies b64_group_ok(bytes@, out@, g) by {
            assert(b64_group_ok(bytes@, pre_rem, g));
        }
    }

    out
}

/// Encode `bytes` as unpadded RFC 4648 Base32 using branchless arithmetic.
#[cfg_attr(verus_only, verus_spec(out =>
    requires
        bytes@.len() <= usize::MAX / 8,
    ensures
        base32_encoded_spec(bytes@, out@),
        forall|k: int| #![auto] 0 <= k < out@.len() ==> is_base32_byte(out@[k]),
))]
pub(crate) fn encode_base32_bytes(bytes: &[u8]) -> Vec<u8> {
    let len = bytes.len();
    let full = (len / 5) * 5;
    // Avoid `usize::div_ceil` because `vstd` does not specify it yet.
    #[allow(clippy::manual_div_ceil)]
    let mut out = Vec::with_capacity((len * 8 + 4) / 5);
    let mut i: usize = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= full,
            full <= len,
            len == bytes@.len(),
            len <= usize::MAX / 8,
            i % 5 == 0,
            full == (len / 5) * 5,
            out@.len() == (i / 5) * 8,
            forall|k: int| #![auto] 0 <= k < out@.len() ==> is_base32_byte(out@[k]),
            forall|g: int| 0 <= g < (i / 5) as int ==> #[trigger] b32_group_ok(bytes@, out@, g),
        decreases full - i,
    ))]
    while i < full {
        let b0 = bytes[i];
        let b1 = bytes[i + 1];
        let b2 = bytes[i + 2];
        let b3 = bytes[i + 3];
        let b4 = bytes[i + 4];
        let c0 = b0 >> 3;
        let c1 = ((b0 & 0x07) << 2) | (b1 >> 6);
        let c2 = (b1 >> 1) & 0x1f;
        let c3 = ((b1 & 0x01) << 4) | (b2 >> 4);
        let c4 = ((b2 & 0x0f) << 1) | (b3 >> 7);
        let c5 = (b3 >> 2) & 0x1f;
        let c6 = ((b3 & 0x03) << 3) | (b4 >> 5);
        let c7 = b4 & 0x1f;
        #[cfg(verus_only)]
        proof! {
            assert(
                c0 < 32 && c1 < 32 && c2 < 32 && c3 < 32
                && c4 < 32 && c5 < 32 && c6 < 32 && c7 < 32
            ) by (bit_vector)
                requires
                    c0 == (b0 >> 3),
                    c1 == (((b0 & 0x07u8) << 2) | (b1 >> 6)),
                    c2 == ((b1 >> 1) & 0x1fu8),
                    c3 == (((b1 & 0x01u8) << 4) | (b2 >> 4)),
                    c4 == (((b2 & 0x0fu8) << 1) | (b3 >> 7)),
                    c5 == ((b3 >> 2) & 0x1fu8),
                    c6 == (((b3 & 0x03u8) << 3) | (b4 >> 5)),
                    c7 == (b4 & 0x1fu8);
        }
        #[cfg(verus_only)]
        proof_decl! { let ghost prev_out = out@; }
        out.push(base32_char(c0));
        out.push(base32_char(c1));
        out.push(base32_char(c2));
        out.push(base32_char(c3));
        out.push(base32_char(c4));
        out.push(base32_char(c5));
        out.push(base32_char(c6));
        out.push(base32_char(c7));
        #[cfg(verus_only)]
        proof! {
            assert forall|g: int| 0 <= g < (i / 5) as int implies b32_group_ok(bytes@, out@, g) by {
                assert(b32_group_ok(bytes@, prev_out, g));
            }
            assert(b32_group_ok(bytes@, out@, (i / 5) as int));
        }
        i += 5;
    }

    #[cfg(verus_only)]
    proof_decl! { let ghost pre_rem = out@; }
    let rem = len - full;
    if rem == 1 {
        let b0 = bytes[full];
        let c0 = b0 >> 3;
        let c1 = (b0 & 0x07) << 2;
        #[cfg(verus_only)]
        proof! {
            assert(c0 < 32 && c1 < 32) by (bit_vector)
                requires c0 == (b0 >> 3), c1 == ((b0 & 0x07u8) << 2);
        }
        out.push(base32_char(c0));
        out.push(base32_char(c1));
    } else if rem == 2 {
        let b0 = bytes[full];
        let b1 = bytes[full + 1];
        let c0 = b0 >> 3;
        let c1 = ((b0 & 0x07) << 2) | (b1 >> 6);
        let c2 = (b1 >> 1) & 0x1f;
        let c3 = (b1 & 0x01) << 4;
        #[cfg(verus_only)]
        proof! {
            assert(c0 < 32 && c1 < 32 && c2 < 32 && c3 < 32) by (bit_vector)
                requires
                    c0 == (b0 >> 3),
                    c1 == (((b0 & 0x07u8) << 2) | (b1 >> 6)),
                    c2 == ((b1 >> 1) & 0x1fu8),
                    c3 == ((b1 & 0x01u8) << 4);
        }
        out.push(base32_char(c0));
        out.push(base32_char(c1));
        out.push(base32_char(c2));
        out.push(base32_char(c3));
    } else if rem == 3 {
        let b0 = bytes[full];
        let b1 = bytes[full + 1];
        let b2 = bytes[full + 2];
        let c0 = b0 >> 3;
        let c1 = ((b0 & 0x07) << 2) | (b1 >> 6);
        let c2 = (b1 >> 1) & 0x1f;
        let c3 = ((b1 & 0x01) << 4) | (b2 >> 4);
        let c4 = (b2 & 0x0f) << 1;
        #[cfg(verus_only)]
        proof! {
            assert(
                c0 < 32 && c1 < 32 && c2 < 32 && c3 < 32 && c4 < 32
            ) by (bit_vector)
                requires
                    c0 == (b0 >> 3),
                    c1 == (((b0 & 0x07u8) << 2) | (b1 >> 6)),
                    c2 == ((b1 >> 1) & 0x1fu8),
                    c3 == (((b1 & 0x01u8) << 4) | (b2 >> 4)),
                    c4 == ((b2 & 0x0fu8) << 1);
        }
        out.push(base32_char(c0));
        out.push(base32_char(c1));
        out.push(base32_char(c2));
        out.push(base32_char(c3));
        out.push(base32_char(c4));
    } else if rem == 4 {
        let b0 = bytes[full];
        let b1 = bytes[full + 1];
        let b2 = bytes[full + 2];
        let b3 = bytes[full + 3];
        let c0 = b0 >> 3;
        let c1 = ((b0 & 0x07) << 2) | (b1 >> 6);
        let c2 = (b1 >> 1) & 0x1f;
        let c3 = ((b1 & 0x01) << 4) | (b2 >> 4);
        let c4 = ((b2 & 0x0f) << 1) | (b3 >> 7);
        let c5 = (b3 >> 2) & 0x1f;
        let c6 = (b3 & 0x03) << 3;
        #[cfg(verus_only)]
        proof! {
            assert(
                c0 < 32 && c1 < 32 && c2 < 32 && c3 < 32
                && c4 < 32 && c5 < 32 && c6 < 32
            ) by (bit_vector)
                requires
                    c0 == (b0 >> 3),
                    c1 == (((b0 & 0x07u8) << 2) | (b1 >> 6)),
                    c2 == ((b1 >> 1) & 0x1fu8),
                    c3 == (((b1 & 0x01u8) << 4) | (b2 >> 4)),
                    c4 == (((b2 & 0x0fu8) << 1) | (b3 >> 7)),
                    c5 == ((b3 >> 2) & 0x1fu8),
                    c6 == ((b3 & 0x03u8) << 3);
        }
        out.push(base32_char(c0));
        out.push(base32_char(c1));
        out.push(base32_char(c2));
        out.push(base32_char(c3));
        out.push(base32_char(c4));
        out.push(base32_char(c5));
        out.push(base32_char(c6));
    }
    #[cfg(verus_only)]
    proof! {
        assert forall|g: int| 0 <= g < (len / 5) as int implies b32_group_ok(bytes@, out@, g) by {
            assert(b32_group_ok(bytes@, pre_rem, g));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_str(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn rfc4648_encoding_vectors() {
        assert_eq!(to_str(encode_base64url_bytes(b"")), "");
        assert_eq!(to_str(encode_base64url_bytes(b"f")), "Zg");
        assert_eq!(to_str(encode_base64url_bytes(b"fo")), "Zm8");
        assert_eq!(to_str(encode_base64url_bytes(b"foo")), "Zm9v");
        assert_eq!(to_str(encode_base64url_bytes(b"foobar")), "Zm9vYmFy");
        // Verify URL-safe '-' and '_' instead of '+' and '/'.
        assert_eq!(
            to_str(encode_base64url_bytes(&[0xfb, 0xff, 0xfe])),
            "-__-"
        );

        assert_eq!(
            to_str(encode_hex_bytes(&[0x00, 0x0f, 0xde, 0xad, 0xbe, 0xef])),
            "000fdeadbeef",
        );

        assert_eq!(to_str(encode_base32_bytes(b"")), "");
        assert_eq!(to_str(encode_base32_bytes(b"f")), "MY");
        assert_eq!(to_str(encode_base32_bytes(b"fo")), "MZXQ");
        assert_eq!(to_str(encode_base32_bytes(b"foo")), "MZXW6");
        assert_eq!(to_str(encode_base32_bytes(b"foob")), "MZXW6YQ");
        assert_eq!(to_str(encode_base32_bytes(b"fooba")), "MZXW6YTB");
        assert_eq!(to_str(encode_base32_bytes(b"foobar")), "MZXW6YTBOI");
    }
}
