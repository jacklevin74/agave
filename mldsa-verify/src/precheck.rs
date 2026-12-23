//! Structural pre-check of a signature encoding, run before the backend.
//!
//! `ML-DSA.Verify` (FIPS 204 Algorithms 3 and 8) rejects a signature whose
//! hint section is malformed or whose `z` is out of range, whatever the public
//! key, message and context are. AWS-LC does the same, but only after setting
//! up its EVP objects (six heap allocations) and, for the hints, only after
//! expanding the matrix: a bad hint costs it ~90 % of a full verification.
//! [`well_formed`] decides both conditions from the signature bytes alone,
//! with no heap allocation.
//!
//! **Consensus.** This must never reject a signature AWS-LC accepts, so it
//! checks exactly the two FIPS 204 conditions and nothing else. A signature
//! that passes still goes through the complete AWS-LC verification, which
//! repeats both checks. The tests compare it with AWS-LC called directly and
//! with RustCrypto's signature decoder.
//!
//! Signatures are public, so nothing here needs to be constant-time.

use crate::Level;

/// The FIPS 204 (Table 1) parameters that define the signature layout
/// `c~ || z || h` and the bound on `z`.
struct Params {
    /// Length of the challenge hash `c~`: λ/4 bytes.
    c_tilde_len: usize,
    /// Number of polynomials in `z`.
    l: usize,
    /// Number of polynomials in `h`.
    k: usize,
    /// Maximum number of ones in `h`.
    omega: usize,
    /// Bits per packed `z` coefficient: `1 + bitlen(γ1 − 1)`, so `2·γ1 = 2^bits`.
    z_bits: usize,
    /// `β = τ·η`.
    beta: u64,
}

const fn params(level: Level) -> Params {
    match level {
        Level::MlDsa44 => Params {
            c_tilde_len: 32,
            l: 4,
            k: 4,
            omega: 80,
            z_bits: 18,
            beta: 78,
        },
        Level::MlDsa65 => Params {
            c_tilde_len: 48,
            l: 5,
            k: 6,
            omega: 55,
            z_bits: 20,
            beta: 196,
        },
        Level::MlDsa87 => Params {
            c_tilde_len: 64,
            l: 7,
            k: 8,
            omega: 75,
            z_bits: 20,
            beta: 120,
        },
    }
}

const P44: Params = params(Level::MlDsa44);
const P65: Params = params(Level::MlDsa65);
const P87: Params = params(Level::MlDsa87);

impl Params {
    /// Packed length of `z`: 256 coefficients of `z_bits` bits per polynomial.
    const fn z_len(&self) -> usize {
        self.l.saturating_mul(self.z_bits.saturating_mul(256 / 8))
    }
}

// The layout adds up to the signature size of every parameter set.
const _: () = {
    let mut i = 0;
    while i < Level::ALL.len() {
        let p = params(Level::ALL[i]);
        assert!(p.c_tilde_len + p.z_len() + p.omega + p.k == Level::ALL[i].signature_size());
        i += 1;
    }
};

/// Whether `signature` has a well-formed hint encoding and `‖z‖∞ < γ1 − β`.
/// `false` means that every conformant verifier rejects it. The hints (at most
/// 84 bytes) are checked first, then `z`.
pub(crate) fn well_formed(level: Level, signature: &[u8]) -> bool {
    // Already checked by `crate::verify`; not relied upon here.
    if signature.len() != level.signature_size() {
        return false;
    }
    let p = params(level);
    let Some((z, hints)) = signature
        .get(p.c_tilde_len..)
        .and_then(|rest| rest.split_at_checked(p.z_len()))
    else {
        return false;
    };
    hints_well_formed(hints, p.omega)
        && match level {
            Level::MlDsa44 => z_in_range::<9, { P44.z_bits }, { P44.beta }>(z),
            Level::MlDsa65 => z_in_range::<10, { P65.z_bits }, { P65.beta }>(z),
            Level::MlDsa87 => z_in_range::<10, { P87.z_bits }, { P87.beta }>(z),
        }
}

/// FIPS 204 Algorithm 21 (`HintBitUnpack`), without building `h`. `hints` is
/// `omega` index bytes followed by one cumulative count per polynomial.
fn hints_well_formed(hints: &[u8], omega: usize) -> bool {
    let Some((indices, counts)) = hints.split_at_checked(omega) else {
        return false;
    };
    let mut start = 0;
    for &count in counts {
        let end = usize::from(count);
        // `None` iff the count decreases (`start > end`) or exceeds omega.
        let Some(row) = indices.get(start..end) else {
            return false;
        };
        // Strictly increasing within the polynomial.
        if !row.is_sorted_by(|a, b| a < b) {
            return false;
        }
        start = end;
    }
    // Every unused index byte is zero.
    indices
        .get(start..)
        .is_some_and(|unused| unused.iter().all(|&byte| byte == 0))
}

/// Whether every coefficient of `z` is in range (FIPS 204 Algorithm 19
/// `BitUnpack`, then the norm check of Algorithm 8).
///
/// A coefficient is packed as `u = γ1 − w` in `BITS` bits, so `|w| < γ1 − β`
/// is `β < u < 2·γ1 − β`. Four coefficients take `GROUP` whole bytes.
#[inline(always)]
fn z_in_range<const GROUP: usize, const BITS: usize, const BETA: u64>(z: &[u8]) -> bool {
    // `BITS` and `BETA` come from `params`; `GROUP` must match `BITS`.
    const { assert!(GROUP * 8 == 4 * BITS) };
    let (groups, rest) = z.as_chunks::<GROUP>();
    // No branch per coefficient, one early exit per polynomial (64 groups).
    rest.is_empty()
        && groups.chunks(64).all(|poly| {
            poly.iter().fold(0, |bad, group| {
                bad | group_out_of_range::<GROUP, BITS, BETA>(group)
            }) == 0
        })
}

/// Zero iff the four coefficients of `group` (at bits 0, `BITS`, `2·BITS` and
/// `3·BITS`) are all in range.
#[inline(always)]
fn group_out_of_range<const GROUP: usize, const BITS: usize, const BETA: u64>(
    group: &[u8; GROUP],
) -> u64 {
    // The first 8 bytes hold coefficients 0 and 2, the last 8 bytes hold 1 and
    // 3. (`GROUP` is 9 or 10, so both exist; the compiler drops the check.)
    let (Some(first), Some(last)) = (group.first_chunk::<8>(), group.last_chunk::<8>()) else {
        return u64::MAX;
    };
    let even = u64::from_le_bytes(*first);
    // The last 8 bytes start at bit 8·(GROUP − 8); bring coefficient 1 to bit 0.
    let odd = u64::from_le_bytes(*last) >> const { BITS - 8 * (GROUP - 8) };
    out_of_range::<BITS, BETA>(even) | out_of_range::<BITS, BETA>(odd)
}

/// Range check of two packed coefficients at once, at bits 0 and `2·BITS` of
/// `pair` (other bits are ignored): zero iff both satisfy `β < u < 2^BITS − β`.
///
/// Bit `BITS` of each lane is free after masking, and each sum is below
/// `2^(BITS + 1)`, so nothing carries past it.
#[inline(always)]
fn out_of_range<const BITS: usize, const BETA: u64>(pair: u64) -> u64 {
    let lanes = const { 1 | (1 << (2 * BITS)) };
    let u = pair & const { ((1 << BITS) - 1) * (1 | (1 << (2 * BITS))) };
    // Bit BITS of a lane: set iff u ≥ 2^BITS − β.
    let too_large = u.wrapping_add(const { BETA * (1 | (1 << (2 * BITS))) });
    // Bit BITS of a lane: set iff u ≥ β + 1.
    let large_enough =
        u.wrapping_add(const { ((1 << BITS) - (BETA + 1)) * (1 | (1 << (2 * BITS))) });
    (too_large | !large_enough) & (lanes << BITS)
}

#[cfg(test)]
pub(crate) mod tests;
