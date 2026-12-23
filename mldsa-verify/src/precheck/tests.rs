//! The pre-check against explicit FIPS 204 boundaries, RustCrypto's signature
//! decoder (which rejects exactly the same two conditions) and AWS-LC called
//! without the pre-check.
//!
//! AWS-LC rejects a forged signature on either side of a boundary (the
//! challenge does not match), so its verdict on forgeries does not locate the
//! boundary. That the pre-check draws it in the right place is established
//! against RustCrypto's decoder, and by the valid Wycheproof vectors that sit
//! on it (`‖z‖∞ = γ1 − β − 1`, exactly ω hints), which AWS-LC accepts.
#![allow(clippy::arithmetic_side_effects)]

use {
    super::*,
    crate::{Error, aws_lc, verify},
    ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, KeyExport, MlDsa44, MlDsa65, MlDsa87, MlDsaParams,
        Signature, SigningKey, VerifyingKey,
    },
    serde_json::Value,
};

// ---------------------------------------------------------------- helpers

/// SplitMix64: deterministic, so failures reproduce.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub(crate) fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

pub(crate) fn beta(level: Level) -> u32 {
    match level {
        Level::MlDsa44 => 78,
        Level::MlDsa65 => 196,
        Level::MlDsa87 => 120,
    }
}

pub(crate) fn gamma1(level: Level) -> u32 {
    match level {
        Level::MlDsa44 => 1 << 17,
        Level::MlDsa65 | Level::MlDsa87 => 1 << 19,
    }
}

fn hint_offset(level: Level) -> usize {
    params(level).c_tilde_len + params(level).z_len()
}

/// Pack `u` as coefficient `i` of `z` (counted over all polynomials), one bit
/// at a time as in FIPS 204 `BitPack`.
pub(crate) fn set_u(level: Level, sig: &mut [u8], i: usize, u: u32) {
    let p = params(level);
    for bit in 0..p.z_bits {
        let at = i * p.z_bits + bit;
        let byte = &mut sig[p.c_tilde_len + at / 8];
        *byte &= !(1 << (at % 8));
        *byte |= (((u >> bit) & 1) as u8) << (at % 8);
    }
}

/// `z = 0`, no hints and `c~ = 0`: the simplest well-formed encoding.
pub(crate) fn minimal(level: Level) -> Vec<u8> {
    let mut sig = vec![0; level.signature_size()];
    for i in 0..params(level).l * 256 {
        set_u(level, &mut sig, i, gamma1(level));
    }
    sig
}

/// Write the hint section for the given index lists (one per polynomial).
pub(crate) fn set_hints(level: Level, sig: &mut [u8], rows: &[Vec<u8>]) {
    let p = params(level);
    assert_eq!(rows.len(), p.k);
    let hints = &mut sig[hint_offset(level)..];
    hints.fill(0);
    let mut n = 0;
    for (i, row) in rows.iter().enumerate() {
        hints[n..n + row.len()].copy_from_slice(row);
        n += row.len();
        hints[p.omega + i] = n as u8;
    }
}

/// Random strictly increasing index lists with `weight` hints in total.
pub(crate) fn random_rows(rng: &mut Rng, level: Level, weight: usize) -> Vec<Vec<u8>> {
    let mut rows = vec![std::collections::BTreeSet::new(); params(level).k];
    let mut n = 0;
    while n < weight {
        let row = rng.below(rows.len());
        n += usize::from(rows[row].insert(rng.next() as u8));
    }
    rows.into_iter().map(|r| r.into_iter().collect()).collect()
}

fn decodes_as<P: MlDsaParams>(sig: &[u8]) -> bool {
    EncodedSignature::<P>::try_from(sig).is_ok_and(|sig| Signature::<P>::decode(&sig).is_some())
}

/// Whether RustCrypto decodes the signature (hints and `‖z‖∞` in order).
fn decodes(level: Level, sig: &[u8]) -> bool {
    match level {
        Level::MlDsa44 => decodes_as::<MlDsa44>(sig),
        Level::MlDsa65 => decodes_as::<MlDsa65>(sig),
        Level::MlDsa87 => decodes_as::<MlDsa87>(sig),
    }
}

fn rustcrypto_as<P: MlDsaParams>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        EncodedVerifyingKey::<P>::try_from(pk),
        EncodedSignature::<P>::try_from(sig),
    ) else {
        return false;
    };
    Signature::<P>::decode(&sig)
        .is_some_and(|sig| VerifyingKey::<P>::decode(&pk).verify_with_context(msg, ctx, &sig))
}

fn rustcrypto(level: Level, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match level {
        Level::MlDsa44 => rustcrypto_as::<MlDsa44>(pk, msg, ctx, sig),
        Level::MlDsa65 => rustcrypto_as::<MlDsa65>(pk, msg, ctx, sig),
        Level::MlDsa87 => rustcrypto_as::<MlDsa87>(pk, msg, ctx, sig),
    }
}

fn sign_as<P: MlDsaParams>(seed: [u8; 32], msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let sk = SigningKey::<P>::from_seed(&seed.into());
    let pk = sk.as_ref().to_bytes().to_vec();
    let sig = sk.expanded_key().sign_deterministic(msg, ctx).unwrap();
    (pk, sig.encode().to_vec())
}

pub(crate) fn sign(level: Level, rng: &mut Rng, msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let seed = rng.bytes(32).try_into().unwrap();
    match level {
        Level::MlDsa44 => sign_as::<MlDsa44>(seed, msg, ctx),
        Level::MlDsa65 => sign_as::<MlDsa65>(seed, msg, ctx),
        Level::MlDsa87 => sign_as::<MlDsa87>(seed, msg, ctx),
    }
}

/// The pre-check gives `expected`, and so does RustCrypto's decoder.
#[track_caller]
fn expect(what: &str, level: Level, sig: &[u8], expected: bool) {
    let name = level.as_u8();
    assert_eq!(well_formed(level, sig), expected, "ML-DSA-{name}: {what}");
    assert_eq!(
        decodes(level, sig),
        expected,
        "RustCrypto, ML-DSA-{name}: {what}"
    );
}

/// Pre-checked `verify`, AWS-LC without the pre-check, and RustCrypto agree,
/// and the backend runs in `verify` iff the encoding is well-formed. Returns
/// `(well-formed, verdict)`.
#[track_caller]
fn compare(
    what: &str,
    level: Level,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> (bool, bool) {
    crate::init(); // Its self-check calls the backend too.
    let calls = || {
        let calls = aws_lc::CALLS.get();
        #[cfg(feature = "fastpq")]
        let calls = calls + crate::fastpq::CALLS.get();
        calls
    };
    let before = calls();
    let verdict = verify(level, pk, msg, ctx, sig);
    let reached_backend = calls() != before;
    let sized = pk.len() == level.public_key_size()
        && sig.len() == level.signature_size()
        && ctx.len() <= crate::MAX_CONTEXT_LEN;
    let well_formed = well_formed(level, sig);
    let name = level.as_u8();
    assert_eq!(
        verdict.is_ok(),
        aws_lc::verify(level, pk, msg, ctx, sig),
        "AWS-LC without the pre-check disagrees, ML-DSA-{name}: {what}"
    );
    assert_eq!(
        verdict.is_ok(),
        rustcrypto(level, pk, msg, ctx, sig),
        "RustCrypto disagrees, ML-DSA-{name}: {what}"
    );
    assert_eq!(
        well_formed,
        decodes(level, sig),
        "RustCrypto decoder disagrees, ML-DSA-{name}: {what}"
    );
    assert_eq!(
        reached_backend,
        sized && well_formed,
        "ML-DSA-{name}: {what}"
    );
    (well_formed, verdict.is_ok())
}

// ---------------------------------------------------------------- hints

#[test]
fn hint_boundaries() {
    for level in Level::ALL {
        let p = params(level);
        let (omega, k) = (p.omega, p.k);
        let h = hint_offset(level);
        let base = minimal(level);
        let with = |edit: &dyn Fn(&mut [u8])| {
            let mut sig = base.clone();
            edit(&mut sig[h..]);
            sig
        };
        let ascending = |hints: &mut [u8]| {
            for (i, index) in hints[..omega].iter_mut().enumerate() {
                *index = i as u8;
            }
        };

        // Every limit 0.
        expect("no hints", level, &base, true);
        for byte in 0..omega {
            for value in [1, 0x80, 0xff] {
                let sig = with(&|x| x[byte] = value);
                expect("no hints, non-zero padding", level, &sig, false);
            }
        }

        // Every total weight, all in polynomial `row`: limits are 0 before it
        // and `weight` from it on. row == k - 1 is "hints in the last poly".
        for row in 0..k {
            for weight in 0..=omega {
                let mut rows = vec![Vec::new(); k];
                // The largest indices, ending at 255.
                rows[row] = (0..weight).map(|i| (256 - weight + i) as u8).collect();
                let mut sig = base.clone();
                set_hints(level, &mut sig, &rows);
                expect("one polynomial", level, &sig, true);
                if weight < omega {
                    for byte in [weight, omega - 1] {
                        let mut bad = sig.clone();
                        bad[h + byte] = 1;
                        expect("non-zero padding", level, &bad, false);
                    }
                }
            }
        }

        // Limit omega + 1 (and more) in each position, the rest consistent.
        for row in 0..k {
            for limit in [omega + 1, omega + k, 0x80, 0xff] {
                let sig = with(&|x| {
                    ascending(x);
                    x[omega + row..].fill(limit as u8);
                });
                expect("limit > omega", level, &sig, false);
            }
            let sig = with(&|x| {
                ascending(x);
                x[omega + row..].fill(omega as u8);
            });
            expect("limit == omega", level, &sig, true);
        }

        // Non-monotonic limits, at each position.
        for row in 1..k {
            for (previous, limit) in [(1, 0), (omega, omega - 1), (omega, 0)] {
                let sig = with(&|x| {
                    // Valid but for the one decrease.
                    x[..limit].copy_from_slice(&(0..limit as u8).collect::<Vec<_>>());
                    x[omega + row - 1] = previous as u8;
                    x[omega + row..].fill(limit as u8);
                });
                expect("decreasing limits", level, &sig, false);
            }
        }

        // One bad pair at every position of a maximum-weight polynomial.
        for row in 0..k {
            for at in 1..omega {
                for (what, first, second) in [
                    ("duplicate index", 100, 100),
                    ("decreasing index", 101, 100),
                    ("index 0 after another", 100, 0),
                    ("index 255 twice", 255, 255),
                ] {
                    let sig = with(&|x| {
                        ascending(x);
                        x[at - 1] = first;
                        x[at] = second;
                        x[omega + row..].fill(omega as u8);
                    });
                    expect(what, level, &sig, false);
                }
                // The same pair is fine across a polynomial boundary.
                if row > 0 {
                    let sig = with(&|x| {
                        for (i, index) in x[..omega].iter_mut().enumerate() {
                            *index = if i < at { i } else { i - at } as u8;
                        }
                        x[omega + row - 1] = at as u8;
                        x[omega + row..].fill(omega as u8);
                    });
                    expect("restart at a boundary", level, &sig, true);
                }
            }
        }
    }
}

/// Random valid hint sections of every weight, and small mutations of them.
#[test]
fn hint_mutations_match_rustcrypto() {
    let mut rng = Rng(1);
    for level in Level::ALL {
        let p = params(level);
        let h = hint_offset(level);
        let (mut good, mut bad) = (0, 0);
        for weight in 0..=p.omega {
            let mut sig = minimal(level);
            let rows = random_rows(&mut rng, level, weight);
            set_hints(level, &mut sig, &rows);
            expect("random hints", level, &sig, true);
            for _ in 0..16 {
                let mut sig = sig.clone();
                let at = h + rng.below(p.omega + p.k);
                sig[at] = match rng.below(4) {
                    0 => sig[at].wrapping_add(1),
                    1 => sig[at].wrapping_sub(1),
                    2 => 0,
                    _ => rng.next() as u8,
                };
                let ok = well_formed(level, &sig);
                assert_eq!(ok, decodes(level, &sig), "{:?}", &sig[h..]);
                good += usize::from(ok);
                bad += usize::from(!ok);
            }
        }
        assert!(good > 50 && bad > 50, "{good} good, {bad} bad");
    }
}

// ---------------------------------------------------------------- z

/// `(u, in range)` around both bounds, and the extremes.
fn z_boundaries(level: Level) -> [(u32, bool); 8] {
    let (beta, end) = (beta(level), 2 * gamma1(level));
    [
        (0, false),
        (beta - 1, false),
        (beta, false),
        (beta + 1, true),
        (end - beta - 1, true),
        (end - beta, false),
        (end - beta + 1, false),
        (end - 1, false),
    ]
}

/// Each boundary value in every coefficient, the others being in range: zero,
/// or the smallest / largest allowed (to expose any carry between lanes).
#[test]
fn z_boundaries_in_every_coefficient() {
    for level in Level::ALL {
        let n = params(level).l * 256;
        let (min, max) = (beta(level) + 1, 2 * gamma1(level) - beta(level) - 1);
        for background in [gamma1(level), min, max] {
            let mut sig = minimal(level);
            for i in 0..n {
                set_u(level, &mut sig, i, background);
            }
            expect("background", level, &sig, true);
            for i in 0..n {
                for (u, expected) in z_boundaries(level) {
                    set_u(level, &mut sig, i, u);
                    let what = format!("u[{i}] = {u}, others {background}");
                    assert_eq!(well_formed(level, &sig), expected, "{what}");
                    // Both oracles on the first and last group of each
                    // polynomial, which cover every lane.
                    if background == gamma1(level) && matches!(i % 256, 0..4 | 252..) {
                        expect(&what, level, &sig, expected);
                    }
                }
                set_u(level, &mut sig, i, background);
            }
        }
    }
}

/// Every value of a coefficient, in each lane of a group.
#[test]
fn z_every_value_in_every_lane() {
    fn run<const GROUP: usize>(bits: u32, beta: u32, in_range: impl Fn(&[u8; GROUP]) -> bool) {
        let end = 1u32 << bits;
        for other in [beta + 1, end - beta - 1] {
            for lane in 0..4 {
                let others = (0..4)
                    .filter(|i| *i != lane)
                    .fold(0u128, |acc, i| acc | (u128::from(other) << (i * bits)));
                for u in 0..end {
                    let packed = (others | (u128::from(u) << (lane * bits))).to_le_bytes();
                    let group = packed.first_chunk::<GROUP>().unwrap();
                    assert_eq!(
                        in_range(group),
                        beta < u && u < end - beta,
                        "lane {lane}, u = {u}, others {other}"
                    );
                }
            }
        }
    }
    run::<9>(18, 78, |g| z_in_range::<9, { P44.z_bits }, { P44.beta }>(g));
    run::<10>(20, 196, |g| {
        z_in_range::<10, { P65.z_bits }, { P65.beta }>(g)
    });
    run::<10>(20, 120, |g| {
        z_in_range::<10, { P87.z_bits }, { P87.beta }>(g)
    });
}

#[test]
fn wrong_length_is_not_well_formed() {
    for level in Level::ALL {
        let mut sig = minimal(level);
        assert!(well_formed(level, &sig));
        sig.push(0);
        assert!(!well_formed(level, &sig));
        sig.truncate(level.signature_size() - 1);
        assert!(!well_formed(level, &sig));
        assert!(!well_formed(level, &[]));
    }
}

/// The length errors still win over a malformed signature, in order.
#[test]
fn length_errors_come_before_the_precheck() {
    for level in Level::ALL {
        let pk = vec![0; level.public_key_size()];
        let sig = vec![0xff; level.signature_size()];
        let ctx = [0; 256];
        assert_eq!(
            verify(level, &pk[1..], b"", &ctx, &sig[1..]),
            Err(Error::InvalidPublicKeyLength)
        );
        assert_eq!(
            verify(level, &pk, b"", &ctx, &sig[1..]),
            Err(Error::InvalidSignatureLength)
        );
        assert_eq!(
            verify(level, &pk, b"", &ctx, &sig),
            Err(Error::ContextTooLong)
        );
        assert_eq!(
            verify(level, &pk, b"", b"", &sig),
            Err(Error::InvalidSignature)
        );
    }
}

// ---------------------------------------------------------------- differential

/// Random keys per parameter set, as in `tests/differential.rs`.
fn iters() -> usize {
    std::env::var("X1_MLDSA_DIFF_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24)
}

/// Valid signatures and the classes of invalid ones, by how far a verifier
/// has to go to reject them. Each runs on a real and on a random public key.
///
/// * Class 1: random garbage, or `z` out of range. Malformed.
/// * Class 2: `z` in range, malformed hints.
/// * Class 3: forged but well-formed (random `z` in range, ω valid hints).
///   Only the full verification rejects it.
/// * Class 3-minimal: the cheapest Class 3 to make (`z = 0`, no hints, random
///   `c~`).
#[test]
fn classes_match_aws_lc_and_rustcrypto() {
    let mut rng = Rng(2);
    for level in Level::ALL {
        let p = params(level);
        let h = hint_offset(level);
        for i in 0..iters() {
            let msg_len = rng.below(512);
            let msg = rng.bytes(msg_len);
            let ctx_len = [0, 19, 32, 255][i % 4];
            let ctx = rng.bytes(ctx_len);
            let (pk, valid) = sign(level, &mut rng, &msg, &ctx);
            assert_eq!(
                compare("valid", level, &pk, &msg, &ctx, &valid),
                (true, true)
            );

            let random_pk = rng.bytes(pk.len());
            for pk in [&pk, &random_pk] {
                let run = |what: &str, sig: &[u8], well_formed: bool| {
                    assert_eq!(
                        compare(what, level, pk, &msg, &ctx, sig),
                        (well_formed, false),
                        "{what}"
                    );
                };

                run("class 1: garbage", &rng.bytes(valid.len()), false);

                // Garbage z behind valid hints: reaches the norm check.
                let mut sig = valid.clone();
                let at = rng.below(p.l * 256);
                let (u, _) = z_boundaries(level)[[0, 2, 5, 7][i % 4]];
                set_u(level, &mut sig, at, u);
                run("class 1: z out of range", &sig, false);

                // Class 3: random z in range, omega valid hints.
                let mut forged = minimal(level);
                forged[..p.c_tilde_len].copy_from_slice(&rng.bytes(p.c_tilde_len));
                let (beta, end) = (beta(level), 2 * gamma1(level));
                for c in 0..p.l * 256 {
                    let u = beta + 1 + rng.below((end - 2 * beta - 1) as usize) as u32;
                    set_u(level, &mut forged, c, u);
                }
                let rows = random_rows(&mut rng, level, p.omega);
                set_hints(level, &mut forged, &rows);
                run("class 3: forged", &forged, true);

                // Class 2: valid z, each kind of bad hints.
                for base in [&forged, &valid] {
                    let mut sig = base.clone();
                    *sig.last_mut().unwrap() = p.omega as u8 + 1;
                    run("class 2: count > omega", &sig, false);
                    let mut sig = base.clone();
                    sig[h + p.omega] = 1;
                    sig[h + p.omega + 1] = 0;
                    run("class 2: decreasing counts", &sig, false);
                    let mut sig = base.clone();
                    sig[h..h + 2].fill(7);
                    sig[h + p.omega..].fill(p.omega as u8);
                    run("class 2: duplicate index", &sig, false);
                    let mut sig = base.clone();
                    sig[h..].fill(0);
                    sig[h + p.omega - 1] = 1;
                    run("class 2: non-zero padding", &sig, false);
                }

                let mut sig = minimal(level);
                sig[..p.c_tilde_len].copy_from_slice(&rng.bytes(p.c_tilde_len));
                run("class 3-minimal", &sig, true);
            }

            // Bit flips of a valid signature: whatever each verdict is.
            for section in [0..p.c_tilde_len, p.c_tilde_len..h, h..valid.len()] {
                for _ in 0..8 {
                    let mut sig = valid.clone();
                    sig[section.start + rng.below(section.len())] ^= 1 << rng.below(8);
                    compare("bit flip", level, &pk, &msg, &ctx, &sig);
                }
            }
        }
    }
}

/// The ACVP and Wycheproof vectors, also against AWS-LC without the pre-check.
#[test]
fn vectors_match_aws_lc_and_rustcrypto() {
    let load = |name: &str| -> Value {
        let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };
    let bytes = |v: &Value| hex::decode(v.as_str().unwrap_or("")).unwrap();
    let mut total = 0;
    let mut run = |level: Level, pk: &[u8], test: &Value, expected: bool| {
        let what = format!("tcId {}", test["tcId"]);
        let (msg, ctx, sig) = (
            bytes(&test["msg"]),
            bytes(&test["ctx"]),
            bytes(&test["sig"]),
        );
        let (_, verdict) = compare(&what, level, pk, &msg, &ctx, &sig);
        assert_eq!(verdict, expected, "ML-DSA-{} {what}", level.as_u8());
        total += 1;
    };
    for test in load("acvp_sigver_external_pure.json")["tests"]
        .as_array()
        .unwrap()
    {
        let level = Level::from_u8(test["level"].as_u64().unwrap() as u8).unwrap();
        let expected = test["valid"].as_bool().unwrap();
        run(level, &bytes(&test["pk"]), test, expected);
    }
    for level in Level::ALL {
        let file = load(&format!("wycheproof_mldsa_{}_verify.json", level.as_u8()));
        for group in file["testGroups"].as_array().unwrap() {
            let pk = bytes(&group["publicKey"]);
            for test in group["tests"].as_array().unwrap() {
                run(level, &pk, test, test["result"] == "valid");
            }
        }
    }
    assert_eq!(total, 45 + 180 + 210 + 241);
}
