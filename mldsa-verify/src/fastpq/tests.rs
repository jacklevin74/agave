//! fastpq against AWS-LC, both called directly (no pre-check), and against the
//! public `verify`. Every input runs on every fastpq target this processor
//! supports, not only the detected one.
//!
//! `X1_MLDSA_FASTPQ_ITERS` sets the number of inputs per class and parameter
//! set (default 64). Run with `--nocapture` to see the counts.
//!
//! Which targets that covers depends on the processor. If
//! `X1_MLDSA_FASTPQ_COVERAGE_FILE` is set, every class that passed appends one
//! line `<target> <parameter set> <inputs>` per target to that file;
//! `ci/test-mldsa-differential.sh` fails if a target it requires is missing.
#![allow(clippy::arithmetic_side_effects)]

use {
    super::*,
    crate::precheck::tests::{
        Rng, beta, gamma1, minimal, random_rows, set_hints, set_u, sign as sign_with,
    },
    serde_json::Value,
};

const LEVELS: [Level; 2] = [Level::MlDsa44, Level::MlDsa87];

fn iters() -> usize {
    std::env::var("X1_MLDSA_FASTPQ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64)
}

/// The detected target first, then every other one this processor can run.
fn targets() -> Vec<Cpu> {
    let detected = Cpu::detect();
    if detected == detected.portable() {
        // A portable-only build, or a processor without any other target.
        return vec![detected];
    }
    #[allow(unused_mut)]
    let mut numbers: Vec<u8> = Vec::new();
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::is_x86_feature_detected as has;
        if has!("avx2") && has!("bmi1") && has!("bmi2") && has!("popcnt") {
            numbers.push(1);
            if has!("avx512f") && has!("avx512bw") && has!("avx512dq") && has!("avx512vl") {
                numbers.push(2);
                if has!("avx512vbmi") && has!("avx512vbmi2") && has!("avx512vnni") {
                    numbers.extend([3, 7]);
                }
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        numbers.push(4);
        if std::arch::is_aarch64_feature_detected!("sha3") {
            numbers.extend([5, 6, 8]);
        }
    }
    let mut all = vec![detected, detected.portable()];
    // SAFETY: the features each target requires (upstream/README.md,
    // "Targets") were just detected.
    all.extend(
        numbers
            .into_iter()
            .map(|n| unsafe { detected.with_target(n) }),
    );
    let mut unique = Vec::new();
    for cpu in all {
        if !unique.contains(&cpu) {
            unique.push(cpu);
        }
    }
    unique
}

#[derive(Default)]
struct Tally {
    inputs: usize,
    accepted: usize,
    mismatches: usize,
}

struct Input<'a> {
    pk: &'a [u8],
    msg: &'a [u8],
    ctx: &'a [u8],
    sig: &'a [u8],
}

impl Tally {
    /// Compares every verdict on one input with AWS-LC's, which is returned.
    fn compare(&mut self, level: Level, targets: &[Cpu], input: &Input) -> bool {
        let Input { pk, msg, ctx, sig } = *input;
        let expected = aws_lc::verify(level, pk, msg, ctx, sig);
        self.inputs += 1;
        self.accepted += usize::from(expected);
        for cpu in targets {
            if verify_on(*cpu, level, pk, msg, ctx, sig) != Some(expected) {
                self.mismatches += 1;
                eprintln!(
                    "MISMATCH ML-DSA-{} fastpq {}: AWS-LC {expected}\n  pk {}\n  msg {}\n  ctx \
                     {}\n  sig {}",
                    level.as_u8(),
                    cpu.name(),
                    hex::encode(pk),
                    hex::encode(msg),
                    hex::encode(ctx),
                    hex::encode(sig),
                );
            }
        }
        if crate::verify(level, pk, msg, ctx, sig).is_ok() != expected {
            self.mismatches += 1;
            eprintln!("MISMATCH ML-DSA-{} public verify", level.as_u8());
        }
        expected
    }

    fn finish(self, level: Level, class: &str, targets: &[Cpu]) {
        let names: Vec<_> = targets.iter().map(|cpu| cpu.name()).collect();
        eprintln!(
            "ML-DSA-{} {class}: {} inputs, {} accepted, {} mismatches (fastpq targets: {})",
            level.as_u8(),
            self.inputs,
            self.accepted,
            self.mismatches,
            names.join(", ")
        );
        assert_eq!(self.mismatches, 0, "ML-DSA-{} {class}", level.as_u8());
        if let Some(path) = std::env::var_os("X1_MLDSA_FASTPQ_COVERAGE_FILE") {
            let lines: String = names
                .iter()
                .map(|name| format!("{name} {} {}\n", level.as_u8(), self.inputs))
                .collect();
            // One append per class: the tests run in parallel.
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .and_then(|mut file| file.write_all(lines.as_bytes()))
                .unwrap();
        }
    }
}

/// Random `c~`, random `z` in range and the maximum number of valid hints:
/// only the full computation rejects it.
fn forged(level: Level, rng: &mut Rng) -> Vec<u8> {
    let (omega, l, c_tilde_len) = match level {
        Level::MlDsa44 => (80, 4, 32),
        Level::MlDsa65 => (55, 5, 48),
        Level::MlDsa87 => (75, 7, 64),
    };
    let mut sig = minimal(level);
    sig[..c_tilde_len].copy_from_slice(&rng.bytes(c_tilde_len));
    let (beta, end) = (beta(level), 2 * gamma1(level));
    for i in 0..l * 256 {
        let u = beta + 1 + rng.below((end - 2 * beta - 1) as usize) as u32;
        set_u(level, &mut sig, i, u);
    }
    let rows = random_rows(rng, level, omega);
    set_hints(level, &mut sig, &rows);
    sig
}

/// One class of invalid signatures, on random keys, messages and contexts.
fn invalid_class(class: &str, seed: u64, make: impl Fn(Level, &mut Rng) -> Vec<u8>) {
    let targets = targets();
    for level in LEVELS {
        let mut rng = Rng(seed);
        let mut tally = Tally::default();
        for _ in 0..iters() {
            let sig = make(level, &mut rng);
            let (pk, msg, ctx) = (
                rng.bytes(level.public_key_size()),
                rng.bytes(256),
                rng.bytes(32),
            );
            let input = Input {
                pk: &pk,
                msg: &msg,
                ctx: &ctx,
                sig: &sig,
            };
            assert!(!tally.compare(level, &targets, &input));
        }
        tally.finish(level, class, &targets);
    }
}

#[test]
fn class1_garbage() {
    invalid_class("class 1 (garbage)", 101, |level, rng| {
        let mut sig = rng.bytes(level.signature_size());
        // z out of range and too many hints, always.
        set_u(level, &mut sig, 0, 0);
        *sig.last_mut().unwrap() = 0xff;
        sig
    });
}

#[test]
fn class2_bad_hint() {
    invalid_class("class 2 (bad hint)", 102, |level, rng| {
        let mut sig = forged(level, rng);
        *sig.last_mut().unwrap() += 1; // omega + 1
        sig
    });
}

#[test]
fn class3_forged() {
    invalid_class("class 3 (forged)", 103, forged);
}

#[test]
fn class3_minimal_forged() {
    invalid_class("class 3 (minimal forged)", 105, |level, rng| {
        let mut sig = minimal(level);
        let c_tilde = rng.bytes(32);
        sig[..32].copy_from_slice(&c_tilde);
        sig
    });
}

/// Valid signatures, and for each one single-bit flips of the signature, the
/// public key, the message and the context.
#[test]
fn valid_and_bit_flips() {
    let targets = targets();
    for level in LEVELS {
        let mut rng = Rng(104);
        let (mut valid, mut flips) = (Tally::default(), Tally::default());
        let hints = level.signature_size() - 84;
        for i in 0..iters() {
            let msg_len = [256, 1, 0, 4096, 1000][i % 5];
            let ctx_len = [32, 0, 19, 255][i % 4];
            let (msg, ctx) = (rng.bytes(msg_len), rng.bytes(ctx_len));
            let (pk, sig) = sign_with(level, &mut rng, &msg, &ctx);
            let input = Input {
                pk: &pk,
                msg: &msg,
                ctx: &ctx,
                sig: &sig,
            };
            assert!(valid.compare(level, &targets, &input));

            let mut flip = |bytes: &[u8], from: usize| {
                let mut bytes = bytes.to_vec();
                let at = from + rng.below(bytes.len() - from);
                bytes[at] ^= 1 << rng.below(8);
                bytes
            };
            for from in [0, 0, 0, hints] {
                let sig = flip(&sig, from);
                assert!(!flips.compare(level, &targets, &Input { sig: &sig, ..input }));
            }
            let flipped = flip(&pk, 0);
            let pk = &flipped;
            assert!(!flips.compare(level, &targets, &Input { pk, ..input }));
            if !msg.is_empty() {
                let msg = &flip(&msg, 0);
                assert!(!flips.compare(level, &targets, &Input { msg, ..input }));
            }
            if !ctx.is_empty() {
                let ctx = &flip(&ctx, 0);
                assert!(!flips.compare(level, &targets, &Input { ctx, ..input }));
            }
        }
        valid.finish(level, "valid", &targets);
        flips.finish(level, "bit flips (random)", &targets);
    }
}

/// Bit flips spread evenly over one valid signature: every bit of it once
/// `X1_MLDSA_FASTPQ_ITERS` is large enough (2314 for both parameter sets).
#[test]
fn bit_flips_across_one_signature() {
    let targets = targets();
    for level in LEVELS {
        let mut rng = Rng(106);
        let (pk, mut sig) = sign_with(level, &mut rng, b"message", b"context");
        let bits = sig.len() * 8;
        let step = (bits / (iters() * 16)).max(1);
        let mut tally = Tally::default();
        for bit in (0..bits).step_by(step) {
            sig[bit / 8] ^= 1 << (bit % 8);
            let input = Input {
                pk: &pk,
                msg: b"message",
                ctx: b"context",
                sig: &sig,
            };
            assert!(!tally.compare(level, &targets, &input), "bit {bit}");
            sig[bit / 8] ^= 1 << (bit % 8);
        }
        tally.finish(level, "bit flips (one signature)", &targets);
    }
}

/// The Wycheproof and ACVP vectors on every target. They include valid
/// signatures exactly at the bounds on `z` and on the number of hints.
#[test]
fn vectors() {
    let targets = targets();
    let load = |name: &str| -> Value {
        let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };
    let bytes = |v: &Value| hex::decode(v.as_str().unwrap_or("")).unwrap();
    for level in LEVELS {
        let mut tally = Tally::default();
        let mut run = |pk: &[u8], test: &Value, expected: bool| {
            let (msg, ctx, sig) = (
                bytes(&test["msg"]),
                bytes(&test["ctx"]),
                bytes(&test["sig"]),
            );
            // Wrong lengths too: a rejection by both.
            let input = Input {
                pk,
                msg: &msg,
                ctx: &ctx,
                sig: &sig,
            };
            let verdict = tally.compare(level, &targets, &input);
            assert_eq!(verdict, expected, "tcId {}", test["tcId"]);
        };
        let acvp = load("acvp_sigver_external_pure.json");
        for test in acvp["tests"].as_array().unwrap() {
            if test["level"] == level.as_u8() {
                run(&bytes(&test["pk"]), test, test["valid"].as_bool().unwrap());
            }
        }
        let file = load(&format!("wycheproof_mldsa_{}_verify.json", level.as_u8()));
        for group in file["testGroups"].as_array().unwrap() {
            let pk = bytes(&group["publicKey"]);
            for test in group["tests"].as_array().unwrap() {
                run(&pk, test, test["result"] == "valid");
            }
        }
        tally.finish(level, "ACVP + Wycheproof", &targets);
    }
}

/// Lengths are checked before C is called, and a long context is a rejection.
#[test]
fn wrong_lengths_reject() {
    for level in LEVELS {
        let pk = vec![0; level.public_key_size()];
        let sig = minimal(level);
        for (pk, ctx, sig) in [
            (&pk[1..], &[][..], &sig[..]),
            (&pk[..], &[], &sig[1..]),
            (&[], &[], &[]),
            (&pk, &[0; 256], &sig),
        ] {
            assert_eq!(verify_on(cpu(), level, pk, b"m", ctx, sig), Some(false));
        }
    }
}

/// 44 and 87 go to fastpq, 65 goes to AWS-LC.
#[test]
fn routing() {
    assert_eq!(crate::BACKEND, NAME);
    crate::init();
    let mut rng = Rng(107);
    for (level, fastpq, aws) in [
        (Level::MlDsa44, 1, 0),
        (Level::MlDsa65, 0, 1),
        (Level::MlDsa87, 1, 0),
    ] {
        let (pk, sig) = sign_with(level, &mut rng, b"m", b"c");
        let before = (CALLS.get(), aws_lc::CALLS.get());
        assert_eq!(crate::verify(level, &pk, b"m", b"c", &sig), Ok(()));
        assert_eq!(CALLS.get() - before.0, fastpq);
        assert_eq!(aws_lc::CALLS.get() - before.1, aws);
    }
}
