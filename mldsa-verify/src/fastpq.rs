//! fastpq backend, compiled only with the `fastpq` feature (OFF by default,
//! experimental; read `third_party/fastpq/README.md` before enabling it).
//!
//! | parameter set | verified by |
//! |---|---|
//! | ML-DSA-44, ML-DSA-87 | fastpq, stateless (no cache of prepared keys) |
//! | ML-DSA-65 | AWS-LC, exactly as in a default build |
//!
//! X1 signs with 87 and 44 only. fastpq has ML-DSA-65 too, but it is not
//! routed here, so for 65 nothing changes with the feature.
//!
//! `crate::verify` runs the same length checks and the same structural
//! pre-check in front of either backend. fastpq repeats the hint and norm
//! checks, like AWS-LC.
//!
//! # Where fastpq may differ from AWS-LC
//!
//! AWS-LC samples until it has enough coefficients. fastpq rejects a signature
//! if a sampler needs more than 272 bytes (`SampleInBall`) or 1,008 bytes (one
//! `RejNTTPoly` matrix entry). FIPS 204 Appendix C permits such limits. With
//! SHAKE as a random function, one challenge exceeds its limit with
//! probability below 2^-364 and one matrix entry with about 2^-547, so no
//! signer can find such a case by search. No other difference in verdicts is
//! known.
//!
//! # Failures
//!
//! fastpq allocates nothing and returns only a verdict, so it has no node-local
//! failure to report: `crate::unexpected_failure_count` counts AWS-LC only.
//!
//! A verification uses up to 49 KiB of stack, the largest depth upstream
//! measured for ML-DSA-87 over all targets (gcc 13, `-O2`;
//! `upstream/README.md`, "Memory"). Upstream's advice to allow 150 KiB for
//! ML-DSA (`upstream/include/fastpq.h`) covers signing, which is not used.

use {
    crate::{Level, aws_lc},
    std::{io::Write, sync::OnceLock},
    x1_fastpq::Cpu,
};

pub(crate) const NAME: &str = "fastpq (ML-DSA-44/87), aws-lc (ML-DSA-65)";

/// Start-up checks: AWS-LC's own, then the same known-answer vectors on the
/// fastpq code path selected for this processor. Aborts on a wrong verdict.
pub(crate) fn init() {
    aws_lc::init();
    cpu();
}

/// The code path for this processor. Detection costs microseconds, so it runs
/// once per process, together with the self-check.
fn cpu() -> Cpu {
    static CPU: OnceLock<Cpu> = OnceLock::new();
    *CPU.get_or_init(|| {
        let cpu = Cpu::detect();
        self_check(cpu);
        log::warn!(
            "x1-mldsa-verify: EXPERIMENTAL build, ML-DSA-44/87 verified by fastpq (detected \
             target: {}) instead of AWS-LC; not for a live network",
            cpu.name()
        );
        cpu
    })
}

fn self_check(cpu: Cpu) {
    for check in &aws_lc::SELF_CHECKS {
        for (what, pk, msg, sig, expected) in check.cases() {
            if verify_on(cpu, check.level, pk, msg, b"", sig).is_some_and(|ok| ok != expected) {
                let _ = writeln!(
                    std::io::stderr(),
                    "x1-mldsa-verify: fastpq self-check failed ({}): ML-DSA-{} {what} did not {}; \
                     aborting instead of producing verdicts other validators would not",
                    cpu.name(),
                    check.level.as_u8(),
                    if expected { "verify" } else { "reject" },
                );
                std::process::abort();
            }
        }
    }
}

/// fastpq's own verdict on the given code path, or `None` if the parameter set
/// is not routed to fastpq. Wrong lengths are a rejection.
fn verify_on(
    cpu: Cpu,
    level: Level,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Option<bool> {
    // The fixed-size arrays check the lengths that C relies on.
    let ok = match level {
        Level::MlDsa44 => match (public_key.try_into(), signature.try_into()) {
            (Ok(pk), Ok(sig)) => x1_fastpq::verify_44(cpu, pk, message, context, sig),
            _ => false,
        },
        Level::MlDsa87 => match (public_key.try_into(), signature.try_into()) {
            (Ok(pk), Ok(sig)) => x1_fastpq::verify_87(cpu, pk, message, context, sig),
            _ => false,
        },
        Level::MlDsa65 => return None,
    };
    Some(ok)
}

#[cfg(test)]
thread_local! {
    /// Verifications this thread handed to fastpq.
    pub(crate) static CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn verify(
    level: Level,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    match verify_on(cpu(), level, public_key, message, context, signature) {
        Some(ok) => {
            #[cfg(test)]
            CALLS.set(CALLS.get().wrapping_add(1));
            ok
        }
        None => aws_lc::verify(level, public_key, message, context, signature),
    }
}

#[cfg(test)]
mod tests;
