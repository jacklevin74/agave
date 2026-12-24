#!/usr/bin/env bash
# ML-DSA differential tests of x1-mldsa-verify, in two parts:
#
# 1. The verify backend of a default build (AWS-LC) against RustCrypto `ml-dsa`
#    on random, tampered, ACVP and Wycheproof inputs, at every parameter set.
#    Runs twice on x86_64: once on the SIMD path AWS-LC picks on this CPU, once
#    with every SIMD extension masked (AWS-LC's portable C ML-DSA). On other
#    architectures (e.g. aarch64) the first run covers that architecture's
#    AWS-LC code path.
# 2. The optional fastpq backend (feature `fastpq`, off by default, see
#    third_party/fastpq/README.md): the same tests with fastpq behind `verify`,
#    plus fastpq against AWS-LC on every fastpq target this CPU can run, for
#    ML-DSA-44 and ML-DSA-87. Once with fastpq's assembly, once with its
#    portable C only.
#
# Part 2 prints how many inputs each fastpq target verified and FAILS unless
# every required target was exercised. On x86_64 these are all targets that a
# validator can select: portable, avx2, avx512y, avx512 and zen. They need a CPU
# with AVX-512 F, BW, DQ, VL, VBMI, VBMI2 and VNNI (Intel from Ice Lake, AMD from
# Zen 4). On a lesser CPU either run the script elsewhere, or run the tests
# under an emulator that has these extensions, set as cargo's runner
# (CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER; qemu-user has no AVX-512).
# X1_MLDSA_FASTPQ_REQUIRED_TARGETS (names separated by spaces) replaces the list
# of the assembly run; what it leaves out is then NOT required.
#
# Optional aarch64 run on an x86_64 host: `ci/test-mldsa-differential.sh
# --aarch64-qemu` (or X1_MLDSA_DIFF_AARCH64_QEMU=1) cross-builds the same
# tests for aarch64-unknown-linux-gnu (AWS-LC's aarch64 build) and runs them
# under qemu-user. Needs the Rust target aarch64-unknown-linux-gnu,
# aarch64-linux-gnu-gcc (Debian: gcc-aarch64-linux-gnu, libc6-dev-arm64-cross)
# and qemu-aarch64 (Debian: qemu-user).
#
# No CI step runs this script: run it by hand, on a CPU as described above.
# X1 validators are x86_64 only (docs/mldsa/rollout.md): the x86_64 runs
# (dispatched and portable paths) are the required ones. The aarch64 run
# under qemu-user is an optional extra check, not a release requirement. It
# covers both parts, fastpq with its assembly and with its portable C.

set -eo pipefail
cd "$(dirname "$0")/.."

source ci/_
source ci/rust-version.sh stable

export RUST_BACKTRACE=1
export RUSTFLAGS="-D warnings"
# More random keys per parameter set than the default unit-test run.
export X1_MLDSA_DIFF_ITERS="${X1_MLDSA_DIFF_ITERS:-96}"

_ cargo test --locked --release -p x1-mldsa-verify --lib --tests -- --nocapture

if [[ $(uname -m) == x86_64 ]]; then
  OPENSSL_ia32cap='~0x0:~0xffffffffffffffff' X1_MLDSA_EXPECT_PORTABLE=1 \
    _ cargo test --locked --release -p x1-mldsa-verify --tests -- --nocapture
fi

export X1_MLDSA_FASTPQ_ITERS="${X1_MLDSA_FASTPQ_ITERS:-1024}"

coverage_dir=$(mktemp -d)
trap 'rm -rf "$coverage_dir"' EXIT

# fastpq_tests FEATURE "REQUIRED TARGETS" [CARGO ARGUMENT...]
fastpq_tests() {
  local feature=$1 required=$2 target level inputs missing=()
  shift 2
  export X1_MLDSA_FASTPQ_COVERAGE_FILE="$coverage_dir/coverage"
  : >"$X1_MLDSA_FASTPQ_COVERAGE_FILE"
  _ cargo test --locked --release "$@" -p x1-mldsa-verify --features "$feature" --lib --tests -- --nocapture

  echo "fastpq targets exercised ($feature${*:+, $*}):"
  awk '
    { inputs[$1 " ML-DSA-" $2] += $3 }
    END { for (key in inputs) print "  " key ": " inputs[key] " inputs" }' \
    "$X1_MLDSA_FASTPQ_COVERAGE_FILE" | sort
  for target in $required; do
    for level in 44 87; do
      inputs=$(awk -v target="$target" -v level="$level" \
        '$1 == target && $2 == level { n += $3 } END { print n + 0 }' "$X1_MLDSA_FASTPQ_COVERAGE_FILE")
      [[ $inputs -gt 0 ]] || missing+=("$target/ML-DSA-$level")
    done
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "ERROR: required fastpq targets not exercised: ${missing[*]}" >&2
    echo "       Probably this CPU cannot run them; see the header of $0." >&2
    exit 1
  fi
}

case $(uname -m) in
  x86_64) fastpq_targets="portable avx2 avx512y avx512 zen" ;;
  aarch64) fastpq_targets="portable neon" ;;
  *) fastpq_targets="portable" ;;
esac
fastpq_tests fastpq "${X1_MLDSA_FASTPQ_REQUIRED_TARGETS:-$fastpq_targets}"
fastpq_tests fastpq-portable portable

if [[ ${1:-} == --aarch64-qemu || ${X1_MLDSA_DIFF_AARCH64_QEMU:-} == 1 ]]; then
  for tool in aarch64-linux-gnu-gcc qemu-aarch64; do
    command -v "$tool" >/dev/null || { echo "--aarch64-qemu needs $tool" >&2; exit 1; }
  done
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="qemu-aarch64 -L /usr/aarch64-linux-gnu"
  export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
  export AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
  _ cargo test --locked --release --target aarch64-unknown-linux-gnu -p x1-mldsa-verify --lib --tests -- --nocapture
  export X1_MLDSA_FASTPQ_ITERS=64
  # qemu-user's default CPU has the SHA-3 instructions, so every target runs.
  fastpq_tests fastpq "portable neon sha3 apple v2" --target aarch64-unknown-linux-gnu
  fastpq_tests fastpq-portable portable --target aarch64-unknown-linux-gnu
fi
