# fastpq (vendored), optional ML-DSA verify backend

**OFF by default. Experimental. Do not enable it on a live network** until differential testing and a coordinated
rollout are agreed (see "Consensus" below).

A default build verifies every ML-DSA signature with AWS-LC and compiles nothing in this directory. With the cargo
feature `fastpq`, `x1-mldsa-verify` verifies ML-DSA-44 and ML-DSA-87 with fastpq in stateless mode.

## Enabling it

From the repository root:

    cargo build --release --bin agave-validator --features agave-validator/fastpq

The validator then logs at boot:

    ML-DSA verify backend: fastpq (ML-DSA-44/87), aws-lc (ML-DSA-65)

(a default build logs `ML-DSA verify backend: aws-lc`), plus a warning that names the detected fastpq target.
`agave-ledger-tool` logs the same backend line on every run.

`--version` of `agave-validator`, `agave-ledger-tool` and `solana-test-validator` built with the feature ends in

    [ML-DSA verify backend: fastpq (ML-DSA-44/87), aws-lc (ML-DSA-65)]

The version output of a default build is unchanged: no suffix means AWS-LC.

| package | feature | effect |
|---|---|---|
| `agave-validator` | `fastpq` | `solana-core/fastpq` |
| `agave-ledger-tool` (workspace `dev-bins/`) | `fastpq` | `solana-core/fastpq` |
| `solana-core` | `fastpq` | `x1-mldsa-verify/fastpq` |
| `x1-mldsa-verify` | `fastpq` | the backend; assembly on x86_64 and aarch64, portable C elsewhere |
| `x1-mldsa-verify` | `fastpq-portable` | the same with portable C only, on every architecture |

For the portable C in the validator, add the second feature:
`cargo build --release -p agave-validator -p x1-mldsa-verify --features agave-validator/fastpq,x1-mldsa-verify/fastpq-portable`.

Cargo unifies features over everything built by one command, so all binaries built together with the feature get it.
`scripts/cargo-install-all.sh` has no option for it, so release builds made with that script use AWS-LC.

There is deliberately no command line flag, environment variable or configuration entry: which library verifies is a
property of the binary, and it is logged and part of `--version`.

## Consensus

An ML-DSA verdict decides whether a transaction, and so a block, is valid. If fastpq and AWS-LC ever disagreed on one
signature, validators built with and without this feature would fork.

- Do not enable the feature on a live network, not even on one validator, until differential testing and a coordinated
  rollout (all validators, agreed release) are agreed.
- What is the same in both builds: the length checks, the hint / `z` pre-check in front of the backend, ML-DSA-65
  (always AWS-LC), the AWS-LC start-up checks. With the feature, the same known-answer vectors also run on fastpq at
  start-up, and a wrong verdict aborts the process.
- The one known difference in specified behaviour: fastpq rejects if `SampleInBall` needs more than 272 bytes or one
  matrix entry more than 1,008 bytes (FIPS 204 Appendix C allows such limits); AWS-LC has no limit. The probabilities
  per attempt are below 2^-364 and about 2^-547, out of reach of a signer who searches for such a case.
- fastpq is research code, published "as is". Upstream says that it accepts no issues or pull requests.

Differential tests (fastpq against AWS-LC, on every fastpq target the processor supports):

    X1_MLDSA_FASTPQ_ITERS=4096 cargo test --release -p x1-mldsa-verify --features fastpq --lib -- --nocapture fastpq

`ci/test-mldsa-differential.sh` runs them too, together with the RustCrypto comparison. It prints how many inputs each
target verified and fails unless all targets a validator can select on x86_64 (portable, avx2, avx512y, avx512, zen)
were exercised; its header says which processors can do that, and what to do on others.

## Source

| | |
|---|---|
| repository | <https://github.com/anthropics/crypto-notes>, note 000003 |
| commit | `a9d52cd52f439085d5bcb306a8c318cd258878e9` |
| path | `notes/000003-fast-mlkem-mldsa/code` |
| license | MIT or CC0-1.0 (`upstream/LICENSE-MIT`, `upstream/LICENSE-CC0`, from the root of the repository) |

`upstream/` holds unmodified copies of `README.md`, `asm/`, `c/`, `include/` and `tools/loads.awk` from that path. Its
tests, code generators, proofs and Rust crate are not copied. To check the files:

    cd third_party/fastpq/upstream && sha256sum -c --quiet ../upstream.sha256

`Cargo.toml`, `build.rs` and `src/lib.rs` are X1's: package `x1-fastpq`, excluded from the workspace so that
`--workspace` builds do not compile it. It binds stateless verification only. The library also contains ML-KEM, SHA-3,
key generation and signing, which nothing calls.

To update: replace `upstream/` from a new commit, regenerate `upstream.sha256`, record the commit here, compare the
flags in upstream's `Makefile` (not copied here, read it at that commit) with `build.rs`, and repeat the differential tests.

## Build

No network access. It needs gcc or clang and, for the x86_64 assembly build, `awk`. The compiler is `CC`,
`CC_<target>` or the usual cross prefix. The flags are fixed (`-O2` wins over `CFLAGS`), the sources are compiled and
archived in sorted order, and there is no debug information, so the same compiler gives the same library in any
directory. With gcc 14.2 on x86_64 the objects are byte-identical to those of upstream's `make`; to
repeat that comparison, check out upstream at the commit above, since its `Makefile` is not copied here.

Cross builds: a gcc cross compiler (`aarch64-linux-gnu-gcc`) works as is. clang needs its target in the flags, because
`build.rs` turns off the default flags of the `cc` crate and `--target` is one of them; without it clang compiles for
the host (for aarch64 the build then stops at the unsupported option `-ffixed-x18`). For example:

    CC_aarch64_unknown_linux_gnu=clang CFLAGS_aarch64_unknown_linux_gnu=--target=aarch64-linux-gnu

`CFLAGS` is passed on, and the fixed flags follow it. The archiver must accept `rcsD` (GNU or LLVM `ar`).

## At run time

- Stack: 49 KiB for a verification, upstream's largest measured depth (ML-DSA-87, all targets, gcc 13 at `-O2`). The
  150 KiB that `fastpq.h` advises for ML-DSA is for signing, which is not used.
- Floating-point state: a call leaves the exception flags changed (all six set in MXCSR on x86-64, FPSR cleared on
  AArch64) and restores the rest. Rust code does not read these flags.
