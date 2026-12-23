# Implementation

The C library in this directory implements ML-KEM, ML-DSA and SHA-3. The operations are written in C and call routines for Keccak, sampling and polynomial arithmetic, available in portable C and, for eight kinds of core, in assembly. Each of the nine resulting versions of the library is a [target](#targets). Keys, ciphertexts and signatures are in their standard encodings. A key is passed either encoded or precomputed, with its matrix already expanded; in the interface a precomputed key is termed *prepared*. [SOUNDNESS.md](../SOUNDNESS.md) states what the Lean proofs establish about the code.

~~~c
#include "fastpq.h"
unsigned cpu = fastpq_cpu();                      /* once */
fastpq_mlkem768_keygen(cpu, ek, dk, seed);        /* 64 random bytes */
fastpq_mlkem768_encaps(cpu, ct, key, ek, m);      /* 32 random bytes; 0 if ek is rejected */
fastpq_mlkem768_decaps(cpu, key, ct, dk);
~~~

[fastpq.h](include/fastpq.h) and [fastpq_mldsa.h](include/fastpq_mldsa.h) describe each function, the conditions placed on its arguments and what is left after a call fails.

## Use

### Requirements

`make` builds build/libfastpq.a with gcc or clang. The assembly is enabled on x86-64 and little-endian AArch64 with 64-bit pointers, under both ELF and Mach-O. On other platforms, and in builds with `-DFASTPQ_NO_ASM`, the portable code runs. The proofs read the C only as preprocessed for these two architectures with assembly enabled ([limitations](../SOUNDNESS.md#limitations)). The Rust crate in this directory wraps the same sources. It is `no_std`, has no dependencies, and invokes the C compiler from its build script. [REQUIREMENTS.md](../REQUIREMENTS.md) lists versions and install lines.

Other build systems need to pass the options of the [Makefile](Makefile):

- `-fwrapv`, because the proofs assume that signed arithmetic in the portable routines wraps around;
- `-fno-lto` on all files in c/, because inlining across files moves frames out of the stack area that the portable target [clears](#clearing) and beyond the depths that fastpq.h states;
- `-fstack-clash-protection`, as stack frames extend over many pages, plus `--param=stack-clash-protection-guard-size=12` for gcc on AArch64;
- `-ffixed-x18` on AArch64, because the code that [ends each call](#processor-modes) by clearing registers does not clear x18;
- for gcc builds, `-fno-gcse --param=max-cse-insns=1` on target_avx*.c and target_zen.c, which avoid reloads of addresses;
- for these files, [loads.awk](tools/loads.awk) between compiler and assembler, for gcc with `-ffixed-r11 -ffixed-xmm15` and `awk -v fixed=1` ([reason](#loads-in-compiled-code)).

On ELF platforms, a program or shared library that contains the library must be linked with `-Wl,-z,now`, or statically. With lazy binding, the first call of a function like `memcpy` or `memset` runs the dynamic loader, which saves registers, secrets among them, on the stack outside the areas that the library [clears](#clearing). On Ubuntu 24.04, rustc passes the option for programs and shared libraries, gcc only for position-independent programs (its default) and clang for neither. Binding is tested with glibc only; on macOS it is not examined.

On AArch64, any routine that computes Keccak in general registers keeps data in x29, in most cases also in x30, and restores both before it returns. Walking the stack by frame pointers fails if the walk starts inside one of these routines.

Each routine called from C begins with a landing pad; the ELF object files are marked for IBT and shadow stacks on x86-64 and for BTI on AArch64. On the C side the pads come from `-fcf-protection` or `-mbranch-protection=standard`.

### Targets

`fastpq_cpu` returns a number whose low byte names a target and whose higher bits are flags, `FASTPQ_DIT` and `FASTPQ_SB` for the mode DIT and the barrier instruction SB on AArch64. A caller may name any other target that the processor supports by passing `(fastpq_cpu() & ~255) | target`. It must keep the flags, because on AArch64 a bare number from the table runs without [PSTATE.DIT](#processor-modes). On AArch64, features are detected only on Linux and Apple platforms. On other ELF systems `fastpq_cpu` returns neon without flags, and on a core that has DIT the caller must add the flag `FASTPQ_DIT` itself.

| target | `cpu` | selected on | requires | Keccak states |
|---|--:|---|---|--:|
| avx512 | 3 | Intel from Sapphire Rapids | AVX-512 F, BW, DQ, VL, VBMI, VBMI2, VNNI | 8 |
| zen | 7 | AMD from Zen 4 | the same | 8 |
| avx512y | 2 | Intel with AVX-512 before Sapphire Rapids, in 256-bit registers | AVX-512 F, BW, DQ, VL | 4 |
| avx2 | 1 | other x86-64 | AVX2, BMI1, BMI2, POPCNT | 4 |
| neon | 4 | AArch64 without the SHA-3 instructions | | 4 |
| v2 | 8 | Neoverse V2 | SHA3 | 3 |
| apple | 6 | Apple cores | SHA3 | 3 |
| sha3 | 5 | Neoverse V1 and other cores with these instructions | SHA3 | 3 |
| portable | 0 | everything else | | 1 |

The AVX-512 targets also need the features of avx2. The Keccak round of sha3 is tuned for V1 and is [slower than it could be](../writeup/keccak.md#mixing-instructions) on cores that issue more SHA-3 instructions per cycle.

### Memory

The library allocates no heap memory and has no global state. Sizes in the table are in KiB. Stack depths are maxima taken across all targets for builds with gcc 13 at `-O2`, rounded up ([data](../bench/results/stack.tsv), from [stack.sh](../bench/taint/stack.sh)).

| | ML-KEM-512 | 768 | 1024 | ML-DSA-44 | 65 | 87 |
|---|--:|--:|--:|--:|--:|--:|
| stack: key generation | 20 | 25 | 33 | 34 | 38 | 47 |
| stack: encapsulation, verification | 20 | 25 | 33 | 37 | 41 | 49 |
| the same, precomputed key | 16 | 18 | 21 | 24 | 25 | 28 |
| stack: decapsulation, signing | 20 | 25 | 33 | 81 | 105 | 143 |
| the same, precomputed key | 16 | 18 | 21 | 50 | 60 | 71 |
| precomputed public key | 3.4 | 6.8 | 11.3 | 22.6 | 39.9 | 69.1 |
| precomputed private key | 5.5 | 9.9 | 15.4 | 29.1 | 48.8 | 81.3 |

Over the ten builds of `make check-options` (gcc and clang with five sets of options each), the largest depths are 32.1 KiB for ML-KEM and 144.0 KiB for ML-DSA.

### Responsibilities of the caller

- *Inputs and outputs.* The caller checks the lengths of keys, ciphertexts and signatures, aligns precomputed keys and hash states to 64 bytes, which `malloc` does not guarantee, and must not use the outputs of a call that returns 0.
- *Random bytes.* The caller supplies them. The seeds of key generation and the bytes `m` of encapsulation must be secret and drawn afresh for every key and every encapsulation, since a seed determines the private key, and `m` with the public key determines the shared key.
- *Message hashes.* The `_mu` functions take the message representative $\mu$ in place of the message and accept any 64 bytes, so a verifier has to compute $\mu$ from the message and the hash of the public key rather than take it from the sender. For HashML-DSA the caller computes the hash of the message, and the library checks neither the OID nor the digest.
- *Encoded private keys.* They need integrity protection, as the library checks only $H(ek)$ in ML-KEM and the ranges of $s_1$ and $s_2$ in ML-DSA. In ML-DSA a changed $\rho$ leaves the masks for given $\mu$ and $rnd$ as they are but changes the challenges, so two signatures can reveal $s_1$.
- *Stored precomputed keys.* Their layout depends on the target. The library verifies only the tag, the word at the start that records the target and flags for which the key was built, so any stored copy needs integrity protection. A copy may be used only with the build that wrote it, on a processor that supports the target and flags in its tag. A build without that target refuses the key, and calls on a key made without `FASTPQ_DIT` run without DIT on any core.
- *Clearing.* The caller clears the random bytes and the keys, precomputed keys and hash states that it owns.
- *Keys on the heap.* When a neighbouring block is freed, glibc's allocator may speculatively follow the first 32 and the last 8 bytes of a live block as links ([note 000004](../../000004-fast-frodokem/writeup/5-constant-time.md#the-allocator)). That is why a secret key on the heap needs that many unused bytes around it, or memory of its own.

## Secrets

### Control flow and addresses

Branches and addresses depend only on the placement of the buffers, on arguments such as lengths, on public inputs (including the public parts of private keys) and on a small set of values derived from secrets:

- $\rho$ in key generation;
- which half-bytes the samplers for $s_1$ and $s_2$ reject;
- which polynomials of an encoded ML-DSA private key are in range;
- for each signing attempt, the commitment hash $\tilde c$, the first polynomial of $z$ or of the low bits whose check fails, and whether the attempt is accepted and, if so, the signature.

The number of hints affects the control flow only through a single comparison with $\omega$, which also accounts for the bound on $ct_0$. An attempt rejected there reveals that it was rejected, but not how many hints it had. All inputs to verification are regarded as public.

SOUNDNESS.md lists the [permitted leakage](../SOUNDNESS.md#permitted-leakage) of each function, proved for both the assembly and the C text; [tests](../bench/taint/README.md) cover the compiled code of the portable, x86-64 and neon targets. [The chapter on signing](../writeup/signing-time.md) argues that, for a generated ML-DSA key and with the hash modelled as a random oracle, this leakage can be simulated from $\rho$ and $t$.

The portable code additionally requires a constant-time multiplier. Small cores like Cortex-M0 and M3 lack one for 64-bit products; BearSSL maintains [a useful survey](https://www.bearssl.org/ctmul.html) of cores of this kind.

### Processor modes

Except for `fastpq_cpu` and the SHA-3 `init` functions, each call runs between the entry code `fastpq_edge_enter_*` and the exit code `fastpq_edge_leave_*`; a routine used in isolation also needs this pair. On x86-64 the entry code writes 0x1fbf to MXCSR, Intel's mitigation for [MXCSR configuration dependent timing](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/best-practices/mxcsr-configuration-dependent-timing.html) of vector multiplications. On AArch64 it sets PSTATE.DIT, followed by a barrier, and runs only when `FASTPQ_DIT` is present in `cpu`. Builds without assembly do not set any mode.

The exit code restores the previous mode, except for the floating-point exception flags. FPSR is cleared, as saturating instructions write to it. The six flags of MXCSR stay set, so that later calls from the default mode write the value that is already there, since changing MXCSR takes roughly 100 cycles on Intel cores. A caller that clears the flags after every call forces two changes and loses between 178 and 213 cycles on these cores ([data](../bench/results/modes.tsv)); [note 000002](../../000002-fast-p521-p384/writeup/13-constant-time.md#mxcsr-dependent-timing), on P-384 and P-521, measures 162 to 207 for setting and restoring the register.

These modes stop data-dependent prefetchers only on some cores. [GoFetch](https://gofetch.fail) extracted keys from constant-time Kyber and Dilithium on Apple M1. DIT turns the prefetcher off on M3 and, in [our probe](../bench/dmp/README.md), on M4, but not on M1 or M2.

Granite and Emerald Rapids show signs of a milder prefetcher of this kind, which follows eight-byte loads into general registers at a constant stride ([note 000002](../../000002-fast-p521-p384/writeup/13-constant-time.md#granite-and-emerald-rapids), and [our measurement](../bench/ct/README.md#differences) on Emerald Rapids). In that note's measurements it stops in Intel's DOITM mode (tried on Granite Rapids), which only the kernel can set, and under SSBD, a per-thread setting that disables speculative store bypass and that Linux exposes through `prctl`. The compiled C of the assembly targets [avoids such loads](#loads-in-compiled-code), with the exemptions listed there; the library does not set SSBD. Applications on these cores should set it for the entire process, since a load made outside a call can reach a key stored in memory. Our timing tests do not deliberately train this prefetcher.

On a core that speculates past stores, a load can transiently return the word that an earlier store is about to replace. The library has places where that word is secret and the loaded value reaches an address: the samplers for the matrix read public output of Keccak from buffers that held secret output shortly before, and the portable target reloads addresses from stack slots that held secrets. This falls outside the models. Applications should set SSBD, which is meant to disable this bypass. Note 000001 [probes its own binaries](../../000001-threshold-ml-dsa/bench/ct/README.md#secret-words-as-addresses) on eleven cores for secret words used as addresses. With SSBD set, no call shows this on ten of them, but on Zen 2 most cases persist. In the measurements cited [below](#loads-on-zen-3-and-4), SSBD removes an effect that seems to be of this kind on Zen 5 and leaves those on Zen 3 and 4.

The modes do not hide power consumption, which [Hertzbleed](https://www.hertzbleed.com) converts into timing differences.

### Loads on Ice Lake

On Ice Lake, the time of a reload can depend on whether the words passing through its location repeat ([note 000002](../../000002-fast-p521-p384/writeup/13-constant-time.md#reload-timing-on-ice-lake)). The effect appears with [plain loads](../../000002-fast-p521-p384/writeup/13-constant-time.md#avoiding-plain-loads), which are a `pop`, or a `mov` of 64 or 32 bits or a `movzx` of the first byte from a base register plus a constant. It is absent from indexed loads (measured at 64 bits), vector loads and loads folded into another instruction.

The x86-64 assembly never reads a secret by a plain load. The proofs establish this, because under the [leakage model](../lean/models/README.md#leakage) such a load leaks the word that it reads. The compiled C of the four assembly targets is [rewritten](#loads-in-compiled-code), and [taint tracking](../bench/taint/README.md#results) finds no plain load of a secret in it. They do occur in the C library, where glibc's `memcpy` handles pieces of 4 to 15 bytes with plain loads, which matters for SHA-3 output and for confidential messages and contexts in ML-DSA. For these and for the portable target the mitigation is SSBD.

### Loads on Zen 3 and 4

A load on Zen 3 and 4 can transiently return a different word, taken from an earlier entry of the store queue or from another line of the L1 cache with the same set and tag. If that word is secret and the loaded value is used as an address, the timing depends on the secret. [Note 000002](../../000002-fast-p521-p384/writeup/13-constant-time.md#loaded-words-on-zen-3-and-zen-4) measures the effect in calls, takes the store-queue form to be the likelier source there, and finds that neither indexed loads nor SSBD remove it. [Note 000004](../../000004-fast-frodokem/tools/reload/README.md#timing-of-single-loads) times both forms for single loads and measures the tag. On Zen 5 we [measure](../bench/ct/README.md#differences) what seems to be an effect of this kind in one call, which SSBD does remove.

That is why, wherever it can, the code keeps loaded words out of addresses:

- routines that handle secrets fetch addresses and saved registers through vector registers, with 8-byte loads;
- in the avx2, avx512 and zen targets, the wide constants that decide which values the samplers for the matrix, $s_1$ and $s_2$ accept are built from immediates;
- every routine that computes from the challenge the addresses of the loads for the products with $c$ ends in an `lfence`;
- the [Keccak schedules](#schedules) of ML-KEM use no tables of addresses.

The exceptions are the samplers, which load bytes freshly written by Keccak, the loop over the rounds of the single-state avx2 Keccak (`keccak_permute1_avx2`), and the compiled C, which the next section covers.

[Tests](../bench/ct/README.md#stack-positions) with the stack at many positions found no repeatable timing difference on Zen 4 or Zen 3, at limits of 3 to 8 cycles for ML-KEM-768 and 11 to 13 for ML-DSA-65. The positions set up the form that returns a word from another cache line; the store-queue form is exercised only where it arises by chance.

### Loads in compiled code

Compilers spill addresses to the stack and reload them into general registers. gcc 13 and clang 18 emit up to nine such reloads in an operation of ML-KEM-768, and between 20 and 135 in key generation and signing of ML-DSA-65 ([counts](../bench/results/reloads.tsv)). That is why the build of the four x86-64 assembly targets passes the compiler's output through [loads.awk](tools/loads.awk), which sends loads into general registers and flags through a vector register. gcc is told to leave `xmm15` and `r11` to this step; with clang the script uses registers that a function does not name. The exit code clears them with the others. An instruction with a memory operand that has no free general register, or that the script does not know, is followed by an `lfence` instead. The build stops unless all plain loads and indirect jumps are rewritten.

The rule that such loads are rewritten exempts the functions of ML-DSA verification, which see no secret, along with return addresses, string moves, the C library, the portable target and api.c. The loads of api.c come before a call stores secrets, or restore the caller's registers and mode. `make check-loads` runs 256 forms of instructions before and after the step on random states, then disassembles the objects and fails on a load that the step has left.

A build without the step (`make PLAIN_LOADS=1`, a build with sanitizers, or another build system) computes the same results, but is exposed to the effects of the two preceding sections and to prefetchers that follow loads into general registers. We [measure](../bench/ct/README.md#differences) two timing differences of these kinds, and the step removes both. In back-to-back calls the step slows ML-KEM by less than 0.5% and ML-DSA by up to 1.3%, measured relative to a [variant](../writeup/speed.md#method) that also clears less in signing ([data](../bench/results/carried.tsv)). The hashes lose between 1 and 3% at the median.

An `lfence` at the beginning of every routine (`-DFASTP_FENCE`; x86-64, ELF) also keeps reloaded addresses from the routines, but slows ML-KEM-768 by 8 to 21% and ML-DSA-65 by 3 to 9% on Zen 3 and 4 ([data](../bench/results/ideas.tsv)).

### Clearing

At the end of a call, its secrets on the stack are cleared together with the caller-saved registers, provided that symbols are [bound at load time](#requirements). The assembly targets clear their work areas. The portable target clears the stack to the depth that [api.h](c/api.h) gives for each function, as a compiler may spill secrets anywhere in the portable code. The [residue and taint tests](../bench/taint/README.md) check the clearing in builds with `-O1`, `-O2`, `-O3` and `-Os`; at `-O0` the residue test fails. Three limits apply:

- parts of public keys, ciphertexts, messages, contexts, $\mu$ and, after verification, signatures may be left on the stack, which the caller must clear if they are confidential;
- anything the C library leaves in vector registers that the target does not use stays there, for example in registers 16 to 31 and the mask registers when avx2 or portable is forced on an AVX-512 core, and in the upper halves of registers 0 to 15 when portable runs on a core with AVX; values that depend on the secrets also stay in registers 16 to 31 and the mask registers when the portable target, or clang's build of the avx2 target, is compiled for AVX-512 (for example with `-march=native`) and its own code uses them; the [tests](../bench/taint/README.md) of these targets leave those registers out;
- builds without assembly clear registers only on x86-64 and AArch64, and only if their compiler supports `zero_call_used_regs`.

## Structure

The generator, a Python program in gen/, writes the assembly, the tables and the Keccak schedules. The rows follow a suggested reading order.

| files | contents |
|---|---|
| [machine.h](c/machine.h), [machine_dsa.h](c/machine_dsa.h) | specification of the routines: results, ranges of inputs and outputs, and the memory that each may access |
| [keccak_portable.c](c/keccak_portable.c), [kem_portable.c](c/kem_portable.c), [dsa_portable.c](c/dsa_portable.c), [dsa_sample_portable.c](c/dsa_sample_portable.c) | the routines in portable C, which the tests use as the reference |
| [mlkem.inc](c/mlkem.inc), [mldsa.inc](c/mldsa.inc), [sha3.inc](c/sha3.inc) | the operations, compiled for each target and parameter set by [target.inc](c/target.inc); [kem.h](c/kem.h) and [dsa.h](c/dsa.h) hold what the parameter sets share |
| [pool.h](c/pool.h), [plan.py](gen/plan.py), [plan_dsa.py](gen/plan_dsa.py) | multi-state Keccak, and the search that assigns hashes and sampler streams to states and calls (output in c/plans*.h) |
| c/target_*.c, c/*_x86.h, c/*_neon.h, c/dsa_wide.h | the assembly symbols of each target, and how they combine into routines |
| [api.c](c/api.c), [api.h](c/api.h), [edge.h](c/edge.h), [cpu.c](c/cpu.c) | the public functions with their entry and exit code, and the selection of a target |
| [core.py](gen/core.py), [x86.py](gen/x86.py), [a64.py](gen/a64.py), [schedule.py](gen/schedule.py) | the core of the generator: virtual registers, dependencies, register allocation and output; what each instruction reads and writes; scheduling |
| gen/keccak_*.py, kem_*.py, dsa_*.py, edge_*.py | the routines, from which `make gen` writes asm/ |
| [dsa_lanes_x86.py](gen/dsa_lanes_x86.py) | x86-64: vectors annotated with the coefficients that they hold and their ranges |
| [rounds_a64.py](gen/rounds_a64.py), [lone_a64.py](gen/lone_a64.py), [stages_a64.py](gen/stages_a64.py) | AArch64: the Keccak round in vector and general registers, the scalar permutation interleaved with other code, and software pipelining |
| gen/orders, [search.py](tools/search.py), [search_rounds.c](tools/search_rounds.c) | instruction orders and register assignments found by timing, which the generator checks against the dependencies |
| [counts_keccak.py](tools/counts_keccak.py), [counts_arith.py](tools/counts_arith.py) | instruction counts, calls, bounds and line counts quoted on [the front page](../README.md) and in the chapters |
| [formulas.py](tools/formulas.py), [signing.py](tools/signing.py) | numerical checks of the identities in the chapters, and the probabilities that an ML-DSA loop reaches its bound |

### Reading the assembly

Read the unscheduled assembly first. `make check-plain` writes it to build/plain/asm and runs `make check` on it. There each routine has its instructions in the order in which the generator writes them down (`PLAIN=1`), each with the file, line and function of the generator that wrote it; the saving of registers and the return have no such comment. Loops are not pipelined, and a Keccak permutation that asm/ interleaves with arithmetic follows it.

[plain.py](tools/plain.py) compares the two texts. Of the 440 functions, 421 have the same instructions between the same labels, branches and calls, apart from their order, the names of registers, moves between general registers and the saving of registers; which value reaches which instruction is not compared. The others, which it skips, are 11 software-pipelined loops of ML-KEM on AArch64, which have part of an iteration written out before and after the loop, and 8 Keccak functions on AArch64, for which the search also chooses among instructions.

The proofs work from asm/ and do not trust the generator, which nevertheless checks its output. It halts at

- an instruction that its tables lack, an order that breaks a dependency, two values in one register, or a register that is read before it is written;
- flags that pass between instructions that can be separated;
- a call that does not name a register which the called function reads or changes, or that shares a block with a load or store;
- an order that exchanges two accesses to the same bytes.

For the last check, memory under two base registers is taken to be disjoint unless the routine declares otherwise; [addresses.py](gen/addresses.py) follows addresses that derive from one pointer by sums through loops and calls. It assumes that different arguments and loaded pointers are disjoint, runs a loop of unknown length twice, and does not see code that is pipelined or interleaved before scheduling. [core_test.py](gen/core_test.py) plants each of these faults. For ML-KEM, and in the NTTs of ML-DSA, each vector is tagged with a bound that sums are checked against and, except for ML-DSA on AArch64, with the indices of its coefficients, from which tables and shuffles are computed. [plan_test.py](gen/plan_test.py) replays the text of each Keccak schedule against the list of hashes and steps, without the search that found it.

### Go's policy on assembly

[Go's policy](https://go.dev/wiki/AssemblyPolicy) calls for minimal assembly in units of 25 to 75 lines, written by a program and tested against a portable reference. The code follows the policy in structure but departs from it in size. The routines have portable forms under the contracts in machine.h and machine_dsa.h, and the tests compare the routines of every target with these forms. Where a routine spans several functions, the test covers them together. All of asm/ but the macros in asm/include is generated, by 10,000 lines of Python. There are 26,088 instructions in 278 functions for x86-64 and 26,044 in 162 for AArch64, besides the landing pads of the 221 and 122 routines called from C, which the page on the [machine models](../lean/models/README.md) includes. Of the functions, 154 and 78 have at most 75 instructions, while the largest have 843 and 959. The large ones are Keccak rounds, layers of an NTT that keep their coefficients in registers, and routines with an interleaved permutation. The front page gives [the gain from each technique](../README.md#contribution-of-each-technique).

### Unusual usage in the assembly

| | reason given in | checked by |
|---|---|---|
| registers and instruction order chosen by the generator or by a timed search | core.py, rounds_a64.py | check-gen, check-plain, proofs |
| software-pipelined loops; a Keccak permutation interleaved with vector code | stages_a64.py, lone_a64.py, `Job` in dsa_a64.py | routine tests, proofs; check-plain for interleaved code |
| static functions with conventions of their own; entry points that set rax or x3 and jump to a common function | the comments of the functions | `check_calls` and `check_reads` in core.py, routine tests, proofs |
| x29 and x30 hold data | keccak_a64.py, kem_a64.py, dsa_a64.py; [Requirements](#requirements) | routine tests, proofs |
| stores that overlap, or that run into spare bytes | machine.h, machine_dsa.h, the functions that store | routine tests between guard pages, proofs |
| table loads at addresses that depend on which values a sampler accepts, or on the challenge | [Control flow and addresses](#control-flow-and-addresses) | proofs; taint tests on x86-64 |
| on x86-64, addresses and saved registers loaded through vector registers, constants built from immediates, `lfence` | x86.py; [Loads on Zen 3 and 4](#loads-on-zen-3-and-4) | proofs for plain loads; the effect by timing tests |
| MXCSR or DIT set, then a fence or barrier; instructions given by their encodings (`.inst`) | edge_x86.py, edge_a64.py; [Processor modes](#processor-modes) | check-formats; proofs of the mode and of the order, not of the effect on timing |

### Schedules

In the code, a Keccak schedule is referred to as a plan. For ML-KEM-768 encapsulation on avx512, fusing the eleven Keccak calls leaves six routine calls, one in each of the first six lines of this abbreviated listing. For the macros, see pool.h.

~~~c
SEED(4_168, 0xe, RHO, ...) CLEAR(1) RUN(4, 0, 3, 168, H(0), ZEROS) ENTRIES(...)  /* row 0 of the matrix beside blocks 0-2 of H(ek) */
SEED(4_168, 0xe, RHO, ...) RUN(4, 0, 3, 168, H(3), ZEROS) ENTRIES(...)           /* row 1, blocks 3-5 */
SEED(4_168, 0xe, RHO, ...) RUN(4, 0, 2, 168, H(6), ZEROS)                        /* row 2, blocks 6-7 */
RUN(4, 336, 1, 168, H(8), ZEROS) TAKE_H(0, 336) ENTRIES(...)                     /* the padded block */
SEED(8_72, 0x1, M, 0x6) CHAIN1(0, 1, ZEROS) TAKE_G(0, 0)                         /* G(m, H(ek)) */
SEED(4_136, 0x7f, SIGMA, ...) RUN(8, 0, 1, 168, ZEROS, ZEROS) FACTOR(...) ROW_U(...) ROW_V(...)  /* all noise at once */
WIPE(0, 192) ...
~~~

### Names used in the code

| name | meaning |
|---|---|
| slot, pool | one of the Keccak states that a call permutes in parallel; the set of these states |
| stream, chain | output expanded from a short seed (matrix, noise, masks); a serial hash of a long input |
| ride | to compute a stream in the unused slots of the calls that a chain needs |
| lone | a single state, stored as 25 consecutive words |
| woven, carried, `_with` | a single-state permutation in general registers, interleaved with a vector routine; called a job in ML-DSA |
| factor, hat | the right operand of a product, in a representation that depends on the target |
| window, tail | $s$ and $t$ in the forms in which they are multiplied by $c$ |
| whole | a flag: no check has failed and no sampler has run out of bytes |

### Reusing and modifying the code

Any file in asm/ can be used independently of the others, as long as asm/include comes with it. Global symbols are stateless functions that obey the C calling convention, save for any whose comment says otherwise. Their caller must meet the ranges, alignments and spare bytes after buffers given in [machine.h](c/machine.h), [machine_dsa.h](c/machine_dsa.h) and the comments, use the [entry and exit code](#processor-modes), and clear the scratch memory afterwards. Static symbols are internal subroutines.

To fuse routines another way, or to adapt them to a different core, one edits the generator. An edited block loses its order, because orders in gen/orders/*.txt are indexed by a digest of their block. The block is still correct, but `make gen` fails until the stale entry is removed; `tools/search.py SYMBOL` finds a new order (`--within` names a static function that SYMBOL calls). Four environment variables alter the generated code for the [measurement of single techniques](../bench/ideas/README.md): `LISTED` (no searched orders), `WITHOUT` (see plan.py and keccak_x86.py), `FLAT` (no software pipelining in ML-KEM on AArch64), and `WIDE` (adds 512-bit ML-DSA without VBMI). They do not affect `make gen`.

## Tests

| command | test |
|---|---|
| `make check` | on each target that the processor supports: the routines against portable C on random, extreme and boundary inputs, between guard pages, across multiples of 4 GiB and with random values in unused registers; the routines at the bounds of their contracts; the samplers and signing at their limits; the [test vectors](../vectors/README.md) through every function; the [stored inputs of the fuzzers](#comparison-with-aws-lc); rejection of invalid inputs; null pointers for empty strings; messages absorbed in two pieces; calls on a stack filled with bytes that every sampler refuses; keys of targets that the build lacks; overflow of the stack; data left behind by calls; the choice of a target on simulated processors; the places of fences |
| `make check-gen` | asm/, the tables and the schedules are the output of gen/; core_test.py and plan_test.py |
| `make check-plain` | `make check` on the [unscheduled assembly](#reading-the-assembly), which is also compared with asm/ |
| `make check-formats` | LLVM assembles all files for ELF and Mach-O |
| `make check-portable`, `check-sanitize` | `make check` without assembly, and under the address and undefined-behaviour sanitizers |
| `make check-rust`, `check-rust-sanitize` | the vectors through the crate, with and without assembly; the same under the address sanitizer |
| `make check-miri`, `check-miri-faults` | every function of the crate under Miri, with [stand-ins](rust/stubs.py) for the C that are written from the header and use each buffer at its declared length and alignment; Miri or the test finds all 17 [faults](rust/faults.txt) planted in the crate |
| `tests/fuzz/run.sh fuzz SECONDS` | [fuzzing against AWS-LC](#comparison-with-aws-lc) under the sanitizers |
| `tests/record.sh VECTORS SECONDS` | the tests of results and memory on the complete published vectors, the comparison with AWS-LC and fuzzing, as a record in [results](../results) |
| `make check-veneers` | on AArch64 Linux and each target that the processor supports, the tests of results with x16 and x17 overwritten at the entry of every function of the assembly, as a linker's veneer may do |
| `make check-residue`, `check-options`, `check-lto`, `check-binding` | data left behind by calls and the depth of the stack, for one build, for ten and for two with `-flto` in `CFLAGS`, and a control with lazy binding; part of the [tracking of secrets through whole calls](../bench/taint/README.md) |
| `make check-loads` | loads.awk keeps the meaning of each form of instruction, and the compiled C of the x86-64 assembly targets [keeps to its rule](#loads-in-compiled-code) |
| `tests/guards.sh float OUT`, `landing OUT` | `float`: the library has no floating-point arithmetic in ten builds listed in the script; `landing`: the landing pads and the marks of the object files, the vectors of ML-KEM and SHA-3 and a run of ML-DSA on each target with landing pads and a shadow stack checked at each branch, and on AArch64 all tests with BTI enforced and return addresses signed ([tools/ct](../../../tools/ct/landing/README.md)) |
| `make check-imports` | on `*-linux-gnu`, the library imports only `memcpy`, `memmove`, `memset`, `memcmp`, `bcmp`, their checked variants, the stack protector and, in `cpu.c`, `getauxval`; `check-options` repeats this for its ten builds |
| `make check-selects` | in the portable arithmetic of ML-KEM and ML-DSA outside the samplers, clang emits no select, minimum, maximum, absolute value or saturating sum on data and turns no comparison into a number, on six platforms; branches are not read |
| `../check.sh mutants` | [small changes of the code](#mutations) against the tests |

### Mutations

The tests detect 7,441 of 8,220 small changes to the code; no surviving change is known to alter a result of the library on an input that can be found. [tools/mutate](../../../tools/mutate/README.md) draws the changes from every function and table, always includes those that remove a refusal, a wipe or a fence, and defines the classes of survivors in the table. [mutants.toml](../mutants.toml) defines the sets; for each change, [mutants.sh](tools/mutants.sh) runs the tests of the targets that it can affect. A change counts as detected if a test fails or no longer ends (33 cases). The count excludes 330 changes that do not compile and 151 that leave the object code unchanged, including those in code for macOS and for big-endian machines.

| set | changed code | changes | detected | equivalent | unreachable | redundant | performance | elsewhere |
|---|---|--:|--:|--:|--:|--:|--:|--:|
| [x86-64](../results/mutants-x86-64.txt) | asm/x86_64 | 3,702 | 3,408 | 283 | 2 | 0 | 9 | 0 |
| [aarch64](../results/mutants-aarch64.txt) | asm/aarch64 | 1,855 | 1,724 | 130 | 0 | 0 | 1 | 0 |
| [c](../results/mutants-c.txt) | c, without the schedules | 1,978 | 1,774 | 117 | 8 | 16 | 38 | 25 |
| [plans](../results/mutants-plans.txt) | the schedules in c | 620 | 471 | 8 | 1 | 140 | 0 | 0 |
| [rust](../results/mutants-rust.txt) | rust/lib.rs | 65 | 64 | 0 | 0 | 1 | 0 | 0 |

[mutants-survivors.txt](../mutants-survivors.txt) lists every survivor with its class and a reason. The reasons rest on reading the code and, for most changes of the assembly, on computed bounds and traced bits. Most survivors change words of tables that are not read, low bits of the precomputed quotients for multiplications by constants, or wipes of bytes that public output has already overwritten. The 25 changes in the last column pass these tests and are refused by the proofs, the model of C or builds with clang.

The sets of assembly need a processor with AVX-512 VBMI2, or with SHA-3, DIT and SB. The sets c and plans run on both architectures, since some changes show only where a target uses the code. Joining the outcomes needs `MUTANTS` set to a folder: run `check.sh mutants` on one machine, copy the folder to the other and run it there; only the second run passes.

The tests below target faults that random inputs on one processor miss. mutants.toml lists 57 such faults, which are part of every run.

- *Worst-case bounds.* [bounds_kem.c](tests/bounds_kem.c) calls the transforms, rows and compressions of ML-KEM in isolation, on words up to the bound in their contracts. A search drives results up and down, and one stored input gets further than it does; a compression that is a separate routine is fed every value of each word. The portable rows of ML-KEM-1024 get factors near their bound. The rows of ML-DSA get NTTs moved to their bound by multiples of $q$, and matrices chosen so that each layer of the inverse NTT receives values close to the ends of its range. Only these matrices detect 33 of the listed faults, which change quotients in the tables of the rows. The check of $z$ gets values that pack to all zeros or all ones.
- *Limits of samplers.* The inverse of the Keccak permutation gives states for which SampleInBall ends on the last bytes of its second block, or runs out. [limits.c](tests/secrets/limits.c) brings key generation to the limit of the sampler of $s_1$ and $s_2$, and signing to those of SampleInBall and of the attempts, by overwriting intermediate values. Without overwriting anything, it also reaches the limit of the attempts, using keys that put each coefficient of $t_0$ at a randomly chosen end of its range, and inputs found by search (roughly $2^{22}$ tries for ML-DSA-65). Complete calls in which the matrix sampler or SampleInBall in verification runs out are compared only with the [model of C](../lean/models/README.md).
- *Addresses.* Buffers are also placed across multiples of 4 GiB, where a carry out of the low 32 bits is needed. On AArch64 Linux, except under the address sanitizer, these addresses hold a tag in the top byte, which the processor ignores.
- *Other processors.* [processors.c](tests/processors.c) runs the choice of a target on simulated feature registers, on x86-64 and on AArch64 Linux, where it also checks which entry code each set of flags selects.
- *Fences.* Because they change no result, [fences.awk](tests/fences.awk) locates them in the assembly, along with the return or jump at the end of each function. `make check-selects` detects the loss of the barrier `opaque` in machine.h, which keeps compilers from turning masks into branches.
- *Modes and clearing.* The residue test also checks that a call without the flag for DIT leaves that mode unchanged, that the portable target clears the stack as deep as it used it, and that no call goes deeper than fastpq.h allows.

### Comparison with AWS-LC

All nine targets return the same results as AWS-LC 5.12.0 on every input compared, on an x86-64 core with AVX-512 and an AArch64 core with the SHA-3 instructions ([x86-64](../results/differential-x86_64.txt), [AArch64](../results/differential-aarch64.txt)). They also pass all 7,760 published vectors, in builds by gcc and clang with and without the sanitizers; on Zen 4, Zen 5 and Neoverse V2 the builds without sanitizers pass them too ([data](../bench/results/vectors.tsv)).

| test | x86-64 | AArch64 |
|---|--:|--:|
| random keys and messages ([diff.c](../bench/compare/diff.c)), comparisons for each target | 990,000 | 990,000 |
| fuzzing, SHA-3 inputs | 19,658,229 | 25,331,814 |
| fuzzing, ML-KEM inputs | 2,401,797 | 4,483,912 |
| fuzzing, ML-DSA inputs | 774,603 | 967,186 |

The fuzzers in [tests/fuzz](tests/fuzz) run under libFuzzer. An input describes a valid key, ciphertext, signature or message and a few changes to it. AWS-LC computes the results. Each applicable function must return them on all assembly targets of the architecture and, for five of every eight inputs, in portable code. For ML-DSA, AWS-LC works on $\mu$, which the fuzzer computes with AWS-LC's SHAKE256. Since the sanitizers instrument only the C, buffers lie at or near guard pages, and inputs and the bytes next to a buffer are compared after the call.

Random changes to a ciphertext or a signature are weak tests, since almost every one ends in the same rejection. Three constructions get past that rejection to the checks behind it. ML-KEM ciphertexts are made for the changed key, and adding a multiple of 1 or $X$ to $t$ moves the decryption noise to the values where a message bit flips. With $t_1 = 0$, ML-DSA's commitment hash can be computed for any $z$ and any hint bytes, leaving only the checks on $z$ and the hints to decide. Because an attempt's challenge is independent of $s_1$, $s_2$ and $t_0$, a key can be altered so that one coefficient of their product with the challenge reaches its largest value or $\gamma_2$.

Results are not compared in the two cases where the libraries differ by design. This library refuses private keys whose $s_1$ or $s_2$ is out of range, and it gives up after 1,024 signing attempts. The fuzzer checks the key ranges itself. For the attempt limit, it accepts a refusal only if the key was changed and AWS-LC either fails or needs more attempts.

In one run for each fault, starting without stored inputs, the fuzzers found all 33 [planted faults](tests/fuzz/faults.txt), each in at most 127 seconds on 4 cores ([data](../results/fuzz-faults.txt)). `make check` runs 3,447 stored inputs on all targets and compares the results with digests of AWS-LC's. These inputs alone show 24 of the faults.
