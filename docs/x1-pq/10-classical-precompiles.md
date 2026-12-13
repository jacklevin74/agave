# Gap 10: always-on classical signature precompiles and syscalls

Status: **implemented (gate)**. `disable_classical_signature_verifiers` (`D1dApkwM4FkcxB49h4M75f7XLnR9sXQwiGUXVA7snQnX`)
is an **opt-in gate** (`X1_OPT_IN_FEATURES`), off in `FeatureSet::all_enabled` and dev genesis.

## 1. What is open

* The ed25519, secp256k1 and secp256r1 precompiles have no gate (`precompiles/src/lib.rs`, `feature: None`).
* `sol_secp256k1_recover` is always registered (`syscalls/src/lib.rs`).
* On-chain programs use them to authenticate off-chain signers: bridges and oracles (secp256k1 / Ethereum keys),
  passkeys (secp256r1), Ed25519 attestations.
* **What a quantum attacker can do:** forge whatever such a program accepts. It is **program-level** risk. The chain
  stays sound, but funds behind such programs do not.

## 2. Design

The gate, when active:

* **removes the three precompiles** from `verify_if_precompile`, `is_precompile` and `get_precompile`. A transaction
  that calls one runs the program id as an ordinary program, which has no executable code, so the instruction fails
  with `UnsupportedProgramId`. Nothing is silently skipped: the instruction *fails*. It does not pass.
* **unregisters `sol_secp256k1_recover`** at the next program runtime environment, the same way upstream retires
  syscalls (`disable_fees_sysvar` → `sol_get_fees_sysvar`). Programs that import it fail to load from the epoch of
  activation.

The ML-DSA precompile (`x1_mldsa_program`), the ML-DSA account auth and `sol_mldsa_verify` are the post-quantum
replacements, and stay.

Not changed by this gate:

* Transaction signatures (Ed25519) and vote/BLS paths. Those are gaps 1, 5 and 6.
* The curve syscalls stay on. They are group arithmetic and pairings, not signature verifiers.
  * `curve25519` and BLS12-381: `sol_curve_validate_point`, `sol_curve_group_op`, `sol_curve_multiscalar_mul`,
    `sol_curve_decompress` and **`sol_curve_pairing_map`** (`syscalls/src/lib.rs`, "Elliptic Curve Operations"). With
    the pairing map a program can verify BLS signatures on chain.
  * `alt_bn128` (BN254): `sol_alt_bn128_group_op`, `sol_alt_bn128_compression`.
  * They remain because they are general-purpose (ZK proofs, confidential transfers, light clients), and turning them
    off would break programs that do not verify signatures.
  * **On-chain verifiers built from them stay forgeable by a quantum attacker.** That covers BLS signature checks,
    Groth16 and other BN254/BLS12-381 SNARK verifiers, and Ed25519 checks built from curve25519 arithmetic. The name
    `disable_classical_signature_verifiers` covers only the three precompiles and `sol_secp256k1_recover`. Programs
    that rely on pairing-based or discrete-log verifiers must move to `sol_mldsa_verify` or a hash-based or STARK
    verifier; this is a documented risk for program authors.

## 3. Migration plan

1. Publish the gate and an inventory: which deployed programs call the three precompiles (scan the instruction history
   for the program ids) or import `sol_secp256k1_recover` (scan ELF imports).
2. Program authors move to `sol_mldsa_verify` (key in account data) or the ML-DSA precompile.
3. Activate after a long notice period, at an epoch boundary. This is a **breaking** change by design, which is why it
   is opt-in and never activated by dev genesis or `all_enabled`.

## 4. Tests

* `agave-precompiles`: `classical_precompiles_follow_the_disable_gate`. With the gate the three are neither precompiles
  nor verified; without it they are; the ML-DSA ones are unaffected.
* `solana-syscalls`: `secp256k1_recover_unregistered_by_the_disable_gate` checks the program runtime environment's
  registry.
* `solana-runtime`: `test_disable_classical_signature_verifiers`. With the gate a valid ed25519 instruction fails
  (`InstructionError(0, UnsupportedProgramId)`); without it the instruction passes. Dev genesis leaves the gate off.
