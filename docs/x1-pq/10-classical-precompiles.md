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
* The curve syscalls stay on under this gate (a second gate turns them off, §2b). They are group arithmetic and
  pairings, not signature verifiers.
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

## 2b. The second gates (SIGAUDIT GD9 and NC8, phase 16)

Two later opt-in gates (governance-derived ids, `X1_PHASE16_FEATURES`, prerequisite
`disable_classical_signature_verifiers`) remove the rest of the classical surface:

* **`disable_classical_curve_syscalls`** (GD9): `sol_curve_validate_point`, `sol_curve_group_op`,
  `sol_curve_multiscalar_mul`, `sol_curve_decompress`, `sol_curve_pairing_map` (curve25519, secp256r1, BLS12-381),
  `sol_alt_bn128_group_op`, `sol_alt_bn128_compression` (BN254) and `sol_big_mod_exp` (RSA and other modular
  arithmetic) fail when called, with `InvalidAttribute`, before any work or charge. They stay **registered**: a
  program that imports one still loads and deploys, and only fails if it runs the call. Unregistering would instead
  make every such program fail verification at load, including programs that import the symbol but never reach it
  (common with shared crates), and it would force a recompilation of the program cache at activation. There is no
  separate BLS syscall: BLS12-381 goes through the curve syscalls.
* **`disable_classical_zk_elgamal_proof`** (NC8): the `zk-elgamal-proof` builtin refuses every proof instruction
  (`InvalidInstructionData`), whatever the upstream disable / re-enable gates say. `CloseContextState` stays allowed
  (Review 16 S3): it verifies nothing, and the rent of existing proof-context accounts would otherwise be locked. Its proofs (ciphertext validity,
  range proofs, equality) rest on the curve25519 discrete log. A separate gate rather than a new meaning for
  `disable_classical_signature_verifiers`, so a cluster that already activated that one does not change behaviour.
  This **breaks Token-2022 confidential transfers** (they need these proofs). Balances already in confidential form
  can only be moved out by a token program change (a non-confidential withdraw path); plan that before activation.

**Program inventory** (to do before activating either gate, on the target cluster):

| What | How to find it | What breaks |
|---|---|---|
| ELF imports of `sol_curve_*`, `sol_alt_bn128_*`, `sol_big_mod_exp` | for every executable account owned by a BPF loader, read the ELF dynamic symbol table (the `syscalls` section of an SBPF v0-v2 ELF, or the static syscall hashes of v3) and match the names | each call fails |
| Calls of the zk-elgamal-proof program (`ZkE1Gama1Proof11111111111111111111111111111`) | transaction history of the program id, and CPI from Token-2022 (`TokenzQd…`) mints with the confidential transfer extension | confidential transfers, every proof context account |
| Token-2022 mints with `ConfidentialTransferMint`, accounts with `ConfidentialTransferAccount` | `getProgramAccounts` on Token-2022 with the extension type filter | deposits, transfers, withdrawals of confidential balances |
| Light clients, bridges, SNARK verifiers (Groth16 on BN254, BLS signature checks) | ELF imports above, plus the program's own docs | verification |

Known users on the Solana side: Groth16 verifiers (Light Protocol, ZK compression), Wormhole-style guardian checks
use secp256k1 (already covered by `disable_classical_signature_verifiers`), Token-2022 confidential transfers. Each
must move to `sol_mldsa_verify`, a hash-based scheme or a STARK verifier. X1 mainnet has not been scanned in this
branch; the scan is the operator's step 1 below.

Tests: `solana-syscalls` `test_x1_disable_classical_curve_syscalls` (without the gate a valid Edwards point validates;
with it all eight syscalls return `InvalidAttribute`, and they are still in the registry);
`solana-zk-elgamal-proof-program` `test_x1_disable_classical_zk_elgamal_proof` (a valid pubkey-validity proof
verifies without the gate and is refused with it) and `test_x1_close_context_state_under_the_gate` (a context
account is closed by its authority under the gate).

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
