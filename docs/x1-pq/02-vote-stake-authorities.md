# Gap 2: vote-account and stake authorities

Status:
* **Vote program: implemented** behind `enable_mldsa_anchor_authority`
  (`HABndsr17XaTERxUZWorQYaMUevc8mRqdzW1yyj999NC`), with tests.
* **Stake: implemented** (phase 2) behind the opt-in gate `require_mldsa_stake_authority`
  (`HbcPN9a6xAhuzt88AfvjkwR16ycFfQBP8xQqEha28PFx`). The program runtime enforces it around every stake-program
  invocation (§4). The stake program itself, an external core-BPF binary, is not changed.

## 1. What was open

* **Vote program.** `UpdateValidatorIdentity` and the full `Withdraw` (close) already need the anchored ML-DSA key
  (`programs/vote/src/vote_processor.rs`, `mldsa_identity_anchor::authorize_end_of_anchor`). Everything else that
  controls the account was guarded only by Ed25519 signer checks (`vote_state/mod.rs:1004-1013`):
  * `Authorize`, `AuthorizeChecked`, `AuthorizeWithSeed`, `AuthorizeCheckedWithSeed`, for the voter, the withdrawer and
    `VoterWithBLS`;
  * `UpdateCommission`, `UpdateCommissionBps`, `UpdateCommissionCollector`;
  * a `Withdraw` that leaves a balance.
* **What a quantum attacker could do with that.** Forge the withdrawer's or the authorized voter's Ed25519 signature
  and then:
  * swap the BLS voter key for one of its own (with a valid PoP), which takes the validator's vote weight **without
    breaking BLS**;
  * take the withdrawer role. That freezes anchor ROTATE, which needs the withdrawer;
  * set the commission to 100 % or move the collectors;
  * drain the account down to the rent-exempt minimum.
* **Stake.** Staker and withdrawer authorities are Ed25519 (`core_bpf_stake-5.1.0.so`). Forged stake authorities can
  redelegate stake to attacker vote accounts and build a *genuine* supermajority.

## 2. The rule (vote program)

With `enable_mldsa_identity_anchor` **and** `enable_mldsa_anchor_authority` active, and the vote account holding an
**active** anchor record:

* the instructions listed above need, **in addition to** the Ed25519 authority the vote program already checks, an
  ML-DSA precompile instruction in the same transaction by the **anchored key**;
* the signature is over the anchor message (`x1_mldsa_program::identity_anchor::anchor_message`, context
  `x1-mldsa-identity-anchor-v1`) with:
  * op `OP_AUTHORITY` (4);
  * the anchored key's level;
  * subject = `authority_subject(instruction data, instruction account keys)`, which is
    `SHA-256("x1-mldsa-anchor-authority-v1" || len || data || keys…)`;
  * the record's position (sequence, anchored slot) and the genesis hash;
* once checked, the record's **sequence advances by one** (`AnchorRecord::bump`). It is written before the instruction
  runs; if the instruction fails, the whole transaction and this write fail together. A signature therefore authorizes
  exactly one instruction, once, on one cluster and one life of the account;
* unanchored accounts, either gate inactive, votes, and the initializations behave as before.

Code:
* `programs/vote/src/mldsa_identity_anchor.rs` (`is_authority_change`, `authorize_authority_change`);
* the hook in `vote_processor.rs` right after the instruction is decoded;
* `mldsa-program/src/identity_anchor.rs` (`OP_AUTHORITY`, `authority_subject`, `authority_message`, `bump`);
* client builder `x1_mldsa_identity::anchor::authority_change_authorization`.

**Why AND, not OR.** The ML-DSA identity key is a hot key: it signs every slot on the validator. Requiring the
withdrawer **and** the anchored key means:
* a quantum attacker (who forges Ed25519 but not ML-DSA) changes nothing;
* someone who steals the validator box (both hot keys) still lacks the cold Ed25519 withdrawer.

Anchor ROTATE keeps needing the withdrawer for the same reason. The "withdrawer takeover blocks ROTATE" lockout from
the audit is closed differently: under this gate the withdrawer of an anchored account can no longer be changed without
the anchored key.

**What remains.**
* An account that was **not** anchored when the attacker arrived is still open to an attacker who holds its withdrawer
  key, or forges an Ed25519 one (a set needs the node identity and the withdrawer): whoever anchors it first decides
  its key. Forging works only before `require_mldsa_identity_anchor`: under that gate the withdrawer of a set must be
  an off-curve (ML-DSA account) signer, so the attacker must hold its ML-DSA key. Gap 4
  makes anchoring mandatory, but it does not close this race for accounts that join later (doc 04, §4). A vote
  account an attacker creates itself for the identity (it chooses the withdrawer) is not a way in for the validator's
  slots: only the vote account that holds the validator's stake counts for them (artifact T1/T2,
  [`IDENTITY-KEYS.md`](../mldsa/IDENTITY-KEYS.md) §6a "The pin").
* **The window after `UpdateValidatorIdentity`.** The anchored key authorizes the change (`OP_CHANGE_IDENTITY`), but
  the change then retires the record. Until the next `OP_SET` the account is Ed25519-only again: no anchored key is
  needed for authority changes. Anchor the new identity (`OP_SET`) immediately after the change.
* The Ed25519 withdrawer is still one of the two factors. Operators can make it PQ too by setting it to a **native
  ML-DSA address** (`enable_mldsa_accounts`). The vote program only checks the signer flag, and the runtime sets that
  flag for an ML-DSA signer of a v1 transaction.

**Cost.** The vote program's flat 2,100 CU. The precompile charges 14,400 CU (ML-DSA-44) or 38,400 CU (ML-DSA-87) for
the signature. Transactions are v1. An ML-DSA-87 authorization needs `enable_tx_v1_8k`.

**Operations.** Changing commission or authorities of an anchored account now needs the validator's ML-DSA identity
key file. `mldsa-cli` gets an `authorize-vote-instruction` command in a follow-up. Until then the builder
`authority_change_authorization` is the API. Each authorization consumes one sequence number: read the record again
before signing the next one.

## 3. Tests

`runtime/src/bank/tests.rs::test_mldsa_anchor_authority_gate` (gate active and inactive):

* unanchored account: Ed25519 alone still works;
* anchored, gate on:
  * Ed25519 alone is refused for `Authorize(Withdrawer)`, `UpdateCommission` and a partial `Withdraw`;
  * a signature by another key, or one for another instruction, is refused;
  * a valid ML-DSA authorization without the Ed25519 signer is refused;
  * each authorized change succeeds and advances the sequence (2, 3, 4);
  * re-using an authorization is refused;
  * after a withdrawer change, the new withdrawer also needs the anchored key;
* gate off: the Ed25519 withdrawer alone still changes everything on an anchored account.

The existing anchor tests (`test_mldsa_identity_anchor_*`) pass unchanged with the new gate active.

## 4. Stake authorities (implemented, `require_mldsa_stake_authority`)

The stake program (`core_bpf_stake-5.1.0.so`, `program-binaries/src/lib.rs:76-78`) is built and audited outside this
repository, so its signer checks are not changed. The rule lives in the **program runtime** instead, around every
invocation of the stake program (`program-runtime/src/x1_stake_authority.rs`, hooked in
`InvokeContext::process_executable_chain`).

**Threat.** Forged staker signatures redelegate stake to attacker vote accounts. The supermajority built this way is
real, so no BLS or ML-DSA certificate check catches it. Forged withdrawer signatures drain the stake.

**Rule (gate active).**
1. **Before the stake program runs**, no instruction account that **signs** and is the staker, withdrawer or lockup
   custodian of a writable stake account of the instruction may be **on-curve**. Otherwise the instruction fails
   with `MissingRequiredSignature`.
   * An on-curve signer can only be an Ed25519 key: native ML-DSA addresses and PDAs are off-curve.
   * A CPI's signer privileges come from transaction signers or PDAs, so a wrapper program cannot launder an Ed25519
     signature either.
   * **Seed authorities (SIGAUDIT GD3).** `AuthorizeWithSeed` and `AuthorizeCheckedWithSeed` are signed by the
     **base** key of a derived authority; the derived address (the stored authority) never signs, so the check above
     does not see the base. Both instructions are refused with `MissingRequiredSignature` when their base account
     (account 1) signs and is on-curve, whatever the stored authority. A seed address of an off-curve base (a native
     ML-DSA address or a PDA) keeps working.
2. **After a successful stake instruction**, no writable stake account of the instruction may hold a staker,
   withdrawer or custodian that the instruction **changed** (or set, on `Initialize`) to an on-curve address.
   Otherwise the instruction fails with `InvalidAccountData`. No new Ed25519-controlled stake can appear, and no
   authority can move back to Ed25519.

This covers every authority-bearing instruction at once, because the rule is about who signs, not which instruction
it is:
* `Authorize*`, `SetLockup*`;
* `Withdraw`, `Delegate`, `Redelegate`, `Deactivate`, `Split`, `Merge`, `MoveStake`, `MoveLamports`;
* every future instruction.

Permissionless instructions (`DeactivateDelinquent`) pass no authority signer and are unaffected. The rule reads
only the instruction's own accounts, in the state the instruction sees, so every node and every replay order reaches
the same result. Top-level instructions and CPI both go through `process_executable_chain`.

**Why not a pre-execution transaction check.** A check in `check_transactions` would read stake accounts outside the
account locks: an earlier transaction of the same block could change the authorities, and the result would depend on
scheduling. It would also miss CPI.

**Migration (before activation).**
* Every staker, withdrawer and custodian moves to a **native ML-DSA address** with `Authorize` / `SetLockup`, signed
  by the current Ed25519 authority.
* **Stake pools are not exempt (external audit M8, section 3 item 4; confirmed by the owner for mainnet).** Only the
  pool program's own PDA authorities keep working: its stake accounts stay usable by the program. The pool's users'
  Ed25519 keys are refused wherever they sign as a stake authority, also through the pool's CPI:
  * depositing a stake account whose authority is the user's Ed25519 wallet (the pool has the wallet sign an
    `Authorize` to the pool) fails;
  * a withdrawal that names the user's Ed25519 wallet as the new authority succeeds but leaves that stake account
    frozen (nothing can sign for it).

  So users' Ed25519 stake deposits and withdrawals are frozen too. Pool users deposit from, and withdraw to, ML-DSA
  addresses. Pools and stake holders must be told well before the gate activates (`docs/mldsa/rollout.md`, advance
  notice), and pool operators should check their flows before activation.
* After activation an account still on Ed25519 authorities is **frozen for good** (review 2 S5): it keeps its
  delegation and earns rewards, but nothing can sign for it. Gap 5's re-key records do **not** help: the rule refuses
  every on-curve authority signer and never reads a re-key record. Unfreezing would need a rule that accepts a
  re-keyed authority with its ML-DSA authorization (later work), so the move must happen before activation.
* An **uninitialized** stake-owned account has no authorities, so its own on-curve key signing a `Withdraw` passes both
  rules (as upstream: such an account holds only what was sent to it).
* Activation check (operational): a scan of stake accounts with on-curve authorities, by stake weight.

**Limits.**
* **PDAs.** An off-curve authority is taken as ML-DSA controlled, but the rule cannot tell a PDA from a native ML-DSA
  address (both are off-curve). A program that holds stake under a PDA authority is as secure as that program and
  its upgrade authority: an Ed25519 upgrade authority (unless re-keyed, or a native ML-DSA address) can replace the
  program and sign for the PDA. That is a property of the program, chosen by the account's owner, not of a
  signature.
* The gate does not reweigh existing stake. Stake moved by a forger *before* activation stays where it is. The
  rate-limited warmup and cooldown (9 % of effective stake per epoch) and the visibility of large redelegations
  still matter until then.
* With `enable_mldsa_finality_checkpoints` (gap 1), an attacker that gains a real supermajority through stake still
  signs checkpoints with its own anchored keys. That is a genuine stake takeover, not a forgery.

**Tests.**
* `solana-program-runtime`:
  * `x1_stake_authority::tests::layout_matches_the_stake_interface`: the raw offsets agree with `StakeStateV2`
    (bincode).
  * `ed25519_authority_refused_top_level_and_through_cpi`: a mock stake program at the stake program id, invoked
    top-level and through a caller program's CPI. An Ed25519 authority signer is refused; ML-DSA/PDA authorities and
    unrelated Ed25519 signers pass. Setting an on-curve withdrawer is refused, an off-curve one is not, and nothing
    changes without the gate.
  * `ed25519_seed_base_refused_top_level_and_through_cpi` (SIGAUDIT GD3): both seed-authorize instructions (tags
    checked against `StakeInstruction`) with an on-curve base are refused, with an off-curve base pass, and nothing
    changes without the gate; `Authorize` with an unrelated on-curve signer passes. Fails without the seed rule.
* `solana-runtime`: `test_require_mldsa_stake_authority`, gate on and off, against the **real** core-BPF stake
  program loaded in the test genesis:
  * Ed25519 `Deactivate` and `Withdraw` are refused (`MissingRequiredSignature`);
  * ML-DSA `Deactivate` (v1 transaction, native ML-DSA fee payer and authority) works;
  * handing the withdrawer to an Ed25519 key is refused (`InvalidAccountData`);
  * the Ed25519 base of a seed authority moving the withdrawer to an off-curve address with `AuthorizeWithSeed` is
    refused (`MissingRequiredSignature`); without the gate the real program accepts it (the bypass the rule closes);
  * creating a stake account with Ed25519 authorities is refused, and one with ML-DSA authorities is created.
