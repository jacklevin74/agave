# Gap 2: vote-account and stake authorities

Status:
* **Vote program: implemented** behind `enable_mldsa_anchor_authority`
  (`HABndsr17XaTERxUZWorQYaMUevc8mRqdzW1yyj999NC`), with tests.
* **Stake: design and operational migration.** The stake program is an external core-BPF binary and is not changed
  here.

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
* An account that was **not** anchored when the attacker arrived is still open. Gap 4 makes anchoring mandatory and
  closes the anchor-first race for new accounts.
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

## 4. Stake authorities (design)

The stake program (`core_bpf_stake-5.1.0.so`, `program-binaries/src/lib.rs:76-78`) is built and audited outside this
repository. Changing its signer checks is out of scope, and a fork of it would have to be maintained by X1.

**Threat.** Forged staker signatures redelegate stake to attacker vote accounts. The supermajority built this way is
real, so no BLS or ML-DSA certificate check catches it.

**What limits it already.**
* Deactivation takes one epoch of cooldown, and activation is rate-limited by the warmup/cooldown rate (9 % of
  effective stake per epoch under v5.1). Moving from < 20 % to > 60 % of stake takes several epochs. That is visible
  on chain: `getVoteAccounts`, epoch stakes and per-vote-account inflows.
* Under `enable_mldsa_finality_checkpoints` (gap 1) every honest validator's checkpoint vote carries its anchored key.
  An attacker that becomes the supermajority through stake still has to sign checkpoints with *its own* anchored keys,
  so there is no forgery, but finality is then genuinely under its control. That is the general stake-takeover
  problem, not a signature problem.

**Plan.**
1. **Use native ML-DSA stake authorities.** The stake program checks signer flags, and an ML-DSA address signs a v1
   transaction through the auth precompile, which sets the flag.
   * Recommend that every staker and withdrawer authority on X1 move to native ML-DSA addresses with `Authorize`
     (signed by the current Ed25519 authority) **before** any credible quantum threat. This is an operator and wallet
     action.
   * Verification still to add: a runtime test that loads `core_bpf_stake` and runs `Authorize`, `Delegate`,
     `Deactivate` and `Withdraw` with an ML-DSA authority. This needs the program binary in the test genesis. It is
     tracked in `README.md`.
2. **Monitoring.** An alert on large per-epoch redelegations (a vote account gaining > x % of stake in one epoch) and on
   stake accounts whose authority is still on-curve Ed25519 (by stake weight).
3. **Optional protocol gate (later).** A runtime rule could count only stake whose stake account authorities are
   native ML-DSA addresses (or that has not been re-authorized/redelegated since a cutoff epoch) in `EpochStakes` once
   activated. It changes leader schedules and voting weights at once, so it needs its own SIMD-style proposal and a
   long notice period. It is not prototyped here.
