# X1 post-quantum gaps (PR #3 signature audit follow-up)

This index covers the ten classical-signature gaps found by the PR #3 signature audit, and two corrections:

* **A:** the gossip binding is wired into consensus;
* **B:** an activation plan for the ML-DSA gates.

The consensus rules of this work sit behind feature gates, except the vote-fee rule, which follows `alpenglow` (the
Alpenglow genesis certificate) and has no X1 gate. Some local rules come with the binary (such as the gossip chunk
filter, the startup hold of duplicate ContactInfos, repair responses for the node's own leader slots and the refusal
to start on v4.1-only features), and the anchor pin changes the rule of an existing gate
(`enable_mldsa_slot_signatures`). On a new cluster, the only target (owner decision of 2026-12-17,
[`rollout.md`](../mldsa/rollout.md) "Target cluster and release plan"), every node runs all of them from genesis, so
they cannot split it. On an existing cluster they can differ from the base binary. The list is in
[`rollout.md`](../mldsa/rollout.md) "Not gated: what changes with the binary" (review item #12).

Status key:
* **implemented:** wired into the validator/runtime behind its gate, with tests;
* **prototyped:** standalone, tested code (mostly the `x1-mldsa-pq` crate) and a gate that is declared but not read
  yet;
* **design:** a document only.

| # | gap | status | gate | doc | code |
|---|---|---|---|---|---|
| 1 | Votor BLS certificates | implemented and **enforced** (hybrid: ML-DSA finality checkpoints every 900 slots, 60 % stake; signed on rooting, fragmented over Votor QUIC datagrams, verified; opt-in). While active, RPC `finalized` and advertised SnapshotHashes stop at the latest PQ-final checkpoint and freeze on a halt; rooting follows BLS; rate-limited catch-up for nodes that missed the votes (doc 01 §6, items 7 to 9). Checkpoints run only with the anchor gate and ≥ 80 % of the stake anchored (item 11). Opt-in `enable_mldsa_checkpoint_consensus` binds Votor: 64-slot interval, no vote or root while halted, rooting capped 8 intervals past the newest own checkpoint certified by 60 % of its epoch's stake (SIMD-0772 owner decision 4: the two-epoch and epoch-gap rules never stop rooting), no vote off the certified chain (item 10). SIMD-0772 safety rules (item 13): frozen per-epoch records, 60 % of the stake in the block's epoch and in the next by vote accounts admitted in both under the same node identity (signatures checked against the block epoch's anchored key; a key rotated between the two epochs still counts), each vote signed over its voter's node identity, the epoch-gap rule with persistence and restart cap, a durable last PQ vote per identity, an explicit BLS fallback below the margin (RPC `getX1PqFinality`) | `enable_mldsa_finality_checkpoints` | [01](01-votor-certificates.md) | `votor/src/pq_checkpoint.rs`, `x1_mldsa_pq::{committee, finality, fragment}` |
| 2 | Vote / stake authorities not anchor-gated | implemented: vote program (anchored key); stake (program runtime: no Ed25519 stake authority, top-level or CPI) | `enable_mldsa_anchor_authority`, `require_mldsa_stake_authority` | [02](02-vote-stake-authorities.md) | `programs/vote/src/mldsa_identity_anchor.rs`, `program-runtime/src/x1_stake_authority.rs` |
| 3 | BLS key derived from the Ed25519 voter signature | implemented (`--authorized-voter-bls-keypair`; no gate, local) | — | [03](03-bls-key-derivation.md) | `votor/src/voting_utils.rs` |
| 4 | Optional anchoring, anchor-first lockout | implemented (opt-in gate) | `require_mldsa_identity_anchor` | [04](04-mandatory-anchoring.md) | `ledger` replay rule, vote program `OP_SET` |
| 5 | User transactions / fee payers on Ed25519 | implemented: re-key program (register / replace commitments), re-key auth entries verified by sigverify, sunset check in the bank (no fee on refusal); opt-in | `enable_mldsa_account_rekey`, `require_mldsa_rekey_signature` | [05](05-user-transactions.md) | `programs/mldsa-rekey`, `x1_mldsa_account`, `Bank::check_rekeyed_signers` |
| 6 | Shreds: Ed25519 at ingest, ML-DSA at replay | step 1 implemented: no insert-time dead mark for an anchored leader's slot without an ML-DSA equivocation proof; replay builds proofs from verified slot signatures; opt-in. Step 2 implemented (phases 3 and 4, own gate): the leader ML-DSA-signs **every** data FEC set root and sends it on the shred path (3 / 5 packets ≤ 1,232 B per turbine tree, relayed down the FEC set's data and coding trees after each hop verifies it; not Votor, whose vote budget is untouched); shred sigverify verifies each signature, holds a signing leader's turbine shreds of a set until it or the next set is verified (never released unchecked before the slot's expected end, projected from verified signatures of that slot or earlier ones and the root; caps drop, never pass) and drops, before retransmit and insertion, shreds of a FEC set whose verified root differs and sets past the leader's last; unsigned leaders pass (rollout); a slot the cluster certified a block for is released (review 3 M2) | `enable_mldsa_shred_equivocation_proofs`, `enable_mldsa_fec_signatures` | [06](06-shreds.md) | `ledger/src/{mldsa_shred_guard,mldsa_fec_roots}.rs`, `x1_mldsa_pq::{slot_equivocation, fec_signature}`, `turbine/src/{sigverify_shreds,x1_fec_ingest,retransmit_stage}.rs`, `turbine/src/broadcast_stage/x1_fec_signer.rs` |
| 7 | Gossip CRDS | implemented: anchored validators attest ContactInfo / SnapshotHashes (chunked gossip values); gossip inserts those values of anchored origins only with a verified attestation; opt-in (new gossip value type) | `enable_mldsa_crds_attestation` | [07](07-gossip-crds.md) | `gossip/src/mldsa_crds_attestation.rs`, `core/src/mldsa_identity_service.rs` |
| 8 | QUIC/TLS identities | implemented, opt-in: an anchored client attests each QUIC connection over the TLS exporter (TPU / TPU-forward give its stake, TPU-vote and the Votor transport admit it, only with a valid attestation, once 95 % of the stake has a verified CRDS attestation: section 3 item 2, doc 08 §5.2; before that a refusal is counted and the connection served as upstream); phase 3: anchored servers attest each session to staked clients and anchored clients send nothing before verifying it; hybrid X25519MLKEM768 key exchange on every QUIC endpoint (in-tree group, ML-KEM-768 from AWS-LC) | `enable_mldsa_peer_attestation`, `enable_mldsa_server_attestation`, `enable_mlkem_hybrid_kex` | [08](08-quic-tls.md) | `x1_mldsa_pq::peer_attestation`, `solana_tls_utils::x1_hybrid_kex`, `streamer/src/nonblocking/quic.rs`, `votor-transport/src/{server,client}.rs`, `tpu-client-next/src/connection_worker.rs` |
| 9 | Repair / ping-pong | implemented: anchored requesters send one ML-DSA session grant per server and a 32-byte hash-chain token with each repair request; servers give an anchored requester's request its stake and whitelisting only with a valid token; opt-in (wire envelope). Phase 3: ML-DSA ping/pong and ping gating, a grant is verified only from an address where its requester answered a repair ping (Ed25519 or ML-DSA) | `enable_mldsa_repair_sessions`, `enable_mldsa_repair_ping` | [09](09-repair.md) | `x1_mldsa_pq::repair_session`, `core/src/repair/serve_repair.rs` |
| 10 | Always-on classical precompiles / syscalls | implemented (opt-in gate) | `disable_classical_signature_verifiers` | [10](10-classical-precompiles.md) | `precompiles`, `syscalls` |
| A | Gossip binding unused by consensus | implemented (replay checks unanchored leaders' slot signer against the binding) | `enforce_mldsa_identity_binding` | [A](A-binding-in-consensus.md) | `core` replay, `MlDsaIdentityCache::check_slot_signer` |
| B | Activation plan | done: this document (below), `X1_OPT_IN_FEATURES`, `genesis_utils::activate_x1_pq_features` (test `test_x1_opt_in_features_need_explicit_activation`) | — | here | `feature-set`, `runtime/src/genesis_utils.rs` |

## Gates

The new gates. Keypairs are held off-repo by the X1 dev team.

| gate | pubkey | kind |
|---|---|---|
| `enable_mldsa_finality_checkpoints` | `CtKiGvHW3wU8soDu7pduzQ8rdijwxpXZXuhR7VAjLqV5` | **opt-in** (new traffic; PQ finality tracking) |
| `enable_mldsa_anchor_authority` | `HABndsr17XaTERxUZWorQYaMUevc8mRqdzW1yyj999NC` | additive |
| `require_mldsa_identity_anchor` | `Hot6kgo7tgx7eKVo9XCpoddXvebBgb4mcJx99bQgRuai` | **opt-in** (restrictive) |
| `enable_mldsa_account_rekey` | `DUknCRDU52VjBJjT4dBhJbGcV7ciAyL3cVHME6ypEqC9` | **opt-in** (adds the re-key builtin) |
| `require_mldsa_rekey_signature` | `BjWf6tnYETv5X6ohbpVLFuTtL51VnntniWTZkEiXVX7X` | **opt-in** (restrictive: re-key sunset) |
| `enable_mldsa_shred_equivocation_proofs` | `ECRxonyvyNpTEv2NeMp3Z3P3RqzE2T2hVWLBrwQiksD4` | **opt-in** (changes when slots are marked dead) |
| `enable_mldsa_crds_attestation` | `4ZfT6SrAYp8X4Cupvz4tRgdmNntr6qmshaJNMu7Mfojt` | **opt-in** (new gossip value type; refuses unattested values) |
| `enable_mldsa_peer_attestation` | `8te86DRJ54mHGnaHWNuxqHt53on1EBHf1soHvwu7K2dE` | **opt-in** (anchored QUIC clients must attest) |
| `enable_mldsa_repair_sessions` | `9XEMQuuMpLRxEJppPR6qWzR16147nBPxxnuuKy2j3Jfr` | **opt-in** (repair request envelope; unauthenticated anchored requests served as unstaked) |
| `disable_classical_signature_verifiers` | `D1dApkwM4FkcxB49h4M75f7XLnR9sXQwiGUXVA7snQnX` | **opt-in** (breaking for programs) |
| `enforce_mldsa_identity_binding` | `FfQwGNwncEPGCZ3Pytv7y8U4T3WnmVeJboTh6AZD2HTJ` | **opt-in** (restrictive, local) |
| `require_mldsa_stake_authority` | `HbcPN9a6xAhuzt88AfvjkwR16ycFfQBP8xQqEha28PFx` | **opt-in** (restrictive: freezes Ed25519-controlled stake) |

**Opt-in gates** (`agave_feature_set::X1_OPT_IN_FEATURES`) refuse something that works today. They are left out of
`FeatureSet::all_enabled()` and of dev genesis (`solana-genesis`, `activate_all_features`), so test suites,
`solana-test-validator`, local clusters and existing dev setups keep today's behaviour. A cluster activates them
deliberately: with the feature CLI on a live cluster, or at genesis with `genesis_utils::activate_x1_pq_features`.

## Feature activation without Ed25519 (SIGAUDIT NC1)

A gate activates when an account owned by the feature program exists at its id. Creating one at an on-curve id needs
the id's Ed25519 signature, which a quantum attacker can forge: anyone who can do that can activate any dormant gate
(upstream or X1). Fix, `agave_feature_set::x1_feature_governance`, `solana_runtime::x1_feature_governance`:

* **Governance key.** An ML-DSA-44 key whose native ML-DSA address (`x1_feature_governance::GOVERNANCE`, off-curve)
  only an ML-DSA signature can act for. **Phase 16:** `GOVERNANCE` is `3yTF4TXXTbMnLngCAsdNq3dHCBk3vEVqgVRA7WFaUqLL`,
  the address of an ML-DSA-44 key generated for this branch (the key file is held on the build box, outside the
  repository); every governance-derived id below was re-derived for it. **This address is a placeholder for test
  clusters and must be replaced before a real genesis** (owner decision D4, [rollout](../mldsa/rollout.md)): the owner
  generates a fresh governance key offline, its address goes into `GOVERNANCE`, every governance-derived id is
  re-derived for it (below) and `GOVERNANCE_IS_PLACEHOLDER` is set to false. Moving the branch key to offline or HSM
  custody does not replace it. Whoever holds this one key can activate every governance-derived gate on any chain running this
  code, `require_mldsa_feature_governance` included (one epoch at a time, as `X1_GATE_PREREQUISITES` allow; the
  governance transactions need `enable_mldsa_accounts` and `enable_tx_v1_8k`). Once that gate is active they also
  decide every other activation: nothing else activates unless they approve it, upstream or X1. One governance
  transaction is enough, and an approval cannot be revoked. If the key is lost on such a chain, nothing more can be
  activated there. The address is a compile-time constant with no on-chain way to change it, and every
  governance-derived id is derived from it, so **the key can be replaced only before a chain uses it**: for a
  `--activate-x1-pq-features` genesis, which activates the governance gate at slot 0, that means before genesis. On a
  running chain a new address would change the ids of gates already active there; that is not a key rotation. To set
  the address for a new chain, put it in `GOVERNANCE` and re-derive the ids
  (`cargo test -p solana-runtime --lib print_governance_feature_ids -- --ignored` with
  `X1_GOVERNANCE_ADDRESS=<address>`, or `mldsa-cli governance ids --address <address>`; both need the address only).
  `GOVERNANCE_IS_PLACEHOLDER` (Review 15 S1) is true until that replacement (PR4 e2e S1): `solana-genesis
  --activate-x1-pq-features` refuses to run while it is true, unless `--x1-allow-placeholder-governance` is also
  passed, which test clusters do (with a warning); the ignored test `governance_address_is_set` checks it before a
  release. The governance
  transactions are built with `mldsa-cli governance activate` (a governance-derived gate) and `mldsa-cli governance
  approve` (any other feature id; it refuses unless the feature account exists and is pending). Each is about 4.1 KB
  (ML-DSA-44 auth entry plus `create_account_with_seed`), over the 4096-byte v1 limit, so `enable_tx_v1_8k` is a
  prerequisite of `require_mldsa_feature_governance` (`X1_GATE_PREREQUISITES`) and must be active before any
  governance transaction.
* **New and reissued ids.** The gates added for the signature audit (`require_mldsa_feature_governance`,
  `enable_mldsa_checkpoint_consensus`, `require_mldsa_transaction_signers`) and a reissued id of every earlier X1
  opt-in gate (`agave_feature_set::x1_reissued`, pairs in `X1_REISSUED_FEATURES`) are `create_with_seed(GOVERNANCE,
  seed, feature program)` addresses chosen off-curve. Only a v1 transaction signed by the governance key creates them
  (`activation_instruction`: `create_account_with_seed`, base and fee payer `GOVERNANCE`). A gate is active once its
  original or its reissued id is; the runtime activates the original with the reissued one (same slot, same hooks).
  The original ids stay valid, so clusters that activated them keep them.
* **Approval** (`require_mldsa_feature_governance`, opt-in). Once active, a pending feature account at any id outside
  `X1_GOVERNANCE_FEATURES` (every upstream gate, the original X1 ids) activates only if the governance key approved
  it. Being off-curve does not exempt an id (artifact T12): 21 other declared ids are off-curve too, 20 of them from
  upstream. How they were derived is not known (some are placeholder names); if from a seed or program address, the
  authority behind them may be classical. The approval is an account owned by the feature id at its approval
  address, the first off-curve `create_with_seed(GOVERNANCE, "x1-feature-approval/<n>", feature id)`
  (`approval_instruction`). Otherwise it stays pending. A squatter who funds the approval address first
  makes a system account, which does not count. `create_account_with_seed` fails on such a pre-funded address, so
  `mldsa-cli governance activate / approve` read the target first (Review 16 M3): absent, they create it; a system
  account without data, they top it up to rent exemption and `allocate_with_seed` it (which also assigns it); already
  owned by the intended owner, they report that and stop. Test `test_x1_cli_governance_pre_funded_targets`.
  Approvals cannot be revoked and are not tied to a pending account: **approve only an existing pending account**
  whose creator and purpose are known. `Bank::compute_pending_activation_slot` still answers "next epoch" for a gate
  held by governance or by the anchor-stake guard (Review 15 nit 8).
* **Pinned bank hashes** do not change: with the governance gate inactive and no reissued id created, activation is
  as before (tests `test_bank_hash_consistency`, `test_x1_feature_governance` gate-off case).
* Genesis (`activate_x1_pq_features`, `--activate-x1-pq-features`) activates the original ids, not the reissued
  aliases.
* **Order.** Activate `require_mldsa_feature_governance` itself through its governance-derived id, as the first X1
  gate after the governance address is set. After that, every activation at an id outside `X1_GOVERNANCE_FEATURES`
  (upstream or X1, on-curve or off-curve) needs an approval transaction too. It applies from the boundary at which it
  activates itself (Review 15 S2): such a pending account created in that epoch without approval does not activate
  alongside it. Until that boundary, pending accounts activate as upstream.
* Tests: `x1_feature_governance::tests` (derived ids off-curve and in `X1_OPT_IN_FEATURES`, approval address and
  owner checks, every original X1 id on-curve and in need of an approval, only `X1_GOVERNANCE_FEATURES` exempt:
  every other declared id, `alpenglow_fast_leader_handover` and the other off-curve ones included, needs one),
  `bank::tests::test_x1_feature_governance` (approval needed only under the gate, also for an upstream off-curve id,
  wrong owner refused, reissued id activates the original), `test_x1_feature_governance_transactions` (a test
  governance key creates a feature account and an approval with v1 transactions).

**X1 v4.1 ids** (external audit R2-M1). Every gate shared with X1 v4.1 uses v4.1's id (`alpenglow` `Akbg7s…`,
`enable_tx_v1` `4uvXM3…`, 111 gates in all). The 12 v4.1 gates this version does not implement
(`agave_feature_set::X1_V41_ONLY_FEATURES`: `vote_min_stake_*_xnt`, `enable_native_mint_wrap_account`,
`committed_update`, ...) are not ported; a validator refuses to start on a chain with a feature account for any of
them (`Bank::x1_unimplemented_v41_features`). These ids are ordinary keypair addresses, so anyone who can sign for
one (or forge its Ed25519 signature) can create a pending account there and stop every node that restarts (Review 15
M4). Therefore, with `require_mldsa_feature_governance` active, a pending account without the governance approval
(it never activates) does not count; and the operator can allow an id after checking that it is not and will not be
activated on the cluster (`--x1-allow-unimplemented-v41-feature ID`, repeatable; logged as a warning).

**MF5, closed: not ported, the target is a new cluster (owner decision, NEXT-REVIEW D1).** This version is meant for
a **new** cluster, not for the existing X1 mainnet or testnet; `vote_min_stake_1_xnt` is not ported. Checked on
2026-12-14: four of the 12 v4.1-only gates are **active** on X1 mainnet and testnet (`vote_min_stake_1_xnt`,
`enable_transaction_loading_failure_fees`, `enable_native_mint_wrap_account`, `committed_update`), so this binary
refuses to start there. The flag is **not** the answer on those chains: `vote_min_stake_1_xnt` is a v4.1 consensus rule
(fee-exempt vote admission) this version does not have, so until the Alpenglow genesis certificate (after which no
vote is exempt) bank hashes can differ. The other three look built in or one-off, but that is not proven. Running this
version on an existing chain would need the rule ported (or shown unnecessary on the chosen upgrade path) first. The
flag is only for an id that has an account but is not and will not be active (Review 15 M4: a pending account anyone
can create).

**Operator tooling (SIGAUDIT NC6, phase 16).** Every authorization the gates demand has a command:

| Need | Command | Gate that needs it |
|---|---|---|
| Voter, withdrawer, voter with BLS key, commission, partial withdraw of an anchored vote account | `mldsa-cli vote authorize / authorize-bls / commission / withdraw` (`--key` = anchored identity key; the authority as `--authority` Ed25519 or `--authority-mldsa` native ML-DSA account) | `enable_mldsa_anchor_authority`, `require_mldsa_identity_anchor` |
| Identity anchor set and rotate, identity change, close | `mldsa-cli identity-anchor [--new-key]`, `identity-change`, `vote-close`; the withdrawer as `--withdrawer` (Ed25519, `--payer` pays), `--withdrawer-mldsa` (native ML-DSA account, signs and pays; what `require_mldsa_identity_anchor` demands for `OP_SET` and an anchored identity change) or `--withdrawer` with `--withdrawer-rekey-key` (re-keyed Ed25519 withdrawer) | `enable_mldsa_identity_anchor`, `require_mldsa_identity_anchor` |
| Stake authorize, delegate, deactivate, withdraw by a native ML-DSA authority | `mldsa-cli stake authorize / delegate / deactivate / withdraw --authority-mldsa <key>` | `require_mldsa_stake_authority` |
| Re-key record register, replace, a transfer under the sunset | `mldsa-cli rekey register / replace / transfer / show` | `enable_mldsa_account_rekey`, `require_mldsa_rekey_signature` |
| Standalone BLS voting key | `mldsa-cli bls keygen`, `vote authorize-bls`, `--authorized-voter-bls-keypair` | `require_standalone_bls_vote_key` (GD8) |
| Governance activation and approval | `mldsa-cli governance activate / approve / ids`; `--offline` to sign on an air-gapped machine, `mldsa-cli send-raw` to submit | `require_mldsa_feature_governance` |
| Load keys into a running validator | `agave-validator authorized-voter add-bls <file>` (admin RPC `addAuthorizedVoterBls`), `agave-validator authorized-voter set-mldsa-identity <file> [--next <file>]` (admin RPC `setMldsaIdentity`: refused unless a key opens one of the node identity's anchors, active or under `require_mldsa_identity_anchor` retired: the record of its most staked vote account or of any vote account staked for it in the current or next epoch, else of the configured vote account; the identity service re-signs its binding and attestations); `agave-validator set-identity [--mldsa-identity <file> [--mldsa-identity-next <file>]] [--skip-mldsa-identity-check]` (with `enable_mldsa_slot_signatures` and `enable_mldsa_identity_anchor` active, switching to an anchored identity is refused unless the configured or given keys open every anchor replay checks for it: the record of each vote account staked for it in the current or next epoch, of its most staked account, and of the configured account) | all |

Details and limits (Review 16):

* **Authorities.** `vote` and `stake` take the current authority as `--authority` (Ed25519; `--payer` may pay),
  `--authority-mldsa` (native ML-DSA account; it pays) or `--authority` with `--rekey-key` (an Ed25519 authority with a
  re-key record, under `require_mldsa_rekey_signature`: it pays and the committed key signs the auth entry). `vote
  authorize` takes the new authority as `--new-authority <address>` or `--new-authority-mldsa <key file>` (the address
  is derived from the key, so a typo cannot hand the account to nobody).
* **Not built** (S7): `UpdateCommissionBps`, `UpdateCommissionCollector` and the `AuthorizeChecked` / `WithSeed`
  variants of the vote program, which `enable_mldsa_anchor_authority` also covers on an anchored account; stake
  split, merge, set-lockup, move-stake and custodian operations. `vote withdraw` of the whole balance is refused: a
  close is authorized as `OP_CLOSE`, use `vote-close`.
* **Offline signing** (S21). `governance activate / approve --offline` sign without any RPC call (`--blockhash`,
  `--lamports`, `--dry-run`; `--target-lamports` if the target was pre-funded). `vote`, `stake`, `rekey`,
  `identity-anchor`, `identity-change` and `vote-close` take `--blockhash` and `--dry-run` but still read the vote
  account (record position, balance) and the genesis hash over RPC; run them against an RPC node, from the machine
  that holds the keys.
* **One auth entry per transaction** (S5: `MAX_AUTH_ENTRIES = 1`). A transaction carries at most one native ML-DSA or
  re-keyed signer. Under `require_mldsa_transaction_signers` every signer must be one, so the two-signer flows
  (`OP_SET` and rotation: identity and withdrawer; `UpdateValidatorIdentity`: withdrawer and new identity; vote
  account creation; a `--payer` other than the authority) cannot be signed: **anchors and node identities are frozen
  once that gate is active.** Rotate keys and change identities before activating it.
* **Size** (S6). Two ML-DSA-87 signatures with their keys (an -87 anchor key and a native -87 withdrawer) do not fit
  in one 12,288-byte transaction (`enable_tx_v1_12k`). One ML-DSA-87 plus one ML-DSA-44 is over the 8,192-byte cap of `enable_tx_v1_8k` and may fit
  under `enable_tx_v1_12k` (not measured). `vote authorize --kind withdrawer` still refuses
  to make an off-curve address the withdrawer of an account anchored with ML-DSA-87 (`--force` overrides): rotate the
  anchor to an ML-DSA-44 key first.
* `run_vote` asks for `--key` on any anchored account, also while `enable_mldsa_anchor_authority` is inactive (nit
  12); `vote authorize --kind voter` fails on an account with a BLS key (`InvalidInstructionData`): use
  `authorize-bls`.
* Hardware wallets stay Ed25519 only.

Tests: `x1-mldsa-cli` `authority::tests` (each authorization signs exactly the instruction at the record's position;
stake operations by a native authority; the re-key proof of possession and replacement signature verify; a re-keyed
authority with a co-signer), `bls::tests`, `governance::tests` (pre-funded targets, prerequisites); `solana-runtime`
`test_x1_cli_anchor_ops_with_mldsa_withdrawer` (under `require_mldsa_identity_anchor`, set, rotate, identity change and
close with the transactions the CLI builds and its default limits) and `test_x1_cli_governance_pre_funded_targets`;
`agave-validator` `test_x1_add_bls_keypair_and_set_mldsa_identity`; `solana-core` `identity_keys_replaced_at_run_time`.

**Offline governance key** (Review 16 S2). Online, without the key: check that the gate's prerequisites are active
and whether its id (`mldsa-cli governance ids`) holds lamports (`solana account <id>`), and take a recent blockhash
(`getLatestBlockhash`). On the air-gapped machine: `mldsa-cli
governance activate --key <file> --feature <gate> --offline --blockhash <hash> --lamports <rent> [--target-lamports
<n>] --dry-run --skip-prerequisite-check` prints the base64 transaction. Back online: `mldsa-cli send-raw <base64>`
(or `@file`). The blockhash expires after about 150 slots (one to two minutes), so the transfer between machines must
be quick; these commands do not support durable nonces. Approvals work the same way (`governance approve
--feature-id <id> --offline ...`).

**Prerequisites** (Review 16 S1). `governance activate` refuses a gate whose prerequisites (`X1_GATE_PREREQUISITES`,
through either id of a reissued pair) are not active, unless `--skip-prerequisite-check`. The runtime enforces the
same table (external audit L3, `agave_feature_set::x1_runtime_prerequisites`): at an epoch boundary a pending X1
opt-in gate stays pending until every prerequisite was active **before** that boundary, so no gate activates without
its prerequisites or in the same epoch as one of them (e.g. the re-key sunset requested with
`enable_mldsa_account_rekey` activates one epoch later, so registration is open for at least an epoch). Gates shared
with X1 v4.1 are not covered (their history must replay unchanged). Activation at genesis is not affected
(`solana-genesis` checks the table itself). The rule has no gate of its own (review r1 N11): on a cluster running an
earlier build of this work, upgrade every node before creating the feature account of a gate whose prerequisites are
not all active, or nodes of the two builds disagree at that boundary.

Existing clusters do nothing until a gate's feature account is created. Gates are activated in this order, each at an
epoch boundary, after checking its precondition.

1. **Already in PR #3:** `enable_mldsa_precompile`, `enable_mldsa_accounts`, `enable_mldsa_identity_binding`,
   `enable_mldsa_identity_anchor`, `enable_mldsa_slot_signatures`.
2. **`enable_mldsa_anchor_authority`** (gap 2). It only affects anchored vote accounts. Precondition: operator tooling
   for authority changes with the anchored key (`x1_mldsa_identity::anchor::authority_change_authorization`) has been
   released: `mldsa-cli vote` (phase 16, below).
3. **Operator migration window**, with no gate. Each validator:
   * moves its vote withdrawer to a native ML-DSA account;
   * anchors its ML-DSA identity;
   * runs with `--mldsa-identity`;
   * runs with `--authorized-voter-bls-keypair` (gap 3).
   Track progress with a scan of staked vote accounts without an active anchor record.
4. **`enforce_mldsa_identity_binding`** (A). Optional transition step: protects unanchored leaders that publish a
   binding while anchoring is still voluntary. Precondition: most stake runs with `--mldsa-identity`. It becomes
   redundant after step 5.
5. **`require_mldsa_stake_authority`** (gap 2, stake). Precondition: stake authorities have moved to native ML-DSA
   addresses or PDAs. Scan stake accounts with on-curve authorities by stake weight. Accounts left on Ed25519 are
   **frozen for good** unless they move before activation. The stake rule never consults gap 5's re-key records, so
   re-keying an address does not unfreeze its stake (doc 02 §4).
6. **Gap 5 re-key: `enable_mldsa_account_rekey`, then a registration window, then `require_mldsa_rekey_signature`.**
   * `enable_mldsa_account_rekey` loads the re-key program and lets a registered Ed25519 address sign with its
     committed ML-DSA key. Precondition: wallet / CLI support for `register` and `build_v1_rekeyed_transaction`.
   * Registration window, with no gate: holders of Ed25519 addresses register (`register`, signed by the Ed25519 key)
     while Ed25519 is still trusted.
   * `require_mldsa_rekey_signature` is the sunset. Registration closes, and a registered address needs its ML-DSA
     authorization. Precondition: the window is over (doc 05 §7).
7. **`require_mldsa_identity_anchor`** (gap 4). Preconditions:
   * `enable_mldsa_slot_signatures` is active; without it only the `OP_SET` half runs;
   * **every** leader in the schedules of the activation epoch and the next is anchored, otherwise its slots are dead;
   * **every staked validator** has anchored (SIGAUDIT GD4): under the gate an unanchored vote account gets no vote
     weight and is frozen (no authority change, identity change or withdraw). Before the gate, a vote account that is not
     anchored yet can be anchored first by a forger of its node identity's and withdrawer's Ed25519 keys; under the
     gate a first set needs an ML-DSA (off-curve) withdrawer, so only the holder of that key can, and a vote account
     the forger creates itself never counts for the validator's slots (doc 04 §2, §4; artifact T1/T2).

   A validator that changes its node identity keeps the old identity's already-scheduled slots: its retired record
   still anchors them, with the same ML-DSA key (review S2, doc 04 §3). The new identity needs an `OP_SET` before the
   schedule picks it up.
8. **Network and consensus gates (gaps 1, 6, 7, 8, 9).** Each is read by code in this branch and is opt-in, and each
   needs anchored validators. Gaps 1, 7, 8 and 9 take their committee from the gossip identity binding
   (`enable_mldsa_identity_binding`). Gap 6 needs `enable_mldsa_slot_signatures` instead: its proofs are slot
   signatures. Preconditions:
   * `enable_mldsa_finality_checkpoints` (gap 1): at least 80 % of all epoch stake is anchored and runs
     `--mldsa-identity` (below 80 % anchored at an epoch boundary checkpoints are off for that epoch, external audit
     M5; the certificate threshold is 60 %, doc 01 §4). The gate is enforced: below the threshold RPC
     `finalized` and the advertised snapshots stop advancing (blocks still root). RPC and snapshot-serving nodes
     should keep enough incremental snapshot archives to cover one interval (900 slots), doc 01 §6 item 8.
     **Client-facing effect** (review 3 M1): `finalized`, RPC's default commitment, stands 0 to ~900 slots behind the
     root. Account reads at `finalized` return the state as of that slot (accounts cleaning is held there, up to
     2,700 slots, which costs storage for the superseded account versions). Scans at `finalized` are refused:
     `getProgramAccounts` and the token-account queries with error `-32090`, as are account reads once the hold has
     lapsed (no certificate for 2,700 slots, or halted); `getLargestAccounts` and `getSupply` with error `-32012`
     (`ScanError`). Such clients must pass `confirmed`. `getLatestBlockhash`, `isBlockhashValid`, `getFeeForMessage`,
     `simulateTransaction` and `sendTransaction` preflight without a commitment use the root bank, so default clients
     still land transactions; with an explicit `finalized` the blockhash is usually expired.
     **Halt** (review 3 S1): a halt is recorded in the ledger directory (`x1-pq-finality-halted`); the validator then
     refuses to restart until the operator has investigated and deleted that file. The running node keeps rooting.
   * `enable_mldsa_shred_equivocation_proofs` (gap 6): anchored leaders run `--mldsa-identity` (their slot signatures
     are the proofs). Then a duplicate-slot mark against an anchored leader needs an ML-DSA proof (doc 06 §6, liveness
     trade-off).
   * `enable_mldsa_server_attestation` (gap 8, phase 3): anchored validators run their anchored key (an anchored server
     that cannot attest gets no transactions and no votes from anchored, staked clients). Clients enforce from the epoch
     after activation; anchored clients that are not staked never require attestations (review 3 S2). `enable_mlkem_hybrid_kex` (gap 8): negotiated, safe in any order.
   * `enable_mldsa_repair_ping` (gap 9): after `enable_mldsa_repair_sessions`, once validators run a binary that answers
     ML-DSA pings (older requesters still get in through the Ed25519 pong).
   * `enable_mldsa_fec_signatures` (gap 6 step 2): anchored leaders, and every node that should check them, run
     `--mldsa-identity` and Votor (whose checkpoint service and anchored identity cache publish the committees; a node
     without them neither signs nor checks; the signatures themselves travel on the shred path, a signature per FEC set,
     about 7.5 % of a slot's shred bytes at ML-DSA-44, and never use the Votor budget). Activate once (nearly) every
     validator runs a binary that relays the signature packets: a node without it drops them (byte 64 is no shred
     variant), so the nodes below it in a turbine tree get the signature only through the FEC set's other tree, or
     their shreds of a signing leader wait until the next set is verified, or until 100 ms past the slot's expected
     end before going on unchecked (and a slot with 3 such waits is no longer held). Safety does not depend on the
     order: only shreds that contradict a verified leader signature, come past its last FEC set, exceed a hold cap,
     or are a signing leader's turbine shreds for a slot past the lead limit (about 64 slots past the tip) or not
     tracked (past 4,096 slots ahead of the root, or above the 1,024 slots kept) while the node's root moved in the
     last 512 slots are dropped (a node about 1,024 slots behind repairs them; after 512 slots without finalization
     untracked slots pass, doc 06 §7 item 9); leaders that do not sign are not affected; and the filter stops for a
     slot once the cluster has certified a block of it that the node does not hold (review 3 M2; doc 06 §7).
     Activate also only once nearly all leaders sign: a forger can skip the slots of leaders that do not sign yet by
     equivocating them, and consecutive skipped windows make the hold's slot estimate early (doc 06 §7, exposure
     item 3).
   * `enable_mldsa_crds_attestation` (gap 7), `enable_mldsa_peer_attestation` (gap 8), `enable_mldsa_repair_sessions`
     (gap 9) change wire formats: a new gossip value, a first QUIC stream, a repair envelope. **Every** validator must
     run a binary that knows them before activation. Activate gap 8 after most anchored validators upgraded, since
     anchored clients that do not attest lose their stake QoS and their first stream. Activate gap 7 (CRDS
     attestation) before gap 8: gap 8 refusals are enforced only once 95 % of the stake has a verified CRDS
     attestation for 30 s (section 3 item 2, doc 08 §5.2), and never without gap 7. Also before gap 8: no anchored
     validator runs `--vote-use-quic` (TowerBFT QUIC votes do not attest and TPU-vote refuses them, doc 08 §5).
     The checks themselves bind anchored nodes only: wallets, RPC clients and unanchored nodes connect over QUIC
     unchanged (doc 08 §6 "Rules and liveness"), and requests of unanchored repair requesters are served as before
     (doc 09 §5). A node without the X1 binary is shut out of a PQ cluster mainly by the slot signatures
     (`enable_mldsa_slot_signatures`): it does not skip a signed slot's trailing record range, so it cannot replay
     the slot and marks it dead.
   * The ids were first declared by the phase-1 prototype binaries (external audit I5: not "PR #3"; see the dev-cluster
     note below). **Do not activate any of them before this wiring release.**
     Otherwise the behaviour would switch at the binary upgrade rather than at an epoch boundary. If one was activated
     by mistake, issue a new id.
   * **Dev clusters from a phase-1 binary** (review 2 nit): the prototype ids were then additive, so `all_enabled` and
     dev genesis (`solana-genesis`, `solana-test-validator`) activated them. Such a cluster has gaps 1, 5, 6, 7, 8 and 9
     active and switches their behaviour on when upgraded to this branch. Restart dev clusters from a new genesis; for
     a cluster that must keep its ledger, these gates must get new ids before upgrading it.
9. **`disable_classical_signature_verifiers`** (gap 10). Last, after a long public notice and a program inventory.

New X1 clusters can start with the gates at genesis:
* `solana-genesis --mldsa-identity-anchor VOTE_PUBKEY:PUBLIC_KEY_FILE` (one per genesis vote account);
* `--activate-x1-pq-features` activates every opt-in gate except the re-key sunset `require_mldsa_rekey_signature`.
  Active from slot 0, the sunset would close registration before any address could register, so activate it later
  with a feature transaction (review 2 S5). The flag refuses:
  * an unanchored genesis vote account (doc 04 §3);
  * a genesis stake account with an Ed25519 staker or withdrawer, which `require_mldsa_stake_authority` would freeze
    for good. Give the bootstrap validator's stake a native ML-DSA authority with `--bootstrap-stake-authorized-pubkey`.

## Phase 16: the remaining signature-audit items

Every item below is opt-in and off by default; each new gate has a governance-derived id
(`X1_GOVERNANCE_FEATURES`), is in `X1_OPT_IN_FEATURES` and `X1_PHASE16_FEATURES` (not activated by `solana-genesis
--activate-x1-pq-features`: activate each one deliberately with `mldsa-cli governance activate`), and lists its
prerequisites in `X1_GATE_PREREQUISITES`. Pinned bank hashes do not change.

| item | gate | id | prerequisites | doc |
|---|---|---|---|---|
| GD8 BLS key derived from the voter | `require_standalone_bls_vote_key` | `CJd75Z3H5kfxJRjR7suJ5UdkTSHFEwiSbGSY8naxJPEY` | — | [03 §4](03-bls-key-derivation.md) |
| NC8 `zk-elgamal-proof` builtin | `disable_classical_zk_elgamal_proof` | `EYwHw9wN47n6wkzek1GfBZv5M2ygzgfs7XHc3uq2qeaG` | `disable_classical_signature_verifiers` | [10 §2b](10-classical-precompiles.md) |
| GD9 curve, pairing, `big_mod_exp` syscalls | `disable_classical_curve_syscalls` | `D1GLyLJUdiBDH6nPWycpiawDsf5e8oUpcyAH1At7dfAL` | `disable_classical_signature_verifiers` | [10 §2b](10-classical-precompiles.md) |
| GD10 Ed25519 repair pongs | `require_mldsa_repair_pong` | `AbkFZkvrPoUDwiaqbj6A5o5oHWCABGfrVjVZ8t7Yjs2A` | `enable_mldsa_repair_ping`, `enable_mldsa_repair_sessions` | [09 §7](09-repair.md) |
| GD6 unsigned FEC sets of committee leaders | `require_mldsa_fec_signatures` | `MsuuTsHHpu7vxGH5f65APahDGhbZfPbR31xvLqb37sE` | `enable_mldsa_fec_signatures`, `enable_mldsa_shred_equivocation_proofs` | [06 §8](06-shreds.md) |
| GD7 TPU identities, classical key exchange | `require_mldsa_tpu_identity` | `76wT4e6mwxrCmjufDbwJo3eLBdcikuW7raDd4csTq3XT` | `enable_mldsa_server_attestation`, `enable_mlkem_hybrid_kex`, `enable_mldsa_peer_attestation`, `enable_mldsa_crds_attestation` | [08 §8](08-quic-tls.md) |
| NC4 wait-for-supermajority | `require_mldsa_wfsm_attestation` | `4A1rtBtyhGMo1YzS9rC2u5xk1xAa8cFLcSFzitqjieoC` | `enable_mldsa_crds_attestation`, `require_mldsa_identity_anchor` | [07 §8](07-gossip-crds.md) |

Items without a gate:

* **NC1** (governance key and derived ids): above.
* **NC6** (operator tooling): the table above.
* **NC9** (release manifests, RPC transport): `mldsa-cli release`, `agave-install init --mldsa-release-key`, and a
  PQ-hybrid TLS terminator for RPC; [11](11-releases-and-rpc.md).
* **NC5** (TowerBFT votes and the migration's genesis block). Before Alpenglow, vote transactions carry Ed25519
  signatures only, and the super-optimistic confirmation that picks the Alpenglow genesis block during migration
  counts them (`core/src/consensus.rs`). An attacker who can forge Ed25519 can choose that block or force the
  two-forks operator path; after migration nothing depends on them. No code change in consensus (SIGAUDIT recommends
  none): **start X1 PQ clusters in Alpenglow at genesis**, or finish the migration before any gate here matters.
  Guard: `solana-genesis --activate-x1-pq-features` refuses a genesis that deactivates `alpenglow` (a TowerBFT start;
  test `x1_pq_genesis_features_conflicts_and_prerequisites`). An existing TowerBFT cluster migrates first, then
  activates the gates.
* **GD11** (gossip binding at replay, correction A). Under `enforce_mldsa_identity_binding` the pin is trust on first
  use over Ed25519 gossip, no binding means no check, and a mismatch only withholds this node's vote. No code
  (SIGAUDIT recommends none): it is redundant once `require_mldsa_identity_anchor` is active, because every leader is
  then anchored on chain and replay checks its slot signature against the anchor, which wins over any gossip pin.
  [A §5](A-binding-in-consensus.md).

Left for later, with reasons, in the documents: canonicalising the trailing FEC set of a slot (06 §8), the QUIC
server refusing classical-only clients (08 §8), and ML-DSA session tokens for gossip control messages (07 §8).

## Tests

See each document. Targeted test commands used in this branch:

* `cargo test -p x1-mldsa-pq`
* `cargo test -p x1-mldsa-identity`
* `cargo test -p x1-mldsa-program`
* `cargo test -p solana-vote-program`
* `cargo test -p solana-ledger mldsa_slot_root`
* `cargo test -p solana-runtime --features agave-unstable-api --lib -- mldsa anchor`
* `cargo test -p agave-votor voting_utils`
* `cargo test -p agave-precompiles`
* `cargo test -p solana-core mldsa`
* `cargo test -p x1-mldsa-cli` (release manifests: `release::tests`)
* `cargo test -p agave-install` (NC9: `x1_release::tests`)
