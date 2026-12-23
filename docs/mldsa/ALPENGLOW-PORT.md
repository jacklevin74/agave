# PR #71 on Agave v4.5.0 (Alpenglow): the port

This document records how the ML-DSA work of tachyon PR #71 (`feat/mldsa-v41-combined`, head `608203cef9`, base v4.1 =
Agave 4.1.3 + X1 changes) was moved onto upstream Agave **v4.5.0**, the line that runs Alpenglow on Solana mainnet, in
branch `feat/mldsa-alpenglow-v4.5` (base branch `alpenglow-base-v4.5.0` = tag `v4.5.0`, commit `889c59a6a`).

Sections: 1 base version and evidence, 2 what moved, 3 what changed (the Votor mapping), 4 X1 commits needed /
skipped, 5 open questions for the owner, 6 test results.

## 1. Base version and evidence

**Mainnet stake by Agave line** (public RPC `api.mainnet-beta.solana.com`, `getClusterNodes` + `getVoteAccounts`,
epoch 1110, fetched 2026-12-10 01:18 UTC, 675 vote accounts, 413.7 M SOL; raw files kept by the operator):

| line | stake | versions |
|---|---|---|
| **4.5** | **78.09 %** | 4.5.0-rc.1 72.82 %, 4.5.0 5.27 % |
| 26.11.x (Firedancer) | 17.59 % | 26.11.2 9.11 %, 26.11.3 7.22 %, 26.11.1 1.26 % |
| 4.4 | 3.29 % | 4.4.2 2.96 %, 4.4.1 0.30 %, 4.4.0 0.03 % |
| other | < 1 % | |

The newest stable release on the 4.5 line is **v4.5.0** (anza-xyz/agave, 2026-12-08). Alpenglow's Votor has been
active on mainnet since epoch 1064 (2026-10-21; shipped in 4.3). **Base = upstream tag v4.5.0.**

**Alpenglow in v4.5.0.** The tag carries the crates `votor`, `votor-messages`, `votor-transport`,
`bls-cert-verify`, `bls-sigverify` (BLS: `solana-bls-signatures` 4.0.2), the TowerBFT → Alpenglow migration
(`votor-messages/src/migration.rs`: genesis vote, genesis certificate, `MigrationStatus`), block components and markers
(`entry/src/block_component.rs`: block header, footer, `UpdateParent`) and the double-merkle block id. Feature gates:

| gate | id | what |
|---|---|---|
| `alpenglow` | `Akbg7s7jHkWBesstQvmYKgaErVo5115aL6etUxb33UJU` | SIMD-0326, switches consensus to Votor (migration starts `MIGRATION_SLOT_OFFSET` = 5,000 slots into the activation epoch) |
| `alpenglow_fast_leader_handover` | `FExvq8oXh3wk3n4vDzLQUFhYWzbyiyhrKSQDmNfucoBN` | SIMD-0326 fast leader handover (`UpdateParent`) |
| `vote_state_v4` | `Gx4XFcrVMt4HUvPzTpTSVkdDVgcDSjKhDN1RqRS6KDuZ` | SIMD-0185, V4 vote state (needed for the BLS key) |
| `bls_pubkey_management_in_vote_account` | `AnAP9zPV4KL7czAPQbFhpDKV2tx7g4UGNbK9wvXwjaRo` | SIMD-0387, BLS public key in the vote account |
| `validator_admission_ticket` | `VAT9huvhPjRN9cyrPytq9rwvEJ3J4ADtjdncgZRyANJ` | SIMD-0357 VAT (only the gate is in v4.5.0; no runtime code reads it yet) |
| `enable_bls12_381_syscall` | `b1sgUiJ3qu7hYm3tNDyyqZNQd6gLGJmJppnLNa93PCQ` | SIMD-0388 |
| `discard_unexpected_data_complete_shreds` | `disCA4efguFL6Wqa4pGdG7jpjC7C5uiKzKnhEBqchBe` | SIMD-0337 data-complete placement rules |

Rotor (the Alpenglow shred-dissemination protocol) is **not** in v4.5.0: shreds still go through Turbine, repair and
the blockstore, so the slot-signature transport keeps the Turbine path (section 3e).

## 2. What moved

Everything in #71 except the vault program and the pq-key-registry (owner decisions; neither is in #71's head
either). One commit per area on `feat/mldsa-alpenglow-v4.5`:

| area | #71 | where it is in the port | notes |
|---|---|---|---|
| gates | `feature-set` | same | same ids as #71 (keys held by X1); X1 fee gates added (section 4) |
| crates | `mldsa-verify`, `-program`, `-account`, `-identity` | same | solana-message 6 API; slot-root kinds (3e) |
| precompile, syscall, reserved keys | `precompiles`, `syscalls`, `reserved-account-keys` | same | syscall in the 4.5 `BuiltinFunctionDefinition` form; precompile bench on criterion |
| X1 fee model (prerequisite) | (tachyon `a3f375957`, `984718f6d`) | `fee`, `runtime` | section 4 |
| fee / cost / runtime rules, native accounts | `fee`, `cost-model`, `runtime`, `runtime-transaction`, `unified-scheduler-pool`, `core` banking | same | `enable_tx_v1` check restored (5, Q1) |
| Large v1 transactions (8 KB at the port; now 8 KB with `enable_tx_v1_8k` and 12 KB with `enable_tx_v1_12k`), native ML-DSA signers on the transaction path | `transaction-view`, `perf`, `entry`, `streamer`, `core` sigverify / banking, `rpc`, `rpc-client`, `validator`, `scheduling-utils` | same, except `transaction-view`, the banking buffer sizing and `scheduling-utils` | `agave-transaction-view` is an external crate in 4.5 (10.1.0) that bounds legacy / v0 only; perf sigverify, banking (`receive_and_buffer`) and RPC bound v1 with the bank's limit. 4.5 banking keeps transactions as zero-copy `Bytes` (no per-slot buffer sizing to port) and has no external-scheduler bridge file |
| gossip identity binding | `gossip`, `core/src/mldsa_identity_service.rs`, `validator` | same | |
| identity anchor | `programs/vote`, `runtime` (vote rewards) | same | the Alpenglow vote-reward writer was rewritten upstream; the record-preserving hook is re-done (3a) |
| slot signatures | `ledger`, `turbine`, `core` replay | same | component-based replay; Alpenglow root (3e) |
| tools | `tools/mldsa-cli`, `tools/mldsa-js`, `mldsa-tests`, `local-cluster` test, `ci/test-mldsa-differential.sh` | same | |
| docs | `docs/mldsa/*` | same + this file | |

**What differs from upstream v4.5.0 with every ML-DSA gate off.** #71 kept v4.1's behaviour with its gates off; on
4.5 the reference is upstream, and these X1 differences remain with every ML-DSA gate inactive:

* **X1 fee model** (section 4, `a3f375957`): fees are compute units x 10 with the vote exemption and the X1 minimum
  fee, not 5,000 lamports per signature; a bank with `lamports_per_signature` 0 charges nothing, the prioritization
  fee included. Not gated, exactly as on X1 v4.1. Upstream tests that hard-code upstream fees were re-derived as X1
  did on v4.1 (rpc, ledger, and two 4.5-only banking tests).
* **v1 acceptance** needs `enable_tx_v1` and `enable_x1_tx_v1_fees` (sigverify, banking, RPC, runtime); upstream 4.5
  accepts v1 unconditionally (Q1).
* **TPU / TPU-forward QUIC streams** accept 12,288 bytes (upstream: 4,096), with a per-connection limit of 64
  in-flight streams over 1,232 bytes (not consensus).
* **Gossip** decodes the new `MlDsaIdentityBindingChunk` CRDS variant (a v4.5.0 node drops the value as
  undecodable); while `enable_mldsa_identity_binding` is off such values are neither produced, accepted nor
  forwarded.

## 3. What changed: the identity and vote model under Votor

Under Alpenglow, validators no longer vote with vote transactions. Votor votes (notarize, skip, finalize, their
fallbacks) are BLS signatures sent directly between validators (`votor-transport`), aggregated into BLS certificates;
the vote account keeps stake delegation, commissions, rewards and the BLS public key (`VoteStateV4`,
`bls_pubkey_compressed`); per-slot vote rewards are written by the runtime
(`runtime/src/block_component_processor/vote_reward.rs`). The leader schedule is still computed from vote accounts
and their node identities, and blocks are still replayed by the replay stage on bank forks.

### 3a. Where the ML-DSA identity commitment lives

**Unchanged: in the vote account, next to the BLS public key.** `VoteStateV4` in `solana-vote-interface` 7.3.0 is the
same struct as in 4.1 (`size_of()` = 3,762 B; the largest serialized V4 state, BLS key included, is 2,341 B), so the
anchor record stays in the account's last 128 bytes (offset 3,634), which the vote-state serialization never reaches,
with the release-build size guard of #71. Writers of vote accounts in v4.5.0 and how each keeps the record:

| writer | how it writes | record |
|---|---|---|
| vote program (`set_vote_account_state`) | serializes into the account prefix | kept; guard refuses a state that would reach the record |
| block-revenue deposit (`fee_distribution::deposit_delegator_fees`) | `VoteStateViewMut` in place | untouched |
| Alpenglow per-slot vote rewards (`vote_reward.rs`) | **rebuilds the account** (`serialize_padded`) | v4.5 rewrote this file; the port captures the record when it loads the account and copies it back after `serialize_padded` once `enable_mldsa_identity_anchor` is active (#71 did the same on the 4.1 version) |
| VAT (SIMD-0357) | not implemented in v4.5.0 (gate only) | a future VAT that writes vote accounts must keep the last 128 bytes (noted in KNOWN-LIMITS) |

The anchor instruction (set, rotate, identity change, close) is a vote-program instruction exactly as in #71: node
identity + authorized withdrawer + an ML-DSA precompile instruction in the same transaction, the message bound to the
genesis hash, sequence and anchored slot. Nothing about BLS is involved: the BLS key and the ML-DSA key are
independent keys of the same vote account, and setting one never touches the other.

### 3b. Next-block anchor enforcement via the parent bank

**Unchanged.** Replay still builds a bank per block on its parent bank, under TowerBFT and under Votor alike, so the
rule "the anchor that applies to slot *s* is the one in the state *s* is built on" carries over: `leader_identity_anchors`
reads the parent bank's vote accounts. With fast leader handover the effective parent can change inside a block
(`UpdateParent`); replay builds the bank on that parent, so the anchor lookup follows it.

What changed is the replay plumbing: in v4.5 replay is component-based for every block (TowerBFT blocks too:
`confirm_slot` reads `ParsedBlockComponent`s). The trailing signature range is split off **before** component parsing
(`Blockstore::get_slot_component_views_with_shred_info_and_slot_signature`); the record's header (`0u64`, then
`0x5831`, not a `VersionedBlockMarker` version) can never parse as a block component, and the blockstore's
`UpdateParent` scan at FEC-set boundaries ignores it (it does not deserialize).

### 3c. Leader pinned to the first anchoring vote account

**Unchanged.** Of the parent bank's vote accounts whose node identity is the slot leader and that hold an active record
for it, the one with the smallest (anchored slot, address). The leader schedule under Alpenglow is still derived from
vote accounts and node identities, so "the leader's vote accounts" has the same meaning. **Replaced 2026-12-16
(artifact T1/T2, accepted by the owner):** the anchor is read from the vote account the leader schedule keyed the
slot by; see [`DECISIONS.md`](DECISIONS.md) and [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) section 6a.

### 3d. Votes stay classical until a post-quantum certificate exists

**The owner's decision stands, and it now covers BLS.** #71 decided that votes stay Ed25519 until a post-quantum
Alpenglow certificate exists. On v4.5 with Alpenglow active, votes are **BLS12-381 signatures aggregated into BLS
certificates. BLS is not post-quantum**: pairing-based, broken by Shor's algorithm exactly like Ed25519. So under
Votor, finality rests on BLS certificates that a quantum adversary could forge. Nothing in this port changes that;
the ML-DSA identity work protects block authorship (who produced the entries), not finality. A post-quantum Votor
certificate (for example an aggregate of hash-based or lattice signatures, or a SNARK over ML-DSA votes) does not
exist in Agave; the decision "wait for it" is kept and is open question Q4 below.

### 3e. Per-slot shred signatures: trailing FEC set through Turbine, repair and replay

The transport is #71's: the leader ends each slot with one extra FEC set holding the `SlotSignatureRecord`, the FEC
set before it ends a data range, and the trailing set is the slot's last-in-slot FEC set; it travels through Turbine
and repair like any FEC set, and replay checks it once the slot is full. What the signature **covers** depends on the
block:

* **TowerBFT blocks** (slots before the Alpenglow genesis block): #71's rule, the merkle root of the slot's last entry
  FEC set (payload version 1). On v4.5.0 such blocks exist only in pre-migration ledger history and
  around the migration: v4.5.0 no longer runs a TowerBFT cluster (Q9).
* **Alpenglow blocks** (`MigrationStatus::should_use_double_merkle_block_id`): the **entry block id** (payload version
  2): the double-merkle root over the slot's entry FEC sets (every FEC set before the trailing set) and the parent leaf
  `hashv(parent_slot, parent_block_id, n)`, built exactly like the block id (`shred::mldsa_slot_root::entry_block_id`).
  The block id Votor notarizes and finalizes is the same tree with the trailing set's root added (and count n + 1), so a
  certified block id commits to the record and, through the signed entry block id, to every entry. The parent in the
  leaf is the block's double-merkle parent, i.e. the `UpdateParent` target under fast leader handover.

#71 noted that its signature covered the last entry root, not the block id, and that an Alpenglow port must sign the
block id. Signing the block id itself is circular (the block id includes the trailing set that carries the signature);
the entry block id is the closest faithful version. What remains (Q3): someone who can forge the leader's Ed25519 shred
signatures could re-wrap the genuine record in a differently shredded trailing set and obtain a second block id for the
same entries. Under Votor that is equivocation (two block ids for one slot), which Votor tolerates (at most one gets
notarized; the other is skipped or repaired); it can delay the slot, not change its contents.

Both rules are in force at the same time on one cluster during the migration (TowerBFT slots before the genesis block,
Alpenglow slots after); the payload's version byte is signed, so a signature of one kind never passes as the other.
#71 switched slot signatures off once `alpenglow` was active; the port keeps them on for both kinds of block.

**Rotor.** Not in v4.5.0. Under Rotor a block is sent as slices, each a FEC set of 32 data + 32 coding shreds relayed
by one stake-sampled relay per shred; the trailing set is one such slice (the record is 7,263 B at ML-DSA-87, well
under one slice's 32 data shreds), so it maps to one extra Rotor slice per block with no change to the record or the
replay rule. The cost (one more slice per block) is the same as under Turbine.

## 4. X1 commits on `origin/v4.1` that are not upstream Agave and not in #71

`git log f8ea0110f..c9c029de7` (merge base of tachyon v4.1 and v4.5.0 .. v4.1 head). The upstream release commits and
`mergify` backports in that range are Agave's and are in v4.5.0. The X1 commits:

| commit | subject | port | reason |
|---|---|---|---|
| `a3f375957` | Add X1 dynamic fees and vote-buffer admission [XLT-55] | **needed (ported: fee part)**; vote-buffer admission **skipped** | #71's fee rules (v1 fee rules, ML-DSA precompile and native-account pricing, minimum fee, size surcharge) are defined on top of X1's CU-based fee (`CU x 10`, vote fee exemption, `MINIMUM_BASE_FEE`); without it the ML-DSA prices of #71 do not exist. The vote-buffer admission (stake floor for fee-exempt vote transactions, GHSA-vv8w-rq7x-mrv5) is not used by #71, and under Alpenglow votes are not transactions after the migration; it must be re-done in X1's 4.5 release rebase (Q2) |
| `984718f6d` | Restore reward calculation and gate fee distribution [XLT-100] | **needed (ported)** | #71 changes the fee-distribution code it introduced |
| `53fe47d86` | Update feature gates for X1 [XLT-57] | **partly**: the three X1-only fee gates the fee model reads | the 110+ upstream gates re-keyed to X1 keys are a release concern (every 4.5 gate since 4.1 would need an X1 key too, `alpenglow` included); left to the release rebase (Q5) |
| `d0560aa66` | runtime: add committed_update feature gate | skipped | X1 operations gate, unrelated to ML-DSA |
| `db341a524` | Add tachyon client and X1 binary aliases | skipped | branding / packaging |
| `f6a62c9c4` | Update RPC endpoints for X1 [XLT-94] | skipped | branding / configuration |
| `5dc8ff2c9` | Populate non-circulating supply lists with X1 foundation accounts [XLT-193] | skipped | X1 economics data, unrelated |
| `1a6a36f01` | Restore X1 security policy and sync out-of-scope rules | skipped | repository policy |
| `83d432e4b` | Update genesis config for X1 [XLT-93] | skipped | genesis tooling, unrelated |
| `88f1f6ae1` | Do not inject a duplicate entry when it would empty the entry batch | skipped | X1 fix to code that v4.5 rewrote (block components); re-check in the release rebase |
| `2b8ff8512`, `76b13b0f6` | Replace SOL/Solana branding with XNT/X1 [XLT-56], test re-derivation | skipped | branding |
| `db0b625ed`, `30c12de53`, `fc2a8cd69` | test economics re-derivations for X1 fees on v4.1 | partly (where the ported fee model changes a ported test) | test-only |
| `63c5dfa00`, `099064e5e` | x1- binary names in --version/--help [XLT-406] | skipped | branding |
| `feeb523a0`, `8e7ff9259`, `286404dd4`, `04a6a9cc5`, `5f33877f4`, `1e89e3667`, `25a590d55` | dependency / audit bumps on v4.1 | skipped | v4.5.0 has its own (newer) dependency set |
| `08d87e4d4` | ci: pin cargo-build-sbf and cargo-test-sbf in the wrappers | skipped | CI |
| `971b999d2`, `dfaf9e261`, `8dc0cc959`, `30b576ca1`, `f7898ad70` | backports of agave#15465, #13697 / #14162 / #14038 / #14566, #16769, #16868, #16996 | not needed | already in v4.5.0 upstream (`8dc0cc959` re-keyed `loaderv3_programdata_size_floor` to an X1 key: Q5) |
| `c9c029de7` | Bump version to 4.1.3 | skipped | version |

## 5. Open questions for the owner

* **Q1 `enable_tx_v1`.** Upstream v4.5 removed every check of `enable_tx_v1` (agave#15270): v1 transactions are always
  accepted there. #71 accepted v1 only with `enable_tx_v1` **and** `enable_x1_tx_v1_fees` (so v1 is never priced
  under the 4.1 rules). The port keeps #71's rule by restoring the gate check (`FeatureSnapshot::accepts_tx_v1`). Keep
  the X1 divergence, or follow upstream and accept v1 whenever `enable_x1_tx_v1_fees` is active?
* **Q2 vote-buffer admission.** Not ported (section 4). Under TowerBFT (before migration) the stake floor for
  fee-exempt vote transactions still matters on X1. Port it in the release rebase as is, or replace it with VAT
  (SIMD-0357) once Alpenglow is the plan for X1? Votes keep the fee exemption while `alpenglow` is active until the
  Alpenglow genesis certificate is reached (the migration needs them to land); after that a vote-program transaction,
  legacy, v0 or v1, pays the normal fee (`FeeFeatures::alpenglow` and `alpenglow_genesis_reached`, read by every fee
  path through `Bank::fee_features`), so junk TowerSync / Vote transactions are no longer free once the genesis
  certificate is reached. Until then (TowerBFT, pending epoch, migration) they are free, as in PR #2: the audit's
  finding #1 stays open for that window (see rollout.md). Exempting only legacy messages would narrow it; that is a
  separate consensus change needing its own review.
  The exemption has no stake check in the fee rule, as under TowerBFT; the leader's vote storage drops votes from
  unstaked vote accounts.
* **Q3 block id vs signed root.** Alpenglow blocks sign the entry block id (3e). Accept that a re-wrapped trailing set
  is an equivocation (liveness only), or make the trailing set canonical (replay re-derives it from the record and
  requires its root, so the block id is a function of the signed data alone; a format rule with its own gate)?
* **Q4 post-quantum votes under Votor.** BLS is not post-quantum. Keep "wait for a post-quantum Alpenglow
  certificate", or start designing one (per-validator ML-DSA vote signatures do not aggregate; options are
  hash-based multi-signatures or a proof over ML-DSA votes)?
* **Q5 X1 gate keys on 4.5.** Every gate added upstream since 4.1 (`alpenglow` and the gates it needs among them) still
  has Anza's key in this port. Which of them should X1 re-key before X1 runs 4.5, and does X1 intend to activate
  `alpenglow` at all?
* **Q6 the slot-signature gate across the migration.** #71 switched slot signatures off once `alpenglow` was active.
  The port signs both kinds of block. Keep one gate for both, or give the Alpenglow rule its own gate?
* **Q7 large-v1 activation timing in banking.** Sigverify reads the working bank, banking's pre-check the root bank: between
  a cap gate's activation and its rooting, newly allowed large v1 transactions pass sigverify and are dropped by the
  pre-check (they are accepted once the activation is rooted). Acceptable, or should the pre-check use the working bank?
* **Q8 RPC encodings and skipPreflight.** Base58 stays capped at 1,232 bytes (deprecated upstream; #71 allowed v1 base58
  up to 8,192, its cap then), and the v1 size and ML-DSA gate checks run under `skipPreflight` too (TPU sigverify would drop the
  transaction anyway). Keep both?
* **Q9 X1 is on TowerBFT; v4.5.0 no longer runs a TowerBFT cluster.** Upstream removed the Tower-only local-cluster
  setup (agave#16242), the TPU vote input to sigverify (#16429), gossip vote ingestion (#16460) and tower gossip
  propagation (#16453): v4.5.0 expects a cluster that has already migrated to Alpenglow (Solana mainnet did in epoch
  1064, on 4.3). Run here with `alpenglow` inactive, a three-node cluster never roots a slot, with or without
  `enable_mldsa_slot_signatures` (section 6). X1 therefore cannot move from v4.1 to this branch directly: it needs a
  migration to Alpenglow on a line that still runs both (4.3 / 4.4), or a 4.5 rebase that restores the TowerBFT
  paths. Which way does X1 want to go? (The port's TowerBFT slot-signature rule still matters for replaying
  pre-migration ledger history and for the migration slots, and is unit-tested.)


## 6. Test results

Run on 2026-12-10 on a shared 8-core / 15 GB box. Every cargo command ran at `nice -n 15`, with `-j 4` and at most 4 test
threads. Clusters and validators ran one at a time under `flock`. Many 4.5 crates compile only with
`--features agave-unstable-api` (with `dev-context-only-utils` where tests need it); every run below used those
features.

**Unit tests of the touched crates.** Only the environmental failures listed at the end fail.

| crate | scope | passed |
|---|---|---|
| `x1-mldsa-verify` | lib + differential vectors | 11 + 7 |
| `x1-mldsa-program`, `-account`, `-identity` | lib | 20, 36, 27 |
| `agave-precompiles`, `agave-reserved-account-keys`, `solana-program-runtime` | lib | 44, 4, 217 |
| `solana-syscalls` | lib | 89 |
| `solana-fee`, `solana-cost-model`, `solana-runtime-transaction` | lib | 80, 57, 48 |
| `solana-runtime` | ML-DSA / X1 / fee / v1 / anchor / vote-reward filters; bank-hash tests (4) | 107; 122 + 1; 4 |
| `solana-vote-program` | lib | 181 |
| `solana-gossip` | lib | 222 |
| `solana-ledger` | slot signatures, replay (16 TowerBFT + 6 Alpenglow cases), anchor lookup; `blockstore_processor` | 40; 86 |
| `solana-turbine` | `standard_broadcast_run` (4 ML-DSA cases: TowerBFT / Alpenglow, with / without key) | 14 |
| `solana-core` | ML-DSA; sigverify, banking scheduler, TPU config | 9; 157 + 2 re-derived |
| `solana-perf`, `solana-entry`, `solana-streamer` | full lib | 73, 53, 84 |
| `solana-rpc`, `solana-rpc-client` | ML-DSA / v1 / fee filters; lib | 24; 31 |
| `agave-validator` | lib + cli tests | 188 + 5 |
| `x1-mldsa-cli` | lib + cli tests | 29 + 6 |
| JS SDK (`tools/mldsa-js`) | `npm test` | 29 |

The bank-hash tests are the gates-off check. With the 13 X1 gates inactive, `test_bank_hash_consistency` (slot 0,
epochs 1 and 2) and `test_bank_hash_deterministic_with_stakes_cache` reproduce upstream v4.5.0's hashes exactly. With
the gates active, the new hashes are pinned.

Environmental failures only:

* Snapshot archive tests fail with ENOMEM (os error 12) because the box's locked-memory limit is 8 MB.
  `x1_anchor_same_after_restart_from_snapshot` fails this way, and so do 27 runtime snapshot / lt-hash tests. Upstream's
  own `test_roundtrip_bank_to_and_from_full_snapshot_simple` fails the same way here.

**Local cluster** (`local-cluster/tests/mldsa_slot_signatures.rs`, three nodes, Alpenglow from genesis, under `flock`):

| test | result |
|---|---|
| `test_mldsa_slot_signatures_three_nodes` (gate on) | **pass**, 58.6 s. Nodes 0 and 1 sign every rooted slot. 32 records verify against the entry block id re-derived from node 0's blockstore, and none against the TowerBFT root. Node 0's rotation is followed: 8 slots signed with the first key, 2 with the next. Node 2 is anchored mid-epoch without the key: 8 of its 8 enforced slots are dead, and its slots before the anchor were rooted. |
| `test_mldsa_slot_signatures_three_nodes_gate_off` | **pass**, 50.4 s. No signature sets anywhere; node 2's slots after its anchor are all rooted (16 of 16 full, 0 dead). |
| `..._tower`, `..._tower_gate_off` (`alpenglow` inactive) | **ignored**. Run here, neither roots a slot in six fresh clusters, with or without slot signatures, because v4.5.0 removed TowerBFT (Q9). |

**e2e** (`mldsa-tests/e2e.sh`, release `solana-test-validator`, which runs Alpenglow from genesis): **547 pass, 0 fail**
over the 15 gate-matrix runs. The rows cover the accounts e2e (`mldsa_e2e_full`), the localnet tool per gate set, the
identity binding, and the anchor runs. R1, `agave-ledger-tool verify --abort-on-invalid-block`, replays the anchored
ledger from genesis with every slot signature verified. One row (A5, the rotation's first K2 slot) first failed on its
own log parsing: the port's log line names the root kind. The regex was fixed and `anchor-on` re-run; the behaviour was
right both times (K2 from block r + 1).

Not run: `mldsa-tests/unit.sh`, the whole-workspace sweep with clippy and nightly rustfmt. No nightly toolchain is on
the box, and the sweep would not fit the box's load and disk limits. Formatting used stable rustfmt (edition 2024).
