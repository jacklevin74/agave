# Gap 1: Votor BLS votes and certificates

Status: **implemented** (phase 2). Votor signs, sends, reassembles, verifies and aggregates ML-DSA checkpoint votes,
and tracks PQ finality, behind the opt-in gate.
Gate: `enable_mldsa_finality_checkpoints` (`CtKiGvHW3wU8soDu7pduzQ8rdijwxpXZXuhR7VAjLqV5`). It is **opt-in**
(`X1_OPT_IN_FEATURES`), read on the root bank by the event handler and the BLS sigverifier. While it is inactive nothing
is signed or sent, and fragments are dropped as malformed packets, as today.
Code:
* `mldsa-pq/src/{finality,committee,fragment}.rs` (crate `x1-mldsa-pq`): formats and rules;
* `votor/src/pq_checkpoint.rs`: the checkpoint service;
* hooks in `votor/src/event_handler.rs`, `bls-sigverify/src/bls_sigverifier.rs` and `core/src/tvu.rs`.

## 1. What is broken

Under Alpenglow, finality rests only on BLS12-381:

* each vote is signed with BLS (`votor/src/voting_utils.rs:225-228`);
* the aggregate is verified in `bls-sigverify/src/unverified_votes_batch.rs:191-245`;
* certificates are checked in `bls-cert-verify/src/cert_verify.rs:74-243` and by the bank (`runtime/src/bank.rs:6166-6190`);
* footer and genesis certificates are checked in `runtime/src/block_component_processor.rs:501-683`;
* reward certificates are checked in `runtime/src/validated_reward_certificate.rs:85-140`.

A quantum attacker runs Shor on the BLS public keys. The keys sit on chain (`VoteStateV4.bls_pubkey_compressed`), so the
attacker never has to see a signature. With the keys of ≥ 60 % of stake it can:

* forge Finalize certificates for two conflicting blocks and send each to a different partition (safety break);
* forge Skip certificates for every honest leader (liveness);
* forge a Genesis certificate (82 %) to pick the migration point;
* forge reward certificates.

The ML-DSA slot signature does not help. It only stops *honest* nodes from voting for a forged block, and certificate
validity never looks at it.

## 2. Sizes against the transport

| object | BLS today | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|
| public key | 48 B (compressed G1) | 1,312 B | 1,952 B | 2,592 B |
| one signature | 96 B | 2,420 B | 3,309 B | 4,627 B |
| one vote (`CheckpointVote`) | ~ 120 B | **2,534 B** | n/a (refused for identity keys) | **4,741 B** |
| certificate, k signers | 96 B + bitmap | 83 + 2,453·k B | n/a | 83 + 4,660·k B |
| k = 100 | ~ 230 B | 245 KB | n/a | 466 KB |
| k = 400 | ~ 270 B | 981 KB | n/a | 1.86 MB |

Limits that matter:

* packet MTU: 1,232 B;
* Votor datagram MTU: 1,280 B (`votor-transport/src/transport.rs:24`);
* shred payload: ≤ 1,228 B;
* gossip value budget: ≈ 1,188 B.

**One ML-DSA vote does not fit any of them.** It needs at least 3 packets at ML-DSA-44 and 4 at ML-DSA-87
(`fragment.rs`, 25-byte header). A certificate for even 100 signers does not fit a block footer either: a full block is
about 32k shreds × 1,228 B ≈ 40 MB, so a 245 KB footer per slot would be roughly 200 extra data shreds per block (about
400 with coding shreds).

Compute cost: an AWS-LC ML-DSA-44 verify takes tens of µs. 1,000 verifies cost on the order of 0.1 core-seconds.

## 3. Options weighed

| option | what changes | per-slot cost (N = 1,000 validators) | assessment |
|---|---|---|---|
| **A. ML-DSA every vote, every slot** | every Notarize and Finalize carries an ML-DSA signature; certificates are signature lists | about 2,000 votes × 2.5 KB per 400 ms ≈ 12.5 MB/s (100 Mbit/s) in per node, 5,000 verifies/s, certificates of 0.25–1 MB per slot in footers and on the wire | Not workable today. Footer certificates alone would grow blocks by hundreds of KB. Gossip and repair of certificates break. |
| **B. Sampled committee per slot** | a stake-weighted random committee of c ≈ 100–200 signs each slot with ML-DSA | c × 2.5 KB per vote type per slot (≈ 1–2.5 MB/s), certificates c × 2.5 KB | Bandwidth is fine, but certificates are still too big for footers. Safety rests on the sampling and the randomness (VRF/beacon), which also needs to be PQ, and on stake concentration. Small committees raise the chance that a sample is adversarial. That is a new consensus analysis, not a port. |
| **C. Hash-based signatures + SNARK/STARK aggregation** | XMSS or SPHINCS+-style keys; a STARK proves "k valid signatures over m with stake ≥ t" | proof ~ 100–300 KB, proving takes seconds to minutes per aggregate today | The right long-term direction (it is what Ethereum's lean-consensus research does), but the prover is far too slow for 400 ms slots. One-time (XMSS) keys also need state management in validators. Research. |
| **D. Lattice aggregate signatures** | aggregatable lattice schemes | n/a | No standardized, audited scheme. Research. |
| **E. Hybrid: BLS every slot + ML-DSA finality checkpoints** (chosen) | BLS unchanged; every I slots every validator signs the finalized (slot, block id, bank hash) with its anchored ML-DSA key; a checkpoint certificate is the list of signatures for ≥ 60 % of stake | per checkpoint: N × 2.5 KB in per node (2.5 MB at N = 1,000), N verifies; with I = 900 slots (6 min) that is about 7 KB/s and a few ms of CPU per second | Deployable now with the primitives in the tree. BLS stays the fast path. Against a quantum attacker, finality becomes final at checkpoint granularity instead of slot granularity. |
| F. Multi-packet ML-DSA votes (transport only) | votes fragmented over QUIC datagrams or streams | as A | Needed by A, B and E anyway (`fragment.rs`). Not a design on its own. |

## 4. Choice: E, the hybrid checkpoint

**Rule.** Let `I` = `DEFAULT_CHECKPOINT_INTERVAL` (900 slots). The checkpoint of interval `k ≥ 1` is the **first
BLS-finalized block with slot ≥ k·I**. The boundary slot `k·I` itself may be skipped; the interval is then not lost, and
the next finalized block is its checkpoint. Once a node sees that block finalized:

1. It signs `Checkpoint { interval_index: k, slot, block_id, bank_hash }` with its **anchored ML-DSA identity key**,
   using context `x1-mldsa-pq-finality-v1`. The message is
   `3 || genesis_hash || shred_version || I || voter || k || slot || block_id || bank_hash` (155 B;
   `CheckpointDomain`, then the voter's node identity). It sends the `CheckpointVote` (2,534 B at ML-DSA-44) to all
   staked peers in 3 fragments.
   * **The domain (external audit M4, `CHECKPOINT_VERSION` 2).** The genesis hash binds a vote to one cluster, the
     shred version to one restart of it (it changes with every hard fork, so votes and certificates signed before a
     rollback restart do not verify after it), and `I` to one interval length (the consensus binding, §6 item 10,
     uses a shorter one). Votes and certificates of version 1 never verify under version 2.
   * **The voter (`CHECKPOINT_VERSION` 3).** The message names the node identity that votes
     (`CheckpointVote::voter`). Two identities may anchor the same ML-DSA key; without the voter in the message, one
     signature would count for both. No wire bytes are added (a vote and a certificate already carry the voter).
     The version is the first signed byte: signatures of versions 1 and 2 never verify under 3.
   * Which block is "first finalized at or after `k·I`" is each voter's check against its own finalized chain. Honest
     validators agree on it because they agree on finality.
2. Every node aggregates the votes (`CheckpointAggregator`, keyed by interval).
   * Before any ML-DSA verify it refuses a vote that is not a well-formed checkpoint (`k ≥ 1`, slot ≥ `k·I`), one for
     an interval outside its window (purged, or too far ahead), and a vote it already holds for that interval and
     voter.
   * A vote counts only if its signer is in the
   **committee** (`committee.rs`): the epoch's staked node identities whose ML-DSA public key matches the commitment in
   their vote account's identity anchor. Public keys come from the gossip identity binding (gap A), checked against the
   on-chain commitment, so a TOFU gossip key never counts.
3. At ≥ 60 % of *all* epoch stake (unanchored stake counts against the threshold) the votes form a
   `CheckpointCertificate`. Each node builds its own from the all-to-all votes, and a small certificate is also
   broadcast whole. Storing certificates and carrying their hash in a block footer are later work (§6).
4. **PQ-final:** a BLS-finalized block is final against a quantum attacker once a certified checkpoint at or after it
   descends from it (`PqFinalityTracker::covers`).
   * Rooting does **not** wait for it: `BankForks::set_root` keeps following BLS finality, which stays the liveness
     path (see §6, item 6).
   * With the gate on, the `finalized` commitment (RPC, signature statuses, subscriptions) and the snapshots a node
     advertises follow PQ finality instead: they stop at the latest PQ-final checkpoint (§6, items 7 to 9).
   * With the gate off nothing changes.
5. **Evidence:**
   * two valid checkpoint votes by one validator for one interval (`CheckpointEquivocation`), or
   * two certificates for different checkpoints of one interval (`PqFinalityTracker::apply` returns
     `ConflictingCertificate`). Since review 15 nit 10 (b) the tracker keeps the certificates of the intervals from
     one before the root's onward (and the latest), as the aggregator keeps votes; a certificate for an older interval
     is ignored, so a conflict that first shows up there is not detected by this node (gap-status review r1 N7: by
     then the interval's own certificate was checked against everything seen while it was current).

   Both are PQ-authenticated. The node halts and alerts, and the votes are slashable evidence that needs neither BLS nor
   Ed25519.

**Why 60 %.** It is the Votor Finalize threshold. Two conflicting checkpoint certificates then need ≥ 20 % of stake to
sign both, which is the same Byzantine bound Alpenglow already assumes. A quantum attacker who forges BLS does not get
past a checkpoint without that 20 % of real, ML-DSA-keyed equivocating stake. **Exception (artifact T1/T2, accepted by
the owner with the pin):** the committee credits an identity with the sum of its vote accounts' stake and takes its
key from the identity's most staked vote account. An attacker who holds or forges a validator's node key and points an
anchored vote account with a little more stake than the validator's at that identity votes with both stakes, so a
little over 10 % of real stake can supply the 20 % (with the node keys of validators holding the rest;
[`KNOWN-LIMITS.md`](../mldsa/KNOWN-LIMITS.md), "Moving stake moves the pin").

**What a quantum attacker can still do.**

* Between checkpoints it can forge BLS certificates, so up to `I` slots (6 minutes) of conflicting "finality" before the
  next checkpoint shows the conflict. Exchanges and bridges should wait for PQ-finality.
* It can still forge Skip certificates and stall the chain (liveness). Gap 8 (vote transport) and the BLS sender
  binding also matter here.

Shortening `I` trades bandwidth for exposure. At `I = 150` (1 minute) the cost is still about 40 KB/s per node.

**Why the identity key.** It is already anchored on chain (gaps 2 and 4 make the anchor mandatory and protect it), it
lives on the validator, and its public key is distributed by the gossip binding. A separate "PQ voter key" would need a
new anchor record. That is possible later, since the message format does not depend on which key signs.

**Aggregation later.** The 155 signed bytes differ between voters only in the voter's node identity. A future STARK
(with the voters as public input) can replace the signature list in `CheckpointCertificate` without changing votes or
keys; an aggregate that needs one common message cannot.

## 5. Prototype in this branch

`x1-mldsa-pq`, 20 tests:

* `committee.rs`: only keys whose anchor commitment matches enter. `from_identity_cache` takes keys from the gossip
  binding cache only when they are anchored. The threshold is computed over all stake.
* `finality.rs`:
  * vote and certificate encode/decode (strict, voters strictly increasing);
  * size assertions for the table above;
  * signature, membership, level and stake checks; cheap checks run before any ML-DSA verify;
  * `CheckpointAggregator` emits a certificate exactly once at the threshold and detects equivocation. It is bounded to
    a window of intervals, refuses non-checkpoints, and answers a replayed vote without verifying it
    (`aggregator_is_bounded_and_cheap_on_replays`);
  * the checkpoint rule: a skipped boundary slot moves the checkpoint to a later block of the same interval
    (`checkpoint_rule`);
  * `PqFinalityTracker` detects conflicting certificates.
* `fragment.rs`: a 4,741-byte ML-DSA-87 vote travels in 4 packets of ≤ 1,232 B and reassembles in any order.
  * A forged fragment can only make the object fail (`HashMismatch`), never change it.
  * Pending objects are bounded per reassembler. The wiring must keep **one reassembler per source** (per staked
    identity, plus a capped pool for unstaked addresses), so one sender cannot evict others' partial votes (module doc
    of `fragment.rs`).
* `x1-mldsa-identity`: the new `PQ_*` contexts and `sign_protocol_message`, which refuses the binding, slot and anchor
  contexts. `mldsa-cli sign` refuses the new contexts through `IDENTITY_SIGNING_CONTEXTS`.

## 6. Implementation (phases 2 and 3)

The service is `agave_votor::pq_checkpoint`, wired in `core/src/tvu.rs`.

1. **Signing on rooting.** When Votor sets a root (`check_rootable_blocks_and_bank_hash_mismatches`) and the gate is
   active on the new root bank, `rooted_checkpoints` finds the checkpoints it finalizes. For each interval `k` with
   `old_root < k·I ≤ new_root`, the checkpoint is the lowest slot of the new root's chain at or after `k·I`, found
   while the banks between the two roots are still linked.
   * The event handler sends the `PqRooted` record to the service.
   * The service signs each checkpoint with whichever of this node's ML-DSA identity keys
     (`ClusterInfo::mldsa_slot_signer`) is its anchored committee key.
   * A node without an anchored key signs nothing and still tracks PQ finality.
2. **Transport.** A vote, with a kind byte, is 2,527 B at ML-DSA-44 and 4,734 B at ML-DSA-87. It is cut into 3 or 5
   fragments of at most `VOTOR_FRAGMENT_MTU` = 1,200 B, each one QUIC datagram on Votor's existing connections
   (`EgressMessage::Broadcast` to every Votor peer).
   * 1,200 B is below the 1,232 B packet MTU and fits a datagram frame at Votor's pinned 1,280 B QUIC MTU.
     `votor-transport` test `test_x1_pq_checkpoint_fragments_fit_votor_datagrams` sends an ML-DSA-87-sized object over
     real loopback QUIC and reassembles it.
   * Own votes are re-sent 3 times, 20 s apart, because datagrams are lossy.
   * A certificate is broadcast whole only while it fits 16 fragments (7 ML-DSA-44 signers). Beyond that every node
     builds its own from the all-to-all votes.
3. **Routing.** The BLS sigverifier reads the gate on the root bank once per batch. While it is active, a datagram that
   starts with the fragment magic `XF` goes to the service, and is never deserialized as a BLS message, banned or
   counted against BLS. A Votor message starts with its wire version byte (1), so the two cannot be confused. Gate off:
   the datagram is a malformed packet, exactly as before.
4. **Reassembly** is per sending peer, keyed by the QUIC-authenticated identity (`PqIngress`).
   * Each peer has 4 pending objects; there are 4,096 sources at most, and Votor admits staked peers only.
   * A peer can evict only its own partial objects.
5. **Verification.**
   * Votes go through `CheckpointAggregator`. Its window runs from the interval below the root's plus 3 more, and it
     makes cheap checks before any ML-DSA verify.
   * Certificates received whole are verified with `CheckpointCertificate::verify` (stake threshold first, then
     signatures). A certificate already held for its interval is not re-verified. Since SIMD-0772 (item 13) the
     threshold is checked in two epochs, over frozen per-epoch records; the paragraph on the committee below now
     describes the FEC set (shred) committee only.
   * A peer whose objects fail 8 times is ignored until the next rooted checkpoint. Objects for a slot this node has
     no committee for yet are not counted, and FEC set signatures (gap 6 step 2) have counters of their own
     (review 3 S4).
   * The **committee** of a checkpoint's epoch (`build_committee`) holds, for each node identity, its stake
     (`EpochStakes::node_id_to_vote_accounts`, all of it counted in the total) and the ML-DSA key from the gossip
     identity cache when the on-chain anchor commits to it. This node's own key is added from its keys against its own
     anchor. A built committee is reused for 30 s (`COMMITTEE_REFRESH`), or for 5 s only while an anchored, staked
     member has no key in it (`COMMITTEE_REFRESH_UNKEYED`, `Committee::num_unkeyed`: its gossip binding may have
     arrived since); some such members stay unkeyed for good (gossip drops the bindings of identities below its
     minimum stake), so this is a rate limit, not a rebuild on every iteration. The committees published to the shred
     path (gap 6 step 2, doc 06) go out every 5 s (`COMMITTEE_PUBLISH_INTERVAL`), and at the next loop iteration
     after a rebuild that changed one (PR 4 combined review S1). A binding that arrives therefore reaches the shred
     path after about 5 s, at most about 10 s (it was about 35 s before). The 5 s rule covers a missing key only: a
     member's replaced key (a rotation) is picked up at the 30 s rebuild of a fully keyed committee, checked at the
     5 s publish tick, so that leader's new signatures can fail for up to about 35 s (PR 4 combined review r2 N3;
     doc 06 §8 "Rollout").
6. **PQ finality.** A checkpoint is **PQ-final** once a certificate certifies it **and** it is this node's own rooted
   checkpoint of the interval. `PqFinalityStatus::pq_finalized_slot` then advances, with an `x1-pq-finality` datapoint
   and a log line. A certificate that arrives before the node roots the block waits for it.
   * **Halt.** Two cases mean that BLS finality was forged on one side or that ≥ 20 % of stake signed two
     checkpoints:
     * a certified checkpoint that differs from the rooted one;
     * two certificates for one interval.
     PQ finality then stops for good (`is_halted`), with an error log and an `x1-pq-finality-halted` datapoint.
   * **The halt survives a restart (review 3 S1).** The first halt writes `x1-pq-finality-halted` in the ledger
     directory (reason, PQ-finalized and finalized slots). While that file exists the validator refuses to start,
     with an error naming it. Without it, a restart cleared the halt, and enforcement started again at the new root,
     which no certificate covers, so `finalized` moved to an uncertified slot. The operator investigates (the chain
     this node rooted disagrees with a certified ML-DSA checkpoint), then deletes the file; PQ finality then restarts
     at the root of that start (as after any restart, below). A halt does not stop the running node, which keeps
     rooting; only a restart needs the operator.
   * A single voter's two votes for one interval are counted as evidence (`evidence_count`, error log and datapoint).
   * Rooting itself keeps following BLS: liveness is unchanged, and PQ finality is the later, stronger level.
     Under `enable_mldsa_checkpoint_consensus` it does not (item 10).

**Tests.**
* `agave-votor`, `pq_checkpoint`:
  * `rooted_checkpoints_follow_the_rooted_chain`: real banks; skipped boundary slots, no repeats, no block id;
  * `objects_fit_votor_datagrams`: 3 and 5 fragments, all ≤ 1,200 B; a 7-signer certificate fits and an 8-signer one
    does not;
  * `validators_reach_pq_finality_over_fragments`: 4 validators exchange only fragments in reverse order; a late
    rooter becomes final when it roots; resends are bounded;
  * `below_threshold_is_not_final`;
  * `forged_bls_finality_halts_pq_finality`: the node whose rooted checkpoint differs halts and does not resume;
  * `equivocation_is_evidence`;
  * `received_certificates_are_verified`: under-threshold, flipped-signature and other-cluster certificates are refused,
    and a failing source is ignored;
  * `committee_from_anchors_bindings_and_own_key`: real epoch stakes and identity cache;
  * `service_end_to_end`: two service threads with half the stake each, egress piped into the other's datagram
    channel, both reach PQ finality.
* `agave-votor`, event handler: `test_x1_pq_checkpoint_root_hook`. With the gate, rooting reports to the service;
  without it, nothing.
* `agave-bls-sigverify`: `test_x1_pq_checkpoint_fragments_are_routed`. With the gate, fragments reach the service;
  without it, they are dropped. Never banned, never sent to the BLS pool.
* `agave-votor-transport`: `test_x1_pq_checkpoint_fragments_fit_votor_datagrams`.

7. **Enforcement (phase 3, review 2 M2 option 1).** `solana_runtime::x1_pq_finality::PqFinalityStatus` is created by
   the validator and shared by the checkpoint service (which advances it), the commitment service, RPC and snapshot
   gossip; `Tvu::x1_pq_finality` hands it out.
   * **When.** Enforcement starts with the first root advance Votor reports under the gate, at that new root's own
     bank (review 3 nit: not the shared root bank, which can be one root behind): the node's own replayed ledger, which it trusts as it trusts its starting state in every other respect
     (at gate activation there are no checkpoints before it). It ends if the gate is no longer active on the root bank.
     A node still on TowerBFT never enforces.
   * **`finalized`.** On every Votor root, `AggregateCommitmentService` sets `highest_super_majority_root` to the
     slot of the *finalized bank* instead of the root: the bank of the latest checkpoint that is PQ-final (certified
     and on this node's rooted chain), or the root enforcement started at. It never passes the PQ-finalized slot,
     never moves back, and never moves after a halt. `processed`, `confirmed` and the root keep following Votor.
   * **SnapshotHashes.** `SnapshotGossipManager` advertises only snapshots at or below the finalized slot. Newer
     archives are still made and kept, and are held until PQ finality reaches them; after a halt nothing newer is
     advertised. The hold re-checks every second.
8. **The bank below the root.** The finalized slot trails the root by up to an interval plus the certification time
   (900 slots and a few seconds at the default interval), and `BankForks` prunes every bank below its root (Votor roots
   with `highest_super_majority_root = root`). So:
   * the event handler sends the bank of each rooted checkpoint along with the checkpoint, the service keeps those of
     the intervals in its window (one bank per interval, at most two: the current and the previous interval, not the
     range up to the root), and hands the certified one to `PqFinalityStatus::advance`;
   * the commitment cache keeps that bank next to `highest_super_majority_root` while it is below the root
     (`BlockCommitmentCache::x1_finalized_state`); RPC (`JsonRpcRequestProcessor::bank`) and subscriptions use it, so
     RPC never reports a `finalized` slot above the PQ-finalized one and never falls back to the root for it;
   * **account state below the root (review 3 M1).** Through that bank the slot, its block, bank hash, blockhash
     queue and status-cache entries are exact. Account state is not, on its own: an account read looks up the
     entries of the bank's ancestors and the roots at or below them, and accounts cleaning (every 60 s, on the root)
     drops every rooted entry older than an account's newest one at or below the clean root. Once cleaning passes the
     finalized slot, an account written since then reads as missing (0 lamports). Upstream has no bank in that
     position (TowerBFT keeps banks down to the super-majority root, and cleaning never passes it). So:
     * `PqFinalityStatus` holds a `CleanRootPin` at the finalized slot (`AccountsDb::try_pin_clean_root`). Cleaning,
       and the cleaning done while flushing the accounts write cache, stop there, the same mechanism that protects an
       ongoing scan (`ScanTracker::ongoing_scan_roots`). A pin is only granted if no clean root above the slot has
       been handed out yet (`ScanTracker::clamp_clean_root` records the highest one under the same lock), so a granted
       pin proves the state is complete. The pin moves with `finalized` (the previous pin, at or below the new slot,
       guarantees the new one is granted);
     * the hold is bounded: `MAX_PINNED_STATE_SLOTS` = 2,700 slots (three intervals, so one missed certification does
       not lose it). Past that the pin moves to the root (a checkpoint rooted from then on keeps its state; the
       finalized bank's state is reported unavailable), or, while halted, is released. Cost: storage keeps the
       superseded versions of accounts written in the last ≤ 2,700 slots until they are cleaned;
     * RPC account reads at `finalized` through the kept bank (`getAccountInfo`, `getMultipleAccounts`, `getBalance`,
       `getTokenAccountBalance`, `getTokenSupply`, and `simulateTransaction`, `sendTransaction` preflight and
       `getFeeForMessage` with an explicit `finalized`) hold the pin while reading and return the state as of the
       finalized slot. Once the state is unavailable they return error `-32090`
       (`X1_JSON_RPC_SERVER_ERROR_FINALIZED_STATE_UNAVAILABLE`), never a missing account;
     * index scans read the latest roots, never a bank's own slot below the root, so scans at `finalized` through the
       kept bank are refused with the same error (`getProgramAccounts`, `getTokenAccountsByOwner`,
       `getTokenAccountsByDelegate`, `getTokenLargestAccounts`; `getLargestAccounts` and `getSupply` with a
       `ScanError`, error `-32012`). Clients that need them pass `confirmed`;
     * account and program subscriptions at `finalized` read through the kept bank under its pin (skipped once its
       state is unavailable). Signature, logs, program and block subscriptions at `finalized` are evaluated when
       `finalized` advances, on the finalized bank's own slot (blocks: and its unrooted ancestors), and `finalized`
       moves a checkpoint interval (up to ~900 slots) at a time: events in the other slots get **no** `finalized`
       notification (S5; [`KNOWN-LIMITS`](../mldsa/KNOWN-LIMITS.md)). Subscribe at `confirmed` and check finality
       with `getSignatureStatuses` (`searchTransactionHistory: true`) or the history methods at `finalized`;
   * **clients that pass no commitment (review 3 M1 (b)).** `finalized` stands 0 to ~900 slots behind the root, so
     its blockhash is usually past the 150-slot maximum age. `getLatestBlockhash`, `isBlockhashValid`,
     `getFeeForMessage`, `simulateTransaction` and `sendTransaction` preflight called *without* a commitment are
     served from the root bank while `finalized` is the kept bank (a blockhash is not a finality claim). With an
     explicit `finalized` they use the finalized bank, as asked;
   * SnapshotHashes advertise an archive only while it is on disk. If the incremental archive at or below the finalized
     slot has been purged (`--maximum-incremental-snapshots-to-retain`), the full snapshot is advertised alone; keep
     enough incremental archives to cover one checkpoint interval. When no full archive at or below the finalized slot
     is on disk at all: if the advertised full snapshot's own archive is gone too, its SnapshotHashes are removed
     from the node's own CRDS (`ClusterInfo::withdraw_snapshot_hashes`), with an error and an
     `x1-pq-snapshot-hashes-withdrawn` datapoint (external audit M5). This does **not** withdraw the value from the
     cluster (S6): peers that hold a copy keep it, and serve it by pull, while the node's ContactInfo is fresh, and a
     node without `--mldsa-identity` takes its own value back by pull (about 75 s later) and keeps advertising it.
     The error is the signal: restore or keep enough full archives ([`KNOWN-LIMITS`](../mldsa/KNOWN-LIMITS.md));
     otherwise they stay where they are and a warning is logged once per finalized slot (review 3 nit).
     An incremental whose base full snapshot is not advertised is never advertised.
9. **Catch-up.** A node that restarted, or missed an interval's votes (own votes are re-sent only 3 times, and
   certificates above 7 ML-DSA-44 signers are not transported), would never certify that interval, and its
   `finalized` would stall. Now:
   * the node remembers the newest rooted checkpoint it holds no certificate for. `CATCH_UP_RETRY` (10 s) after
     rooting it, and every 10 s after that, up to `MAX_CATCH_UP_REQUESTS` (30) times, it broadcasts a
     `PqObject::Request { interval_index }` (kind 3, 8-byte body: one fragment of 34 B);
   * a peer answers with its own signed vote for that interval, unicast (`EgressMessage::Unicast`) to the
     QUIC-authenticated sender. Each node keeps its own votes of about the last 6.4 hours for this (57,600 slots, at
     least 64 intervals: 64 at the 900-slot interval, 900 at 64; Review 15 M5). Under the consensus binding (item 10)
     the requester does not give up after the 30 requests: it pauses 60 s and asks again, since its root may be held
     at the cap until that checkpoint is certified. Answers are limited to
     one per peer per 2 s (`ANSWER_INTERVAL_PER_SOURCE`) and 64 per second in all (`MAX_ANSWERS_PER_SECOND`), and the
     request is unsigned because its only effect is that bounded answer. Both limits are charged before the lookup,
     a request for a vote this node does not have included (PR4 e2e S3), and the lookup reads memory only: besides
     the recent own votes, the node keeps its own vote of each kept epoch certificate (taken from the certificate
     when its own checkpoint is certified, and read from the kept certificates once per identity at the first root
     advance after a restart or `set-identity`), so answering never decodes a certificate;
   * the requester aggregates the answers like live votes, builds the certificate and becomes PQ-final. Only the
     newest uncertified checkpoint is requested: certifying it moves `finalized` past every older one. Since
     SIMD-0772 (item 13) that is no longer true across epochs: while an older epoch has no proof, the node asks for
     its newest own checkpoint of the oldest such epoch first, and keeps asking (60 s apart after each 30 requests)
     until it is proven.
   * A restarted node starts enforcing at its restart root (above) and catches up from the next checkpoint it roots.
   * Restart equivocation: votes are kept in memory only, so after a cluster restart that rolls back past a checkpoint
     no node can serve a vote it signed before the restart. Nodes that did not restart could; the aggregator then logs
     the two votes as evidence, which is not evidence (below).

10. **Consensus binding (SIGAUDIT GD1, `enable_mldsa_checkpoint_consensus`, opt-in, off by default).** Without it a
    quantum attacker who forges BLS certificates makes nodes root a forged fork; PQ finality only halts `finalized`
    and alerts. With it, Votor consults `PqFinalityStatus` (`VotingContext::x1_pq_finality`) while the checkpoint
    service reports the binding on (`PqFinalityStatus::start_consensus`: the gate and checkpoints active on the root
    bank, PQ finality enforced):
    * **Interval.** Checkpoints are cut every `CONSENSUS_CHECKPOINT_INTERVAL` = 64 slots (25.6 s) instead of 900. One
      ML-DSA vote per validator per 64 slots is about 0.05 to 0.1 datagram per validator per second, 3 or 5 Votor
      datagrams of ≤ 1,200 B each: the BLS vote budget, packet and QUIC MTUs are unchanged. The interval is part of
      the signed domain, so the switch at gate activation starts a fresh aggregator (votes cut with 900 never count
      with 64). The event handler and the service read it from the same root bank (`checkpoint_interval`).
    * **No vote while halted.** `insert_vote_and_create_bls_message`, own-vote resends and vote refreshes do nothing
      while PQ finality is halted (nothing is recorded in vote history either). A halted node stops contributing to
      BLS certificates; with the marker file (item 6) it also refuses to restart until the operator investigates.
    * **No root while halted, nor past the cap.** `check_rootable_blocks_and_bank_hash_mismatches` roots only a block
      `PqFinalityStatus::root_allowed` admits: not while halted, not above `max(PQ-finalized slot, root at the start
      of the binding) + MAX_ROOT_INTERVALS_PAST_PQ_FINAL · I` (8 · 64 = 512 slots, about 3.4 minutes), and only on the
      newest certified checkpoint's chain. Honest certification takes one interval plus a few seconds, so the cap is
      never reached while checkpoints arrive normally; a stalled certification stops rooting there (no fallback).
      **Finalization gap** (PR4 e2e M2). Root candidates are directly finalized blocks only, and the cap moves only
      when a checkpoint this node rooted is certified; so if no block in `(root, cap]` is directly finalized (a long
      run of skipped or only notarized slots, or a BLS forger's Skip certificates) the cap alone would stop rooting
      for good, with every validator healthy. Therefore, once the checkpoint of the current root's interval is
      certified (`PqFinalityStatus::root_cap_released`: the newest certified own checkpoint, or the root the binding
      started at, is in that interval or later; the newest checkpoint this node rooted is then certified, and the
      intervals a jump passed over are covered as its ancestors), the event handler
      roots the **lowest** finalized block past the cap if no candidate within it is rootable
      (`PqFinalityStatus::root_check_with`, `RootCheck::PastLimit`). It roots no other block past the cap until that
      root's own checkpoint is certified. The cap still bounds what can be rooted uncertified: one such jump at a
      time, each only after the newest checkpoint rooted before it is certified (after a restart the start root
      counts as certified, so one jump is possible right after it).
      **The cap applies to committee members only** (Review 15 M5; `PqFinalityStatus::set_consensus_member`, set by
      the service from the root epoch's committee): a node outside the committee (an RPC node, an unstaked node)
      receives no checkpoint votes, so nothing would ever move its cap. Such a node still stops on a halt and
      follows the certified chain for every certificate it does receive.
    * **Fork choice.** A block that is not on the newest certified checkpoint's chain (`PqFinalityStatus::admits_block`,
      recorded from every verified certificate) is not notarized: at or after the certified slot it must descend
      from the certified block; below it (Review 15 M6) it must be an ancestor of the certified block when this node
      holds that block (looked up in BankForks). Every notarize path checks it: the block event, the pending blocks
      (`try_notar`) and notarize-fallback (Review 15 S4). Its window times out to Skip as for any block not voted on.
      Rooting re-checks it, so a pending block admitted before the certificate arrived is never rooted off the
      certified chain.
    * **SafeToNotar is held, not dropped** (PR4 stall fix). The consensus pool emits `SafeToNotar` once per block,
      and for a block inside a leader window as soon as the block is full in the blockstore, often a few ms before
      replay freezes the bank. A refused `SafeToNotar` was dropped for good, since the node had already voted skip.
      With one node of three out, that left a split slot (notarize vs skip, 1/3 each) with neither certificate (a
      108 s stall in a local test, a permanent one with the node killed). A refused block is now held
      (`LocalContext::x1_deferred_safe_to_notar`), as is an admitted one that arrives while voting is halted. Its
      notarize-fallback vote is cast at the first `Block`, `Timeout` or `Standstill` event, or event-loop retry tick
      (`X1_HELD_RETRY_INTERVAL`, 100 ms), at which the check admits it. The tick also covers a bank that an ML-DSA
      leader binding mismatch freezes without a Block event. A block off the certified chain is still never voted on,
      with one exception that `admits_block` already had: a block below the certified slot is admitted when this
      node does not hold the certified block (the checkpoint service halts if the rooted chain contradicts a
      certificate). It now applies without the block's bank too.
      The vote also needs this node's own vote in the slot and no notarize or finalize vote for that block (or slot);
      set-identity reconciles the held set against the restored history. Held blocks are dropped at the root; while
      voting is halted they stay held.
    * **Admission from the committed ancestry** (PR4 first-slot follow-up, stall review S2). For the
      notarize-fallback vote the check does not need the block's own bank
      (`PqFinalityStatus::admits_by_ancestry_rejecting`, `VotingContext::x1_admits_by_ancestry`). When the bank is not
      held, it reads the block's parent from the block's full blockstore copy (either column) whose double merkle root
      is the block id (`Blockstore::get_slot_meta_for_block_id`). The root's last leaf hashes (parent slot, parent block
      id), so that parent is fixed by the voted-on block id. It walks those links (at most `MAX_ANCESTRY_STEPS` = 32) to
      the certified slot (admitted only if it is the certified block) or to the first block whose bank is held (then
      `admits_block` on that bank). A chain that skips the certified slot, or that cannot be followed, is not admitted.
      The whole walk uses the one certified checkpoint it read first, so a certificate recorded meanwhile is never
      applied to an ancestor alone (first-slot review M1). The answer is the one `admits_block` would give on the
      block's bank once replayed. This closes the two limits of the hold: (a) the first slot of a leader window, which
      `SafeToNotar` can name before any shred arrives, and (b) another version of the slot held here (replay switches
      versions only on ParentReady). The vote is cast without replaying the block, as upstream does, once the block's
      ancestry is known. The notarize vote (`try_notar`) still needs the replayed bank.
    * block replay rejected is refused, best effort** (first-slot reviews r1 S1, r2 S1-S2; `x1_rejected`). A block on
      the walk, held bank or not, whose slot replay marked dead while its original-column copy has that block id (an
      invalid or missing ML-DSA slot signature before the bank's block id is set, or a bank hash mismatch after it,
      whose bank stays held) stops the walk: neither it nor a block built on it is admitted, until the dead flag is
      cleared. The certified block itself is admitted by its id. "Dead" does not always mean "replay rejected this
      block", so this is best effort: (1) the refusal is lost once replay clears the flag: when it switches to another
      version of the slot (the rejected block moves to the alternate column), when a ParentReady names the same block or
      a descendant (the cluster certified that chain; the block is admitted until replay rejects it again), or when a
      switch lands between the two reads, which can also refuse the version just switched in once (it stays held and the
      next retry tick admits it); (2) insertion also marks a slot dead for a conflicting shred while it is not full, and
      if the slot then fills with the block it is refused although replay never saw it (as before this follow-up), until
      its certificate or the root (the ML-DSA shred guard avoids this for anchored leaders); (3) a block that is full
      but not yet replayed is admitted: the refusal applies only once replay has marked it dead. Upstream votes without
      such checks.
    * **Fetching a held block** (same follow-up). A held block that the check does not admit is requested from block-id
      repair with `RepairEvent::FetchHeldBlock`, at its SafeToNotar and again at every `Standstill` (review S2: a
      request that could not be sent is forgotten by the service, which drops repeats of one in flight). If the block is
      already full there, the service queues its parent, so a missing ancestor is fetched. It is handled like
      `FetchBlock`, except that it never releases ML-DSA FEC root filtering for the slot, and the parent fetch it leads
      to is a held-block fetch too (`held_requested_blocks`). Block-id repair stores another version in the alternate
      column, which the FEC filter never applies to; its shreds are checked against the requested block id. A
      `FetchBlock` for such a block requests its metadata again, so its parent is then fetched as a `FetchBlock`, and
      releases the filter (review 3 M2). **`FetchBlock` does not mean certified** (first-slot review r2 S3,
      pre-existing, unchanged): besides certificates (`BlockNotarized`, `BlockNotarFallback`, `Finalized`), the
      consensus pool sends it for every pending intrawindow SafeToNotar block (`process_pending_safe_to_notar`), and
      block-id repair then fetches that block's parent as a `FetchBlock` too. Each releases the slot's FEC filter, so in
      practice a held block's slot is often released by a child's pending fetch (63 of 87 held blocks on node2 in the f4
      cluster run). That release needs at least 20 % notarize stake for the block (or forged BLS votes). Narrowing it is
      a follow-up, together with the limit below. Remaining limit: block-id repair starts only once the slot's original
      column is full (another version) or dead. A block of which no shred reaches this node, or a slot that stays partly
      filled (for example because the FEC root filter keeps the block's shreds out: the leader signed another root, and
      that version never completes), waits until turbine or eager repair fills or kills the slot, the root passes it, or
      the block's slot is released by a `FetchBlock`. Upstream votes without the block; X1 cannot check its ancestry
      without it. Under `require_mldsa_fec_signatures` (doc 06 §8) one case of this limit lasts until the leader's key
      arrives, and is certain if its signatures never reached this node (PR4 combined review S2): an anchored leader
      whose key is not yet in this node's committee (its gossip binding arrived late, or after the cached committee was
      built). Its FEC signatures cannot be verified until the key arrives; they are parked meanwhile (artifact T4, doc
      06 §8), and its original-column shreds, turbine and repaired alike, are held and dropped at the deadline. Once the
      key arrives the parked signatures are verified and repair brings the sets back. A signature that never reached
      this node is not repaired (signatures travel on turbine only); unless a later set's verified signature vouches for
      its set through the chained roots, that set does not come back, and for a slot none of whose signatures verified
      here the original column never completes, so `FetchHeldBlock` waits (`KeepPending`) and, never releasing the
      filter, cannot help. A held first-slot block of such a slot stays held until a `FetchBlock` for its slot (a
      certificate, a pending intrawindow SafeToNotar block, or a child's parent fetch) or until the root passes it.
      Starting block-id repair for a held block after a delay is a possible follow-up (first-slot review S4).
    * **What a BLS forger can still get rooted** (Review 15 S4): up to 8 intervals past the last PQ-final checkpoint
      (the cap), or, once everything rooted is certified, the lowest finalized block past it (PR4 e2e M2: one block,
      whose chain may span more intervals than the cap); on a node outside the committee, anything below a certificate it has not received; the first root
      Votor picks after a restart (the binding starts with the first rooted checkpoint report, after that root was
      chosen); and a block below a certified slot whose certified block this node does not hold.
    * **Below the keyed-stake margin the binding is off** (Review 15 S5): `is_consensus_active` needs checkpoints
      active (item 11), so if anchored stake falls under 80 % at an epoch boundary (anchors retired, or unanchored
      stake added) the binding switches off cluster-wide for that epoch and Votor roots on BLS alone. Watch
      `x1_epoch_anchored_stake_bps` before each boundary.
    * **Recovery from a cap stall** (Review 15 S5): while certification is stalled (fewer than 60 % of all stake
      voting checkpoints), committee members stop rooting at the cap and the root never reaches the next epoch
      boundary, so the margin cannot change by itself. (A finalization gap longer than the cap, with certification
      working, is not a cap stall: the cap is released once the root's checkpoint is certified, PR4 e2e M2 above.)
      Operators restore certification (bring anchored validators back, check gossip bindings and
      `x1-pq-finality-stalled`). A cluster restart from the last root (new shred
      version, so a new checkpoint domain) gives every node a new cap base, but certification must be restored
      before the cap is reached again; there is no in-protocol switch that turns the binding off on a running
      cluster.
    * Gate off, or checkpoints inactive: every check answers yes and Votor behaves as upstream.
    * Notarize and Skip certificates stay BLS: a forger can still stall the chain (§7), but no longer root a forged
      fork past the cap or vote on one past a certificate.
11. **Activation margin and stall alert (external audit M5).** The certificate threshold is 60 % of *all* stake, so
    with little stake keyed a few offline anchored validators would stall PQ finality (and, with item 10, rooting).
    `pq_checkpoint::is_active` therefore needs, besides `enable_mldsa_finality_checkpoints`, the prerequisite
    `enable_mldsa_identity_anchor` and at least `MIN_KEYED_STAKE_BPS` = 80 % of the epoch's stake anchored at the
    epoch boundary (`Bank::x1_epoch_anchored_stake_bps`, read from the epoch stakes). Below the margin checkpoints are
    off for that epoch: `finalized` follows the root, as with the gate off. Below the margin after PQ finality has
    started this is the explicit fallback described next (never a silent one). While PQ finality trails the root by more than `STALL_ALERT_INTERVALS` = 4 intervals the service logs an
    error and emits `x1-pq-finality-stalled` (once per interval).
    * **Below the margin, an explicit fallback to BLS finality** (SIMD-0772, owner decision 3 of 2026-12-16). If the
      keyed stake of the root's epoch is below 80 % after PQ finality has started, `finalized` falls back to BLS
      finality on purpose, and says so: the service logs an error and emits `x1-pq-bls-fallback` (`fallback` = true,
      epoch, root), `PqFinalityStatus::is_bls_fallback` is set and RPC `getX1PqFinality` reports
      `blsFallback: true` (with `enforced`, `halted`, `pqFinalizedSlot`, `finalizedSlot`). Enforcement ends
      (`PqFinalityStatus::enter_bls_fallback`); `finalized` moves on with the root, never back. A certified checkpoint
      handled after that (a root advance still queued) is not PQ-final: `on_own_certified` records and writes nothing
      while in the fallback (review item #8). The fallback is saved in place of the epoch progress
      (`bls_fallback_epoch`), so a restart during it does not cap `finalized` at the old PQ-final slot again. Once a
      root in an epoch at or above the margin is reported, capping re-engages by itself (`start_enforcing` at that
      root: `finalized` holds there until PQ finality passes it; `x1-pq-bls-fallback` with `fallback` = false).
      `finalized` never moves back across either switch (review r1 M4): enforcement does
      not start at a root below a `finalized` slot already reported while it followed the root (a queued root advance
      behind the commitment service, checked under the same lock as the report), nor at a root older than one already
      seen, nor below the margin; and the margin is not read from a shared root bank older than a root Votor reported. **Epochs below the margin and the epoch-gap rule:** the margin is read from the epoch's
      frozen stakes (`Bank::x1_epoch_anchored_stake_bps`), so every node agrees which epochs are BLS-only. A BLS-only
      epoch needs no proof: the gap chain re-bases at the recovery root (a new epoch progress whose base is the
      recovery epoch, or the next one), so a recovery never meets a permanent stall. Not while halted: a halt keeps
      `finalized` where it is. A restart above the margin with saved progress keeps the saved PQ-final cap (item 13).
      The consensus binding (item 10) is off in BLS-only epochs as before.

12. **Certificates for bootstrapping nodes (SIGAUDIT NC3).** When a checkpoint becomes PQ-final, the service writes
    its certificate to `<ledger>/x1-pq-checkpoint-certificate.bin` (whole, then renamed); every node with checkpoints
    active writes it, RPC serves it at `/x1-pq-checkpoint-certificate.bin` when it serves snapshots. The file is
    removed at service start, when enforcement stops and on a domain change (Review 15 M7), so a node never serves a
    certificate of another domain or from before its restart. A node that bootstraps with `--known-validator-mldsa`
    pins checks it against the pinned keys and leaves it in its ledger (`x1-pq-boot-certificate.bin`). The service
    then (Review 15 M8) compares the checkpoint with the rooted chain by bank hash, as soon as the root reaches its
    slot and whether or not the committee is known (`boot_checkpoint_on_chain`: the root bank itself, else its
    SlotHashes), and halts PQ finality on a mismatch; separately it verifies the certificate against the full
    committee (every 30 s, for 10 minutes from the first active iteration; then an error and
    `x1-pq-boot-certificate-unverified`). The file is removed once both are settled (doc 07 §7).

13. **SIMD-0772 safety rules.** The rules of SIMD-0772 (PQ consensus safety) and the owner decisions of 2026-12-16, all under
    `enable_mldsa_finality_checkpoints`; with the gate off nothing here runs, no file is written, and no bank,
    account or genesis changes.
    * **Frozen per-epoch records** (`x1_mldsa_pq::checkpoint_committee::EpochRecord`, built by
      `pq_checkpoint::epoch_record` from `bank.epoch_stakes(epoch)` only). For each staked vote account the epoch's
      stakes hold: its node identity, its own stake, and the level and commitment of the anchor its data holds for
      that identity (`AnchorRecord::for_identity`). The total is all the admitted stake
      (`EpochStakes::total_stake`), keyed or not. A record never changes once taken: a later change of a live vote
      account (an anchor rotated, an identity changed) shows up only in the next epoch's record. Records are cached
      in memory (`MAX_RECORDS` = 16).
    * **Keys from the records, not the live cache.** A key counts for a vote account when it opens that account's
      commitment in the record. The keys are those seen in the gossip identity cache and this node's own, remembered
      in a side store (`CheckpointKeys`, at most 8 per identity) as long as a record in use names them, so a key the
      live cache has since dropped (its anchor rotated) still verifies the epochs it was anchored in.
    * **Tally per vote account.** A signer's weight is the stake of the vote accounts its key opens, not the sum of
      its identity's accounts: a second vote account set to the same identity and anchored with another key no
      longer lends its stake to the identity's own key (KNOWN-LIMITS, the identity-keyed rule).
    * **Two-epoch threshold.** The committee of a checkpoint in epoch E (`CheckpointCommittee::from_records`) is
      taken from the records of E and E+1. Signatures are checked against the keys anchored in **E** only. A key of E
      weighs, in each epoch, the stake of the accounts it opens in E that E+1 admits too, under the same node
      identity. The key anchored in E+1 may differ: a rotation between the epochs keeps the account in both tallies
      (SIMD-0772: the same node, not the same key). An identity has one vote per checkpoint, signed with one key: if
      its vote accounts anchor different keys in E (a staggered rotation), only the accounts anchored to the key that
      signed count for that checkpoint. The node signs with the key it holds that weighs most (two-epoch stake first,
      then its stake in E), so anchor the vote accounts of one identity to the same key. A certificate counts only if
      `5 · s_E ≥ 3 · t_E` **and** `5 · s_E+1 ≥ 3 · t_E+1` (u128), t being all the admitted stake of that epoch. A valid
      signature whose accounts all left the set, or name another identity, in E+1 is checked and weighs zero; it does
      not fail the certificate. A signature that verifies only under E+1's key is invalid, and fails it. A signature
      by a key this node does not know weighs zero and is not checked. Votes still need a known key (unknown signer or
      level: refused). Received certificates, the ones the aggregator builds and the boot certificate (item 12) all go
      through the same `CheckpointCertificate::verify`, which also requires strictly increasing voters (no duplicate).
      A verified certificate is kept and served without the signatures it did not check
      (`CheckpointCertificate::checked_only`, review r1 S8), so a bootstrapping node that pins such a signer is never
      handed an unchecked signature.
    * **Waiting for E+1.** The stakes of E+1 exist from the first block of E, so a node that has rooted into E holds
      both records. A checkpoint object whose E+1 record this node does not have yet (it is behind) gets the
      distinct outcome `FinalityError::AwaitingEpoch`: not certified, not recorded for fork choice, not counted
      against the sending peer. It waits in a bounded buffer (`MAX_AWAITING` = 64, newest kept) only while the record
      can still appear (an epoch at most two past the root's; a past epoch's never does), a vote only for an interval
      the aggregator accepts, at most `MAX_AWAITING_PER_SOURCE` = 8 per peer; the buffer is retried once per root
      epoch (review r1 S4). Catch-up brings an object again if it was dropped. Committees are built from the newest
      root bank known (Votor's report can be ahead of the shared root bank: at the first slot of an epoch only the new
      root's bank holds the next epoch's stakes), and an own checkpoint whose committee is not ready yet is voted on at
      the next root advance (review r1 S1).
    * **Epoch-gap rule** (`solana_runtime::x1_pq_finality::EpochProgress`). The base epoch is the epoch of the first
      checkpoint this node roots after enforcement starts (the activation epoch, or for a node that starts later, the
      epoch after its trusted starting root at most). A certified checkpoint of the node's own rooted chain in epoch
      e becomes PQ-final only if every epoch from the base to e−1 is proven (has a PQ-final checkpoint); otherwise it
      is kept *pending* and `finalized`, the PQ-finalized slot, the latest certificate file and `advance` do not move.
      When the gap is filled, the pending epochs become PQ-final in ascending order. `PqFinalityStatus::on_own_certified`
      is the one choke point in front of `record_pq_final`, `write_latest_certificate` and `advance`;
      The fork-choice record of item 10 is not held back (owner decision 4, below): the checkpoint service records
      every verified certificate at once (`record_certified`).
    * **Late proofs can fill a gap.** The node keeps its own rooted checkpoints of every unproven epoch (at most 8
      per epoch, 32 epochs), and the aggregator keeps accepting votes for them (`set_extra_intervals`, at most 64
      intervals below its window; an interval leaving the window keeps the partial votes it holds, review r1 S10).
      Catch-up (item 9) asks for the oldest gap's newest own checkpoint and, independently, for the newest rooted
      checkpoint without a certificate (review r1 M3: the gap may last, and under the binding the newest one moves
      the rooting cap), each on its own timer, at least `CATCH_UP_SPACING` = 3 s apart (a peer answers once per
      `ANSWER_INTERVAL_PER_SOURCE` = 2 s). Each node keeps, besides its votes of the last ~6.4 hours, its own vote of
      the newest checkpoint of each of the last 64 epochs, and the certificate of the newest PQ-final checkpoint of
      each of the last 32 proven epochs (`<ledger>/x1-pq-epoch-certificates/`, pruned by distance from the newest
      epoch, so a restart does not delete them; an older checkpoint's certificate never replaces a newer one on
      disk), so it can answer for an older epoch. Of the pending checkpoints' banks only the newest
      `MAX_PENDING_BANKS` = 2 are held (review r1 S9; `finalized` moves to the newest released one).
    * **Persistence** (`<ledger>/x1-pq-epoch-progress.json`, outside `PqCheckpointState`; written to a temporary
      file, synced, renamed, directory synced). It holds the genesis hash and shred version (a cluster restart, with
      a new shred version, starts afresh), the start slot and epoch, base, proven-through, the last PQ-final
      checkpoint and the pending and unproven checkpoints. A node restarted with the file resumes enforcing at once,
      with `finalized` at the saved slot, never at the BLS root. Its bank is gone, so RPC reads at `finalized` return
      `-32090` (`X1_JSON_RPC_SERVER_ERROR_FINALIZED_STATE_UNAVAILABLE`, scans a `ScanError`) until the next PQ-final
      checkpoint moves `finalized` to a held bank (also `getLeaderSchedule`, `getBlockProduction`, `requestAirdrop`,
      `getInflationGovernor` and `getInflationRate` at `finalized`, review r1 S6; deliberate exceptions, answered from
      the root bank: `getEpochSchedule`, the genesis creation time and Alpenglow genesis certificate, and
      `getMinimumBalanceForRentExemption`, values fixed at genesis). `getLatestBlockhash`, `isBlockhashValid`,
      `simulateTransaction`, `sendTransaction` preflight and `getFeeForMessage` called *without* a commitment are
      served from the root bank meanwhile, as while `finalized` is the kept bank (review item #3: a blockhash is not a
      finality claim, so default clients still land transactions); with an explicit `finalized` they return `-32090`.
      `getSlot` and `getBlockHeight` without a commitment still return `-32090` meanwhile (they are finality claims;
      review item 3b, deferred), so a client that polls the block height at the default commitment to detect a
      blockhash's expiry gets that error until `finalized` holds a bank again. The starting snapshot is held like any
      other snapshot, not advertised past the saved slot. The file is removed when enforcement stops (gate off).
      Pending checkpoints saved before a restart still become PQ-final once the gap is filled, but `finalized` can
      only move to a bank this node holds, so it then moves at the next checkpoint whose bank it holds.
    * **An epoch that is never proven stalls `finalized` (owner decision 2, by design).** Nothing moves past it
      automatically. The service logs an error and emits `x1-pq-epoch-gap` (once per root epoch) while a gap exists.
      Rooting is unaffected, also under the consensus binding (decision 4, below). **Operator
      reset (deliberate):** after checking that the chain this node rooted is the cluster's, stop the validator,
      delete `<ledger>/x1-pq-epoch-progress.json` and `<ledger>/x1-pq-epoch-certificates/`, and restart: PQ finality
      then starts again at the restart root, trusted as the starting state, with the gap behind it. A cluster restart
      (new shred version) resets every node the same way. A BLS fallback (item 11) also clears a gap without a reset:
      capping re-engages at the recovery root with a new chain.
      * **A node that missed a whole epoch** (down for longer than an epoch, restarted from a newer snapshot with its
        saved progress) holds no own rooted checkpoint of it, so no proof can ever match there: its `finalized`
        stalls for good while the cluster's does not (review r1 M5). The gap is reported from the progress itself
        (the frontier below a later epoch with a proof or an own checkpoint), with `own_checkpoint` = false in
        `x1-pq-epoch-gap` and an error naming the case, and `x1-pq-finality-stalled` also fires after a restart with
        saved progress (it counts from the first root the process sees). The operator reset above clears it; unlike a
        cluster-wide gap this is an ordinary event. Such a node usually cannot link its rooted chain to its last
        vote either (a downloaded snapshot), and a lost or undecided record resumes only from a PQ-finalized
        checkpoint, which cannot come behind the gap: **it also casts no checkpoint votes until the reset** (review
        r2 S2). A committee member that cannot vote because of its record logs an error and `x1-pq-vote-blocked`
        (`reason` lost, undecided or off-record; `gap_epoch` and `own_checkpoint` when a gap blocks the way back)
        once per root epoch and identity. The error names the way back: a PQ-finalized checkpoint (lost,
        undecided), possible only after a late proof of the gap epoch if this node holds an own checkpoint of it and
        only after the progress reset if not; the record reset (off-record). The check reads the record without
        using an operator reset (review r3 S1: the grant stays for the identity that votes first, e.g. a validator
        set after starting under an unstaked identity), and starts only once a root was handled as the current
        identity (review r3 S2: after a failover's set-identity the copied record is read at that root, so no false
        alert comes in between).
      * **A cluster-wide gap under the consensus binding:** every validator that restarts from a downloaded snapshot
        while the gap lasts leaves the voters the same way; once more than 40 % of the stake has, consensus-level
        certificates stop as well and members stop rooting at the cap. While such a gap lasts, a node restarted from
        a downloaded snapshot needs the operator reset of the epoch progress (or rooting can stop).
    * **Short epochs.** Every epoch needs a checkpoint, so in an epoch shorter than four intervals the interval is a
      quarter of the epoch, at least 1 slot (`pq_checkpoint::short_epoch_interval`, applied by `checkpoint_interval`
      to the root bank's epoch). Default 432,000-slot epochs are unaffected (900 or 64); warmup epochs and test
      clusters with short epochs are not. The interval is in the signed domain, so each warmup epoch has a domain of
      its own. A bootstrapping node accepts every interval its genesis epoch schedule can produce
      (`possible_checkpoint_intervals`). Own checkpoints kept for an unproven epoch carry their interval, and only
      those of the interval in force are matched with a certificate, listed to the aggregator or asked for (an index
      of another interval is another checkpoint: review r1 S3). An epoch still unproven when the interval changes
      (the 900 to 64 switch, a warmup epoch) can be proven only by a checkpoint of the new interval in it; one that
      ended with old-interval checkpoints only can no longer be proven (its votes are of the old domain): a
      permanent gap, as above.
    * **The two-epoch and epoch-gap rules never stop rooting** (owner decision 4 of 2026-12-16). They only hold back
      PQ finality. For the consensus binding (item 10) a certificate also counts at the *consensus level*: its
      weighed signatures reach 60 % of the epoch's stake in that epoch's own record, whatever E+1 says
      (`SignerKey::current`, `CheckpointCommittee::reaches_current`, `CheckpointCertificate::verify_consensus`; the
      aggregator emits `AggregatorEvent::ConsensusCertificate`). Such a certificate is recorded for fork choice
      (`record_certified`, at once, whatever the epoch-gap rule says) and, once it matches the own rooted checkpoint,
      moves the rooting cap's base (`PqFinalityStatus::record_consensus_final`; `root_limit` counts from the highest of
      the PQ-finalized slot, this slot and the binding's start root). A consensus-level certificate that conflicts with
      the rooted chain or another certificate of the interval halts, as any certificate does. So if less than 60 %
      of the stake carries over from E to E+1, rooting goes on and only `finalized` waits.
    * **Durable last PQ vote (SIMD-0772 rule 3, GAPS 3b).** Each node keeps its last checkpoint vote per identity
      (slot, block id, bank hash) in `<ledger>/x1-pq-last-vote.json`, keyed by genesis hash and shred version, not by
      interval (it holds across the 900 to 64 switch). The record is written, synced and renamed **before** the vote
      is sent; if the write fails, the directory sync included (review r1 N1), the vote is not sent
      (`x1-pq-last-vote-unsaved`). Before signing (`on_rooted`):
      PQ finality is not halted (a checkpoint that halts it is not signed), and the checkpoint is the last voted block
      or a descendant of it. Within one process the rooted chain gives this; after a restart (a snapshot change
      included) the first checkpoint is linked to the last vote by committed parent block ids in the blockstore
      (`x1_committed_parent`, up to `MAX_VOTE_ANCESTRY_STEPS`; not SlotHashes, which covers 512 slots). Undecided: no
      vote. Another fork: no vote, an error and `x1-pq-vote-off-record`, until the operator resets the record. A
      record that is missing while the gate is active, or unreadable (`x1-pq-last-vote-lost`), means no vote until
      this node sees a PQ-finalized checkpoint of its own chain (two-epoch certificate and, review r1 S5, every
      earlier epoch proven: directly PQ-finalized as SIMD-0772 says); it then resumes from that checkpoint (the same
      for an undecided link). After set-identity the new identity uses its own record: without one on this node it
      waits the same way. At every identity change the record is read from disk again (review r1 M6), so a record
      copied in before the set-identity is the one used. A node that sees the gate activate (a root without it, then
      one with it) writes an empty record for its identity then, so activation does not deadlock. A node that starts
      at the genesis root with the gate already active there (a cluster created with it, e.g.
      `--activate-x1-pq-features`) and finds no record file writes an empty record (review r1 M2); an unreadable
      file still counts as lost. The node cannot tell this from a validator that voted, then deleted its ledger
      directory and started again from genesis (review r2 S3): that one also gets an empty record although its
      record is lost. **On such a cluster, keep (or restore) `x1-pq-last-vote.json` when clearing a ledger
      directory.** The domain switch (the 900 to 64
      switch, warmup epochs) keeps what is known about the last vote and the blockstore lookup (review r1 M1). A new cluster restart
      (another shred version) gives the node's identity an empty record (its old votes are of another domain).
      Gate off: nothing is read or written.
      * **Upgrade with the gate already active:** no node has a record, so no node votes and no certificate comes.
        After checking that the node cast no checkpoint vote it could contradict (none before the upgrade can be
        verified here), the operator creates `<ledger>/x1-pq-last-vote.reset` (empty) and restarts: the next identity
        to vote starts from an empty record, and the file is removed. A reset file that cannot be removed is refused
        (an error; the record is read as it is), so it cannot empty the record at every start (review r1 N2).
      * **Failover:** copy the newest `x1-pq-last-vote.json` from the instance the identity ran on to the one taking
        it over, as with the vote history (`tower-*.bin`), **then** set-identity there: the record is read again at
        every identity change. Two live instances must not share one file (each keeps its copy in memory between
        identity changes). Without the file the spare waits for a PQ-finalized checkpoint (safe, costs its votes
        until then). Copying an old file is not safe: always the newest. Every write merges the file on disk per
        identity, the higher slot winning, and the reload at set-identity merges disk and memory the same way
        (review r2 S1): a copied record is not overwritten by a save of the spare's own identity before the
        set-identity, and a copy older than what the node holds does not replace it. If the file holds a newer vote
        of the identity about to vote, nothing is sent and the newer vote is used from then on. A pending operator
        reset still wins; an unreadable file does not stop a write. A grant from a record of an older cluster
        restart is for the identity at the start only, not for one set later (review r2 N1).
    * **Upgrade all nodes before activation.** Checkpoints of this version and older ones verify the same signed
      messages, but an older node counts a single epoch and per identity: it can certify what this version does not
      (and fall back to the root below the margin). Every validator must run this version before
      `enable_mldsa_finality_checkpoints` is activated (Upgrade order, below). No new genesis is needed.

**Tests (phase 3).**
* `agave-votor`, `pq_checkpoint`:
  * `enforced_finality_follows_certificates`: gate on, rooted past a checkpoint with 2 of 4 votes → `finalized` stays
    at the start root; the third vote → `finalized` moves to the checkpoint bank; a node whose BLS finality was forged
    halts and stays at its last PQ-final slot while the others advance; gate off → `finalized` follows the root;
  * `late_restarted_node_catches_up`: a node offline during an interval and restarted with a fresh state roots the
    checkpoint after the votes and their re-sends are over; its one-datagram request brings three unicast votes and it
    becomes PQ-final; no further requests;
  * `catch_up_is_rate_limited`: per-peer and global answer limits, requests per checkpoint, newer checkpoint replaces
    the older, none after a halt;
  * `catch_up_misses_are_charged_and_certificates_are_not_decoded` (PR4 e2e S3): misses use up the per-peer and
    global limits; after a restart an own vote held only in a kept epoch certificate is served from the vote kept at
    the root advance, not by decoding the certificate for the request;
  * `service_end_to_end`: the services enforce from the first root advance.
* `solana-runtime`, `x1_pq_finality::caps_finalized_only_while_enforced`, and
  `finalized_state_readable_after_clean` (review 3 M1): with later rooted writes, a flush and a clean on the root,
  the finalized bank reads the state as of its slot, also after advancing; past the bound the state is reported
  unavailable (and indeed reads 0 after the next clean); halted, the pin is released.
* `solana-accounts-db`, `test_x1_pinned_clean_root_keeps_state`: a pinned root keeps its state through a flush with
  cleaning and a clean past it; unpinned, the next clean removes it; a slot below a handed-out clean root cannot be
  pinned.
* `solana-core`, `test_x1_alpenglow_finalized_capped_at_pq_finality`: the commitment cache caps `finalized`, keeps
  the bank below the root, holds on halt and follows the root again when enforcement ends.
* `solana-core`, `x1_snapshot_hashes_held_at_pq_finality`: SnapshotHashes held above the finalized slot, released
  when PQ finality reaches them, the full alone once the incremental is purged, frozen on halt, released when
  enforcement ends.
* `solana-rpc`, `test_x1_finalized_bank_below_root` (review 3 M1): gate on, the chain rooted past the kept
  finalized bank, an account written after it, a flush and a clean on the root: `getBalance` at `finalized` and with
  no commitment returns the value at the finalized slot; scans are refused (`-32090`, and the `getLargestAccounts` /
  `getSupply` path is refused); `getLatestBlockhash` without
  a commitment returns the root's blockhash, with `finalized` the finalized bank's; past the bound `getBalance` at
  `finalized` returns `-32090` (not 0) while `getSlot` still answers; enforcement off: as upstream.
* `solana-runtime` `x1_pq_finality::tests::halt_is_persisted_and_refuses_restart` (review 3 S1): the first halt writes
  the marker with its reason and slots, a second does not; the start check refuses while the marker exists and passes
  once it is deleted.
* `x1-mldsa-pq` `finality::tests` (external audit M4): a vote does not verify under another genesis hash, shred
  version or interval; `agave-votor` `received_certificates_are_verified`: a certificate from before a restart (other
  shred version) is refused.
* `solana-runtime` `x1_pq_finality::tests::consensus_binding` (GD1): binding off, everything allowed even halted; on,
  the cap counts from the start root and then from the PQ-final checkpoint, blocks off the certified checkpoint's
  chain are refused for votes and roots, an older certificate does not replace a newer one, halted stops votes and
  roots.
* `agave-votor` `event_handler::tests::test_x1_pq_consensus_binding` (GD1, through the event handler): a block off
  the certified checkpoint's chain is not notarized, one on it is; halted, a skip vote is neither sent nor recorded
  and the finalized block is not rooted.
* PR4 e2e M2: `solana-runtime` `x1_pq_finality::tests::root_cap_released_after_a_finalization_gap` (the next
  finalized block more than `8 · I` past the root: `PastLimit` while the root's checkpoint is certified, refused
  until it is) and `agave-votor` `event_handler::tests::test_x1_root_cap_released_after_a_finalization_gap` (through
  the event handler: the block after the gap is rooted, the next one past the cap waits for the first one's
  checkpoint to be certified; before the fix nothing was rooted).
* Review 15: `x1_pq_finality::tests::consensus_binding` also covers the committee-member cap (M5) and candidates
  below the certified slot (M6); `event_handler::tests::test_x1_pq_consensus_binding_pending_and_fallback` (S4: the
  pending-block path and notarize-fallback; fails without the `try_notar` check);
  `event_handler::tests::test_x1_safe_to_notar_before_replay` (a SafeToNotar before the bank is held and voted on
  at the Block event, not off the certified chain; fails without the Block-side retry),
  `test_x1_held_safe_to_notar_retried_without_block_event` (Timeout and Standstill retry, kept while halted),
  `test_x1_held_safe_to_notar_after_set_identity` (no panic and no notarize + notarize-fallback pair after
  set-identity) and `test_x1_deferred_safe_to_notar_pruned_at_root`. PR4 first-slot follow-up:
  `x1_pq_finality::tests::admits_by_ancestry` (the walk: links, held banks, the certified slot, the step bound) and
  `admits_by_ancestry_with_a_certificate_recorded_during_the_walk` (one checkpoint per walk) and
  `admits_by_ancestry_refuses_a_rejected_block`;
  `event_handler::tests::test_x1_first_slot_safe_to_notar_not_received` (on and off the certified chain: held,
  fetched with `FetchHeldBlock`, voted on from the committed parent once the block is full, without replay),
  `test_x1_other_version_safe_to_notar` (another version replayed and notarized; the held block, stored in the
  alternate column, is voted on with no switch), `test_x1_held_safe_to_notar_admitted_when_parent_replays`,
  `test_x1_admitted_safe_to_notar_held_while_halted`, `test_x1_held_safe_to_notar_finalized_before_replay`,
  `test_x1_try_notar_fallback_reports_sent_votes_only`, `test_x1_dead_block_not_admitted_from_ancestry`,
  `test_x1_rejected_held_bank_not_admitted_from_ancestry` and
  `test_x1_receive_event_runs_the_retry_tick` (the event loop's receive runs the tick and waits at most 100 ms
  while blocks are held); `block_id_repair_service::tests::test_x1_fetch_held_block_keeps_fec_root_filter`,
  `test_x1_fetch_held_block_repairs_and_upgrades`, `test_x1_fetch_held_block_of_a_full_block_queues_a_held_parent`
  and `test_x1_repair_event_order`;
  `pq_checkpoint::tests::catch_up_is_rate_limited` (catch-up continues under the binding; votes kept ~16 h);
  `pq_checkpoint::tests::boot_checkpoint_against_the_rooted_chain` (M8).
* `agave-votor` `pq_checkpoint::tests::activation_needs_anchor_gate_and_keyed_stake` (M5 and GD1): checkpoints off
  without the anchor gate or with 60 % anchored, on at 80 %; the binding needs checkpoints on and selects the 64-slot
  interval.
* `solana-core` `x1_withdraws_snapshot_hashes_whose_archive_is_gone` (M5): the advertised full snapshot's archive
  purged with none at or below the finalized slot on disk: withdrawn from CRDS; advertised again once PQ finality
  covers a retained one.
* SIMD-0772 (item 13):
  * `x1-mldsa-pq` `finality::tests::two_epoch_threshold`: 60 % and 59 % in E and in E+1, each side; stake churn
    between E and E+1; a key changed between the epochs still counts, by E's key only; a valid signer not admitted in
    both epochs (it left, its account names another identity, or has no anchor in E+1) weighs zero and does not fail
    the certificate; a forged signature fails it; the aggregator certifies at 60 % in both only; `message_layout`
    (every offset of the signed bytes); `version_2_objects_are_refused_at_decode`;
    `aggregator_extra_intervals`; `simd0772_fixtures` (qavvi's seven verifier cases on SIMD-0772, over this message
    format); `signature_is_bound_to_the_voter` (one key anchored by two identities: a
    signature for one is refused for the other); `checkpoint_committee::tests` (weights, partial rotation of one
    identity, threshold in both epochs);
  * `agave-votor` `pq_checkpoint::tests::simd0772_late_proof_across_rotation` (proofs for epochs 10, 12, then 11, the
    key rotated at 12: PQ-finalized at 1050, held, then 1204), `rotation_does_not_hold_back_pq_finality` and
    `votes_with_the_held_key_that_weighs_most`;
  * `solana-runtime` `x1_pq_finality::tests::certificates_of_another_version_on_disk_are_ignored`;
  * `agave-votor` `pq_checkpoint::tests::awaiting_epoch_record_then_accepted` (certificate and votes wait, not a peer
    failure, then accepted; bounded buffer), `epoch_gap_filled_by_a_late_proof` (epoch 2 certified while epoch 1 is
    unproven: no move; catch-up asks for epoch 1; the late proof makes 1 then 2 PQ-final),
    `epoch_record_is_frozen_and_keys_outlive_the_live_cache`, `short_epoch_interval_rule`, and
    `activation_needs_anchor_gate_and_keyed_stake` (below the margin: gates on, checkpoints not active, the service
    falls back to BLS finality);
  * `solana-runtime` `x1_pq_finality::tests::epoch_progress_gap_rule` and
    `epoch_gap_choke_point_and_persistence` (the choke point, the progress file round trip, a restart keeps the
    saved `finalized`, gate off writes nothing);
  * `solana-core` `test_x1_mldsa_pq_finalized_restored_without_bank` and
    `x1_starting_snapshot_held_at_restored_cap`;
  * owner decision 3: `solana-runtime` `x1_pq_finality::tests::bls_fallback_and_reengage` (below the margin:
    fallback, flag and report, saved across a restart; back at the margin: capping re-engages at the root, no
    backward move; a restart above the margin keeps the cap; halted: no fallback),
    `own_certified_in_bls_fallback_records_nothing` (review item #8), `solana-rpc` `test_rpc_get_x1_pq_finality`;
  * owner decision 4: `agave-votor` `pq_checkpoint::tests::rooting_continues_when_carry_over_is_short` (50 % carry-over:
    no PQ finality, the rooting cap moves on), `solana-runtime` `rooting_cap_counts_from_consensus_final`,
    `x1-mldsa-pq` `two_epoch_threshold` (`verify_consensus`, `ConsensusCertificate`);
  * rule 3: `solana-runtime` `x1_pq_finality::tests::last_vote_record` (round trip, missing, corrupt, new shred
    version, reset file, failed write); `agave-votor` `pq_checkpoint::tests::last_vote_record_across_restarts`
    (same block and descendant signed after a restart, another fork and an unlinkable chain refused),
    `lost_or_corrupt_last_vote_record_waits_for_a_certificate`, `set_identity_uses_the_new_identity_record`,
    `last_vote_write_failure_sends_nothing`, and `forged_bls_finality_halts_pq_finality` (a halted node signs
    nothing);
  * review r1: `agave-votor` `pq_checkpoint::tests::interval_switch_keeps_the_last_vote_rule` (M1),
    `catch_up_asks_for_the_newest_beside_an_epoch_gap` (M3), `identity_change_reads_the_last_vote_record_again`
    (M6), `stall_alert_waits_one_interval_after_enforcement` (M5: counts from the first root after a restart),
    `own_vote_waits_for_its_committee` (S1), `awaiting_epoch_record_then_accepted` (S4),
    `interval_index_of_another_interval_is_another_checkpoint` (S3),
    `lost_record_resumes_only_from_a_pq_final_checkpoint` (S5), `stored_certificate_keeps_checked_signatures_only`
    (S8), `partial_votes_of_an_unproven_interval_survive_the_window` (S10) and
    `service_with_ledger_across_an_epoch_and_a_restart` (S12: the service with ledger-backed statuses, the gates on
    at genesis (M2), an epoch boundary whose first slot is a checkpoint of a new interval (M1, S1), and a restart
    linked by block id); `solana-runtime` `x1_pq_finality::tests::last_vote_record` (M2, M6, N2),
    `enforcement_never_starts_below_a_reported_finalized` (M4), `epoch_progress_gap_rule` (M5, S3),
    `epoch_gap_choke_point_and_persistence` (S2, N6), `pending_banks_are_bounded` (S9); `solana-rpc`
    `test_x1_finalized_unavailable_is_refused` (S6, S7, review item #3; the `solana-rpc-x1` CI entry runs the
    `test_x1` and `test_rpc_get_x1_pq_finality` tests);
  * review r2: `agave-votor` `identity_change_reads_the_last_vote_record_again` (S1: the spare votes again after
    the copy, before the set-identity back), `lost_record_resumes_only_from_a_pq_final_checkpoint` (S2:
    `vote_blocked`), `own_vote_waits_for_its_committee` (N3: a member whose key is not loaded yet votes at the next
    root); `solana-runtime` `last_vote_record` (S1 merge, a newer own vote on disk, an older copy, the
    reset winning, an unreadable file; N1; N2);
  * review r3: `agave-votor` `vote_blocked_check_leaves_the_reset_for_the_voting_identity` (S1),
    `vote_blocked_only_after_a_root_as_that_identity` (S2).

**Not done (later work).**
* Certificates are not stored in blockstore or snapshots. Since SIMD-0772 the epoch progress, with the PQ-finalized
  checkpoint, is kept in the ledger directory and a restarted node resumes from it (item 13); without that file
  (first start, or an operator reset) it starts enforcing at its restart root and becomes PQ-final again from the
  next checkpoint it roots (§6, item 9). The halt is persisted (marker file, review 3 S1).
* SIMD-0772 follow-ups (item 13): the epoch records and the key side store are kept in memory only, so after a
  restart a node can verify only epochs its banks still hold stakes for (the current one, the previous ones up to
  three back, and the next); the per-epoch certificates are kept on disk but not served over RPC; the wire format
  has not moved to SIMD-0772's (no v2 envelope, per-block votes or on-chain key accounts).
* There is no separate "PQ-finalized" RPC commitment level: `finalized` itself is capped while the gate is active.
* `CheckpointEquivocation` is logged as evidence, not submitted to a slashing program.
* **Evidence across a restart.** After a cluster restart that rolls back past a checkpoint, honest validators sign a
  second checkpoint for the same interval. Since `CHECKPOINT_VERSION` 2 (external audit M4) the two votes carry
  different shred versions in their domain, so the pre-restart vote does not verify after the restart and is never
  counted or logged as equivocation; a slashing program must likewise compare votes of one domain only.

**Upgrade order (Review 15 S6).** `CHECKPOINT_VERSION` 2 (external audit M4) and the 80 % margin (item 11) are not
gated: on a cluster already running `enable_mldsa_finality_checkpoints`, nodes of this version and older nodes
cannot form certificates together, so `finalized` and advertised snapshots stall while between about 40 % and 60 %
of the stake has upgraded, and upgraded nodes may switch checkpoints off (below the margin) while older ones enforce.
Upgrade every node before `enable_mldsa_finality_checkpoints` is activated; on a cluster where it is already active,
upgrade as quickly as possible and expect `finalized` to stall during the mixed period. The SIMD-0772 rules (item 13)
are not gated either: they change which certificates count (two epochs, per vote account) and when `finalized`
moves (the epoch-gap rule), so old and new nodes can disagree on PQ finality; the same rule applies. So it does for
`CHECKPOINT_VERSION` 3 (the voter in the signed message): nodes of versions 2 and 3 refuse each other's votes and
certificates, and certificates saved by a version 2 node are not used after the upgrade.

**Activation.** Gates 2, 4 and A come first, so that ≥ 80 % of stake has protected anchors and gossip bindings (item
11). Then `enable_mldsa_finality_checkpoints`, and only once PQ finality has run without stalls,
`enable_mldsa_checkpoint_consensus` (item 10; `genesis` refuses it without the checkpoints gate). The rollout order is in `README.md` §Activation.

## 7. Not covered here

* Notarize and Skip stay BLS-only, so liveness can still be attacked. With `enable_mldsa_checkpoint_consensus` (§6
  item 10) safety no longer rests on BLS alone past a certified checkpoint and the rooting cap.
* Reward certificates stay BLS. Rewards are bounded per epoch and can be re-checked against checkpoints later.
* The BLS key is still on chain. Gap 3 only removes the Ed25519 derivation.
