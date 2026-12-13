# Gap 1: Votor BLS votes and certificates

Status: **prototyped** (format, verification, aggregation, equivocation evidence and multi-packet transport, with tests).
**Not wired into Votor yet.**
Gate: `enable_mldsa_finality_checkpoints` (`CtKiGvHW3wU8soDu7pduzQ8rdijwxpXZXuhR7VAjLqV5`). The gate is declared but not
read, so activating it changes nothing.
Code: `mldsa-pq/src/{finality,committee,fragment}.rs` (crate `x1-mldsa-pq`).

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
   `1 || genesis_hash || k || slot || block_id || bank_hash` (113 B). It sends the `CheckpointVote` (2,534 B at
   ML-DSA-44) to all staked peers in 3 fragments.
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
   `CheckpointCertificate`. The node stores it, gossips it in fragments, and the next leader can include its hash in the
   block footer.
4. **PQ-final:** a BLS-finalized block is final against a quantum attacker once a certified checkpoint at or after it
   descends from it (`PqFinalityTracker::covers`).
   * Rooting does **not** wait for it: `BankForks::set_root`, snapshots and RPC `finalized` keep following BLS
     finality, which stays the liveness path (see §6, item 4).
   * PQ-finality is an additional, later commitment level ("PQ-finalized"). Exchanges, bridges and snapshot bootstrap
     opt into it.
   * With the gate off nothing changes.
5. **Evidence:**
   * two valid checkpoint votes by one validator for one interval (`CheckpointEquivocation`), or
   * two certificates for different checkpoints of one interval (`PqFinalityTracker::apply` returns
     `ConflictingCertificate`).

   Both are PQ-authenticated. The node halts and alerts, and the votes are slashable evidence that needs neither BLS nor
   Ed25519.

**Why 60 %.** It is the Votor Finalize threshold. Two conflicting checkpoint certificates then need ≥ 20 % of stake to
sign both, which is the same Byzantine bound Alpenglow already assumes. A quantum attacker who forges BLS does not get
past a checkpoint without that 20 % of real, ML-DSA-keyed equivocating stake.

**What a quantum attacker can still do.**

* Between checkpoints it can forge BLS certificates, so up to `I` slots (6 minutes) of conflicting "finality" before the
  next checkpoint shows the conflict. Exchanges and bridges should wait for PQ-finality.
* It can still forge Skip certificates and stall the chain (liveness). Gap 8 (vote transport) and the BLS sender
  binding also matter here.

Shortening `I` trades bandwidth for exposure. At `I = 150` (1 minute) the cost is still about 40 KB/s per node.

**Why the identity key.** It is already anchored on chain (gaps 2 and 4 make the anchor mandatory and protect it), it
lives on the validator, and its public key is distributed by the gossip binding. A separate "PQ voter key" would need a
new anchor record. That is possible later, since the message format does not depend on which key signs.

**Aggregation later.** Every voter signs the *same* 113 bytes. A future STARK or lattice aggregate can replace the
signature list in `CheckpointCertificate` without changing votes or keys.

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

## 6. Wiring plan (next PRs)

1. **votor:** in the finalization handler, when a finalized block is the first finalized block of a new interval
   (slot ≥ `k·I` and the previous finalized block is below `k·I`) and the gate is active on the root bank, sign and
   send the `CheckpointVote` for interval `k`.
   * Transport: a new message type on the Votor QUIC connection. Datagrams are 1,280 B, so either use 3–4 fragments or
     a uni-stream per vote, which is simpler since QUIC streams have no MTU limit.
2. **Committee:** build it at each epoch boundary from `EpochStakes` (node identity → stake) and the `MlDsaIdentityCache`
   (gap A wiring supplies anchored keys). Recompute it when anchors change.
3. **Storage:** keep certificates in blockstore (a new column) and in snapshots (the latest one), and serve them over
   repair to catching-up nodes.
4. **Rooting** (as in §4, item 4): under the gate, `BankForks::set_root` beyond the last PQ checkpoint is allowed,
   since BLS finality stays the liveness path. The "PQ-finalized" commitment level goes to RPC. Snapshot bootstrap (gap 7) verifies the
   snapshot's bank hash against a checkpoint certificate.
5. **Slashing:** `CheckpointEquivocation` is submitted to the (future) slashing program.
6. **Activation:** gates 2, 4 and A first, so that ≥ 60 % of stake has protected anchors. Then
   `enable_mldsa_finality_checkpoints`. Rollout order is in `README.md` §Activation.

## 7. Not covered here

* Notarize and Skip stay BLS-only, so liveness can still be attacked.
* Reward certificates stay BLS. Rewards are bounded per epoch and can be re-checked against checkpoints later.
* The BLS key is still on chain. Gap 3 only removes the Ed25519 derivation.
