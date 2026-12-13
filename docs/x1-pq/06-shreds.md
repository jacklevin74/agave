# Gap 6: shreds are Ed25519 at ingest; ML-DSA only at replay

Status: **steps 1 and 2 implemented.**
* Step 1 (§6): an Ed25519-only conflict no longer kills an anchored leader's slot at shred insertion; ML-DSA
  equivocation proofs come from replay. Gate `enable_mldsa_shred_equivocation_proofs`
  (`ECRxonyvyNpTEv2NeMp3Z3P3RqzE2T2hVWLBrwQiksD4`), opt-in.
* Step 2 (§7, phase 3): per-FEC-set ML-DSA signatures checked at ingest, before retransmit and insertion. Gate
  `enable_mldsa_fec_signatures` (`GCdSzhd1UpJp1UXbv8bdGbxwN3gv12hSyo9RPPQTpKvt`), opt-in.

## 1. What is open

* **Ingest.** Every FEC set is Ed25519-signed by the leader over its merkle root (`ledger/src/shred/merkle.rs:1357`).
  `turbine/src/sigverify_shreds.rs:149` checks only that signature, then retransmits at once (`:373`).
* **ML-DSA.** The per-slot ML-DSA signature (trailing FEC set) is checked only at replay, once the slot is full
  (`blockstore_processor.rs:1637`).
* **What a quantum attacker who forges the leader's Ed25519 signature can do:**
  1. **forge whole blocks for unanchored leaders.** This is fixed by gap 4 (anchoring mandatory);
  2. **send a conflicting FEC set for an anchored leader.** It passes sigverify, is retransmitted down the tree, and
     wins the first-shred race in blockstore on the nodes it reaches first;
  3. **kill the slot with one shred.** Under Alpenglow a detected duplicate marks the slot dead locally
     (`core/src/window_service.rs:123-128` → `blockstore.rs:5690`), with no ML-DSA check.

For anchored leaders this is a **liveness** attack. The forged block fails replay (no valid ML-DSA record over its
root). It is still costly: the node retransmits and executes it, and the honest block may be unrecoverable locally.

## 2. Sizes

| item | bytes |
|---|---|
| shred payload | ≤ 1,228 B (packet 1,232 B) |
| Ed25519 signature per FEC set | 64 B (in every shred of the set) |
| ML-DSA-44 / -87 signature | 2,420 / 4,627 B |
| slot signature record (trailing set) | 3,776 B (ML-DSA-44) / 7,263 B (ML-DSA-87) |
| FEC sets per full slot (32k data shreds / 32) | ~ 1,000 |

* **Per-FEC-set ML-DSA** in every shred (like Ed25519 today) is impossible: the signature is larger than the shred.
* **One ML-DSA signature per FEC set** carried in extra shreds costs about 2–4 extra shreds per 32-shred set (+6–12 %)
  plus about 1,000 ML-DSA signs per slot at the leader. ML-DSA-44 signing takes ~ 0.1–0.3 ms, so 0.1–0.3 s per slot
  per core. That is too slow for a 400 ms slot without parallel signing.

## 3. Options

| option | ingest security | cost | assessment |
|---|---|---|---|
| A. ML-DSA per FEC set | full | +6–12 % shreds, ~1,000 signs/slot | too heavy now |
| B. ML-DSA every k FEC sets ("checkpoints" in the chain) | a forged set is detected within k sets | +k⁻¹ of A | good middle ground: chained merkle roots let one signature cover the k sets before it |
| C. Stream signature: sign the *first* FEC set's root with ML-DSA and a hash chain of the next roots (TESLA-like) | ingest can verify each set on arrival | needs roots to be known in advance (not possible while the block is being produced) | not applicable to streaming production |
| **D. Keep ingest Ed25519, but stop letting Ed25519-only evidence kill slots** (chosen first step) | ingest unchanged; equivocation needs ML-DSA proof | none on the wire | removes the one-shred kill; repair by certified block id recovers the honest block |
| E. Signed trailing record first (move the slot signature to the front) | n/a | — | impossible: the root is known only at the end |

## 4. Plan

**Step 1 (implemented, gate `enable_mldsa_shred_equivocation_proofs`; see §6):**

* `MlDsaEquivocationProof`: two `SlotRootSignature`s by the leader for one slot over different signed payloads, both
  valid under a key that opens the leader's on-chain anchor. An honest leader signs one root per slot, and nobody else
  can sign, so this is PQ-sound evidence (9.4 KB at ML-DSA-87; gossiped in chunks or served over repair).
* `duplicate_decision(gate, leader_anchored, mldsa_proof)`: for an anchored leader an Ed25519-only conflict no longer
  marks the slot dead (`KeepAsSuspect`). Only an ML-DSA proof does. Unanchored leaders keep the upstream rule.
* **Wiring (as planned; §6 has what landed):**
  * `window_service.rs:123-128` calls `duplicate_decision` with `leader_identity_anchors(parent bank)`;
  * blockstore keeps the conflicting shred as a suspect (the existing duplicate column) instead of marking the slot
    dead;
  * replay runs on the first version; if that fails the ML-DSA check, the node repairs by the **certified block id**
    (Alpenglow block-id repair, `serve_repair.rs:316-380`).

**Step 2 (implemented, §7):** option A/B without a shred wire-format change. The leader signs every FEC set root and
sends the signature next to the shreds, over the Votor QUIC transport; a verified root also covers the FEC sets before
it through the chained merkle roots (option B's coverage, for sets whose signature was lost).

## 5. Feature gates

* `enable_mldsa_shred_equivocation_proofs`: step 1 (equivocation rule). Requires gap 4 (`require_mldsa_identity_anchor`)
  so every leader is anchored.
* `enable_mldsa_fec_signatures`: step 2 (per-FEC-set ML-DSA signatures at ingest). Independent of step 1.

## 6. Implementation (phase 2, step 1)

`solana_ledger::mldsa_shred_guard::MlDsaShredGuard`, one per blockstore (`Blockstore::mldsa_shred_guard`), in memory.

* **Root.** The window service's insert thread moves it to the root bank once per batch (`set_root`):
  * it reads the gate and the node identities with an active identity anchor (earliest anchored vote account, as
    replay picks it);
  * it prunes evidence below the root.
* **Insertion.** `keeps_alive(slot)` is true under the gate for a slot past the root whose leader (`LeaderScheduleCache`,
  root bank) is anchored, while no ML-DSA proof is held for the slot. Then none of these marks the slot dead:
  * `Blockstore::mark_slot_dead_if_not_full` (invalid or conflicting data / coding shred, bad erasure config);
  * `mark_slot_dead_if_not_full_before_batch` (failed recovery checks);
  * `set_dead_slot_if_duplicate_and_not_full` (the window service's duplicate check).

  Unchanged:
  * the duplicate proof is still stored (and pushed to gossip where upstream does);
  * the first shreds stay;
  * replay's own `set_dead_slot` on a failed block;
  * block-id repair;
  * the parent-marker rule (`mark_invalid_parent_info_dead`, kept for determinism).
* **Proofs.** `check_mldsa_slot_signature` (replay) passes every verified slot signature of an anchored leader to
  `observe`.
  * A second signature over another root of the same slot completes an `MlDsaEquivocationProof`. The proof is
    re-verified against the anchored key and stored; a `x1_mldsa_equivocation_proof` datapoint is emitted.
  * From then on `keeps_alive` is false for the slot (the upstream rule applies).
  * A signature by another key never completes a proof. A forger cannot frame the leader.
* **Ingest / retransmit.** Ingest stays Ed25519 (option D). A shred carries no ML-DSA signature, and the slot
  signature covers the root of the whole block, known only at its end. So there is no per-shred ML-DSA check at ingest,
  and nothing to stop retransmitting in this step. Dropping unverified shreds before retransmit is step 2
  (checkpointed per-FEC-set signatures). It needs a shred wire-format change and its own gate.
* **Suspect slots and block-id repair** (review 2 M1).
  * Upstream relies on an invariant: turbine plus eager repair either fills a slot or marks it dead, and `FetchBlock`
    starts block-id repair only for a dead slot or a full slot with another block id.
  * Under the gate a forged shred stored first makes the honest shreds of its FEC set invalid. The slot then never
    fills, and replay never reaches the ML-DSA slot signature check.
  * So every slot that `keeps_alive` spares is recorded as **suspect** (`MlDsaShredGuard::is_suspect`; bounded, pruned
    at the root). `BlockIdRepairService` starts repair of the certified block for a suspect slot as for a dead one.
    Replay then switches to the repaired version (`switch_block_from_alternate`), which purges the forged shreds.
  * Replay still does not treat a suspect slot as dead.
  * A `x1_mldsa_shred_guard` datapoint per root reports the dead marks skipped and the suspect slots held.

**Not done.**
* Proofs are not transported. Gossip would need about 9.4 KB at ML-DSA-87, more than a CRDS value, so chunking is
  needed; repair does not serve them either. A node builds a proof only from versions it replays itself (for example
  after block-id repair of the certified version).
* No slashing submission.

**Liveness trade-off.** A leader that really equivocates with Ed25519-signed shreds no longer gets its slot marked dead
at insertion. Votor's timeouts skip the slot instead, or the certified version is repaired by block id (the slot is
suspect). That is slower than upstream's immediate dead mark, but a forger can no longer kill any slot with one shred.

**Tests.**
* `solana-ledger`, `mldsa_shred_guard::tests`:
  * only anchored leaders, only under the gate, only past the root;
  * proof lifecycle (same root, a forger's key, a second root, pruning);
  * insertion of a conflicting shred: proof stored, slot alive under the gate, dead without it, dead once an ML-DSA
    proof is held.
* `blockstore_processor::tests::test_x1_replay_records_slot_signatures_for_equivocation_proofs`: replay records the
  verified signature (gate on, anchored), and nothing without the gate or for an unanchored leader.
* `solana-core` `window_service` tests pass unchanged.
* `solana-core` `block_id_repair_service::tests::test_x1_suspect_slot_starts_block_id_repair` (review 2 M1):
  * gate on, anchored leader, forged shred inserted first and the honest slot after it: the slot is neither dead nor
    full but suspect, and `FetchBlock` for the certified block yields `StartRepair`;
  * a partial slot without a conflict stays `KeepPending`.

## 7. Implementation (phase 3, step 2)

Gate `enable_mldsa_fec_signatures`, opt-in, read on the root bank.

* **Signing (leader).** `StandardBroadcastRun` queues **one root per slot**: the merkle root of the slot's last data
  FEC set (the set of the last-in-slot data shred; with slot signatures, the trailing slot-signature set), in the
  blockstore's `MlDsaFecRoots` (`queue_own`, bounded at 8,192). Its chained merkle roots cover every earlier FEC set
  of the slot, so receivers learn them all from it. Review 3 M3: the first version signed every FEC set, which
  does not fit the Votor transport (below). The Votor checkpoint service signs it with the node's anchored ML-DSA
  identity key (`x1_mldsa_pq::fec_signature::FecSetSignature`, context `x1-mldsa-fec-root-v1`, over version,
  genesis hash, slot, FEC set index, merkle root and leader) off the broadcast thread.
* **Transport.** A signature is 2,498 B at ML-DSA-44 and 4,705 B at ML-DSA-87; with its object kind (4) it travels as
  3 or 5 fragments of at most 1,200 B (`VOTOR_FRAGMENT_MTU`, below the 1,232 B packet), broadcast on Votor's existing
  QUIC connections like the gap 1 checkpoint votes. The shred wire format does not change: a shred cannot hold an
  ML-DSA signature (it is larger than a shred), and an in-band signature set would change every block's entry
  stream and block id. The BLS sigverifier routes the fragments to the checkpoint service while either gap 1's or this
  gate is active.
* **Datagram budget (review 3 M3).** The Votor transport is sized for BLS traffic: `votor_rate_limit_pps()` is
  6 packets per slot at the shortest slot time plus a 20-per-second standstill refresh allowance (50 per second
  today, 200 ms slots), and the egress channel (5 s), each connection's datagram buffers (1 s) and every receiver's
  per-peer shaper and flood detector derive from it. Signatures must never take a vote's place. So:
  * one signature per slot (above), not one per FEC set (3 datagrams for each of up to hundreds of FEC sets);
  * at most `MAX_FEC_SIGNATURE_DATAGRAMS_PER_SECOND` = 10 datagrams per second (`FecSendBudget`): half the standstill
    allowance, which no peer uses while slots progress. At 400 ms slots that is every slot's signature (7.5 per
    second at ML-DSA-44); at 200 ms slots about two slots in three at ML-DSA-44 and one in three at ML-DSA-87. A
    skipped slot is counted (`num_sign_skipped`) and simply has no filter;
  * a signature is signed and sent only while the Votor egress channel is at least half free, so the channel never
    fills with signatures and a vote or certificate is never the message dropped;
  * per slot that is at most 3 datagrams (ML-DSA-44) or 5 (ML-DSA-87) on top of the 6 BLS packets; per second at most
    10 on top of 30 at the shortest slot time, within the 50 a peer may send. No transport limit changes.
* **Verification.** The service reassembles per QUIC peer, then (`PqCheckpointState::on_fec_signature`) skips a root
  already verified, checks that the signer is the slot's leader in the root bank's schedule, and verifies the
  signature against the leader's anchored key (the committee of gap 1: on-chain anchor plus gossip binding). A peer
  whose signatures fail 8 times is ignored for a minute (counted apart from its checkpoint votes, and a slot whose
  leader or committee this node does not know yet is not counted against the peer: review 3 S4). The root is then recorded (`MlDsaFecRoots::record_verified`).
* **Ingest.** Shred sigverify (`turbine/src/sigverify_shreds.rs`), after the Ed25519 check and **before retransmit
  and before insertion**, asks `MlDsaFecRoots::keep_payloads` for every shred of the batch (one lock per batch):
  * a shred of a FEC set whose verified root is another is dropped (counter `num_x1_fec_root_conflicts` in
    `shred_sigverify`);
  * a shred whose root is verified marks its chained merkle root (covered by the merkle proof) as the leader's, so
    the earlier FEC sets of the slot become verified too, including sets whose shreds arrived before any signature
    (kept as bounded candidates);
  * every other shred passes. Repaired shreds into the original column take the same path; shreds that block-id
    repair fetches into the **alternate column** never do (below).
* **Rollout.** Nothing is dropped for a FEC set without a verified root: a leader that does not sign yet (older binary,
  no `--mldsa-identity`), an unanchored leader, or a lost signature leave the node exactly as upstream. A leader that
  signs two roots for one FEC set (its own equivocation, or a re-broadcast after a restart) stops the filtering for
  that slot; step 1 and replay then apply. Only shreds that contradict the leader's own ML-DSA signature are ever
  dropped.
* **The certified block always gets through (review 3 M2).** The first version could strand a node: a leader (no
  quantum capability needed) signs root A for a FEC set, sends that signature only to chosen validators (signatures
  go one hop, leader to peer), and broadcasts block B to everyone. The others notarize and finalize B; the chosen
  nodes dropped B's shreds, from turbine and repair, until the slot was rooted, which they could not do without B.
  Repeated over a few leader slots that could take a large share of stake offline. Now:
  * as soon as the block-id repair service is asked for a certified block of a slot that the node does not hold
    (`RepairEvent::FetchBlock`, sent for a notarized or finalized block id), it calls
    `MlDsaFecRoots::stop_filtering(slot)`: no shred of that slot is dropped any more (counter `num_released`);
  * shreds that block-id repair fetches into the alternate column (`BlockLocation::Alternate`, the certified block id)
    bypass the filter entirely;
  * so the filter only ever acts before the cluster has certified a block for the slot; once it has, this node
    follows the certificate like any other.
* **Bounds.** 1,024 slots past the root (the oldest kept), 4,096 roots per slot, slots at most 4,096 ahead of the
  root; pruned at every root. A `x1_mldsa_fec_roots` datapoint per root reports drops, verified roots, leader
  equivocations and a full signing queue.
* **What it buys.** A forged FEC set (Ed25519 forged by a quantum attacker) that arrives after the leader's signature
  is neither retransmitted nor stored, so it no longer wins the first-shred race and the honest set is inserted. The
  signature goes to every node in one hop while shreds take up to three turbine hops, so in practice it usually
  arrives first. A forged set that arrives before the signature is still retransmitted and may be stored; step 1
  (suspect slot, block-id repair) recovers from that as before.
* **Cost.** One ML-DSA signature per slot at the leader (about 0.1 to 0.3 ms at ML-DSA-44, on the checkpoint service
  thread) and one verification per slot at every node; Votor traffic as in the budget above. With one signature per
  slot, covering the slot's earlier FEC sets through the chained roots, a forged set is recognised once the leader's
  last set and the honest shreds chained to it are in, rather than set by set as the slot streams; most of the
  protection is for late, retransmitted and repaired shreds.

**Tests (phase 3).**
* `x1-mldsa-pq`, `fec_signature::sign_verify_encode_and_fit_fragments`: 2,498 / 4,705 B; 3 / 5 fragments, each
  ≤ 1,200 B and < 1,232 B; bound to the cluster, slot, FEC set, root and leader; another key fails.
* `solana-ledger`, `mldsa_fec_roots::tests`: inert without the gate or outside the window; conflicting shreds dropped
  after a verified root; back-extension through seen shreds; forged candidates never chained; leader equivocation
  stops filtering; bounds; `real_shreds_forged_fec_set_dropped`: real chained merkle shreds (data and coding, all
  ≤ 1,232 B), a forged FEC set signed with the leader's Ed25519 key is dropped and the honest sets kept once FEC set 2
  is ML-DSA-verified.
* `agave-votor`, `fec_signatures_verified_and_recorded`: sign (anchored key only), 3 fragments under the MTU,
  reassembly, verify against the slot leader, record; wrong leader, wrong key and gate off record nothing; a failing
  peer is ignored.
* `solana-turbine`, `test_x1_fec_roots_queued_for_mldsa_signing`: with the gate and a key, a slot of several FEC sets
  queues exactly one root, the last data FEC set's (review 3 M3); without either, nothing.
* Review 3 M2: `solana-ledger` `stop_filtering_releases_the_slot`; `solana-turbine`
  `test_x1_fec_root_filter_skips_alternate_column` (alternate-column repair shreds bypass the filter; turbine and
  original-column ones of a contradicted set do not, until the slot is released); `solana-core`
  `test_x1_fetch_block_releases_fec_root_filter` (the leader signed block A's root, block B's real shreds are dropped
  until the FetchBlock for the certified block, then kept, and the slot completes).
* Review 3 M3: `agave-votor` `fec_send_budget_bounds_signature_traffic` (10 datagrams per second, nothing while the
  egress channel is more than half full) and `test_x1_fec_signature_budget_within_votor_rate_limit` (the cap is half
  the standstill allowance; votes plus signatures stay under `votor_rate_limit_pps()` at every slot time);
  `agave-votor-transport` `test_x1_fec_signature_traffic_within_votor_budget` (a real endpoint pair at the production
  rate, 200 ms slots, 6 BLS datagrams per slot plus signatures at the cap: every BLS datagram arrives, nothing is
  rate-limited, the connection stays up).
* `agave-bls-sigverify`, `test_x1_pq_checkpoint_fragments_are_routed`: fragments are routed under either gate.
