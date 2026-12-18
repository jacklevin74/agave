# Gap 6: shreds are Ed25519 at ingest; ML-DSA only at replay

Status: **steps 1 and 2 implemented.**
* Step 1 (§6): an Ed25519-only conflict no longer kills an anchored leader's slot at shred insertion; ML-DSA
  equivocation proofs come from replay. Gate `enable_mldsa_shred_equivocation_proofs`
  (`ECRxonyvyNpTEv2NeMp3Z3P3RqzE2T2hVWLBrwQiksD4`), opt-in.
* Step 2 (§7, phase 3, reworked in phase 4): every FEC set's ML-DSA signature, sent on the shred path and checked
  at ingest before retransmit and insertion. Gate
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
sends the signature next to the shreds, on the shred path: separate packets down the FEC set's turbine trees, outside
the Votor budget. Nodes hold a signing leader's FEC set until its signature is verified. A verified root also covers
the FEC sets before it through the chained merkle roots (option B's coverage, for sets whose signature was lost).

## 5. Feature gates

* `enable_mldsa_shred_equivocation_proofs`: step 1 (equivocation rule). Requires gap 4 (`require_mldsa_identity_anchor`)
  so every leader is anchored.
* `enable_mldsa_fec_signatures`: step 2 (per-FEC-set ML-DSA signatures at ingest). Independent of step 1.

## 6. Implementation (phase 2, step 1)

`solana_ledger::mldsa_shred_guard::MlDsaShredGuard`, one per blockstore (`Blockstore::mldsa_shred_guard`), in memory.

* **Root.** The window service's insert thread moves it to the root bank once per batch (`set_root`):
  * it reads the gate and the anchored vote accounts with the node identity each anchors
    (`anchored_vote_accounts`: an active record, or under `require_mldsa_identity_anchor` a retired one);
  * it prunes evidence below the root.
* **Insertion.** `keeps_alive(slot)` is true under the gate for a slot past the root whose leader (`LeaderScheduleCache`,
  root bank) is anchored on the vote account the schedule keyed the slot by (the pin replay uses, artifact T1/T2),
  while no ML-DSA proof is held for the slot. Then none of these marks the slot dead:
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
* **Repair responses for the node's own leader slots are kept** (PR4 snapshot-restart fix). Upstream shred sigverify
  discards every shred whose slot leader is the node itself (circular transmission). A node restarted from a snapshot
  older than its own last leader slots can get those blocks back only by repair, so a repair response
  (`PacketFlags::REPAIR`; the shred fetch stage checked its nonce) for one of its own slots is now verified against its
  own pubkey and kept (`get_slot_leaders` in `turbine/src/sigverify_shreds.rs`). The same shred over turbine is still
  discarded, and a repair response for its slot signed by another key fails verification. Under
  `require_mldsa_fec_signatures` its original-column copies are held like any anchored leader's (§8: the node no
  longer has its own FEC signatures for those slots), so such a slot opens through `FetchBlock`. Test: `solana-turbine`,
  `sigverify_shreds::tests::test_sigverify_repaired_shreds_of_own_leader_slot_are_kept`.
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

## 7. Implementation (step 2: phase 3, reworked in phase 4)

Gate `enable_mldsa_fec_signatures`, opt-in, read on the root bank. Inactive, nothing is signed, sent, held or
dropped, and a node without the change behaves exactly as upstream (it drops the signature packets: below).

Phase 3 signed one root per slot (the last data FEC set's) and sent it over Votor within 10 datagrams per second
(review 3 M3). That left most FEC sets of a slot unchecked while the slot streamed, and at 200 ms slots skipped up to
two slots in three. Phase 4 signs **every** FEC set, moves the signatures off Votor onto the shred path, and checks
each FEC set before its shreds are retransmitted or inserted.

* **Signing (leader).** `StandardBroadcastRun` queues the merkle root of every data FEC set it broadcasts
  (`MlDsaFecRoots::queue_own`, bounded at 8,192), marking the slot's last set. The broadcast stage's two FEC
  signer threads (`turbine/src/broadcast_stage/x1_fec_signer.rs`, `solX1FecSign`) sign each one with the node's anchored ML-DSA
  identity key (`x1_mldsa_pq::fec_signature::FecSetSignature`, context `x1-mldsa-fec-root-v1`, over version, genesis
  hash, slot, FEC set index, merkle root and leader), off the broadcast thread. It uses the committee the Votor
  checkpoint service publishes (`MlDsaFecRoots::set_committee`, the root's epoch and the next, every 5 s and at
  once after a rebuild changed one, doc 01 §6) to pick
  the key the cluster anchors. A slot without a committee or key, or with the gate off on the root bank, is
  skipped and counted (`num_sign_skipped`); a root more than one slot behind the working bank is dropped
  (`num_sign_stale`), and a failed send is counted (`num_sign_send_failed`).
* **Transport: the shred path, not Votor.** A signature (2,498 B at ML-DSA-44, 4,705 B at ML-DSA-87) is cut into
  packets of at most 1,232 B (`x1_mldsa_pq::fec_signature::shred_path`). Each packet has a 145 B header: magic
  `X1FS`, version, tree, index, count, slot, FEC set index, merkle root, and a 16 B hash per chunk. Byte 64, a shred's
  variant byte, is 0, which is no shred variant. That is 3 packets (2,933 B) per tree at ML-DSA-44 and 5 (5,430 B)
  at ML-DSA-87. The leader sends:
  * one copy to the root of the FEC set's **data** turbine tree (shred id `(slot, fec_set_index, Data)`);
  * one to the root of its **coding** tree (`(slot, fec_set_index, Code)`);
  * for the slot's **last** set, two more, down the data and coding trees of shred index `fec_set_index + 1`
    (trees 2 and 3): nothing later decides that set through its chained root (review 4 S1);
  * the data tree's copy to the next leader, which `broadcast_shreds` also sends the shreds to directly.

  A tree's root that has no usable TVU address (no contact info, or IPv6) is replaced by the next node of the
  shuffle that has one; that node relays down its own part of the tree, so the rest of the tree misses that copy
  (as it misses the shreds the leader could not send to that root).

  Every node's shred fetch passes these packets from the turbine port under the gate (never from the repair port,
  and not while turbine is disabled or the gate is off). Shred sigverify takes them out before the Ed25519 workers. The retransmit stage sends a
  verified packet to the node's children in that tree, like a shred of that shred id (no deduper: each node relays a
  signature once per tree), ahead of the shreds of the same batch. A node is in both trees with two independent
  parents, so a signature reaches it twice, over two different paths. The shred wire format is unchanged: a shred
  cannot hold an ML-DSA signature, and an in-band signature set would change every block's entry stream and block
  id. Nodes without the change drop the packets in their shred filter (variant 0).
* **The Votor budget is untouched.** No FEC signature uses Votor any more. `PqObject::FecSignature`, the
  `FecSendBudget` and `MAX_FEC_SIGNATURE_DATAGRAMS_PER_SECOND` are gone, and the BLS sigverifier routes fragments to
  the checkpoint service only under gap 1's gate. Votor carries BLS and checkpoint traffic exactly as before.
* **Ingest** (`turbine/src/x1_fec_ingest.rs`, `FecSignatureIngest`, on the shred sigverify thread).
  * A signature packet is refused unverified if its FEC set index is not a multiple of 32 or is past the
    per-slot data shred limit, or if its slot is no longer filtered (below the root, released, gate off). Packets
    are reassembled per (slot, FEC set, root, chunk hashes, tree), at most 8 reassemblies per FEC set (four trees
    for the last set, two roots), 1,024 per slot (the slot's oldest evicted) and 8,192 in all. When the table is
    full the oldest in the whole table goes and the newcomer is never refused (review 7 M2): no clock decides, and
    an honest signature's packets arrive within milliseconds of each other, so evicting it takes, in that time,
    8 new entries for its FEC set, 1,024 for its slot or 8,192 in all (and the next set's chained root or the other
    tree's copy still decides the set). Every chunk is checked against its hash.
  * A signature for a slot more than 64 slots past the **lead clock** is refused unverified (review 5 M2). The lead
    clock is a root plus the root bank's **age** (wall time now minus the root bank's timestamp, at most 30,000
    slots, the shred filter's window), and when this node saw it, projected at the nominal slot duration (the
    fastest slots go). A new root replaces it only if that is at or past the slot the clock projects for now
    (review 6 M1). So a node that stalls and then replays behind the tip keeps accepting current signatures: its
    new roots, lagging, do not pull the limit back. A restarted node's clock starts at the tip, not at its old
    root (review 8 M1), so it verifies current signatures while it catches up (if its root is within about 1,024
    slots of the tip; farther behind, current slots are not tracked, below). The root bank's timestamp is the
    block footer's (nanoseconds; the clock sysvar's seconds before the footer clock exists), which is checked only
    against its parent: later than it, and at most twice the nominal duration of the slots since. It is not checked
    against wall time, so after a cluster halt of D the chain clock is D behind wall time for at least D of running
    time (honest leaders win back one nominal slot per slot), and every node's lead clock is that far ahead of the
    tip (review 9 M1; what that allows is bounded by the tracked-range drop below). A local wall clock that is wrong
    moves the limit by its error: one more than 64 slots' time slow (26 s at 400 ms, 13 s at 200 ms) puts a
    restarted node's clock behind the tip, the case of review 8 M1.
  * The lead clock only moves ahead by itself: a skipped leader window or a standstill is slower than nominal. So
    each slot's first verified signature records how far the clock is ahead of that slot, and once 8 of the last 16
    are in and their **median** is more than 2 slots, the clock goes back by the median (review 7 M2). It never goes
    below the projections of the newest root, of the newest root plus its age, and of the highest slot with a
    verified signature (review 8 M2). A signature first seen late (replayed, or a backlog after a stall) measures
    its lateness, not the clock's lead; one for a slot at or below the highest signed slot cannot lower those
    floors. One first seen late for a higher slot (the slots a node missed in a cut) does lower the last floor
    (review 9 S1), and then the root-age floor alone holds the clock at the tip, which it does unless the local
    clock is more than 64 slots' time slow; the clock then falls behind the tip and the node drops a signing
    leader's current shreds and repairs them (liveness only). If such a node is also 1,024 or more slots behind,
    current slots above its lead limit do not widen the range of untracked slots (below), so a forged set that
    arrives once such a slot has room, then a root pause, can be released and its leader demoted (review 14 nit;
    no worse than exposure item 2). One signed anchor kept across roots, replaced only by
    a higher projection (tried in review 9), would close that, but after slower-than-nominal slots it follows the
    oldest signature and keeps the clock ahead for good, undoing review 7 M2; the highest projection over the signed
    slots above the root (pruned at every root) stops helping once the root passes the last slot signed before the
    cut. The node cannot tell a cut from slow slots. A leader signing its slots ahead cannot hold the clock ahead
    without signing most slots (and raises the last floor for at most 64 slots), nothing here moves it ahead, and a
    node cut off sees no signatures and keeps the wall-time clock. The clock therefore stays within a few slots of
    the slots being signed, and the limit about 64 slots past the tip. After a restart from an old snapshot the
    root-age floor may be ahead of the tip by the skipped share of the gap, until the roots catch up; after a
    cluster halt it is ahead by the halt (above). That only widens the limit, and the tracked-range drop below
    bounds what a wider limit lets in (review 9 M1).
  * A signing leader's turbine shred for a slot past the lead limit is **dropped** and counted
    (`num_dropped_ahead`), not passed and not held (review 7 M1). So is one for a slot `MlDsaFecRoots` does not
    track (`Verdict::Untracked`: more than 4,096 slots past the root, or no room among the 1,024 slots it keeps,
    the lowest ones) while this node's root is **fresh**: first seen less than 512 nominal slot durations ago
    (reviews 9 M1, 10 M1 and M2). Its signature would be refused, or skipped for no room, so nothing could
    decide it, and an honest leader never broadcasts that far ahead. The lead-limit drop needs the lead clock not
    to be behind the tip at a node that knows a signing leader: anyone can replay a recorded signature to make a
    leader known, which is why a restarted node's clock starts at the tip (review 8 M1). The tracked-range drop
    depends on no clock, so a lead clock far ahead of the tip (a chain clock behind wall time after a halt, a fast
    local clock) does not let a forged set through, and a forger that fills the table with one shred for each of
    1,024 slots below its target only makes the target untracked, which is dropped too. Signatures for a slot with
    no room are not reassembled or verified (counted, `num_x1_fec_sig_packets_no_room`). A held set whose slot
    loses its entry to lower slots stays held until its deadline. The same rule (dropped while the root is fresh,
    else released, neither counted as a timeout nor demoting its leader) applies there if the slot is still
    untracked (review 11 S1), or if it has no recorded signature and was untracked at some point: while this node
    had state for it (review 12 S1), or as part of the range of slots this node has seen untracked, at or below
    the lead limit when seen (review 13 S1: a set that arrives after the slot has room again), which is the
    present only while the lead clock is at the tip. When the tracker has no room for a slot it has none for any
    slot above it, so with the clock at the tip every slot in that range was untracked at a moment its signature
    could have been arriving and skipped. The range is two numbers, so unauthenticated packets create no
    per-slot state; it is cleared once the root reaches its top. A node near the tip has one only if its lead
    clock is more than about 960 slots ahead of the tip (after a halt) and someone sends it a shred for a slot
    above what it tracks (review 14 S1; its top can also be up to 64 slots past the tip at a node that catches
    up, harmless). A slot with a recorded signature keeps the timeout rules: a later set of it whose signature was
    skipped is a signature lost at the node (exposure item 2), and no demotion follows. For a slot with no
    recorded signature the deadline follows the root clock, so such a set is normally held until the root passes
    it and pruned (`num_x1_fec_hold_pruned`). The costs:
    * a node whose root is about 1,024 or more slots behind the tip (7 minutes at 400 ms, 3.4 at 200 ms; the
      slots it repairs take the table) drops the current turbine shreds of leaders it knows to sign and gets them
      by repair, as it gets everything else until it has caught up;
    * when the cluster has not finalized for a while, every node's root is behind and repair could not recover
      the shreds, so after 512 nominal slots without a new root the drop of untracked slots stops until the root
      moves (exposure item 9). Only a new root moves the freshness: no clock, timestamp or signature. A current
      slot is untracked only above root + 1,024 (it needs the 1,024 kept entries below it; a forger can fill the
      table at once but cannot move that bound), and the tip gets there at least 1,024 slot durations after the
      root, so an honest stall never reaches the drop;
    * with a lead clock far ahead of the tip (after a halt), one shred for a slot above what the node tracks puts
      the range over slots up to the lead limit, for as long as the root takes to reach its top (up to the
      30,000-slot root-age cap, 3.3 hours). In that time a known signing leader that stops signing (restarted
      without `--mldsa-identity`, key not anchored in a new epoch, committee not published) is not demoted at a
      node carrying the range: its held sets of slots in the range are dropped at their deadline (released, not
      demoted, past 512 slots without a root), so its blocks reach that node only by repair until it signs again
      or the root reaches the range's top (review 14 S1). No forged set gets through by this, and a leader that
      signs is not affected. Bounding the range by the node's root instead would reopen review 13 S1 at a node
      more than 4,160 slots behind, so it is left as is.

    The leader is looked up without caching (the shred filter accepts 30,000 slots ahead). A leader not known to
    sign is not affected.
  * A leader can sign at most two roots for one FEC set that count: the second is its own equivocation, which stops
    the filtering for the slot, and nothing more of that slot is verified or relayed.
  * External audit L11: the cheap checks (FEC set index, filtered slot, room, lead limit, already relayed) read the
    packet header only (`shred_path::peek`); the chunk and hash-list hashes come after them.
  * External audit M7 / R2-M5: a complete signature is decoded, and checked to name this slot, set and root and the
    slot's leader, before it is queued. Bytes that fail that cost no ML-DSA verification, take no place in the queue
    and count as no failure for the set (counted in `num_signatures_invalid`). Section 3 items 3 and 18: the same
    goes for a signature whose leader has no key in the slot's committee, or a key of another level. Under
    `require_mldsa_fec_signatures` such a signature is parked until the key is known (§8). The reassembled chunks are
    not hashed again: each packet's chunk is hashed once, after the header checks (test
    `header_checks_come_before_hashing`).
  * **Invalid signatures by reason** (section 3). `num_x1_fec_sigs_invalid` (the old total) is the sum of these
    `shred_sigverify` fields (test `invalid_signatures_are_counted_per_reason`):
    * `num_x1_fec_invalid_malformed`: the reassembled chunks do not decode as a signature (truncated or garbled
      encoding).
    * `num_x1_fec_invalid_mismatch`: the signature names another slot, FEC set or root than its packets' header.
    * `num_x1_fec_invalid_wrong_leader`: it names another leader than the slot's leader in this node's schedule.
    * `num_x1_fec_invalid_unknown_leader`: the slot's committee, as this node has it, holds no key for the leader
      (its binding has not arrived here, or its key is not anchored), without `require_mldsa_fec_signatures`.
    * `num_x1_fec_invalid_level_mismatch`: the signature's ML-DSA level is not the leader's key's.
    * `num_x1_fec_invalid_bad_signature`: the ML-DSA verification ran and failed. Only this counts against the FEC
      set and root, for the sender's tier (the demotion after 4 failures below).

    LIVE31 (binary `e317704217`, before these counters) counted 3–5 % of its FEC signatures invalid. In each run they
    all fall in one window of under 50 s, before the nodes were healthy and before load, two to three minutes after
    the validators started (live31-1-B: 47 s from 3 min 9 s after start; live31-4-B: 44 s from 2 min 15 s). Example,
    live31-1-B: the validators started at 03:45:30Z, and the invalid signatures ran from 03:48:39Z to 03:49:26Z across
    the nodes (node0 152 up to 03:49:03Z, node1 110, node2 243). node0 got its peers' bindings at 03:47:42Z and
    03:48:35Z. In `e317704217` an unknown leader key was counted as invalid, and an unkeyed committee was rebuilt only
    every 30 s (`COMMITTEE_REFRESH`; HEAD rebuilds an unkeyed one every 5 s, `COMMITTEE_REFRESH_UNKEYED`). That fits
    node0's tail of 28 s after its last binding. The likely cause is that startup race (`unknown_leader`), not forged
    or corrupt signatures; this is not proven. The per-reason counters show it in the next live run.
  * A complete signature goes into a bounded verification queue (2,048). Nothing is refused while it has room,
    however many signatures one FEC set has queued (gap-status review r1 MF1: a refusal there let junk queued just
    ahead of the leader's signature keep it out, as review 5 M1 had excluded). Signatures for a FEC set with held
    shreds of their root, or for the next set the leader is expected to sign, come first (class 0; class 1 for other
    sets). **Fair queueing** (section 3 items 3 and 18, review r1 M1). Each signature keeps the IP address of the
    packet that completed it (the sender of its last missing packet; review r1 N5), and is in tier 0 if that is a
    staked node's address (the TVU and gossip addresses gossip has for the nodes staked in the root bank's epoch,
    read again every 10 s), else tier 1. The queue is ordered by (past the failure cap, tier, class, round,
    arrival):
    * roots past 4 failures from senders of the signature's tier (classes 2 and 3) go last;
    * before them, a staked node's class 0 or 1 signature goes before any unstaked sender's. Class 0 is open to
      anyone (the next expected set of any slot), so an unstaked flood of it cannot hold back a staked node's
      signature of another set (tests `unstaked_class_0_flood_does_not_refuse_a_staked_class_1_signature`,
      `held_shreds_promote_a_queued_signature_without_gd6`);
    * within a tier and class, senders take turns: a sender's n-th queued signature goes n rounds after the round
      being served there. A sender that sent nothing for a while starts at the round being served (no backlog); a
      refused signature costs its sender no round (review r1 S2); a signature that changes class takes its sender's
      next turn there (review r1 S1, r2 S1b).

    A full queue gives up first its worst entry if that ranks below the newcomer: past the failure cap, an unstaked
    entry for a staked newcomer, a worse class, or the latest round of the busiest sender (review 6 S1; gap-status
    review r2 SF1: before any per-set rule). Otherwise, within the newcomer's band (failure cap, tier, class;
    `MAX_PENDING_PER_SET`, M7 / R2-M5): a newcomer of a set with 8 or more queued is refused; otherwise the set with
    the most queued, if it has more than 8, gives up its worst if that is not of a better band (so one set's junk
    cannot keep other sets' signatures out); else the newcomer is refused (test
    `full_queue_gives_up_a_worse_class_first`). When shreds of a root are held, its queued signatures move up to
    class 0 with or without `require_mldsa_fec_signatures` (review r1 M1).

    What this gives: a flood from unstaked addresses does not delay a staked leader's or relay's signature, nor demote
    it (failures are counted per sender tier, below; review r2 M1b), and delays an unstaked sender's signature by one
    verification per round of its tier and class, not by the flood's length
    (test `flood_from_one_sender_does_not_delay_a_staked_leaders_set`: 1,500 junk signatures queued ahead, the
    leader's verified in the first call). At most 1,024 senders are kept (`MAX_QUEUE_SOURCES`); past that, newcomers
    share one round (test `senders_take_turns_in_the_queue`). Limits:
    * a spoofed source address gets a sender its own turns, and a staked node's place only if it spoofs a staked
      node's address (UDP's limit). The same holds for failures counted against staked senders: they need a
      malicious staked node or a spoofed staked address (honest relays forward only verified signatures). The leader
      check stays as it was;
    * fairness is keyed by IP address: validators behind one address share their turns. Every live run so far had
      all nodes on one machine, so none exercised fairness between senders (review r1 N6);
    * the reassembly stage before the queue is not fair per sender (review r1 S8). The ninth partial signature of a
      FEC set (`MAX_REASSEMBLIES_PER_SET`) evicts the set's oldest partial, whoever sent it, and likewise per slot and
      in all. The set index is predictable, so single junk packets from an unstaked address can evict a staked
      leader's half-received signature before it reaches the queue. They must land between that signature's own
      packets (which arrive within milliseconds), so this takes a high rate or good timing; the signature's other
      tree copy and later relays are separate chances.

    At most 32 verifications run per call of the sigverify loop, as one
    batch on a pool of 2 threads of their own (L11). The sigverify coordinator still waits for the batch
    (`ThreadPool::install`), so this about halves the time it spends on them rather than taking them off it
    (gap-status review r1 SF6: L11 / item 18 reduced, not closed). After 4 ML-DSA verifications that ran and failed
    for a FEC set **and root**, from senders of one tier (section 3 review r2 M1b: staked and unstaked senders'
    failures are counted apart, so unstaked junk demotes only unstaked senders' signatures; tests
    `unstaked_failures_do_not_demote_a_staked_signature`,
    `unstaked_failures_for_a_held_root_do_not_demote_a_staked_signature`), that root's signatures from that tier go to
    the lowest classes, verified last but not refused for those failures (anyone can send well-formed garbage, so
    refusing would let them block the leader's signature, review 5 M1): class 2 if the set has held shreds of that
    root, else class 3. Failures for one root do not demote another root of the set; up to 8 roots per set and tier
    are counted on their own (`MAX_INVALID_ROOTS_PER_SET`, review r1 SF1; roots with held shreds always), failures of
    further roots share one count per tier, so fresh roots cannot grow the counts (at most twice the one-tier bound).
    Once that shared count has 4 failures, a further root of the set without held shreds (the honest one included, if
    its shreds are not held yet) starts in class 3: delayed, not refused while the queue has room (gap-status review
    r2 N2). A signature's class is taken again when it leaves the queue (failures since it was queued move it down, M7
    / R2-M5); a signature that changes class takes its sender's next turn there (review r2 S1b). A verified signature
    resets the set's counts. A missing committee or unknown slot leader (this node is behind) is not counted as a
    failure.
    Each signature is verified **once** against the anchored key of the slot's leader in the root bank's schedule.
    The second tree's copy (same chunk hashes) is not verified again; other bytes for the same root are verified,
    never accepted on the cached result.
  * A verified root is recorded (`MlDsaFecRoots::record_verified`) and its packets are relayed, unless the record
    was ignored (an unfiltered slot). External audit I8: an ignored record is not remembered as verified either, so a
    later copy is verified and recorded instead of relayed unrecorded.
  * External audit L10: the packet's tree byte, like its chunk-hash digest, is framing, not signed (the signature
    covers the slot, set, root and leader), so a relaying node can resend a signature's packets labelled with another
    tree. A node relays a signature once per (slot, set, root, tree) and there are at most four trees (two for a set,
    four for the slot's last), so a node relays one signature at most four times. That bound is what limits
    relabelling; putting the tree byte into the digest would not help, since the digest is unsigned too.
  * Then every shred that passed its Ed25519 check is classified (`MlDsaFecRoots::classify`, one lock per batch):
    * **dropped**: a shred of a FEC set whose verified root is another, or of a FEC set past the leader's verified
      last set (the set of its LAST_SHRED_IN_SLOT data shred);
    * **verified**: its root is the leader's, directly or through the chained merkle root of a later verified set.
      It goes on to retransmit and insertion. A verified shred also pins the **previous** FEC set's root (its
      chained merkle root, under the merkle proof), so a set whose own signature was lost is decided as soon as the
      next set is verified (review 4 S2: its held shreds go on in the same call);
    * **unverified**: if the slot's leader signs, the shred arrived by turbine, and the slot is still filtered, it
      is **held**. "The leader signs" means a signature of this slot has been verified, or one of a recent slot of
      that leader. Otherwise it passes as before.
  * Held FEC sets are released when they are decided: the leader's shreds go on, the others are dropped and never
    retransmitted or inserted. The receive timeout follows the next hold deadline.
* **Liveness (reviews 4 M1 to 7 M1).** No release depends on the arrival time of a shred, which a forger controls:
  a signing leader's shred is held or dropped until its set is decided, whatever slot it claims (far-ahead slots
  are dropped, above). A leader this node does not know to sign is not held at all: exposure item 1.
  * A held set is never released unchecked before its slot's **expected end**. For a slot with a verified signature
    that is its first one's arrival plus one slot duration (from the root bank's `ns_per_slot`). For any other slot
    it is the latest of the projections, at the nominal slot duration, from every signed slot **below** it and
    from the root clock (the root and when this node first saw it). A signature for a later slot says nothing
    about the slots before it, and a leader that signs one of its slots early only gives an earlier projection,
    which the honest ones outweigh. The projection assumes no skipped leader windows, so it can be early after
    them: see the stale timeout below.
  * Past that end, a set the leader provably **reached** (at most one set past its highest verified set) goes on
    unchecked after `HOLD_TIMEOUT` = 100 ms: its signature and every later one were lost. Such a timeout counts
    toward `MAX_TIMEOUTS_PER_SLOT` = 3, after which the slot is no longer held. Under
    `require_mldsa_fec_signatures` (§8) such a set waits `REQUIRED_HOLD_TIMEOUT` = 1 s instead, for a signer that
    lags, and is then dropped, not released (artifact T5).
  * Any other set (beyond what the leader signed) goes on after `UNREACHED_TIMEOUT` = 1 s if its slot or a later
    slot has a verified signature (the cluster is past it; `num_hold_expired`), else after `STALE_TIMEOUT` = 10 s
    (`num_hold_stale`): the projection may be early, so the next verified signature of any leader re-anchors it
    first. Neither counts toward the slot's timeouts. The leader is demoted (no longer held to signing) only if
    the slot has no verified signature at all: a leader that really stopped signing. A forged shred for a later
    slot of a signing leader therefore neither ends holding nor demotes it.
  * Caps: at most 4 roots and 64 shreds per root per held FEC set, 8,192 held shreds per slot and 32,768 in all. Over a
    cap shreds are **dropped**, latest slot first, never passed unchecked (`num_hold_full`); honest ones come back
    through repair. Under `require_mldsa_fec_signatures` repaired shreds have a cap of their own (§8, "Repair shreds"),
    and the turbine caps count turbine shreds only. A fifth root for a FEC set is dropped even if it is the honest one:
    see exposure item 3.
  * A leader that signs two roots for one FEC set, a signed root that contradicts a pinned chained root, or a
    signature past its own last set stops the filtering for that slot (its own equivocation); step 1 and replay
    then apply.
  * Turning the gate off releases everything held.
* **The certified block always gets through (review 3 M2, kept).** The block-id repair service calls
  `MlDsaFecRoots::stop_filtering(slot)` as soon as it is asked with `RepairEvent::FetchBlock` for a block of a slot
  the node does not hold. From then on nothing of that slot is dropped or held, and what was held goes on at once.
  Shreds that block-id repair fetches into the alternate column (`BlockLocation::Alternate`) are never held or
  filtered. Without `require_mldsa_fec_signatures`, repaired shreds of the original column are filtered, never held;
  under it they are held like turbine shreds (§8, "Repair shreds"). This guards against the phase 3 attack
  where a leader signs root A, sends that signature to chosen nodes, and broadcasts block B. **`FetchBlock` is not
  only for certified blocks** (PR4 first-slot review r2 S3; pre-existing, unchanged): Votor sends it on a certificate,
  and the consensus pool also sends it for every pending intrawindow SafeToNotar block (at least 20 % notarize stake),
  whose parent block-id repair then fetches as a `FetchBlock` too. So the filter can stop before the cluster has
  certified a block for the slot; under `require_mldsa_fec_signatures` (below), about 20 % notarize stake for a block
  of a leader that does not sign can open that slot on a node that voted skip. `RepairEvent::FetchHeldBlock` (a held
  SafeToNotar block that the certified-chain check does not admit) never releases it. Narrowing the release is a
  follow-up.
* **Committees come from the Votor checkpoint service.** Every node runs it, `--mldsa-identity` or not: it builds the
  committees of the root's epoch and the next from the identity cache (always created) and publishes them for the
  shred path (`MlDsaFecRoots::set_committee`) on its first loop pass and every few seconds after. A node without
  `--mldsa-identity` signs nothing as a leader, but as a receiver it verifies and holds like any other node (PR4 e2e
  re-review: the earlier "publishes no committee, holds nothing" was wrong). Under `require_mldsa_fec_signatures` a
  known leader is held only in the window before the first publication (§8, "No published committee").
* **Bounds.** 1,024 slots past the root (the lowest are kept), 4,096 roots per slot, slots at most 4,096 ahead of
  the root. A slot past that window, or above the 1,024 kept, is untracked: a signing leader's turbine shreds for
  it are dropped while the root is fresh (above), its signatures are skipped (not reassembled, verified, recorded
  or relayed), and everything else of it passes unfiltered. Committees for 4 epochs; pruned at every root.
  Datapoints:
  * `x1_mldsa_fec_roots`, per root: drops, verified roots, leader equivocations, a full signing queue, roots
    skipped (no committee or key, or the gate off on the root bank), stale roots, failed sends;
  * `shred_sigverify` counters: signature packets, bad packets, verified, invalid and refused signatures, relayed
    packets, held, released verified, hold timeouts, expired holds, stale holds, hold full, dropped far ahead,
    signature packets skipped for no room, held shreds pruned at a root.

**Per-slot cost.** Per FEC set at ML-DSA-44:
* the leader signs once and sends 9 packets (6 into the trees and 3 to the next leader); the slot's last set goes
  down 4 trees (15 packets);
* every node receives 6 packets (5,866 B), verifies one signature, and relays 3 packets per tree to its children in
  that tree.

A FEC set's 64 shreds are 77,792 B (32 data × 1,203 B and 32 coding × 1,228 B), so the signatures add **9.4 % packets
and 7.5 % bytes** to turbine traffic. At ML-DSA-87 it is 10 packets (10,860 B) per set: 15.6 % packets and 14.0 %
bytes.

A full slot of 200 FEC sets at a 200 ms slot time (one FEC set per millisecond) costs:

| | ML-DSA-44 | ML-DSA-87 |
|---|---|---|
| Leader, signatures (2 signer threads) | 200 | 200 |
| Leader, packets sent | 1,806 | 3,010 |
| Each node, packets received | 1,200 (1.17 MB) | 2,000 (2.17 MB) |
| Each node, verifications (sigverify thread) | 200 | 200 |
| Shreds, for comparison | 12,800 (15.6 MB) | 12,800 (15.6 MB) |

**Measured (review 4 S3), release build, one core of the 8-core build host under load**
(`x1_mldsa_pq::fec_signature::tests::fec_signature_rate`, ignored; run with `--release -- --ignored`):

| per FEC set | ML-DSA-44 | ML-DSA-87 |
|---|---|---|
| sign, and cut into both trees' packets | 0.48–0.50 ms (≈ 2,050/s) | 0.76–0.83 ms (≈ 1,250/s) |
| parse, reassemble and verify | 28–30 µs (≈ 34,000/s) | 69–76 µs (≈ 13,500/s) |

So a 200-set slot at 200 ms (1,000 sets per second) takes about half a signer thread at ML-DSA-44 and 80 % at
ML-DSA-87; the leader runs two signer threads (`NUM_SIGNER_THREADS`), and a root more than one slot behind the
working bank is dropped and counted (`num_sign_stale`) rather than signed late. A receiver spends about 6 ms
(ML-DSA-44) or 15 ms (ML-DSA-87) of sigverify thread time per such slot, 3 % or 7.5 %.

**Latency.** The leader broadcasts a FEC set's shreds before it signs the set, so the first hop always holds the set
until the signature arrives; later hops get the signature relayed ahead of the shreds and mostly do not wait. The
added delay per FEC set is the signing time (0.5 ms at ML-DSA-44, 0.8 ms at ML-DSA-87, above) plus one verification
per hop (30 µs or 70 µs), plus queueing when the signer falls behind. These are single-core micro-benchmarks; the
figures on a loaded validator are still to be measured on a test cluster.

**Expected timeout rate.** A reached set times out only if its own signature **and** those of every later set of the
slot are lost at the node, since the next verified set decides it through its chained root. In practice that is the
slot's last set, which goes down four trees (data and coding trees of indices `i` and `i + 1`). A tree fails to
deliver when its root or the node's parent in it is offline or withholding: with a fraction `f` of stake doing so,
about `2f` per tree. Four independent trees fail together with about `(2f)^4`: 1 in 10,000 slots at
`f` = 5 %, 1 in 625 at `f` = 10 %. Packet loss `p` adds about `(6p)^4` (3 packets on 2 hops per tree), negligible at
`p` = 1 %. A timeout delays that one set by 100 ms past the slot's expected end; three in one slot end holding for
the slot.

**Remaining exposure.** Here the attacker forges a signing leader's Ed25519 shred signature (quantum) and the gate is
active. A forged FEC set still goes on (is retransmitted, and may be inserted) at a node only in these cases:
1. **Before the node knows the leader signs.** For a leader with no verified signature at this node in the current
   slot or the previous 100,000 slots (its first signed slot, or a node that just restarted), shreds that arrive
   before the slot's first verified signature are not held. From the first verified signature of the slot on,
   every later set is held.
2. **After a timeout.** The forged set is released unchecked if the honest signatures that would decide it are lost
   at the node: for a reached set, its own and every later set's (in practice the last set's, on four trees) until
   100 ms past the slot's expected end; for a set past what the leader signed, until a second past it. An attacker
   upstream of a node in all four trees of the last set, three times in a slot, can turn the hold off for that node
   and slot; it still has to forge and deliver the shreds.
3. **An unsigned slot after skipped windows (review 5 M2).** A forged set for a slot with no verified signature
   yet is released past the slot's projected end plus 1 s if a later slot is signed, else plus 10 s. The projection
   assumes nominal slot times, so after skipped leader windows it is early by the skipped time. A forgery sent
   ahead is therefore released before the slot's leader signs only if the windows skipped since the latest signed
   slot or root took more than 10 s, or more than 1 s while a later slot (at most 64 slots past the lead clock,
   which stays within a few slots of the signed slots, so about 64 past the tip) has a signature: a staked
   accomplice that leads such a slot and signs it ahead. Only consecutive skipped windows
   count: the projection re-anchors on every signed slot below and every new root. The outcome is that of item 1:
   the forged set is inserted, its leader is demoted until its next verified signature, and step 1 recovers the
   node. During rollout the forger may cause those skips itself, by equivocating the slots of leaders that do not
   sign yet: three such windows in a row ahead of a signing leader's slot, plus the accomplice, give the second
   case. That is one more reason to activate the gate only when nearly all leaders sign.
4. **Over the caps (review 5 S1).** Over a cap the hold drops, never passes, so a forger cannot get a forged set
   through this way, but it can make a node drop honest shreds:
   * the per-slot and global caps;
   * the per-set root cap: the leader sends a set's shreds before its signature, so they always pass through the
     hold at the first hop, and 4 forged shreds (one per forged root) sent ahead of them fill a FEC set's 4 roots
     there; the honest shreds that follow are dropped. Each shred has its own tree, so a set has up to 64 first-hop
     nodes, each the root for one shred. Hitting all of them, 4 packets each (256 per set), leaves the set with
     the leader alone: every node then repairs it from the leader (or a node that has it). Upstream already allows
     the same cut for less: two forged variants of a shred id sent to its root exhaust the retransmit deduper
     (`MAX_DUPLICATE_COUNT` = 2), 128 packets per set. What the cap adds is that the hit node does not insert its
     own copy either; it repairs it (original-column repair is not held, except under
     `require_mldsa_fec_signatures`, §8, where repaired shreds are held too, against caps of their own).

   This costs liveness, not safety, and needs no code change. Signing before sending would not remove it: the
   signature reaches everyone but the roots of its two (or four) trees by relay, while the set's shreds go from the
   leader straight to 64 different first-hop nodes, so 62 of them still get their shred a relay hop or two before
   the signature. To get ahead of every shred the leader would also have to send the signature to all 64 first-hop
   nodes (192 more packets per set at ML-DSA-44, four times its shred egress), or delay its shreds by a relay hop.
5. **Verification flood.** Anyone can send well-formed signature packets with a garbage signature; each costs one
   ML-DSA verification (30 µs, release) if it names the slot's leader (bytes that do not decode or name another
   leader cost none and count for nothing, M7 / R2-M5). At most 32 run per sigverify loop iteration, and signatures
   for held sets and the next expected set go first, then the rest, then roots past 4 failures. A flood that
   outruns the budget (about 32,000 signatures, 96,000 packets, a second at ML-DSA-44) in the first class delays
   honest signatures there, but (section 3 items 3 and 18, review r1 M1, review r2 M1b) by tiers and turns: a staked
   node's signature of class 0 or 1 goes before every unstaked sender's, whatever their class, and within a tier one
   signature per sender per round. Failures are counted per sender tier, so unstaked junk cannot demote a staked
   node's signature either. So a flood from unstaked addresses neither delays nor demotes a staked leader's or relay's
   signature (unless it spoofs a staked node's address), and a flood from few addresses costs an unstaked sender's
   signature a few turns. The reassembly stage before the queue is not fair per sender (§7, review r1 S8). What
   follows holds within one tier: for an unstaked sender's signature against unstaked junk, or for a staked node's
   against junk from a malicious staked node or a spoofed staked address. Junk queued for the honest signature's own
   set only delays it while the queue has room (nothing is refused then, review r1 MF1). Failures are counted per
   root, so garbage naming the leader for up to 8 forged roots does not demote the honest root's signature; past 8
   forged roots, 4 more failures demote any further root of the set whose shreds are not held (review r2 N2), the
   honest one included until its shreds arrive. Garbage for the honest root itself (visible in its shreds) demotes it
   after 4 failures: it is then verified after the other classes. A flood in its class or a class above it still
   delays it, and once 2,048 are queued with none of a worse class may refuse it, or evict it for another set's
   newcomer of its class (review r2 SF1: that needs the whole queue in its class or above). Its set then waits as if
   the signature were lost.
   Without `require_mldsa_fec_signatures` it is released unchecked past its deadline. One refused signature costs a
   delay; a flood that keeps out every signature of a slot also gets the leader demoted until its next verified
   signature, as in item 3, so its shreds then pass unfiltered at that node. **Under `require_mldsa_fec_signatures`
   (§8) it is dropped, not released** (`num_dropped_required`), and ordinary repair alone does not bring it back: a
   later verified set of the slot decides it through the chained roots (its repaired shreds then pass), or block-id
   repair (`FetchBlock`) fetches a certified block. A flood that gets the signature of a slot's last set (or every
   signature of the slot) refused at a node keeps that node from completing the slot; if the nodes it reaches hold
   more than about 40 % of stake, the rest cannot certify the slot and it is lost, and a flood kept up across
   leaders stops finalization. **Under that gate a refused signature is now parked, not lost** (artifact T4): a
   signature the full queue refuses or evicts goes to a bounded parked store (`MAX_PARKED` = 1,024 in all,
   `MAX_PARKED_PER_ROOT` = 4 per root, `MAX_PARKED_PER_HELD_ROOT` = 32 for a root whose shreds are or were held;
   past a root's bound a newcomer replaces a random entry, so junk sent first does not keep the leader's out). It
   is queued again when shreds of its root are held (and then moves up to their class) or when the queue is half
   empty. What remains: many times 32 junk signatures for one held root make it likely, not certain, that the
   leader's copies are sampled out, and then the set is lost as above. Only signature repair (not built) or a later
   set's chained root closes that.
6. **Original-column repair.** Without `require_mldsa_fec_signatures`, shreds repaired into the original column
   are filtered, not held: a forged set repaired before its signature arrives is inserted. Under that gate a
   required leader's repaired shreds are held like turbine shreds (§8).
7. **Released slots.** A slot released by block-id repair (review 3 M2) or by the leader's own equivocation is not
   filtered. Block-id repair into the alternate column fetches the certified block by its id. At a node more than
   1,024 slots behind, a released slot can lose its entry and come back filtered when it gets room again, and
   block-id repair asks for a block only once; the alternate column is not affected.
8. **Unsigned leaders.** A leader that does not sign is never filtered: no `--mldsa-identity`, an unanchored key, no
   published committee (the first seconds after a restart, before the checkpoint service's first publication), or
   the gate inactive. (Under `require_mldsa_fec_signatures` a known leader without a published committee is held instead,
   §8.) A node whose root is about 1,024 or more slots behind the tip does not track current slots: their
   signatures are skipped (not verified, recorded or relayed to its children), so it learns no signing leader
   from them.
   If it knows none (it restarted that far behind and nobody replayed it a signature) every current shred passes
   unfiltered until its root is within that distance; if it knows some, their current turbine shreds are dropped
   and repaired (review 10 S1). (For any node with a fresh root, a signing leader's turbine shreds past the lead
   limit or for an untracked slot are dropped, not passed: a forged set sent far ahead does not get through,
   whatever the node's lead clock. A restarted node's lead clock starts at the tip, review 8 M1, so short of about
   1,024 slots behind it verifies and holds current slots.)
9. **No finalization for 512 slots (review 10 M2).** Once this node's newest root was first seen 512 nominal slot
   durations ago (3.4 minutes at 400 ms), a signing leader's turbine shreds for an untracked slot inside the lead
   limit pass unfiltered, until the root moves. Untracked current slots occur in that state only once more than
   1,024 slots past the root carry shreds (honest or forged), or with a lead clock far ahead of the tip (after a
   halt). Without this a cluster that went 1,024 slots without finalizing would drop every signing leader's block
   at every node and never notarize again (review 10 M2). A node restarted during such a stall reads its root as
   fresh for its first 512 slot durations, and drops a known signing leader's untracked turbine shreds for that
   long (it knows one that early only if one of its signatures was replayed to it): liveness only, one node.

In every case step 1 (suspect slot, block-id repair of the certified block) recovers the node as before.

**Tests (phase 4, reviews 4 to 14).** No test runs the signer thread into shred fetch and shred sigverify end to
end: the sigverify test below builds the leader's packets with the signer's own `signature_packets`.
* `x1-mldsa-pq`, `fec_signature::shred_path_packets`:
  * 3 / 5 packets per tree, every one ≤ 1,232 B with byte 64 = 0, for all four trees;
  * 2,933 / 5,430 B per tree;
  * reassembly; a tampered chunk, a missing chunk, another version or an unknown tree is refused.
* `x1-mldsa-pq`, `fec_signature::fec_signature_rate` (ignored, release): the figures above.
* `solana-ledger`, `mldsa_fec_roots::tests::verdicts_and_last_fec_set`: verdicts; FEC sets past the leader's last
  set dropped; a signature past it is equivocation.
* `solana-ledger`, `mldsa_fec_roots::tests::real_shreds_forged_fec_set_dropped`: with real merkle shreds, a set never
  seen is pinned by the next verified set, so a forged copy arriving later is dropped; a signed root contradicting
  the pin ends filtering for the slot. The phase 3 filter tests still pass.
* `solana-turbine`, `sigverify_shreds::tests::test_x1_two_hundred_fec_sets_through_run_shred_sigverify` (review 4
  S5): a 200-FEC-set slot through `run_shred_sigverify` (Ed25519 workers, FEC ingest, a real retransmit worker pool,
  the window channel), each set's shreds sent before its signature packets, and a forged set 100 ahead of both.
  Every honest shred and all 1,200 signature packets reach retransmit, every honest shred reaches the window, no
  forged shred reaches either; every set after the first is held until its signature, 200 verifications, no
  timeouts. The test bank's slot is long (about a minute) and the signatures are made up front, so a loaded
  debug build streaming slower than a real slot does not time sets out past the slot's end. The ingest tests
  timestamp signatures with the same synthetic clock they poll with.
* `solana-turbine`, `x1_fec_ingest::tests`:
  * `two_hundred_fec_sets_verified_set_by_set`: the same slot at the ingest level: every set verified as its
    signature arrives, every honest shred once in order, a forged set ahead of its signature held then dropped, a
    set past the last dropped.
  * `two_hundred_fec_set_signatures_over_udp`: the signer's packets for 200 sets over real UDP sockets at one set
    per millisecond all arrive and all 200 sets verify.
  * `early_forgery_is_never_released_unchecked` (M1): a forged set 250 ms ahead of its signature is not released by
    `admit` or `poll`, and is dropped when the signature comes; the same for the first set of the next slot.
  * `forged_sets_past_the_signed_ones_do_not_end_holding` (M1): three forged sets past the signed ones expire after
    a second without counting as timeouts, holding goes on; a set past the leader's verified last set is dropped.
  * `forged_shred_for_a_later_slot_does_not_demote_the_leader` (M1).
  * `lost_signatures_and_unsigned_leaders_are_released` (M1 liveness): lost signatures of reached sets released
    100 ms past the slot end, three end holding; a leader that stops signing, with nothing later signed, is
    released after the stale timeout and demoted.
  * `hold_caps_drop_never_pass` (M1): a fifth root for one FEC set is dropped, the honest one included (exposure
    item 4); its signature then drops the forged ones.
  * `chain_verified_set_released_at_once` (S2).
  * `signature_flood_does_not_delay_an_honest_signature` (S4): 200 invalid signatures ahead of an honest one; the
    honest one is verified within the first call's budget of 32 and its set released; six failures for one set
    are all tried, none refused;
    8,192 partial signatures for later slots do not keep the next slot's signature from completing, and a
    a partial for any other slot is not refused either (the oldest in the table goes); an impossible FEC set index
    is refused unverified.
  * `garbage_signatures_never_block_the_leaders` (review 5 M1): four garbage signatures for a held set, then the
    leader's: verified and the set released in that call; the same after four garbage signatures for every FEC set
    index of the next slot.
  * `reassembly_flood_for_earlier_slots_does_not_refuse_the_current` (review 5 M1): 8,192 partials for earlier
    slots, then the current slot's signature completes; the oldest in the table, and the oldest of a slot at its
    own cap, go.
  * `future_signature_does_not_move_the_clock` (review 5 M2): a signature 1,000 slots ahead is refused unverified;
    one 40 slots ahead is accepted, and a forged set 0 for slot + 6 is still held 2.3 s later, dropped when that
    slot's signature arrives, the leader not demoted.
  * `skipped_windows_do_not_release_a_forgery_early` (review 5 M2): ten skipped slots (2 s late), the forgery for
    the next signed slot still held 4.2 s in and dropped by its signature; an unsigned slot with nothing later
    signed is released after the stale timeout and its leader demoted.
  * `unsigned_slot_released_once_a_later_slot_is_signed`: a lost slot released a second past its projected end
    once a later slot is signed.
  * `lagging_root_keeps_current_signatures` (review 6 M1): root seen 61 s ago, a signature 150 slots past it
    verifies; the root moves by one now, and a signature 152 slots past the old root still verifies and releases
    its held set; a signing leader's shreds past the lead limit are dropped; a root past the lead clock's slot
    replaces it. Driven with synthetic times (`on_packets` takes `now`, as `admit` and `poll` do).
  * `far_ahead_forgeries_are_dropped` (review 7 M1): a forged set 65 slots past the lead limit and one 5,000 past
    the root are dropped by `admit`, never out of `poll`; a non-signing leader's shreds there pass; when the slot
    comes, the leader's own shreds are held and released by its signature.
  * `lead_clock_comes_back_after_slow_slots` (review 7 M2): slots at twice the nominal duration for 40 slots, roots
    behind; the lead clock ends within 8 slots of the last signed slot instead of 38 ahead.
  * `reassembly_flood_near_a_drifted_clock` (review 7 M2): the clock 20 slots ahead, 8,192 partials for slots near
    it, then the current slot's signature verifies.
  * `restarted_node_keeps_current_shreds_of_signing_leaders` (review 8 M1): a node restarted 1,000 slots behind,
    then sent a replayed signature of an old slot. Without the root's age its current shreds of that leader are
    dropped; with it the lead clock is at the tip, they are held and released by their own signature. A root bank
    timestamp far in the past counts for at most 30,000 slots.
  * `late_signatures_do_not_pull_the_lead_clock_back` (review 8 M2): a node near the tip whose root lags 199
    slots, sent the signatures of 11 old slots: the lead clock stays at the highest signed slot's projection and
    a current signature verifies. (Without that floor the clock falls back to the root.)
  * `untracked_forgeries_are_dropped_under_a_clock_far_ahead` (review 9 M1): a lead clock 5,000 slots past the
    root; a signing leader's forged set for root + 4,500 (inside the limit, not tracked) is dropped by `admit`, one
    for root + 4,000 (tracked) is held, and nothing comes out of `poll`.
  * `full_tracker_does_not_pass_far_ahead_forgeries` (review 10 M1): the same clock; one shred for each of 1,089
    slots fills the 1,024 entries below a target of root + 2,000. The signing leader's forged set there is
    untracked and dropped by `admit`, never out of `poll` (fails if no room gives `Unfiltered`); a held set at
    root + 1,100 that lost its entry stays held when re-examined (fails if `poll` takes `Untracked` as decided);
    past its deadline, with a fresh root, it is dropped and its leader is not demoted, so the leader's next forged
    set for the target is dropped too (review 11 S1; fails without that rule); another leader's shreds there pass.
  * `stale_root_lets_untracked_slots_through` (review 10 M2): 4,200 nominal slots after the last root, a signing
    leader's shreds for root + 4,200 are returned by `admit` (fails without the freshness check); at 511 slots,
    or after a new root, they are dropped. With a full table, a signing leader's shreds for a slot with no room
    (root + 1,100) are dropped one slot before `FRESH_ROOT_SLOTS` and pass at it (review 11 nit).
  * `evicted_unsigned_slot_is_not_released_when_it_gets_room_back` (review 12 S1): a forged set held at root +
    1,100 with no recorded signature, the slot evicted, the leader's signature skipped for no room; the node and
    the tracker move their root to root + 1,095, so the slot has room at its deadline. The set is dropped, not
    released, and the leader is still known to sign (fails without the rule).
  * `forged_set_after_room_comes_back_is_not_released` (review 13 S1): the signature skipped for no room while the
    node has no state for the slot; both roots move to five slots below it; only then a forged set is held. At
    its deadline it is dropped, not released, and the leader is still known (fails without the range); a root
    past the range clears it.
  * `untracked_range_bounds_the_rule` (review 14 nit): an unsigned slot of a known signing leader just above the
    range's top takes the timeout path at its deadline (released, the leader demoted); inside the range it is
    dropped and the leader kept. `untracked_forgeries_are_dropped_under_a_clock_far_ahead` also checks that a
    shred for an untracked slot past the lead limit leaves the range as it was (fails without that guard).
  * `evicted_signed_slot_drops_its_held_set_at_the_deadline` (review 12 S1): a slot with a recorded signature for
    set 0, a forged later set held, the slot evicted; past the deadline with a fresh root the set is dropped
    (fails without the review 11 rule).
  * `certified_block_shreds_are_never_held` (review 3 M2):
    * alternate-column repair shreds pass;
    * original-column repair shreds are not held;
    * `stop_filtering` releases held shreds at once and ends holding.
  * `bad_signatures_are_refused`: a tampered chunk, another key, or another slot leader; and another key's bytes down
    the second tree after the first verified.
  * `signer_targets_tree_roots_and_next_leader`: the leader's packet targets, four trees for the last set; an
    unanchored key signs nothing.
* `solana-turbine`, `retransmit_stage::tests::test_x1_fec_signature_packets_follow_the_fec_set_tree`: a signature
  packet goes to the same children as its tree's shred id (also the last set's extra trees), twice when relayed
  twice, and never touches the shred deduper (the FEC set's real shreds still go on).
* `solana-turbine`, `cluster_nodes::tests::test_x1_signature_peer_skips_nodes_without_contact_info` (S1).
* `solana-turbine`, `test_x1_fec_roots_queued_for_mldsa_signing`: with the gate and a key, every data FEC set's root
  is queued, the last one marked; without either, nothing.
* `solana-turbine`, `test_x1_fec_root_filter_skips_alternate_column`, and `solana-core`,
  `test_x1_fetch_block_releases_fec_root_filter` (review 3 M2): the certified block still completes through
  block-id repair.
* `solana-core`, `shred_fetch_stage::tests::test_x1_fec_signature_packets_pass_turbine_ingress`: signature packets
  pass turbine ingress under the gate; other non-shred packets do not; nothing passes with turbine disabled or the
  gate off.
* `agave-votor-transport`, `test_x1_bls_traffic_at_production_rate`: BLS traffic at the production rate with 200 ms
  slots arrives whole without rate limiting. It shows only that FEC signatures no longer share the Votor path; it
  is no evidence about the shred path.
* `agave-votor`, `test_x1_votor_rate_limit_is_the_transport_test_rate`.
* `agave-bls-sigverify`, `test_x1_pq_checkpoint_fragments_are_routed`: fragments are routed under gap 1's gate only,
  not `enable_mldsa_fec_signatures`.

## 8. Required signing (SIGAUDIT GD6, phase 16)

Gate **`require_mldsa_fec_signatures`** (opt-in, governance-derived, `X1_PHASE16_FEATURES`; prerequisites
`enable_mldsa_fec_signatures` and `enable_mldsa_shred_equivocation_proofs`). It is read from the root bank by
`MlDsaShredGuard::set_root` (`MlDsaFecRoots::set_required`). It is a node-side ingest rule: no bank hash and no replay
rule change.

* **"Signs" is decided by the anchor.** Without the gate a leader is held to signing only after this node verified
  one of its signatures (and is demoted after an unsigned slot), so the first slots after a restart, or a leader
  that stops signing, pass on Ed25519 alone. With it, every leader anchored on chain and staked in the slot's epoch
  (`FecIngestContext::leader_required`, `Committee::is_anchored`) is held from its first shred, **whether or not its
  key is known here** (gap-status fix, after the MF-2 review note: deciding on "key known" let a leader through on
  Ed25519 alone while its gossip binding was kept from this node). Until the binding arrives (and the cached committee
  is rebuilt) its sets cannot be verified, so they wait and are dropped at the deadline (fail closed, as MF-2 for
  QUIC, Votor and repair). Its signatures received meanwhile are **parked, not discarded** (artifact T4; the key is
  looked for every `KEY_RECHECK_INTERVAL` = 200 ms) and verified once the key is known: within the hold the sets go
  on; after it they have been dropped, but the recorded roots let ordinary repair pass them. A signature that never
  reached this node is not repaired (signatures travel on turbine only): such a set comes back through repair only
  if a later set's verified signature vouches for it through the chained roots (below); for a slot none of whose
  signatures verified here, only a `FetchBlock` opens it (see "Catching up" below and doc 01). Its sets
  never get the hold-off after `MAX_TIMEOUTS_PER_SLOT`, and it is never
  demoted.
* **No published committee** (PR4 e2e S8). While no committee of the slot's epoch is published here (the first
  seconds after a restart, until the Votor checkpoint service publishes one), every leader the leader schedule names
  for the slot is held the same way (`x1_fec_leader_required`: no committee counts as required), fail closed: its
  signatures are parked as keyless and verified once the committee is published; within the hold its sets then go
  on. This answer is not cached for the slot (only one given with the slot's committee and leader known is): once the
  committee is published, a leader it does not anchor, or does not stake, passes again. A slot without a known leader
  is not held.
* **No unchecked release.** A held set of such a leader still unverified past its deadline is **dropped**
  (`num_dropped_required`), not released. A lost signature is recovered by the next set's verified shreds (its
  chained root decides the set) and repair. A slot without any signature is recovered only through block-id repair
  of a `FetchBlock` block (certified, or a pending intrawindow SafeToNotar block: see review 3 M2 above) into the
  alternate column, which is never filtered, as before. The untracked-slot rules
  of reviews 10-14 are unchanged and come first.
* **Repair shreds.** Repaired shreds of the original column of such a leader are held like turbine shreds
  (`num_held_repaired`). They keep their location (`poll_located`, `drain_located`), so they still go to the original
  column once their set is verified. They have caps of their own (artifact T6): `MAX_HELD_REPAIRED_SHREDS` = 16,384,
  outside the turbine caps, so a turbine backlog does not keep a slot's repair out and repair of a lower slot does
  not evict held tip sets; over it the repaired shreds of the highest held slot above the incoming one go, else the
  incoming one is dropped (`num_x1_fec_hold_full_repaired`). A copy of a shred the set already holds is not held
  twice (`num_x1_fec_hold_duplicates`). Without the gate they are filtered (dropped if contradicted), not held, as
  before.
* **Parent-marker dead mark.** `mark_invalid_parent_info_dead` (a malformed or conflicting block header or
  `UpdateParent` marker) no longer marks an anchored leader's slot dead without an ML-DSA equivocation proof
  (`MlDsaShredGuard::keeps_alive_on_parent_marker`; the slot becomes suspect and block-id repair fetches the certified
  version). The marker itself is still refused, as with the other dead marks of §6.
* **Rollout** (Review 16 S11). Activate only once every staked anchored validator signs its FEC sets
  (`num_sign_skipped` zero across the cluster). While some nodes are ungated, an anchored leader that does not sign
  gets its slots only through block-id repair on gated nodes (the ungated ones still certify the block). **With the
  gate on every node, an anchored leader that does not sign loses every slot**: no node completes it, so no
  certificate starts block-id repair. The same holds for a leader whose loaded ML-DSA key differs from its anchor, so
  rotate keys well away from the node's leader slots (`solana leader-schedule`): load both keys first
  (`agave-validator authorized-voter set-mldsa-identity <old key file> --next <new key file>`), then rotate the
  anchor on chain (`mldsa-cli identity-anchor --new-key`). Leader slots up to about 35 s after the rotation is rooted
  can still be lost: the leader's own signer and the other nodes use the replaced key only once their cached
  committee is rebuilt (every 30 s while it is fully keyed, doc 01 §6).
* **The signer under the gate** (Review 16 S10). A slot's last root goes to a queue of its own
  (`LAST_SIGN_QUEUE_SIZE`) that the signer takes first, and under the gate it is signed even when the signer is behind
  (`num_sign_stale_last_kept`): a signed last set vouches for every earlier set through the chained roots, while sets
  past the last signed one are dropped by every gated node. Other stale roots are still dropped (`num_sign_stale`).
  A signer at least `SIGN_BACKLOG_LAG` = 8 roots behind takes up to `MAX_SIGN_BACKLOG` = 256 at once and signs only
  the latest root of each slot in it plus every last-in-slot root (`num_sign_coalesced`): the earlier sets are decided
  through the chained roots (artifact T5). Receivers wait `REQUIRED_HOLD_TIMEOUT` = 1 s past the slot's expected end
  for a reached set before they drop it.
* **Catching up** (Review 16 S9). Signatures travel on turbine only; they are not stored and not served by repair. A
  node that missed a slot's signatures (it was down or lagging) holds that slot's repaired shreds and drops them past
  the deadline; the slot opens only when block-id repair fetches a block of it with `FetchBlock` (the certified block, a
  pending intrawindow SafeToNotar block, or the parent of either; `FetchBlock` calls `stop_filtering`), one parent at a
  time. Recovery therefore rests entirely on block-id repair. This was reasoned through, **not run**: no restart or
  lagging-node test with the gate on exists yet. Held repaired shreds of such slots count against
  `MAX_HELD_REPAIRED_SHREDS` (above), not against the turbine caps of the tip. Not done: dropping at once, and skipping
  eager repair for, slots below the tip that have no signature anchor.

**Not done: the trailing set in the signed root.** The slot signature covers the entry FEC sets, not the trailing
set that carries the record (it cannot: the record holds the signature). Replay checks that the trailing set holds
the record and nothing else, but its merkle root still varies with fields the signature does not fix:
* the reference tick (6 bits) in its data shreds;
* the coding shred indices.

So someone who can forge the leader's Ed25519 shred signature can build other trailing sets with the same valid
record, and therefore other block ids. They are not an ML-DSA equivocation (same signed root), so no false proof
follows. Votor certifies one block id, and a node holding another version repairs the certified one. This is a
liveness nuisance, not a forged block.

The fix is a replay rule: re-shred `record.encode()` with the canonical parameters and compare the trailing set's
merkle root:
* the reference tick of the last entry set;
* code index = data index;
* the chained root.

It is deferred. It is a block validity rule on every node, and it needs the canonical parameters pinned against
every leader shredding path, including resigned sets and both block-id kinds. A mistake would mark honest blocks
dead cluster-wide. It needs its own gate and a test against the broadcast stage's real output.

Tests:
* `solana-turbine` `x1_fec_ingest::tests::required_leader_turbine_and_repair_shreds_wait_for_signatures`.
  * Without the gate, a forged set (turbine and repair) passes at once.
  * With it, forged turbine and repaired sets, and the honest repaired set 0, are held before any signature.
  * Set 0's signature releases its repaired shreds with `Some(BlockLocation::Original)`.
  * Set 1's signature drops the forged set (its repaired copy is a duplicate, held once).
  * An unsigned set 2 is dropped past its deadline, not released.
* Artifact T4-T6 (`x1_fec_ingest::tests`): `keyless_signature_is_verified_once_the_key_arrives`,
  `held_root_moves_its_queued_signature_up`, `refused_signature_is_queued_again_when_its_shreds_are_held`,
  `parked_signatures_are_bounded`, `junk_for_a_held_root_does_not_keep_the_leaders_signature_out`,
  `parked_root_stays_protected_after_its_hold_ends`, `required_reached_set_waits_for_a_lagging_signer`,
  `required_repaired_shreds_have_their_own_caps`, `repaired_cap_evicts_the_highest_slot_first`,
  `full_turbine_hold_keeps_held_repair`; `x1_fec_signer::tests::lagging_signer_signs_the_latest_root_of_each_slot`.
* PR4 e2e S8: `x1_fec_ingest::tests::required_known_leader_is_held_until_a_committee_is_published` (held without a
  committee, released once one anchoring the leader is published; not cached, so a committee that does not anchor
  it lets its next set pass) and `sigverify_shreds::tests::x1_fec_leader_required_follows_the_anchor` (a known leader
  without a committee is required, only with the gate).
* `solana-ledger` `mldsa_shred_guard::tests::parent_marker_dead_mark_guard`: kept alive only with both gates and an
  anchored leader; `MlDsaFecRoots::is_required` follows the gate.
* Review 16: the same ingest test also checks that a context requiring the leader holds nothing while the roots do
  not require signatures (nit 8); `x1_fec_signer::tests::stale_last_roots_are_kept_when_required` and the last-root
  queue in `mldsa_fec_roots::tests` (S10). The real `leader_required` of `sigverify_shreds` and the blockstore guard
  path are still exercised only through these units, not end to end (Review 16 S20).
