# Gap 7: gossip CRDS values are Ed25519-signed

Status: **implemented** (§6). Anchored validators attest their ContactInfo and SnapshotHashes, and gossip
inserts those values only with a matching verified attestation. Opt-in.
Gate: `enable_mldsa_crds_attestation` (`4ZfT6SrAYp8X4Cupvz4tRgdmNntr6qmshaJNMu7Mfojt`).

## 1. What is open

Every CRDS value is signed with the origin's Ed25519 identity key (`gossip/src/crds_value.rs`). A quantum attacker
forges any value of any origin:

* **ContactInfo:** redirects TVU, repair, TPU and Votor sockets of a validator to the attacker (traffic capture, eclipse,
  vote-transport impersonation together with gap 8).
* **SnapshotHashes:** advertises a poisoned snapshot hash for a trusted validator. Bootstrapping nodes that trust
  `--known-validator` download it.
* **Votes / EpochSlots / DuplicateShred / LowestSlot:** mostly advisory under Alpenglow (votes go over the Votor
  transport). DuplicateShred proofs matter for gap 6.
* **The ML-DSA binding itself** (chunks): self-protecting (the binding is ML-DSA-signed) but trust-on-first-use for
  unanchored identities (`cache.rs:138-187`); anchors win over it.

## 2. Sizes

| item | bytes |
|---|---|
| gossip packet | 1,232 B; value budget ≈ 1,188 B |
| ML-DSA-44 / -87 signature | 2,420 / 4,627 B |
| `CrdsAttestation` (74 B body + level + signature; the signed genesis hash is not sent) | 2,495 B (-44), 4,702 B (-87) |
| chunks (1,000 B data per chunk, like the binding) | 3 (-44), 5 (-87) |

Per-value ML-DSA *inside* each CRDS value does not fit a packet. Attestations travel as chunked values of their own,
like the binding.

## 3. Design

* `CrdsAttestation { origin, kind, wallclock, value_hash, level, signature }`. The origin signs, with its anchored
  identity key (context `x1-mldsa-pq-crds-attestation-v1`), `genesis_hash || version || kind || origin || wallclock ||
  SHA-256(domain || kind || serialized data)`.
  * The genesis hash (review S4) keeps an attestation from one cluster from verifying on another that shares keys
    with it, for example a testnet. Each side supplies its own, so it costs nothing on the wire.
* Chunks are reassembled with one `fragment::Reassembler` per origin (per staked identity, plus a capped pool for
  unstaked origins), so one origin cannot evict the others' partial attestations (module doc of `fragment.rs`).
* One attestation per (origin, kind). It is refreshed whenever the attested value changes. ContactInfo changes rarely;
  SnapshotHashes about every 100–25,000 slots, so roughly one attestation per few minutes per validator.
* **Consumers** (gate active, origin anchored):
  * turbine/repair/TPU/Votor peer selection only use a ContactInfo whose wallclock and hash match a verified
    attestation; otherwise they use the last attested one;
  * a running node keeps only attested SnapshotHashes of anchored origins in its CRDS table. A node that
    bootstraps has no bank and no anchors: it checks SnapshotHashes only with `--known-validator-mldsa` pins (§7,
    SIGAUDIT NC3); without them its snapshot choice is Ed25519 only, as upstream.
  * Verification is against the **committee** (anchored keys from `MlDsaIdentityCache` after on-chain anchors;
    `x1_mldsa_pq::committee`).
* **Unanchored origins:** unchanged (no PQ key to check). With gap 4 (`require_mldsa_identity_anchor`) every leader is
  anchored. RPC/non-voting nodes are not covered, and they carry no consensus weight.
* **Bandwidth:** about 2.5 KB per validator per ContactInfo change, plus one per snapshot interval. Negligible against
  gossip pull traffic.

## 4. Threat model

* **Stops:** forged ContactInfo or SnapshotHashes for anchored validators, from consumers that run with the gate.
* **Does not stop:** dropping or delaying gossip (Ed25519 transport, DoS). A replayed *old* attested ContactInfo with
  a valid old attestation is capped by wallclock monotonicity: consumers keep the newest attested wallclock.

## 5. Plan

1. Prototype message and verification (here, tests).
2. Wiring: a new `CrdsData::MlDsaAttestation(chunk)` variant, reusing the binding chunk machinery (`chunks.rs`). The
   gossip version bump is gated like the binding (`mldsa_binding_gate`).
3. Consumers, behind the gate: ContactInfo in `cluster_info` getters used by turbine/repair/votor;
   SnapshotHashes in `validator/src/bootstrap.rs`.

## 6. Implementation (phase 2)

**Wire.**
* New value `CrdsData::MlDsaCrdsAttestationChunk` (tag 15), label (kind, chunk index, origin). It reuses the binding
  chunk machinery (`x1_mldsa_identity::chunks`).
* A full chunk value is 1,151 bytes and travels alone in a gossip packet (≤ 1,232 B). An ML-DSA-44 attestation (2,495
  B) is 3 chunks, an ML-DSA-87 one (4,702 B) 5.
* Chunks are produced, accepted and forwarded only while the gate is active (as the binding). External audit L4:
  binding and attestation chunks are kept (inbound, push and pull responses) only from the origins staked in the
  previous, the current or the next epoch, which the ML-DSA identity service hands gossip at every pass
  (`ClusterInfo::set_mldsa_chunk_origins`), whatever the number of staked nodes. Before, `retain_if_staked` kept every
  origin's chunks below 500 staked nodes, so unstaked nodes could fill the table with chunk values. Until the service's
  first pass (or with an empty set), section 3 item 12: a chunk is kept only from an origin with stake in the stake
  map gossip filters by, whatever the number of staked nodes; while that map is empty (a cold start, no bank yet)
  every origin's chunks are kept, so a starting node still takes the chunks it needs. Tests:
  `chunks_only_from_staked_origins_once_set`, `mldsa_chunks_need_stake_below_500_nodes_but_not_at_cold_start`
  (gossip), `update_staked_nodes` in `mldsa_identity_service`.
* External audit L4: an attestation chunk that claims more than 5 chunks (an ML-DSA-87 attestation's count) fails
  sanitize (`MAX_CRDS_ATTESTATION_CHUNKS`; test `attestation_chunk_count_is_capped`); binding chunks keep the binding
  limit of 16.
* Older binaries cannot decode the variant, so the gate is activated once every node runs a binary that knows it.

**Attested content.** `solana_gossip::mldsa_crds_attestation::attested_content` is the value's data with the gossip
wallclock zeroed. Re-pushing an unchanged value with a new wallclock needs no new attestation.
* The hash is over the value **re-serialized** by the receiver (wincode), not over the bytes received. Producer and
  consumer serialize the same structure with the same encoder, so they agree as long as both run the same encoding of
  `ContactInfo` / `SnapshotHashes`. A change of that encoding (a new field, an encoder upgrade) must ship to every node
  before the attestations it produces are relied on, or the old nodes drop the new values as unattested. Two encodings
  of one value cannot both verify, so this costs availability, never acceptance.
* `retain_attested` runs on received values before the CRDS table's duplicate filter, so a value already held is
  looked up in the attestation table again (a hash map lookup and the attested-content hash). The cost is bounded by
  the gossip packet budget and was judged negligible (external audit), so the order is left as is. The attestation carries
its own wallclock, and only a newer one replaces the held one (no rollback).

**Producer** (`core/src/mldsa_identity_service.rs`, `State::run_attestations`; it needs the binding gate too). With the
key anchored for its identity, a node signs its own ContactInfo and SnapshotHashes:
* when their content changes, and every hour;
* with the cluster's genesis hash, so an attestation from one cluster never verifies on another;
* from local state (PR4 e2e M3): `my_contact_info()` and the SnapshotHashes it last pushed
  (`ClusterInfo::own_mldsa_attested_content`), and only while its CRDS table holds a value of the same content (what
  peers check the attestation against). Otherwise nothing is signed until it does: a value of its identity that is
  not its own is never attested.

**Consumer.**
* The service hands gossip the attested origins: **every identity anchored on chain** (SIGAUDIT GD5, fail closed).
  Before GD5 only the anchored identities whose gossip binding this node held were attested, so a node that never
  assembled an origin's binding (a restart, or a forger overwriting the binding chunks with garbage) accepted any
  ContactInfo or SnapshotHashes of it. Now an anchored origin's values are dropped (and held) until its binding has
  arrived and a matching attestation is verified; a forger who keeps the binding from assembling delays the origin's
  values instead of getting its own accepted.
* For origins whose anchored key is known (binding opens the anchor) it assembles and verifies attestation chunks
  against that key, and records them in `ClusterInfo`. Attestations that arrived before the origin's binding are
  re-checked when the key becomes known (`checkable_origins`).
* **Age bound** (SIGAUDIT GD5). An attestation signed more than `MAX_CRDS_ATTESTATION_AGE_MS` (3 hours, three refresh
  intervals) ago is not recorded, so an old genuine attestation (of a ContactInfo whose address an attacker now
  holds) cannot be replayed to a node that starts fresh. Every node re-signs its values at least hourly. An attestation
  dated more than 60 s ahead of the receiver's clock is not recorded either (external audit L5): only newer
  attestations replace a recorded one, so a future-dated one would freeze the origin's values until that time. So an
  origin whose clock is more than 60 s fast has its values refused by every node until its clock is fixed (Review 15
  nit 4).
* **Binding cache on disk** (SIGAUDIT GD5). The anchored bindings are saved to `<ledger>/mldsa-identity-bindings.bin`
  (at most once a minute, when changed; temporary file then rename) and read at start. An entry is restored only
  once the on-chain anchors are loaded and only if its key opens a current anchor of its identity, so the file is not
  trusted; a restarted node does not wait for every binding to come back over gossip.
* Gossip then drops a received ContactInfo or SnapshotHashes (push or pull response) of an attested origin unless it
  matches the newest recorded attestation (`ClusterInfo::retain_attested`, counter `num_unattested_values_dropped`).
  The value it holds stays.
* So every reader of the CRDS table sees only attested values of anchored origins: turbine, repair, TPU forwards, the
  Votor peer list, snapshot peers.
* **Held values** (review 2 S2). When an attestation is recorded (`ClusterInfo::record_mldsa_crds_attestation`), the
  value the table holds for that origin and kind is checked too:
  * a value with other content is removed (counter `num_unattested_values_removed`). Such a value is outdated, or was
    inserted before the origin became attested. This also clears a forged value whose wallclock is ahead of the honest
    one, which would otherwise block it;
  * this node's own values are never removed this way.
* **Own values from the network** (PR4 e2e M3). With an ML-DSA identity configured (`--mldsa-identity`, or slot keys
  set at run time), gossip drops every received ContactInfo and SnapshotHashes whose origin is this node (push and
  pull response; `ClusterInfo::drop_received_own_values`, counter `num_own_values_dropped`, datapoint field
  `crds_own_values_dropped`), whatever the gate or anchor state. The duplicate-instance check runs first, so a newer
  instance of this node is still detected (§6, NC2). Without it, an Ed25519 forger's own-origin value with a later
  wallclock got in whenever this node was not an attested origin (after every restart until the anchors load; for up
  to an epoch while staked in the next epoch only), the purge skips this node, its own refreshes then lost to the
  forged wallclock, and its key attested the forged content. Dropped pull responses count as failed inserts, so pull
  requests stop asking for them. Without an ML-DSA identity, as upstream.
* **Purge when an origin becomes attested** (SIGAUDIT GD5). `ClusterInfo::set_mldsa_attested_origins` checks the
  values already in the table of every newly attested origin (received before, or restored from `contact-info.bin`,
  which is inserted without the check) and removes and holds the ones no recorded attestation matches, at once rather
  than when an attestation is recorded.
* **Ordering.** A node pushes a changed ContactInfo or SnapshotHashes immediately, and its attestation within a
  second. A receiver drops the value first and keeps the newest 4 dropped values per origin and kind
  (`CrdsAttestationTable::hold_dropped`). When the matching attestation is recorded, the held value is inserted. This
  matters for SnapshotHashes, which are pushed once. A forger with newer wallclocks can push honest values out of that
  buffer; they then come back through pull, as before.
* **Cold start (deadlock fix, Dec 14).** Upstream's shred-version check admits a value other than a ContactInfo only
  from an origin with a record in the CRDS table (`matches_shred_version`). An attested origin's ContactInfo is held
  out of the table until its attestation verifies, so its attestation and binding chunks were dropped as values of an
  unknown node, and the attestation never arrived. With every genesis validator anchored and the gate active at
  genesis (`--activate-x1-pq-features`), a 3-node cluster never left slot 0: each node saw only itself in gossip
  (`skip_pull_response_shred_version` and `crds_unattested_dropped` rising). Now a held ContactInfo with this node's
  shred version counts as the record, for that origin's attestation and binding chunks only
  (`CrdsAttestationTable::held_contact_info_origins`, taken before the CRDS lock). Once one of them is in the table,
  the origin has a record, and its other values (votes, EpochSlots) are admitted while its ContactInfo is still held
  (Review 22 nit 1): the standard upstream applies, a signed ContactInfo with this shred version was seen. No attested
  kind passes this way. That reopens nothing: the held
  ContactInfo is Ed25519-signed by its origin and passed the shred-version check, as the record upstream requires
  would have, and it still enters the table only with a verified attestation. The set is bounded by the attested
  (anchored, staked) origins and 4 held values each. Chunks in the same batch as the first ContactInfo are checked
  before it is held; they come again with the next pull or push.
  * Second half, found on the live cluster with the first half alone: the two nodes started with an entrypoint
    admitted the bootstrap node's ContactInfo (they pull from it as their entrypoint), but the bootstrap node, which
    learns its peers only from their pushed ContactInfo (pull-request callers are not inserted), never pulled from
    them: upstream chooses pull peers among the ContactInfos in the table, and a held one is not there. The peers'
    attestation chunks are pushed once (then hourly), so they never reached it. Now a node also pulls from the gossip
    address of held ContactInfos (this node's shred version): up to 8 attempts a round, each origin at most every
    7.5 s (`ClusterInfo::mldsa_held_pulls`, `CrdsAttestationTable::take_held_pull_targets`; counters
    `x1_held_pull_pings` and `x1_held_pulls` in datapoint `cluster_info_stats4`, Review 23 nit 4 and Review 24 nit 5,
    so a cold start stuck at the ping shows). The responses carry the peer's attestation chunks; once its attestation
    verifies, the ContactInfo is inserted and the peer is pulled from as usual.
    * Review 22 S1: as upstream for any pull peer (the entrypoint, from local configuration, is the only exception),
      an attempt pulls only from an address that answered a gossip ping signed by that origin's key, and otherwise
      sends the ping, so the cold start takes about 7.5 to 15 s longer per peer (one attempt, plus the wait for the
      next one after the pong; Review 23 nit 5). A pulled peer gets every filter of the
      round (at least 8 requests of about 1 KB; the round's filters, reused), as a round with that one peer would.
      A held ContactInfo with an address of someone else's choosing costs that address one gossip ping per 7.5 s
      from each node that holds it; no pull request (which carries this node's signed ContactInfo) goes there unless
      it answers as the origin.
    * Review 22 S2: an origin whose ContactInfo is in the table is skipped (an ordinary pull peer; a later
      ContactInfo of it can be held again, an older copy, one before its attestation, or a forgery), and so is one
      whose address is outside the address space; neither takes one of the 8 attempts (Review 23 nit 3). An origin
      is attempted for at most 10 minutes (`MAX_HELD_PULL_MS`) after its newest held ContactInfo was first seen; a
      newer one, which only the origin's key signs, opens a new window, so a validator that comes up later is pulled
      from again. Review 23 nit 1: an online validator re-signs its ContactInfo every 7.5 s, so the 10 minutes bound
      only an origin whose ContactInfo no longer changes (offline, or a stale copy). An online anchored validator
      that never attests (no `--mldsa-identity`) is pinged and pulled from by the nodes it pushes to for as long as
      it runs, as an upstream pull peer would be. Under Ed25519 forgery (the gate's threat model) a forger can keep
      the window open, at the cost of one ping per 7.5 s to an address that does not answer as the origin.
    * Review 23 M1, lock order: the pull-response and push paths hold the CRDS table for a whole batch, and
      `parking_lot` queues a reader behind a waiting writer, so taking the attestation table and the CRDS table in
      opposite orders could stop gossip for good (held pulls: table, then CRDS; binding gate: CRDS, then table). Now
      neither is held while the other is taken: the binding gate gets the gate states read beforehand, the held pulls
      read the held origins, then the CRDS table (which of them are in it), then take the table with only the ping
      cache (nothing takes the attestation table or the CRDS table while holding the ping cache; Review 24 nit 4), and
      `purge_unattested` reads each table in turn. A value that replaced the one checked meanwhile (one that passed
      `retain_attested` just before its origin was attested) is checked in another pass, and the third pass removes
      whatever is there, failing closed; an attested value comes back with the origin's next refresh (Review 24
      nit 1). Every value removed is held, including one the last pass removed without reading it (Review 25 nit 2);
      test `purge_unattested_rechecks_replaced_values` (one replacement, an attested one, one before every write;
      Review 25 nit 3). Residual (older than Review 23; Review 25 nit 1): a value that passed `retain_attested` before
      its origin was attested and is inserted after the purge last looked at its label (empty then, or after the last
      pass) is not checked by that purge. Review 27 S1: the origins newly attested are purged a second time at the
      identity service's next poll (at least 1 s later, `set_mldsa_crds_attestation_active`; Review 28 nit 2), which
      catches it; test `newly_attested_origins_are_purged_again_at_the_next_poll`. What is left is a batch held for
      more than a second between `retain_attested` and its insert. With honest traffic a batch is in flight for
      milliseconds; a sender who can forge the origin's Ed25519 signature can send continuously to meet the moment. A
      value that gets in stays until the origin's next attestation is recorded, which removes a value that does not
      match: up to the attestation refresh (1 h) while the origin's attestations reach this node (meanwhile a forged
      value with a newer outset keeps the origin's own refreshes out). A forger who also overwrites the origin's
      attestation chunks keeps it until the staked CRDS timeout (2 days, `CRDS_GOSSIP_PURGE_DURATION`), the bound in
      every case. It is one value per label (ContactInfo, SnapshotHashes) of each origin that became attested at that
      moment (all of them at start or gate activation), in one node's table; other nodes refuse it. Test
      `held_pulls_and_push_path_do_not_deadlock` (three threads: push rounds over fresh attestation chunks, a CRDS
      writer, held pulls) times out with the old order and passes with the new.
  * Measured (3 nodes, `--activate-x1-pq-features`, 3 anchors, ML-DSA-87): before the fix the cluster stays at slot
    0 and node 0 (the bootstrap node) sees only itself, with the first half alone it reaches slot 7 and stalls the
    same way; with both halves node 0 verifies the peers' bindings and attestations about 90 s after start (about
    17 KB of binding and attestation chunks per peer, one pull every 7.5 s), every node sees 3 nodes, and the
    cluster finalized slot 512 about 4 minutes after start. With the Review 22 ping check, node 0 verified the peers
    about 105 s after start, and the cluster finalized slot 384 about 4 minutes after start.

**Duplicate-instance check (SIGAUDIT NC2).** Upstream, a ContactInfo of this node's identity with a newer `outset`
makes the node exit (`check_duplicate_instance`, run before any attestation check). Anyone who can forge the identity's
Ed25519 signature could stop any validator with one value. With `--mldsa-identity`, while the node attests its own
ContactInfo (`enable_mldsa_crds_attestation` active and its key anchored, so a real second instance attests its own
too), such a ContactInfo is dropped and remembered (`ClusterInfo::filter_duplicate_instances`, counter `num_unverified_duplicate_instances`); the node exits
only once an attestation of that ContactInfo (its content hash, this identity, ContactInfo kind, this cluster's genesis
hash) verifies under one of the node's **own** ML-DSA keys (`check_mldsa_duplicate_instance`, checked after every
batch for 60 s). A real second instance runs with the same key and attests its ContactInfo, so the operator safeguard
still works. Without `--mldsa-identity`, with the gate off or with an unanchored key, as upstream. **A second
instance started without `--mldsa-identity` is not detected** (Review 15 S12): it never attests, so the first
instance drops its ContactInfo and keeps running, and both vote with the same BLS key. The first instance logs the
dropped duplicate at error level (once per pending duplicate) with the datapoint
`x1-gossip-unattested-duplicate-instance`; operators must act on it.

**Startup hold of duplicate ContactInfos (MF-1).** The check above applies once the identity service has stated that
the node attests its own ContactInfo; before that, the node would fall back to the upstream exit. That left two
windows in which a newer ContactInfo of the node's own identity that no attestation verifies (a stale or out-of-order
one from an earlier run, or one only signed with the legacy Ed25519 key) stopped a starting validator, again at each
restart that needs a snapshot: the whole snapshot fetch (the bootstrap gossip node has no bank and no identity service,
so nothing ever stated the state, pins or not), and the first second after normal gossip starts (gossip starts before
the identity service, and its first pass stated the flag before loading the anchors, so it turned true on the second
pass at the earliest). With `--mldsa-identity`, gossip now holds such a ContactInfo until the gate and anchor state is
known: `ClusterInfo::hold_duplicate_instances_until_mldsa_state_known` is called before gossip starts, by
`validator/src/bootstrap.rs` (`start_gossip_node`) for the bootstrap node and by `Validator::new` before
`GossipService::new`; while it holds, a duplicate is dropped and remembered exactly as above (counter
`num_unverified_duplicate_instances`, the error log and datapoint `x1-gossip-unattested-duplicate-instance`; it stops
the node only with an attestation by the node's own key, which during the snapshot fetch can never verify: no keys or
genesis hash there). The identity service now sets `set_mldsa_attests_own_contact_info` after
`update_anchors` in each pass, so its first pass states the real value and ends the hold (logged once:
`ML-DSA gate and anchor state known`). From then on the existing behavior applies: with the gate on and the key
anchored, a duplicate is held and stops the node once attested by its own key; with the gate off or the key unanchored,
a duplicate stops the node as upstream. The remembered copy of a duplicate held before the state was known is not
judged again, but a peer that holds the value can send it again (the value was dropped before the CRDS insert, so this
node's pull filters do not list it), and with the gate off or the key unanchored (or no stake in the current epoch)
that stops the node as upstream; a real later instance keeps gossiping its ContactInfo and is detected on its next
value. The first pass states the gate and anchor state of the root bank the node starts from: if that root is older
than the gate's activation, the key's anchoring or the stake's activation, it states `false` and the upstream exit
applies until the root catches up (not the case on a new cluster with the gate, the anchors and the stake at genesis).
Little detection is lost meanwhile: the check only fires on a **newer** `outset`, so a
starting node is never stopped by an instance that was already running (that one is stopped by the starting node's
ContactInfo, as upstream), only by one started after it. Which instance survives such a pair is now the reverse of
before: a second instance B started during this node A's (long) snapshot fetch no longer stops A, and when A starts
normal gossip with its `outset` refreshed (before `Validator::new`, so newer than B's), B sees a newer instance and
stops (with the gate on, once A's attestation verifies). Without `--mldsa-identity` nothing changes (no hold). The hold
takes no lock and adds no wait: no startup deadlock, and nodes past their first identity-service pass behave as
before (the flag is now computed from the current pass's anchors instead of the previous pass's).

Test-only injector for the local-cluster regression check: the hidden subcommand `solana-gossip
x1-test-push-duplicate-contact-info --identity <node identity keypair> --target <gossip HOST:PORT> --shred-version <N>
[--duration S] [--interval-ms MS]` (with the global `--allow-private-addr` for a local cluster) pushes, from a
localhost socket, a fresh ContactInfo of that identity (newer `outset`, Ed25519 signed, no attestation) to the target
every interval (it refuses a private target address without `--allow-private-addr`). It is a separate CLI tool that
only acts when invoked; nothing in the validator changes. Expected at the starting node: it keeps running through the
snapshot fetch and the start of normal gossip, and logs `ContactInfo of a newer instance of this node (...) dropped`
(counter `num_unverified_duplicate_instances`). Once its identity service has logged `ML-DSA gate and anchor state
known (own ContactInfo attested: X)`, a duplicate that still arrives is held when X is true and stops the node as
upstream when X is false (the gate off or the key unanchored): that is the unchanged behavior, so on such a cluster stop
the injector before that line.

**Not covered.**
* Unanchored origins (RPC nodes, unanchored known validators): unchanged, Ed25519 only.
* **Anchored origins without stake in the current epoch** (Review 15 M1): not attested, so Ed25519 only. The binding
  cache and the staked-only chunk filter keep staked identities only, so such an origin's attestations could never be
  checked; attesting it would refuse all its values (a new validator between `OP_SET` and its first staked epoch, a
  validator whose stake was withdrawn). The attested set is the anchored identities with stake in the root bank's
  current epoch (`State::set_staked_nodes`); such a node does not count itself as attested either (NC2).
* A node that bootstraps without `--known-validator-mldsa` pins (§7) has no bank, hence no anchors, so its snapshot
  choice does not check SnapshotHashes: Ed25519 only, as upstream.
* Values other than ContactInfo and SnapshotHashes: unchanged.
* Gossip transport (Ed25519, DoS): unchanged.
* **Attestation chunks are Ed25519-signed CRDS values** (review 2 S2). A forger can overwrite an origin's chunk values
  with newer-wallclock garbage. That does not let a forged ContactInfo or SnapshotHashes in, but it stops new
  attestations of that origin from assembling. Its attested values then stay frozen at the last verified ones: a
  denial of updates, not a redirection. Since GD5 the denial is larger (Review 15 S13): at a node that does not hold
  the origin's binding (fresh ledger, lost bindings file) the origin's values are not accepted at all, and a restarted
  origin's new ContactInfo is refused everywhere while its attestation chunks are overwritten. Still denial only,
  except for a value already in a node's table through the `purge_unattested` residual (§6), which chunk overwriting
  keeps there until the staked CRDS timeout (2 days) (Review 27 S1).

**Tests.**
* `solana-gossip`, `cluster_info::mldsa_crds_attestation_tests`:
  * chunk sizes, packet fit, sanitize and signature, wrong genesis, travelling alone;
  * the gate on ingress and egress;
  * unattested and forged values not inserted (pull path), refreshed values kept, no rollback, SnapshotHashes, other
    origins, gate off;
  * own content ignores the wallclock;
  * `recorded_attestations_check_held_values`: a forged value held from before the origin was attested is removed as
    soon as the origin becomes attested (SIGAUDIT GD5) and the honest, held value inserted when its attestation is
    recorded; a SnapshotHashes that arrived before its attestation is inserted when it is recorded; gate off forgets
    everything;
  * `held_contact_info_admits_its_attestation_chunks_cold_start` (the deadlock): through the shred-version check and
    the pull path, a peer's ContactInfo is held; the node pings its gossip address and pulls (with the round's filters,
    each once) only after the peer answered, not after another key answered from there, at most every 7.5 s, for at
    most 10 minutes unless a newer ContactInfo is held, and not once it is inserted (nor for a later ContactInfo held
    while it is in the table); its attestation and binding chunks are admitted on the next round, and the recorded
    attestation inserts the ContactInfo; chunks of an origin without a held ContactInfo, or with one of another shred
    version, are still dropped. It fails without the fix.
  * `held_pulls_and_push_path_do_not_deadlock` (Review 23 M1): push rounds over fresh attestation chunks, a CRDS
    writer and the held pulls on three threads for 3 s; it times out with the old lock order.
* `solana-gossip`, `cluster_info::mldsa_duplicate_instance_tests` (SIGAUDIT NC2): without an ML-DSA identity a
  duplicate stops the node; with one, a forged duplicate is dropped, and neither an attestation by another key nor one
  of other content stops the node; an attestation of the duplicate by the node's own key does. MF-1 (through
  `process_packets`, push and pull paths): `mf1_bootstrap_phase_holds_an_unattested_duplicate` (no keys, no genesis
  hash, hold set) and `mf1_early_window_holds_an_unattested_duplicate` (keys and genesis hash, state not yet stated):
  the duplicate is dropped and counted, `Ok`; both fail without the fix. `mf1_existing_behavior_once_the_state_is_known`:
  gate off, the next duplicate stops the node; gate on, a duplicate attested by the node's own key stops it.
  `mf1_without_mldsa_identity_a_duplicate_stops_the_node`: no hold without `--mldsa-identity`.
  PR4 e2e M3 (through `process_packets` and the push and pull handlers):
  `pr4_m3_forged_own_values_dropped_after_restart` (gate on, no attested origin; a newer instance still stops the node
  once the state is known) and
  `pr4_m3_forged_own_values_dropped_while_not_an_attested_origin`: a forged own SnapshotHashes and ContactInfo (same
  outset, later wallclock) are dropped, and the node keeps and attests its own; fail without the fix.
  `pr4_m3_without_mldsa_identity_own_values_as_upstream`. In `mldsa_crds_attestation_tests`,
  `pr4_m3_own_attested_content_is_local_state`: nothing is attested before the push is flushed, while a forged own
  value is in the table, or after a withdrawal.
* `solana-core`, `mldsa_identity_service::tests::pr4_m3_forged_own_values_not_attested_after_restart` (first pass
  before the anchors load, second pass sets the origins and signs) and
  `pr4_m3_forged_own_values_not_attested_while_staked_next_epoch` (own key anchored, not an attested origin): a forged
  own value in the table is not signed (the old code signed whatever the table held); once it is gone the node's own
  values are.
* `solana-core`, `mldsa_identity_service::tests::mf1_first_pass_states_the_duplicate_instance_state` (MF-1): the real
  service on a bank with the key anchored; sampled every millisecond for 2.5 s from before the first pass, a duplicate
  is held at every moment with the gate on; with `enable_mldsa_crds_attestation` off the first pass ends the hold.
  Fails without the fix.
* `agave-validator`, `bootstrap::tests::mf1_bootstrap_gossip_node_survives_an_unattested_duplicate` (MF-1): the
  bootstrap gossip node with `--mldsa-identity` receives a duplicate ContactInfo over UDP and keeps running; without
  the fix the gossip listen thread exits the test process.
* `solana-core`, `crds_attestation_fails_closed_and_bindings_persist` (SIGAUDIT GD5): an anchored origin without a
  binding is attested and its held ContactInfo purged; when the binding arrives the held attestation is checked and
  the value inserted; the binding is saved and restored by a restarted node only under a matching anchor; the age
  bound. Fails if the attested set needs the binding.
* `x1-mldsa-identity`, `cache::tests::persisted_anchored_entries_restore_only_under_their_anchor`.
* `solana-core`, `mldsa_identity_service::tests::crds_attestations_end_to_end`:
  * A signs, B verifies and records;
  * attestation before binding;
  * refresh;
  * another cluster;
  * an attestation by another ML-DSA key under A's Ed25519 signature is not recorded.

## 7. Bootstrap pinned to ML-DSA keys (SIGAUDIT NC3)

**Problem.** The bootstrap gossip node (`start_gossip_node`) has no bank and no identity service, so it holds no
anchors and checks no attestation. It picks the snapshot its known validators advertise in SnapshotHashes, which only
Ed25519 authenticates, and downloads it over plain HTTP. A quantum attacker forges SnapshotHashes for every known
validator and a ContactInfo pointing at itself; the node loads a state the attacker chose and, with PQ finality
enforced, reports its start root as `finalized`.

**Fix (local opt-in, `agave-validator --known-validator-mldsa IDENTITY:VOTE_ACCOUNT:COMMITMENT`, needs
`--expected-genesis-hash` and `--expected-shred-version` (Review 15 S10: the certificate's domain must not come from
the entrypoint over plain TCP); without pins nothing changes).** Pins need the cluster's identity-binding and
CRDS-attestation gates active (the pinned validators publish bindings and attestations only then). `validator/src/x1_bootstrap_pins.rs`:
* The operator pins each known validator by the commitment its vote account anchors on chain
  (`identity_anchor::commitment` of level, ML-DSA public key, node identity and vote account; 64 hex digits or
  base58). The vote account is part of the pin because the commitment covers it.
* The bootstrap gossip node accepts identity-binding and attestation chunks (`enable_pinned_gossip`).
* A pinned validator's SnapshotHashes count only if its gossip binding verifies and opens the pinned commitment and
  an attestation by that key, inside the age bound (and at most 60 s ahead), attests exactly that SnapshotHashes value
  (`pinned_snapshot_hashes`). With pins, the pinned validators are the known validators for snapshot choice; known
  validators without a pin no longer count (the upstream rule applies to them: a snapshot advertised by any one pin
  is taken once no newer one appears within 60 s). An attestation up to 3 hours old is accepted, so a pin's
  attested SnapshotHashes can be replayed for that long. An Ed25519 forger can still hide values (denial), not
  substitute them. Several pins for one identity count once in the certificate check.
* **Checkpoint certificate.** An RPC node writes the certificate of its latest PQ-final checkpoint to
  `<ledger>/x1-pq-checkpoint-certificate.bin` and serves it at `/x1-pq-checkpoint-certificate.bin`, next to its
  snapshot archives (doc 01 §6 item 12); the file is removed at service start, when enforcement stops and on a
  domain change (Review 15 M7). After the snapshot download the booting node fetches it (at most 8 MiB, Review 15
  S10) and verifies it against the pinned keys (`verify_boot_certificate`): more than half of the pins whose keys are
  known (at least one; Review 15 S9) signed it, every pinned signature verifies under this cluster's domain (genesis
  hash, shred version, the 900- or 64-slot interval), and its checkpoint is at or after the snapshot slot.
  * An **invalid** certificate (malformed, another domain, a pinned signature that does not verify) fails that RPC
    node, and the bootstrap moves on to another one.
  * One that **cannot vouch** for the snapshot (below it, or too few pins signed; Review 15 M7) is treated like a
    missing one. Both are normal for honest nodes: the certificate is written only at PQ-final checkpoints, while
    snapshots are not capped at the PQ-finalized slot after a restart or while checkpoints are inactive, and a
    certificate is cut at 60 % of the stake, so a given pin is absent from many honest ones. Pins should therefore be
    voting committee members with a large share of the stake. With `--require-pq-checkpoint-certificate` these fail
    the RPC node; without it they are logged and the snapshot rests on the pinned attestations alone.
  * The pinned keys are kept across attempts (gossip restarts with an empty table after a failed one; Review 15 S8).
* The verified certificate stays in the ledger (`x1-pq-boot-certificate.bin`). The checkpoint service (Review 15 M8)
  compares its checkpoint with the rooted chain by bank hash as soon as the root reaches its slot (the root bank, else
  its SlotHashes; `boot_checkpoint_on_chain`), whether or not the committee is known yet, and halts PQ finality on a
  mismatch; the comparison is logged only once made. Separately, once checkpoints are active, it verifies the
  certificate against the full committee (60 % of the stake; every 30 s for 10 minutes from the first active
  iteration) and records it as certified for the consensus binding; on timeout an error and
  `x1-pq-boot-certificate-unverified` are raised. The file is removed once both are settled.

**Tests.** `agave-validator`, `x1_bootstrap_pins::tests` (`pin_parses`; `snapshot_hashes_need_the_pinned_key`: a pinned
value is accepted; another genesis, another commitment, an unattested newer value (what an Ed25519 forger can push),
an over-age attestation and a missing binding are refused; `boot_certificate_against_pins`: half the pins and a
checkpoint below the snapshot are unusable, another shred version and a forged pinned signature invalid; counted
against pins with known keys) and
`verify_args_struct_by_command_run_with_known_validator_mldsa`. `agave-votor`,
`boot_certificate_and_latest_certificate_file`: the latest PQ-final certificate is written; a boot certificate is
verified against the committee, makes the matching chain PQ-final and halts a node on another chain.
`boot_checkpoint_against_the_rooted_chain` (Review 15 M8: at, past and off the checkpoint's slot).
`x1-mldsa-pq`, `certificate_verify_pinned`. `solana-rpc`, `test_is_file_get_path`. Not tested end to end: the
pinned branch of `get_peer_snapshot_hashes`, `x1_check_boot_certificate` and the service's boot loop (Review 15
S14).

**Not covered.** The genesis download stays trust-on-first-use without `--expected-genesis-hash` (the pins require
it). Unpinned bootstraps are unchanged. Snapshot archives still travel over plain HTTP.
* **The attested snapshot hash covers the accounts only** (Review 15 M9; `Bank::get_snapshot_hash` is the accounts
  lattice checksum, and the load checks which epoch stakes are present, not their content). Any peer whose
  SnapshotHashes equal the attested value may serve the archive; one with the genuine accounts and rewritten bank
  fields (epoch stakes, bank hash, blockhash queue) passes every load check. The BLS committee, the ML-DSA committee
  and the anchored-stake share all read those epoch stakes, so an attacker holding one anchored vote account can give
  it the stake and certify its own chain to that node. What still stops it: the boot certificate's checkpoint is
  compared with the rooted chain by bank hash, independently of the committee (M8), so once the node roots the
  certified slot on another chain PQ finality halts; without a usable boot certificate nothing does. Closing it
  needs an attested hash that also covers the serialized bank fields (at least the epoch stakes).

## 8. Gossip control messages, wait-for-supermajority, shred version (SIGAUDIT NC4, phase 16)

**Wait-for-supermajority (built).**
* **The gap.** `--wait-for-supermajority` counted a staked node as online if gossip held a ContactInfo of it with a
  gossip wallclock under 15 s. The wallclock is covered by the Ed25519 signature only, so a quantum attacker forges
  fresh ContactInfos (or re-pushes an attested one with a new wallclock) for offline validators. A restarting
  cluster could then leave the wait without a real supermajority.
* **The gate.** `require_mldsa_wfsm_attestation` (opt-in, governance-derived, `X1_PHASE16_FEATURES`; prerequisites
  `enable_mldsa_crds_attestation` and, since Review 16 S16, `require_mldsa_identity_anchor`, whose activation guard
  needs 95 % of the stake anchored), read from the bank the node waits on. A staked node counts only if:
  * its current ContactInfo matches the newest recorded ML-DSA attestation of it (gap 7; the hash covers the content
    with the wallclock zeroed);
  * that attestation's own wallclock, which the ML-DSA signature covers, is at most `X1_WFSM_MAX_ATTESTATION_AGE_MS`
    old: the hourly refresh plus 5 minutes.

  This node counts itself. The identity service, which records attestations, starts before the wait.
* **Residual.** A validator that went offline less than about 65 minutes ago can still be counted, through a replay
  of its last attested ContactInfo with a forged wallclock. That holds for a restart with the same shred version
  only (Review 16 nit 17): a hard-fork restart changes the shred version, so ContactInfos attested before it no
  longer match the restarted cluster's and are not counted.
* **Precondition.** Unanchored stake no longer counts, so the wait needs 80% of the stake anchored, attested and
  online. Activate only when the anchored stake is well above that.
* **Recovery** (Review 16 S16). The waiting line now also logs the share of stake that is in gossip without a recent
  attestation (`x1_unattested_stake` in the `wfsm_gossip` datapoint). If too little stake is attested for the wait to
  end (for example many validators restarted on a build without attestations, or their identity service is not
  running), first fix those nodes (the right build, the ML-DSA identity key loaded) so they attest. Failing that,
  operators restart without `--wait-for-supermajority`, after agreeing out of band that a supermajority is up. A
  feature gate cannot be deactivated, so there is no switch to turn this one off.
* Test: `solana-core` `validator::tests::test_x1_wfsm_counts_only_attested_stake`.
  * Without the gate, 100%.
  * With it: no attestation 50%; an attestation of other content 50%; a matching one 100%.
  * The same attestation is refused once older than the bound.

**`--expected-shred-version` (document).**
* The shred version is derived from the genesis hash and the hard forks. A node learns it from the entrypoint over
  plain TCP (`get_cluster_shred_version`, no authentication) unless `--expected-shred-version` is given. A
  man-in-the-middle (no quantum attacker needed) can feed a wrong one, and the node then joins a different cluster.
* Operators should always pass `--expected-shred-version` and `--expected-genesis-hash`, taken from a source they
  trust (the cluster's release notes, signed with `mldsa-cli release sign`). Both are already required by the NC3
  pins (§7).

**LowestSlot and Restart\* values (document).**
* These are origin-signed CRDS values relayed by every node, like ContactInfo, so they fit the gap 7 attestation
  pattern (a new `CrdsKind` per value) rather than per-peer session tokens.
* `LowestSlot` steers repair (a forged one makes peers avoid or prefer a node). `RestartLastVotedForkSlots` /
  `RestartHeaviestFork` drive the wen-restart protocol (a forged one can split or stall a coordinated restart).
* Neither is attested yet. A coordinated restart under quantum threat should run with `--wait-for-supermajority`
  under the gate above and an operator-agreed restart slot and hash (`--expected-bank-hash`), which do not depend on
  these values.

**Prune, ping/pong, pull requests: ML-DSA session tokens (not built, deferred).**
* **The gap.** These are point-to-point messages signed with Ed25519.
  * A forged prune makes a node stop pushing an origin's values to a peer: an eclipse aid.
  * A forged pong passes the gossip ping check: traffic amplification toward an address.
  * A forged pull request gets responses sent to it.
* **The design.** It reuses gap 9: one ML-DSA grant per peer (`SessionGrant`, fragmented, under a new context added
  to `PQ_PROTOCOL_CONTEXTS`), then a 32-byte hash-chain token in a 39-byte envelope on each message. A receiver drops
  messages of an anchored peer without a valid token.
* **Why deferred.**
  * Every gossip push and pull payload is packed to the 1,232-byte packet by `split_gossip_messages`; the envelope
    needs every payload limit shrunk by 39 bytes. That changes how many values fit in each packet for every node,
    and is a wire change that older nodes would refuse (a cluster-wide switch at activation, not an opt-in per node).
  * Gossip has no per-peer request/response path to carry grants, so it needs a new message kind as well.
  * Pull requests come from any node, including unstaked ones, so grants must be bounded as in gap 9 phase 3
    (ping gating), in the gossip hot path.
  * This is a protocol change of gap 9's size, and it needs its own review round. It is not a gate that can be added
    safely next to the others in this round.
* **What limits the gap today.**
  * Gap 7 already keeps forged ContactInfo and SnapshotHashes of anchored origins out of the table.
  * Turbine and repair do not trust gossip for the data they carry (gap 6, gap 9).
  * Pruning only affects push. Pull still reaches every value.
