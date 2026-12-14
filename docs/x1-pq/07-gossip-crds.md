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
* Chunks are produced, accepted and forwarded only while the gate is active (as the binding). Inbound they are
  filtered by `retain_if_staked`, which keeps only staked origins **only once the cluster has 500 or more staked
  nodes** (external audit L4): below that every origin's chunks are kept, so unstaked nodes can fill the table with
  chunk values (bounded by CRDS limits, evicted each root). A direct stake check for both chunk kinds is left for a
  later decision.
* Older binaries cannot decode the variant, so the gate is activated once every node runs a binary that knows it.

**Attested content.** `solana_gossip::mldsa_crds_attestation::attested_content` is the value's data with the gossip
wallclock zeroed. Re-pushing an unchanged value with a new wallclock needs no new attestation. The attestation carries
its own wallclock, and only a newer one replaces the held one (no rollback).

**Producer** (`core/src/mldsa_identity_service.rs`, `State::run_attestations`; it needs the binding gate too). With the
key anchored for its identity, a node signs its own ContactInfo and SnapshotHashes from its CRDS table:
* when their content changes, and every hour;
* with the cluster's genesis hash, so an attestation from one cluster never verifies on another.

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
  attestations replace a recorded one, so a future-dated one would freeze the origin's values until that time.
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
* **Purge when an origin becomes attested** (SIGAUDIT GD5). `ClusterInfo::set_mldsa_attested_origins` checks the
  values already in the table of every newly attested origin (received before, or restored from `contact-info.bin`,
  which is inserted without the check) and removes and holds the ones no recorded attestation matches, at once rather
  than when an attestation is recorded.
* **Ordering.** A node pushes a changed ContactInfo or SnapshotHashes immediately, and its attestation within a
  second. A receiver drops the value first and keeps the newest 4 dropped values per origin and kind
  (`CrdsAttestationTable::hold_dropped`). When the matching attestation is recorded, the held value is inserted. This
  matters for SnapshotHashes, which are pushed once. A forger with newer wallclocks can push honest values out of that
  buffer; they then come back through pull, as before.

**Duplicate-instance check (SIGAUDIT NC2).** Upstream, a ContactInfo of this node's identity with a newer `outset`
makes the node exit (`check_duplicate_instance`, run before any attestation check). Anyone who can forge the identity's
Ed25519 signature could stop any validator with one value. With `--mldsa-identity`, while the node attests its own
ContactInfo (`enable_mldsa_crds_attestation` active and its key anchored, so a real second instance attests its own
too), such a ContactInfo is dropped and remembered (`ClusterInfo::filter_duplicate_instances`, counter `num_unverified_duplicate_instances`); the node exits
only once an attestation of that ContactInfo (its content hash, this identity, ContactInfo kind, this cluster's genesis
hash) verifies under one of the node's **own** ML-DSA keys (`check_mldsa_duplicate_instance`, checked after every
batch for 60 s). A real second instance runs with the same key and attests its ContactInfo, so the operator safeguard
still works. Without `--mldsa-identity`, with the gate off or with an unanchored key, as upstream.

**Not covered.**
* Unanchored origins (RPC nodes, unanchored known validators): unchanged, Ed25519 only.
* A node that bootstraps without `--known-validator-mldsa` pins (§7) has no bank, hence no anchors, so its snapshot
  choice does not check SnapshotHashes: Ed25519 only, as upstream.
* Values other than ContactInfo and SnapshotHashes: unchanged.
* Gossip transport (Ed25519, DoS): unchanged.
* **Attestation chunks are Ed25519-signed CRDS values** (review 2 S2). A forger can overwrite an origin's chunk values
  with newer-wallclock garbage. That does not let a forged ContactInfo or SnapshotHashes in, but it stops new
  attestations of that origin from assembling. Its attested values then stay frozen at the last verified ones: a
  denial of updates, not a redirection.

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
    everything.
* `solana-gossip`, `cluster_info::mldsa_duplicate_instance_tests` (SIGAUDIT NC2): without an ML-DSA identity a
  duplicate stops the node; with one, a forged duplicate is dropped, and neither an attestation by another key nor one
  of other content stops the node; an attestation of the duplicate by the node's own key does.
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
`--expected-genesis-hash`; without pins nothing changes).** `validator/src/x1_bootstrap_pins.rs`:
* The operator pins each known validator by the commitment its vote account anchors on chain
  (`identity_anchor::commitment` of level, ML-DSA public key, node identity and vote account; 64 hex digits or
  base58). The vote account is part of the pin because the commitment covers it.
* The bootstrap gossip node accepts identity-binding and attestation chunks (`enable_pinned_gossip`).
* A pinned validator's SnapshotHashes count only if its gossip binding verifies and opens the pinned commitment and
  an attestation by that key, inside the age bound (and at most 60 s ahead), attests exactly that SnapshotHashes value
  (`pinned_snapshot_hashes`). With pins, the pinned validators are the known validators for snapshot choice; known
  validators without a pin no longer count. An Ed25519 forger can still hide values (denial), not substitute them.
* **Checkpoint certificate.** An RPC node writes the certificate of its latest PQ-final checkpoint to
  `<ledger>/x1-pq-checkpoint-certificate.bin` and serves it at `/x1-pq-checkpoint-certificate.bin`, next to its
  snapshot archives (doc 01 §6 item 12). After the snapshot download the booting node fetches it and verifies it
  against the pinned keys (`verify_boot_certificate`): more than half of the pins signed it, every pinned signature
  verifies under this cluster's domain (genesis hash, shred version, the 900- or 64-slot interval), and its checkpoint
  is at or after the snapshot slot (snapshots are advertised only at or below the PQ-finalized slot). An invalid
  certificate fails that RPC node, and the bootstrap moves on to another one. A missing certificate fails it too with
  `--require-pq-checkpoint-certificate`; without that flag it is logged, and the snapshot rests on the pinned
  attestations alone.
* The verified certificate stays in the ledger (`x1-pq-boot-certificate.bin`). Once checkpoints are active the
  checkpoint service verifies it again against the full committee (60 % of the stake) and records it as certified:
  the node's rooted chain must reach its checkpoint, or PQ finality halts (doc 01 §6 item 6). If it does not verify
  within 10 minutes (the committee needs the gossip bindings), an error and `x1-pq-boot-certificate-unverified` are
  raised and the file is dropped.

**Tests.** `agave-validator`, `x1_bootstrap_pins::tests` (`pin_parses`; `snapshot_hashes_need_the_pinned_key`: a pinned
value is accepted; another genesis, another commitment, an unattested newer value (what an Ed25519 forger can push),
an over-age attestation and a missing binding are refused; `boot_certificate_against_pins`: half the pins, another
shred version, a checkpoint below the snapshot and a forged pinned signature are refused) and
`verify_args_struct_by_command_run_with_known_validator_mldsa`. `agave-votor`,
`boot_certificate_and_latest_certificate_file`: the latest PQ-final certificate is written; a boot certificate is
verified against the committee, makes the matching chain PQ-final and halts a node on another chain.
`x1-mldsa-pq`, `certificate_verify_pinned`. `solana-rpc`, `test_is_file_get_path`.

**Not covered.** The genesis download stays trust-on-first-use without `--expected-genesis-hash` (the pins require
it). Unpinned bootstraps are unchanged. Snapshot archives still travel over plain HTTP; the archive hash is checked
against the attested SnapshotHashes.
