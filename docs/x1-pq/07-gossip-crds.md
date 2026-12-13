# Gap 7: gossip CRDS values are Ed25519-signed

Status: **design**, plus a **prototype** of ML-DSA CRDS attestations (`x1_mldsa_pq::attestation::CrdsAttestation`,
tests).
Gate: `enable_mldsa_crds_attestation` (`4ZfT6SrAYp8X4Cupvz4tRgdmNntr6qmshaJNMu7Mfojt`). Declared, not read.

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
  * snapshot download from known validators requires an attested SnapshotHashes.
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
