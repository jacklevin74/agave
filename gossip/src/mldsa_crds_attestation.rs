//! X1 gap 7 (`docs/x1-pq/07-gossip-crds.md`, gate
//! `enable_mldsa_crds_attestation`): ML-DSA attestations of ContactInfo and
//! SnapshotHashes.
//!
//! Every gossip value is Ed25519-signed by its origin, so a quantum attacker
//! forges any value of any origin: a ContactInfo that redirects a
//! validator's sockets, or SnapshotHashes that advertise a poisoned
//! snapshot. Under the gate an origin with an **anchored** ML-DSA identity
//! key (on-chain anchor, binding known) also publishes an attestation
//! (`x1_mldsa_pq::attestation::CrdsAttestation`, as chunk values
//! `CrdsData::MlDsaCrdsAttestationChunk`) of its ContactInfo and
//! SnapshotHashes. The attestation commits to the value's content with the
//! gossip wallclock zeroed ([`attested_content`]): re-pushing the same value
//! with a new wallclock needs no new attestation.
//!
//! The core identity service verifies attestations against the anchored key
//! and records them here ([`CrdsAttestationTable::record`]). Gossip then
//! accepts a received ContactInfo or SnapshotHashes of an attested origin
//! only if it matches the newest recorded attestation
//! ([`CrdsAttestationTable::retain`]); otherwise it keeps the value it
//! holds. Every consumer of the CRDS table (turbine, repair, TPU forwards,
//! the Votor peer list, snapshot peers) only ever sees attested values of
//! those origins.

use {
    crate::{crds_data::CrdsData, crds_value::CrdsValue},
    solana_pubkey::Pubkey,
    std::collections::{HashMap, HashSet},
    x1_mldsa_pq::attestation::{CrdsKind, crds_value_hash},
};

/// The attested content of a gossip value: its kind and serialized data
/// with the gossip wallclock zeroed. `None` for values that are not
/// attested.
pub fn attested_content(data: &CrdsData) -> Option<(CrdsKind, Vec<u8>)> {
    match data {
        CrdsData::ContactInfo(node) => {
            let mut node = node.clone();
            node.set_wallclock(0);
            Some((CrdsKind::ContactInfo, wincode::serialize(&node).ok()?))
        }
        CrdsData::SnapshotHashes(hashes) => {
            let mut hashes = hashes.clone();
            hashes.wallclock = 0;
            Some((CrdsKind::SnapshotHashes, wincode::serialize(&hashes).ok()?))
        }
        _ => None,
    }
}

/// What gossip knows of attestations: the gate, the origins whose values
/// need one, and the newest verified attestation per (origin, kind).
#[derive(Debug, Default)]
pub struct CrdsAttestationTable {
    active: bool,
    attested_origins: HashSet<Pubkey>,
    /// (origin, kind) → (attestation wallclock, value hash).
    verified: HashMap<(Pubkey, CrdsKind), (u64, [u8; 32])>,
}

impl CrdsAttestationTable {
    pub fn set_active(&mut self, active: bool) {
        self.active = active;
        if !active {
            self.attested_origins.clear();
            self.verified.clear();
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// The origins whose ContactInfo and SnapshotHashes need an attestation
    /// (anchored, binding known). Records of other origins are dropped.
    pub fn set_attested_origins(&mut self, origins: HashSet<Pubkey>) {
        self.verified
            .retain(|(origin, _), _| origins.contains(origin));
        self.attested_origins = origins;
    }

    pub fn is_attested_origin(&self, origin: &Pubkey) -> bool {
        self.active && self.attested_origins.contains(origin)
    }

    /// Record a verified attestation; only a newer one replaces the held
    /// one (an attacker replaying an old attestation cannot roll back).
    /// Returns whether it was recorded.
    pub fn record(
        &mut self,
        origin: Pubkey,
        kind: CrdsKind,
        wallclock: u64,
        value_hash: [u8; 32],
    ) -> bool {
        if !self.is_attested_origin(&origin) {
            return false;
        }
        match self.verified.get(&(origin, kind)) {
            Some((held, _)) if *held >= wallclock => false,
            _ => {
                self.verified
                    .insert((origin, kind), (wallclock, value_hash));
                true
            }
        }
    }

    /// The newest verified attestation of `origin`'s value of `kind`.
    pub fn verified(&self, origin: &Pubkey, kind: CrdsKind) -> Option<(u64, [u8; 32])> {
        self.verified.get(&(*origin, kind)).copied()
    }

    /// Whether gossip may accept a received `value`: anything but a
    /// ContactInfo or SnapshotHashes of an attested origin, or one whose
    /// content matches the newest verified attestation.
    pub fn retain(&self, value: &CrdsValue) -> bool {
        let origin = value.pubkey();
        if !self.is_attested_origin(&origin) {
            return true;
        }
        let Some((kind, content)) = attested_content(value.data()) else {
            return true;
        };
        self.verified
            .get(&(origin, kind))
            .is_some_and(|(_, hash)| *hash == crds_value_hash(kind, &content))
    }
}
