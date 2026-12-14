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
//!
//! Review 2 S2: when an attestation is recorded, the value held for it is
//! checked too (`ClusterInfo::record_mldsa_crds_attestation`). A held value
//! that does not match is removed: it was inserted before its origin was
//! attested, or it is an outdated version. The newest dropped values per
//! (origin, kind) are kept ([`CrdsAttestationTable::hold_dropped`]), so a
//! value that arrived before its attestation is inserted once the
//! attestation is recorded. SnapshotHashes are pushed once, so they would
//! otherwise only come back through pull.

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

/// The kind of an attested value, without serializing it.
fn attested_kind(data: &CrdsData) -> Option<CrdsKind> {
    match data {
        CrdsData::ContactInfo(_) => Some(CrdsKind::ContactInfo),
        CrdsData::SnapshotHashes(_) => Some(CrdsKind::SnapshotHashes),
        _ => None,
    }
}

/// The content hash of an attested value (`None` for other values).
pub fn attested_value_hash(data: &CrdsData) -> Option<(CrdsKind, [u8; 32])> {
    attested_content(data).map(|(kind, content)| (kind, crds_value_hash(kind, &content)))
}

/// Dropped values kept per (origin, kind), newest first.
pub const MAX_HELD_PER_KEY: usize = 4;

/// What gossip knows of attestations: the gate, the origins whose values
/// need one, and the newest verified attestation per (origin, kind).
#[derive(Debug, Default)]
pub struct CrdsAttestationTable {
    active: bool,
    attested_origins: HashSet<Pubkey>,
    /// (origin, kind) → (attestation wallclock, value hash).
    verified: HashMap<(Pubkey, CrdsKind), (u64, [u8; 32])>,
    /// (origin, kind) → the newest values dropped for lack of a matching
    /// attestation (at most [`MAX_HELD_PER_KEY`], attested origins only).
    held: HashMap<(Pubkey, CrdsKind), Vec<CrdsValue>>,
}

impl CrdsAttestationTable {
    pub fn set_active(&mut self, active: bool) {
        self.active = active;
        if !active {
            self.attested_origins.clear();
            self.verified.clear();
            self.held.clear();
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// The origins whose ContactInfo and SnapshotHashes need an attestation:
    /// every origin anchored on chain (SIGAUDIT GD5: fail closed; before,
    /// only the anchored origins whose gossip binding this node held, so a
    /// node that never received an origin's binding accepted any value of
    /// it). Records of other origins are dropped. Returns the origins that
    /// were not attested before, whose values already in the CRDS table
    /// the caller must check again ([`Self::retain`]).
    pub fn set_attested_origins(&mut self, origins: HashSet<Pubkey>) -> Vec<Pubkey> {
        self.verified
            .retain(|(origin, _), _| origins.contains(origin));
        self.held.retain(|(origin, _), _| origins.contains(origin));
        let added = origins
            .difference(&self.attested_origins)
            .copied()
            .collect();
        self.attested_origins = origins;
        added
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

    /// Keep a value [`Self::retain`] refused, in case its attestation is
    /// recorded later (the newest [`MAX_HELD_PER_KEY`] per origin and kind,
    /// by wallclock; a forger with newer wallclocks can displace honest
    /// ones, which then come back through push or pull as before).
    pub fn hold_dropped(&mut self, value: CrdsValue) {
        let origin = value.pubkey();
        if !self.is_attested_origin(&origin) {
            return;
        }
        let Some(kind) = attested_kind(value.data()) else {
            return;
        };
        let held = self.held.entry((origin, kind)).or_default();
        if held.iter().any(|other| other.hash() == value.hash()) {
            return;
        }
        held.push(value);
        held.sort_by_key(|value| std::cmp::Reverse(value.wallclock()));
        held.truncate(MAX_HELD_PER_KEY);
    }

    /// Take the newest held value of `origin` and `kind` whose content
    /// hash is `value_hash` (and forget the others).
    pub fn take_held(
        &mut self,
        origin: &Pubkey,
        kind: CrdsKind,
        value_hash: &[u8; 32],
    ) -> Option<CrdsValue> {
        self.held
            .remove(&(*origin, kind))?
            .into_iter()
            .find(|value| {
                attested_value_hash(value.data()).is_some_and(|(_, hash)| hash == *value_hash)
            })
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
