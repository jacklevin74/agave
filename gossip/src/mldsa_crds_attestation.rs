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
    std::{
        collections::{HashMap, HashSet},
        net::SocketAddr,
    },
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
    /// Cold start: the pull attempts at each origin whose ContactInfo this
    /// node holds ([`Self::take_held_pull_targets`]).
    held_pulled: HashMap<Pubkey, HeldPulls>,
}

/// Cold start: the pull attempts at one origin whose ContactInfo is held.
#[derive(Clone, Copy, Debug)]
struct HeldPulls {
    /// Start of the pull window: when the newest held ContactInfo of the
    /// origin was first seen.
    first_ms: u64,
    /// The gossip wallclock of that ContactInfo.
    wallclock: u64,
    /// The last attempt (a ping or a pull).
    last_ms: Option<u64>,
}

/// Review 22 S2: how long a held ContactInfo is pulled from. A cold start
/// needs about 90 s (doc 07 §6). A newer held ContactInfo of the origin,
/// which only its key signs, opens a new window, so a validator that comes up
/// later is pulled from again. Review 23 nit 1: an online origin re-signs its
/// ContactInfo every 7.5 s, so the window bounds only an origin whose
/// ContactInfo no longer changes (offline, or a stale copy); an online
/// anchored origin that never attests (no `--mldsa-identity`) is pinged and
/// pulled from by the nodes it pushes to for as long as it runs, as an
/// upstream pull peer would be.
pub const MAX_HELD_PULL_MS: u64 = 10 * 60 * 1_000;

impl CrdsAttestationTable {
    pub fn set_active(&mut self, active: bool) {
        self.active = active;
        if !active {
            self.attested_origins.clear();
            self.verified.clear();
            self.held.clear();
            self.held_pulled.clear();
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
        self.held_pulled
            .retain(|origin, _| origins.contains(origin));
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
        if kind == CrdsKind::ContactInfo {
            // Review 22 nit 3.
            self.held_pulled.remove(origin);
        }
        self.held
            .remove(&(*origin, kind))?
            .into_iter()
            .find(|value| {
                attested_value_hash(value.data()).is_some_and(|(_, hash)| hash == *value_hash)
            })
    }

    /// Cold-start deadlock fix: the attested origins of which a ContactInfo
    /// with this node's `shred_version` is held for lack of an attestation.
    /// Upstream gossip admits a non-ContactInfo value only from an origin
    /// with a record in the CRDS table; an attested origin's ContactInfo is
    /// kept out of the table until its attestation verifies, so its
    /// attestation (and binding) chunks were never admitted, and a cluster
    /// whose validators are all anchored never met. A held ContactInfo
    /// counts as that record for those chunks
    /// ([`crate::cluster_info`] `matches_shred_version`). Bounded by the
    /// attested (anchored) origins; a held value is Ed25519-signed by its
    /// origin and passed the shred-version check, as a record would have.
    pub fn held_contact_info_origins(&self, shred_version: u16) -> HashSet<Pubkey> {
        if !self.active {
            return HashSet::new();
        }
        self.held
            .iter()
            .filter(|((_, kind), _)| *kind == CrdsKind::ContactInfo)
            .filter(|(_, values)| {
                values.iter().any(|value| {
                    matches!(value.data(), CrdsData::ContactInfo(node)
                        if node.shred_version() == shred_version)
                })
            })
            .map(|((origin, _), _)| *origin)
            .collect()
    }

    /// Cold start, second half: the gossip addresses of up to `max` origins
    /// whose ContactInfo (with `shred_version`) is held, to pull from as
    /// upstream pulls from an entrypoint. Upstream chooses pull peers among
    /// the ContactInfos in the table, so a node that only holds a peer's
    /// ContactInfo (a bootstrap node with no entrypoint, which learns its
    /// peers from their pushed ContactInfos) never pulled the peer's
    /// attestation chunks, which are pushed once (and then hourly).
    ///
    /// An origin is attempted at most every `throttle_ms`, and only within
    /// [`MAX_HELD_PULL_MS`] of when its newest held ContactInfo was first
    /// seen (Review 22 S2), and only if `eligible` (the cheap checks: the
    /// origin not in the CRDS table, the address in the address space; an
    /// origin it refuses takes no attempt, Review 23 nit 3). `ready` is the
    /// attempt: whether to pull (a pong from that address), else it sends a
    /// ping (Review 22 S1). Every attempt counts toward `max` and starts the
    /// throttle. Bounded by the attested origins.
    pub fn take_held_pull_targets(
        &mut self,
        shred_version: u16,
        now: u64,
        throttle_ms: u64,
        max: usize,
        eligible: impl Fn(&Pubkey, SocketAddr) -> bool,
        mut ready: impl FnMut(&Pubkey, SocketAddr) -> bool,
    ) -> Vec<SocketAddr> {
        if !self.active {
            return Vec::new();
        }
        let mut attempts = 0;
        let mut targets = Vec::new();
        for ((origin, kind), values) in &self.held {
            if attempts >= max {
                break;
            }
            if *kind != CrdsKind::ContactInfo {
                continue;
            }
            let Some((wallclock, gossip)) = values
                .iter()
                .filter_map(|value| match value.data() {
                    CrdsData::ContactInfo(node) if node.shred_version() == shred_version => {
                        Some((value.wallclock(), node.gossip()?))
                    }
                    _ => None,
                })
                .max_by_key(|(wallclock, _)| *wallclock)
            else {
                continue;
            };
            let pulls = self.held_pulled.entry(*origin).or_insert(HeldPulls {
                first_ms: now,
                wallclock,
                last_ms: None,
            });
            if wallclock > pulls.wallclock {
                *pulls = HeldPulls {
                    first_ms: now,
                    wallclock,
                    last_ms: pulls.last_ms,
                };
            }
            if now >= pulls.first_ms.saturating_add(MAX_HELD_PULL_MS)
                || pulls
                    .last_ms
                    .is_some_and(|last| now < last.saturating_add(throttle_ms))
                || !eligible(origin, gossip)
            {
                continue;
            }
            attempts += 1;
            pulls.last_ms = Some(now);
            if ready(origin, gossip) {
                targets.push(gossip);
            }
        }
        targets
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
