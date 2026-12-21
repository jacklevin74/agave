//! X1: publish this node's ML-DSA identity binding in gossip and verify the
//! bindings of the other nodes (`docs/mldsa/IDENTITY-KEYS.md`).
//!
//! Once a second the service reads `enable_mldsa_identity_binding` from the
//! root bank and hands it to gossip (`ClusterInfo::set_mldsa_identity_binding_active`).
//! While the gate is inactive it does nothing else, and gossip neither
//! produces, accepts nor forwards binding chunks. While it is active:
//!
//! * with an identity key (`--mldsa-identity`), it publishes the binding of
//!   that key to the current node identity, again when the identity changes
//!   (`set-identity`), and re-pushes the same bytes every
//!   [`BINDING_REFRESH_INTERVAL`];
//! * it assembles, verifies (AWS-LC) and caches the bindings in gossip
//!   ([`MlDsaIdentityCache`]: first binding pinned, rotations only when signed
//!   by the pinned key, replays ignored).
//!
//! X1 gap 7 (`enable_mldsa_crds_attestation`, opt-in): it also signs this
//! node's ContactInfo and SnapshotHashes with its anchored key
//! (`x1_mldsa_pq::attestation::CrdsAttestation`, pushed as chunk values),
//! verifies the attestations of the other anchored nodes against their
//! anchored keys, and hands them to gossip, which then only accepts their
//! attested values (`solana_gossip::mldsa_crds_attestation`).
//!
//! X1 gap 8 (`enable_mldsa_peer_attestation`, opt-in): it also keeps the
//! node's ML-DSA peer attestation state
//! (`x1_mldsa_pq::peer_attestation::MlDsaPeerAttestation`): the genesis
//! hash, this node's anchored key and the committee of anchored peers, read
//! by the QUIC servers and clients (TPU, TPU-forward, TPU-vote, forwarding,
//! Votor transport).
//!
//! X1 gap 9 (`enable_mldsa_repair_sessions`, opt-in): it keeps the same state
//! for the node's ML-DSA repair sessions
//! (`x1_mldsa_pq::repair_session::MlDsaRepairSessions`), read by its repair
//! requesters and its repair server.
//!
//! Once `enable_mldsa_identity_anchor` is active, it also loads the on-chain
//! identity anchors (commitments in the vote accounts,
//! `x1_mldsa_program::identity_anchor`) from the root bank whenever they
//! change; they take precedence over gossip (see
//! [`MlDsaIdentityCache::set_onchain_anchors`]) and survive restarts with the
//! bank. Replay's slot signature check (`enable_mldsa_slot_signatures`) does
//! not read this cache: it uses the bank's vote accounts only, so every node
//! decides the same way. Replay's binding check
//! (`enforce_mldsa_identity_binding`, `ReplayStage::check_mldsa_binding`)
//! does read it, for leaders with no on-chain anchor only; a refusal there
//! is not a dead slot, it only withholds this node's notarize vote.

pub use x1_mldsa_identity::{MlDsaIdentityCache, MlDsaIdentityKeypair};
use {
    agave_feature_set as feature_set,
    log::{debug, info, warn},
    solana_account::ReadableAccount,
    solana_gossip::{cluster_info::ClusterInfo, contact_info::Protocol, crds::Cursor},
    solana_pubkey::Pubkey,
    solana_runtime::bank_forks::BankForks,
    solana_time_utils::timestamp,
    solana_vote::vote_account::VoteAccountsHashMap,
    std::{
        collections::{HashMap, HashSet},
        path::{Path, PathBuf},
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, Builder, JoinHandle},
        time::{Duration, Instant},
    },
    x1_mldsa_identity::{
        CacheUpdate, IdentityError, MlDsaIdentityBinding, cache::AnchoredKey, short_key,
        short_pubkey,
    },
    x1_mldsa_pq::{
        attestation::{CrdsAttestation, CrdsKind, crds_value_hash},
        committee::Committee,
        peer_attestation::{
            MlDsaPeerAttestation, PeerAttestationConfig, SERVER_ATTESTATION_GRACE_EPOCHS,
            ServerAttestationConfig,
        },
        repair_session::MlDsaRepairSessions,
    },
};

/// The attested kinds of gossip values (gap 7).
const ATTESTED_KINDS: [CrdsKind; 2] = [CrdsKind::ContactInfo, CrdsKind::SnapshotHashes];

/// An attestation this node pushed (gap 7).
struct PublishedAttestation {
    identity: Pubkey,
    value_hash: [u8; 32],
    pushed_at: Instant,
}

/// The identity anchors in `vote_accounts` (the root bank's vote accounts):
/// node identity -> its anchored key, from the vote account that holds the
/// identity's stake (artifact T1/T2; the identity-keyed counterpart of the
/// pin replay uses, `solana_ledger::blockstore_processor::leader_identity_anchors`,
/// which reads the vote account the leader schedule keyed the slot by).
///
/// `epoch_stakes` are the vote accounts of three epochs' stake snapshots, in
/// the order: the root bank's epoch, the next one (whose leader schedule is
/// already fixed), the previous one (peers Votor still admits just after a
/// boundary, review MF-2 M1). An account's stake in an epoch counts for the
/// node identity **that epoch's snapshot** names for it, as in the leader
/// schedule and the epoch's committee stakes, never for the identity the
/// account names now. For each node identity, of the vote accounts staked
/// for it in any of the three epochs, the one with the most stake wins:
/// first by its stake in the root's epoch, then in the next, then in the
/// previous; equal stake is decided for the anchored account, then the
/// earliest anchored slot, then the smallest vote account address. The
/// identity's anchor is that account's record for it in the root bank's
/// state (`vote_accounts`), read as replay reads it
/// ([`solana_ledger::blockstore_processor::pinned_anchor_record`]: active,
/// or with `with_retired`, i.e. under `require_mldsa_identity_anchor`, the
/// retired record made for it); if the account has none, the identity has
/// no on-chain anchor here rather than let a less staked anchored account
/// speak for it: the binding cache then follows the gossip rules (first
/// binding pinned), and everything else that asks for the anchored key no
/// longer does so for this identity: FEC signatures, QUIC attestation and
/// TPU identity pins, repair sessions, and the ContactInfo / SnapshotHashes
/// attestations. Ed25519 alone is accepted.
///
/// A vote account staked for an identity in none of the three epochs never
/// counts for it: creating a vote account needs only the node identity's
/// signature, so a thief of the node identity key alone could create and
/// anchor one with its own ML-DSA key; and pointing a staked account at an
/// identity counts for it only once a snapshot names it so.
pub fn onchain_anchors(
    vote_accounts: &VoteAccountsHashMap,
    epoch_stakes: [Option<&VoteAccountsHashMap>; 3],
    with_retired: bool,
) -> HashMap<Pubkey, Vec<AnchoredKey>> {
    use solana_ledger::blockstore_processor::pinned_anchor_record;
    // Stakes per (node identity, vote account), in `epoch_stakes` order.
    let mut staked: HashMap<(Pubkey, Pubkey), [u64; 3]> = HashMap::new();
    for (epoch, vote_accounts) in epoch_stakes.iter().enumerate() {
        for (vote_account, (stake, account)) in vote_accounts.iter().copied().flatten() {
            if *stake > 0 {
                staked
                    .entry((*account.node_pubkey(), *vote_account))
                    .or_default()[epoch] = *stake;
            }
        }
    }
    // (stakes, anchored, Reverse(anchored slot, vote account)): the largest
    // wins.
    type Order = ([u64; 3], bool, std::cmp::Reverse<(u64, Pubkey)>);
    let mut best: HashMap<Pubkey, (Order, Option<AnchoredKey>)> = HashMap::new();
    for ((node, vote_account), stakes) in staked {
        let record = vote_accounts.get(&vote_account).and_then(|(_, account)| {
            pinned_anchor_record(account.account().data(), &node, with_retired)
        });
        let order = (
            stakes,
            record.is_some(),
            std::cmp::Reverse((
                record
                    .as_ref()
                    .map_or(u64::MAX, |record| record.anchored_slot),
                vote_account,
            )),
        );
        let key = record.map(|record| AnchoredKey {
            vote_account,
            level: record.level,
            commitment: record.commitment,
        });
        match best.get(&node) {
            Some((current, _)) if *current >= order => (),
            _ => {
                best.insert(node, (order, key));
            }
        }
    }
    best.into_iter()
        .filter_map(|(node, (_, key))| Some((node, vec![key?])))
        .collect()
}

/// How often the gate is read and new chunks are processed.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How often the gap 7, 8 and 9 counters are reported.
const REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// Review R2-M3 readiness: (keyed, unkeyed) anchored stake of `committee`,
/// in basis points of the epoch's stake.
fn readiness_bps(committee: &Committee) -> (u64, u64) {
    let bps = |stake: u64| {
        u128::from(stake)
            .saturating_mul(10_000)
            .checked_div(u128::from(committee.total_stake()))
            .unwrap_or(0) as u64
    };
    (bps(committee.keyed_stake()), bps(committee.unkeyed_stake()))
}

/// Review R2-M3 readiness: log when the share of anchored stake whose key
/// is unknown here changes (by 1% or more, or to or from zero). Measure
/// only: MF-2 is unchanged.
fn log_readiness((keyed, unkeyed): (u64, u64)) {
    static LAST_UNKEYED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let last = LAST_UNKEYED.swap(unkeyed, std::sync::atomic::Ordering::Relaxed);
    if last.abs_diff(unkeyed) >= 100 || (last == 0) != (unkeyed == 0) {
        if unkeyed > 0 {
            warn!(
                "X1 readiness: {}.{:02}% of the stake is anchored without a known ML-DSA key here \
                 (its Votor and TPU votes are refused until its binding arrives); {}.{:02}% \
                 anchored and keyed",
                unkeyed / 100,
                unkeyed % 100,
                keyed / 100,
                keyed % 100,
            );
        } else {
            info!(
                "X1 readiness: every anchored validator's ML-DSA key is known here ({}.{:02}% of \
                 the stake keyed)",
                keyed / 100,
                keyed % 100,
            );
        }
    }
}

/// Section 3 item 2 (R2-M3): peer attestation refusals (gap 8, client and
/// server attestations) are enforced only once at least this share of the
/// epoch's stake, in basis points, shows it can attest: a verified CRDS
/// attestation of its ContactInfo (gap 7), made with the key anchored on
/// chain, the key a peer attestation is checked against. Until then a
/// refusal is counted and the connection is served as upstream.
pub const PEER_ATTESTATION_READY_BPS: u64 = 9_500;
/// Once enforced, refusals stop being enforced again when the attesting
/// share falls under this (hysteresis, review r1 S4). A verified CRDS
/// attestation is kept whatever its age: it goes only when its origin loses
/// its anchor or its stake here, or the gate goes off. So the share falls
/// only through stake or anchor changes (a new epoch's stake, unattested
/// stake joining), not when an attesting node goes offline or stops
/// attesting: enforcement does not lift for that. Ageing records out is
/// deliberately not done: an Ed25519 forger can keep fresh attestations from
/// assembling (doc 07), and could then switch a running node's refusals
/// off.
pub const PEER_ATTESTATION_UNREADY_BPS: u64 = 9_000;
/// The attesting share must stay at or above
/// [`PEER_ATTESTATION_READY_BPS`] this long before refusals are enforced
/// (measured every [`POLL_INTERVAL`]).
pub const PEER_ATTESTATION_READY_HOLD: Duration = Duration::from_secs(30);

/// Section 3 item 2: the share, in basis points, of the stake in
/// `staked_nodes` (identity, stake: the root bank's current epoch) whose
/// identity `attests`.
fn attesting_stake_bps<'a>(
    staked_nodes: impl IntoIterator<Item = (&'a Pubkey, &'a u64)>,
    attests: impl Fn(&Pubkey) -> bool,
) -> u64 {
    let (attesting, total) =
        staked_nodes
            .into_iter()
            .fold((0u128, 0u128), |(attesting, total), (identity, stake)| {
                let stake = u128::from(*stake);
                (
                    attesting.saturating_add(if attests(identity) { stake } else { 0 }),
                    total.saturating_add(stake),
                )
            });
    attesting
        .saturating_mul(10_000)
        .checked_div(total)
        .map_or(0, |bps| bps.min(10_000) as u64)
}

/// Section 3 item 2: whether peer attestation refusals are enforced, from
/// the attesting share measured each pass (see
/// [`PEER_ATTESTATION_READY_BPS`], [`PEER_ATTESTATION_UNREADY_BPS`],
/// [`PEER_ATTESTATION_READY_HOLD`]). Starts not ready (also after the gate
/// goes off and on again).
#[derive(Debug, Default)]
struct PeerAttestationReadiness {
    ready: bool,
    /// Since when the share has been at or above the threshold (not ready).
    above_since: Option<Instant>,
    /// The last share measured.
    bps: u64,
}

impl PeerAttestationReadiness {
    /// Take the share measured at `now`; `Some(ready)` when it changes.
    fn update(&mut self, bps: u64, now: Instant) -> Option<bool> {
        self.bps = bps;
        if self.ready {
            if bps < PEER_ATTESTATION_UNREADY_BPS {
                self.ready = false;
                self.above_since = None;
                return Some(false);
            }
            return None;
        }
        if bps < PEER_ATTESTATION_READY_BPS {
            self.above_since = None;
            return None;
        }
        let since = *self.above_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= PEER_ATTESTATION_READY_HOLD {
            self.ready = true;
            self.above_since = None;
            return Some(true);
        }
        None
    }
}

/// Report the gap 7 (gossip), 8 (QUIC) and 9 (repair) counters.
fn report_counters(
    cluster_info: &ClusterInfo,
    peer_attestation: &MlDsaPeerAttestation,
    repair_sessions: &MlDsaRepairSessions,
    readiness: (u64, u64),
    peer_readiness: &PeerAttestationReadiness,
) {
    let load = |counter: &std::sync::atomic::AtomicU64| {
        counter.load(std::sync::atomic::Ordering::Relaxed) as i64
    };
    log_readiness(readiness);
    datapoint_info!(
        "x1_mldsa_network_attestations",
        (
            "crds_unattested_dropped",
            cluster_info.num_unattested_values_dropped() as i64,
            i64
        ),
        (
            "crds_unattested_removed",
            cluster_info.num_unattested_values_removed() as i64,
            i64
        ),
        (
            "crds_own_values_dropped",
            cluster_info.num_own_values_dropped() as i64,
            i64
        ),
        ("peer_sent", load(&peer_attestation.num_sent), i64),
        ("peer_verified", load(&peer_attestation.num_verified), i64),
        ("peer_refused", load(&peer_attestation.num_refused), i64),
        (
            "peer_refused_key_unknown",
            load(&peer_attestation.num_refused_key_unknown),
            i64
        ),
        (
            "server_refused_key_unknown",
            load(&peer_attestation.num_server_refused_key_unknown),
            i64
        ),
        (
            "repair_requests_key_unknown",
            load(&repair_sessions.num_requests_key_unknown),
            i64
        ),
        // MF-2: anchored validators (staked this epoch, the previous or the
        // next) whose key is not known here (their binding has not arrived).
        // Review N6: after a cold start it falls to the number of those
        // that never publish a binding or whose binding gossip does not
        // keep (e.g. not yet staked, in a cluster of 500+ staked nodes).
        (
            "peer_unkeyed",
            peer_attestation
                .config()
                .map_or(0, |config| config.committee.num_unkeyed()) as i64,
            i64
        ),
        // Review R2-M3 readiness: shares (basis points of this epoch's
        // stake) of the anchored stake whose key is known here, and of the
        // anchored stake whose key is not (MF-2 refuses its Votor and TPU
        // votes).
        ("readiness_keyed_stake_bps", readiness.0 as i64, i64),
        ("readiness_unkeyed_stake_bps", readiness.1 as i64, i64),
        // Section 3 item 2: the share of this epoch's stake with a verified
        // CRDS attestation (basis points), whether peer attestation
        // refusals are enforced, and the refusals let through until then.
        ("peer_attesting_stake_bps", peer_readiness.bps as i64, i64),
        ("peer_refusals_enforced", peer_readiness.ready, bool),
        (
            "peer_not_enforced",
            load(&peer_attestation.num_not_enforced),
            i64
        ),
        (
            "server_not_enforced",
            load(&peer_attestation.num_server_not_enforced),
            i64
        ),
        ("server_sent", load(&peer_attestation.num_server_sent), i64),
        (
            "server_verified",
            load(&peer_attestation.num_server_verified),
            i64
        ),
        (
            "server_refused",
            load(&peer_attestation.num_server_refused),
            i64
        ),
        (
            "hybrid_kex_client",
            solana_tls_utils::x1_hybrid_kex::num_hybrid_handshakes().0 as i64,
            i64
        ),
        (
            "hybrid_kex_server",
            solana_tls_utils::x1_hybrid_kex::num_hybrid_handshakes().1 as i64,
            i64
        ),
        (
            "repair_grants_sent",
            load(&repair_sessions.num_grants_sent),
            i64
        ),
        (
            "repair_grants_accepted",
            load(&repair_sessions.num_grants_accepted),
            i64
        ),
        (
            "repair_grants_refused",
            load(&repair_sessions.num_grants_refused),
            i64
        ),
        (
            "repair_grants_over_budget",
            load(&repair_sessions.num_grants_over_budget),
            i64
        ),
        (
            "repair_grants_not_ponged",
            load(&repair_sessions.num_grants_not_ponged),
            i64
        ),
        (
            "repair_pings_sent",
            load(&repair_sessions.num_pings_sent),
            i64
        ),
        (
            "repair_pongs_accepted",
            load(&repair_sessions.num_pongs_accepted),
            i64
        ),
        (
            "repair_pongs_refused",
            load(&repair_sessions.num_pongs_refused),
            i64
        ),
        (
            "repair_pongs_sent",
            load(&repair_sessions.num_pongs_sent),
            i64
        ),
        (
            "repair_pings_refused",
            load(&repair_sessions.num_pings_refused),
            i64
        ),
        (
            "repair_ed25519_pongs_refused",
            load(&repair_sessions.num_ed25519_pongs_refused),
            i64
        ),
        (
            "repair_ed25519_round_trips",
            load(&repair_sessions.num_ed25519_round_trips),
            i64
        ),
        (
            "repair_cookies_accepted",
            load(&repair_sessions.num_cookies_accepted),
            i64
        ),
        (
            "repair_cookies_refused",
            load(&repair_sessions.num_cookies_refused),
            i64
        ),
        (
            "repair_tokens_accepted",
            load(&repair_sessions.num_tokens_accepted),
            i64
        ),
        (
            "repair_requests_unauthenticated",
            load(&repair_sessions.num_requests_unauthenticated),
            i64
        ),
    );
}
/// How often the (unchanged) binding is pushed again with a new gossip
/// wallclock. Staked gossip values time out after one epoch.
pub const BINDING_REFRESH_INTERVAL: Duration = Duration::from_secs(3600);

/// Load and check an ML-DSA identity key file (`--mldsa-identity`): level 87
/// or 44, public key consistent with the seed. Logs the short form only.
pub fn load_identity_key(path: &Path) -> Result<Arc<MlDsaIdentityKeypair>, String> {
    let key = MlDsaIdentityKeypair::read_key_file(path)
        .map_err(|e| format!("ML-DSA identity key {}: {e}", path.display()))?;
    info!(
        "ML-DSA identity key {} (ML-DSA-{}) loaded from {}",
        key.short(),
        key.level().as_u8(),
        path.display()
    );
    Ok(Arc::new(key))
}

/// X1 SIGAUDIT NC6: refuse identity keys none of which opens the active
/// anchor record of `vote_account` for `identity` in `bank` (no record: any
/// key). The first key is the current one, the second (optional) the next.
///
/// Not used by the admin RPC any more (artifact T8: `setMldsaIdentity` and
/// set-identity match the keys against the record replay reads, in
/// `validator/src/admin_rpc_service.rs`). It reads active records only, so
/// it accepts any key for a vote account whose record for `identity` is
/// retired, which `require_mldsa_identity_anchor` still checks slots
/// against: do not use it for that check.
pub fn check_identity_keys_against_anchor(
    bank: &solana_runtime::bank::Bank,
    identity: &Pubkey,
    vote_account: &Pubkey,
    keys: &[Arc<MlDsaIdentityKeypair>],
) -> Result<Vec<Arc<MlDsaIdentityKeypair>>, String> {
    use solana_account::ReadableAccount;
    if keys.is_empty() || keys.len() > 2 {
        return Err(String::from(
            "one current and at most one next ML-DSA identity key",
        ));
    }
    let Some(account) = bank.get_account(vote_account) else {
        return Ok(keys.to_vec());
    };
    let Some(record) =
        x1_mldsa_identity::anchor::AnchorRecord::for_identity(account.data(), identity)
    else {
        return Ok(keys.to_vec());
    };
    let opens = |key: &Arc<MlDsaIdentityKeypair>| {
        x1_mldsa_identity::anchor::anchor_commitment(key, identity, vote_account)
            == record.commitment
    };
    if let Some(position) = keys.iter().position(opens) {
        // Review 16 nit 14: the key that opens the record now comes first
        // (the current key, which endorses the rotation binding of the
        // next one), whatever order the keys were given in.
        let mut keys = keys.to_vec();
        keys.swap(0, position);
        Ok(keys)
    } else {
        Err(format!(
            "none of the keys opens the ML-DSA identity anchor of vote account {vote_account}"
        ))
    }
}

struct Published {
    identity: Pubkey,
    /// Commitment of the published key.
    commitment: [u8; 32],
    encoded: Vec<u8>,
    pushed_at: Instant,
}

/// MF-2 review S5: whether two staked-node maps are the same, by value.
/// The same `Arc` is the cheap case; every new root bank builds its own
/// `Arc` of unchanged contents (`VoteAccounts::clone` resets the cached
/// map), so comparing pointers alone saw a change about once a second.
fn same_staked_nodes(a: &Arc<HashMap<Pubkey, u64>>, b: &Arc<HashMap<Pubkey, u64>>) -> bool {
    Arc::ptr_eq(a, b) || a == b
}

/// The service's state, separate from the thread so tests can drive it.
pub(crate) struct State {
    /// `--mldsa-identity`, then `--mldsa-identity-next` if configured.
    keys: Vec<Arc<MlDsaIdentityKeypair>>,
    cache: Arc<RwLock<MlDsaIdentityCache>>,
    cursor: Cursor,
    published: Option<Published>,
    refresh_interval: Duration,
    anchors: HashMap<Pubkey, Vec<AnchoredKey>>,
    /// Gap 7: chunks of CRDS attestations seen up to here.
    attestation_cursor: Cursor,
    /// Gap 7: this node's pushed attestations by kind.
    attested: HashMap<CrdsKind, PublishedAttestation>,
    /// Gap 7: the origins whose values need an attestation (every
    /// anchored identity; SIGAUDIT GD5), as last handed to gossip.
    attested_origins: HashSet<Pubkey>,
    /// SIGAUDIT GD5: the attested origins whose anchored key is known (their
    /// gossip binding opens the anchor), so their attestations can be
    /// checked; when one joins, its held attestations are checked again.
    checkable_origins: HashSet<Pubkey>,
    /// SIGAUDIT GD5: where the anchored bindings are saved
    /// (`<ledger>/mldsa-identity-bindings.bin`), the entries read from it at
    /// start and not yet restored (they need the on-chain anchors), and the
    /// bytes last written.
    persist_path: Option<PathBuf>,
    pending_restore: Vec<(Pubkey, x1_mldsa_identity::Level, u64, Vec<u8>)>,
    persisted: Vec<u8>,
    persisted_at: Option<Instant>,
    /// Review 15 M1: the root bank's current-epoch staked nodes, once known.
    /// Only staked anchored origins are attested: the binding cache and the
    /// gossip chunk filter keep staked identities only, so an unstaked
    /// origin's attestation could never be checked. `None` (tests, before
    /// the first root): every anchored origin counts as staked.
    staked: Option<Arc<HashMap<Pubkey, u64>>>,
    /// MF-2 review M1: the staked nodes of the previous and the next epoch
    /// (the Votor transport admits them too), whose anchored identities
    /// must attest even though they are not in the current-epoch committee.
    other_epochs_staked: Vec<Arc<HashMap<Pubkey, u64>>>,
    /// External audit L4: whether gossip got the chunk origins once.
    chunk_origins_set: bool,
}

/// SIGAUDIT GD5: the file the anchored identity bindings are saved to,
/// under the ledger directory.
pub const MLDSA_IDENTITY_BINDINGS_FILE: &str = "mldsa-identity-bindings.bin";

/// SIGAUDIT GD5: how often the binding cache is saved (when it changed).
pub const BINDINGS_SAVE_INTERVAL: Duration = Duration::from_secs(60);

/// SIGAUDIT GD5: the oldest CRDS attestation recorded: three refresh
/// intervals (every node re-signs its values at least once per
/// [`BINDING_REFRESH_INTERVAL`]), so an old genuine attestation (of a
/// ContactInfo an attacker now matches, e.g. an address since given up)
/// cannot be replayed to a node that starts fresh.
pub const MAX_CRDS_ATTESTATION_AGE_MS: u64 = 3 * BINDING_REFRESH_INTERVAL.as_millis() as u64;

/// External audit L5: how far ahead of this node's clock an attestation's
/// wallclock may be (ms). A future-dated attestation would otherwise
/// outrank every honest one until that time (only newer ones replace it).
pub(crate) const MAX_CRDS_ATTESTATION_FUTURE_MS: u64 = 60_000;

/// SIGAUDIT GD5, external audit L5: whether an attestation signed at
/// `wallclock` (ms) is too old, or too far in the future, to be recorded at
/// `now` (ms).
pub(crate) fn attestation_outside_window(wallclock: u64, now: u64) -> bool {
    wallclock.saturating_add(MAX_CRDS_ATTESTATION_AGE_MS) < now
        || wallclock > now.saturating_add(MAX_CRDS_ATTESTATION_FUTURE_MS)
}

impl State {
    /// X1 SIGAUDIT NC6 (admin RPC `setMldsaIdentity`): take the keys now in
    /// the slot signer. If they changed, the binding and the CRDS
    /// attestations are signed again with them.
    pub(crate) fn set_keys(&mut self, keys: Vec<Arc<MlDsaIdentityKeypair>>) {
        let same = keys.len() == self.keys.len()
            && keys
                .iter()
                .zip(&self.keys)
                .all(|(a, b)| a.level() == b.level() && a.public_key() == b.public_key());
        if !same {
            info!("ML-DSA identity keys replaced ({} key(s))", keys.len());
            self.keys = keys;
            self.published = None;
            self.attested.clear();
        }
    }

    pub(crate) fn new(
        keys: Vec<Arc<MlDsaIdentityKeypair>>,
        cache: Arc<RwLock<MlDsaIdentityCache>>,
    ) -> Self {
        Self {
            keys,
            cache,
            cursor: Cursor::default(),
            published: None,
            refresh_interval: BINDING_REFRESH_INTERVAL,
            anchors: HashMap::new(),
            attestation_cursor: Cursor::default(),
            attested: HashMap::new(),
            attested_origins: HashSet::new(),
            checkable_origins: HashSet::new(),
            persist_path: None,
            pending_restore: Vec::new(),
            persisted: Vec::new(),
            persisted_at: None,
            staked: None,
            other_epochs_staked: Vec::new(),
            chunk_origins_set: false,
        }
    }

    /// SIGAUDIT GD5: save the anchored bindings to `path` and restore the
    /// ones saved there (once the on-chain anchors are known: an entry is
    /// restored only if its key opens a current anchor, so the file is not
    /// trusted).
    pub(crate) fn with_persistence(mut self, path: PathBuf) -> Self {
        match std::fs::read(&path) {
            Ok(bytes) => {
                self.pending_restore = MlDsaIdentityCache::decode_persisted(&bytes);
                self.persisted = bytes;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => warn!("{}: {e}", path.display()),
        }
        self.persist_path = Some(path);
        self
    }

    /// SIGAUDIT GD5: restore the saved bindings the anchors now authorize.
    fn restore_persisted(&mut self) {
        if self.pending_restore.is_empty() || self.anchors.is_empty() {
            return;
        }
        let mut cache = self.cache.write().unwrap();
        let restored = self
            .pending_restore
            .drain(..)
            .filter(|(identity, level, issued_at, public_key)| {
                cache.restore_anchored(identity, *level, *issued_at, public_key)
            })
            .count();
        info!("ML-DSA identity bindings restored from disk: {restored}");
    }

    /// SIGAUDIT GD5: save the anchored bindings if they changed and the last
    /// save is [`BINDINGS_SAVE_INTERVAL`] old (write to a temporary file,
    /// then rename).
    pub(crate) fn persist(&mut self, now: Instant) {
        let Some(path) = &self.persist_path else {
            return;
        };
        if self
            .persisted_at
            .is_some_and(|at| now.saturating_duration_since(at) < BINDINGS_SAVE_INTERVAL)
        {
            return;
        }
        self.persisted_at = Some(now);
        let bytes = self.cache.read().unwrap().encode_anchored();
        if bytes == self.persisted || (bytes.is_empty() && !self.pending_restore.is_empty()) {
            return;
        }
        let tmp = path.with_extension("bin.tmp");
        match std::fs::write(&tmp, &bytes).and_then(|()| std::fs::rename(&tmp, path)) {
            Ok(()) => self.persisted = bytes,
            Err(e) => warn!("{}: {e}", path.display()),
        }
    }

    /// Load the on-chain anchors (empty while `enable_mldsa_identity_anchor`
    /// is inactive). On a change, pins that conflict are dropped and the
    /// gossip bindings of anchored identities are checked again.
    pub(crate) fn update_anchors(
        &mut self,
        cluster_info: &ClusterInfo,
        anchors: HashMap<Pubkey, Vec<AnchoredKey>>,
    ) {
        if anchors == self.anchors {
            return;
        }
        let dropped = self
            .cache
            .write()
            .unwrap()
            .set_onchain_anchors(anchors.clone());
        for identity in &dropped {
            warn!(
                "ML-DSA identity binding of {} dropped: not the on-chain anchored key",
                short_pubkey(identity)
            );
        }
        info!(
            "ML-DSA identity anchors loaded: {} identities",
            anchors.len()
        );
        self.anchors = anchors.clone();
        self.restore_persisted();
        if cluster_info.mldsa_identity_binding_active() {
            for identity in anchors.keys() {
                // MF-2 review M3: not for identities staked in no epoch.
                if !self.is_staked_in_any_epoch(identity)
                    || self.cache.read().unwrap().get(identity).is_some()
                {
                    continue;
                }
                let chunks = cluster_info.get_mldsa_identity_binding_chunks(identity);
                if chunks.is_empty() {
                    continue;
                }
                self.apply(identity, &chunks);
            }
        }
        self.anchors = anchors;
    }

    /// Review 15 M1: set the current epoch's staked nodes (from the root
    /// bank) and drop cached bindings of identities that are no longer
    /// staked. MF-2 review M2: the bindings of identities staked in the
    /// previous or the next epoch ([`Self::set_other_epochs_staked_nodes`],
    /// set first) are kept too, so that their peer attestations verify
    /// before the root reaches their epoch. Eviction runs on every call (MF-2
    /// review M3: as before round 4, also with a stalled root). Returns
    /// whether the set changed (review S5: by value, each bank builds its
    /// own `Arc`), which only decides the re-apply of missing bindings.
    pub(crate) fn set_staked_nodes(&mut self, staked: Arc<HashMap<Pubkey, u64>>) -> bool {
        let changed = self
            .staked
            .as_ref()
            .is_none_or(|current| !same_staked_nodes(current, &staked));
        self.staked = Some(staked);
        self.evict_unstaked_in_any_epoch();
        changed
    }

    /// Drop the cached bindings of identities staked neither in the current
    /// epoch nor in the previous or next one.
    fn evict_unstaked_in_any_epoch(&mut self) {
        let epochs: Vec<_> = self
            .staked
            .iter()
            .chain(&self.other_epochs_staked)
            .cloned()
            .collect();
        self.evict_unstaked(|identity| {
            epochs
                .iter()
                .any(|nodes| nodes.get(identity).is_some_and(|stake| *stake > 0))
        });
    }

    /// MF-2 review M3: whether `identity` has stake in the current, the
    /// previous or the next epoch (true before the staked nodes are known).
    /// Bindings of other identities are not cached: gossip below 500 staked
    /// nodes carries anyone's, and throwaway identities would otherwise fill
    /// the cache (8,192 identities) and keep staked bindings out.
    fn is_staked_in_any_epoch(&self, identity: &Pubkey) -> bool {
        let Some(staked) = &self.staked else {
            return true;
        };
        std::iter::once(staked)
            .chain(&self.other_epochs_staked)
            .any(|nodes| nodes.get(identity).is_some_and(|stake| *stake > 0))
    }

    /// MF-2 review M1: set the staked nodes of the epochs around the current
    /// one (previous and next) that the Votor peer list can admit. Returns
    /// whether they changed.
    pub(crate) fn set_other_epochs_staked_nodes(
        &mut self,
        staked: Vec<Arc<HashMap<Pubkey, u64>>>,
    ) -> bool {
        let changed = staked.len() != self.other_epochs_staked.len()
            || staked
                .iter()
                .zip(&self.other_epochs_staked)
                .any(|(new, old)| !same_staked_nodes(new, old));
        self.other_epochs_staked = staked;
        changed
    }

    /// The staked nodes of the root's epoch (`current`) and of the previous
    /// and next epochs (`others`), as the service loop reads them each pass.
    /// MF-2 review S3: when they change, the bindings of anchored identities
    /// staked in any of them that are missing from the cache (evicted while
    /// not staked, or never applied) are applied again from the chunks
    /// gossip holds, as [`Self::update_anchors`] does, instead of waiting for
    /// the publisher's hourly refresh.
    pub(crate) fn update_staked_nodes(
        &mut self,
        cluster_info: &ClusterInfo,
        current: Arc<HashMap<Pubkey, u64>>,
        others: Vec<Arc<HashMap<Pubkey, u64>>>,
    ) {
        // The other epochs first: `set_staked_nodes` evicts against all.
        let others_changed = self.set_other_epochs_staked_nodes(others);
        let current_changed = self.set_staked_nodes(current);
        if current_changed || others_changed || !self.chunk_origins_set {
            // External audit L4: gossip keeps ML-DSA binding and attestation
            // chunks of these origins only (also below 500 staked nodes).
            cluster_info.set_mldsa_chunk_origins(self.staked_in_any_epoch());
            self.chunk_origins_set = true;
        }
        if current_changed || others_changed {
            self.apply_missing_bindings(cluster_info);
        }
    }

    /// The identities staked in the current, previous or next epoch.
    fn staked_in_any_epoch(&self) -> HashSet<Pubkey> {
        self.staked
            .iter()
            .chain(&self.other_epochs_staked)
            .flat_map(|nodes| nodes.iter())
            .filter(|(_, stake)| **stake > 0)
            .map(|(identity, _)| *identity)
            .collect()
    }

    /// MF-2 review S3: apply the gossip binding chunks of anchored identities
    /// staked this epoch, the previous or the next one, whose binding the
    /// cache does not hold.
    fn apply_missing_bindings(&mut self, cluster_info: &ClusterInfo) {
        if !cluster_info.mldsa_identity_binding_active() {
            return;
        }
        let missing: Vec<Pubkey> = {
            let cache = self.cache.read().unwrap();
            self.anchors
                .keys()
                .filter(|identity| cache.get(identity).is_none())
                .filter(|identity| self.staked.is_some() && self.is_staked_in_any_epoch(identity))
                .copied()
                .collect()
        };
        for identity in missing {
            let chunks = cluster_info.get_mldsa_identity_binding_chunks(&identity);
            if !chunks.is_empty() {
                self.apply(&identity, &chunks);
            }
        }
    }

    /// Review 15 M1: whether `identity` has stake in the current epoch (true
    /// before the staked nodes are known).
    fn is_staked(&self, identity: &Pubkey) -> bool {
        self.staked
            .as_ref()
            .is_none_or(|staked| staked.get(identity).is_some_and(|stake| *stake > 0))
    }

    /// Drop cached bindings of identities that are no longer staked
    /// (gossip binding values are staked-only), so the cache never fills
    /// up with identities that left.
    pub(crate) fn evict_unstaked(&mut self, is_staked: impl Fn(&Pubkey) -> bool) {
        let dropped = self.cache.write().unwrap().retain_identities(is_staked);
        if !dropped.is_empty() {
            info!(
                "ML-DSA identity bindings evicted: {} identities no longer staked",
                dropped.len()
            );
        }
    }

    /// The configured key to publish for `identity`: the one anchored on
    /// chain for it (so during a rotation with `--mldsa-identity-next`, the
    /// next key once the rotation is on chain), else the first.
    fn publish_index(&self, identity: &Pubkey) -> usize {
        self.anchors
            .get(identity)
            .and_then(|anchors| {
                self.keys.iter().position(|key| {
                    anchors
                        .iter()
                        .any(|a| a.matches(identity, key.level(), key.public_key()))
                })
            })
            .unwrap_or(0)
    }

    pub(crate) fn run_once(&mut self, cluster_info: &ClusterInfo, active: bool, now: Instant) {
        if active != cluster_info.mldsa_identity_binding_active() {
            info!("enable_mldsa_identity_binding active: {active}");
        }
        cluster_info.set_mldsa_identity_binding_active(active);
        if !active {
            return;
        }
        self.publish(cluster_info, now);
        self.ingest(cluster_info);
    }

    fn publish(&mut self, cluster_info: &ClusterInfo, now: Instant) {
        let identity = cluster_info.id();
        let index = self.publish_index(&identity);
        let Some(key) = self.keys.get(index).cloned() else {
            return;
        };
        let commitment = key.commitment();
        let fresh = match &self.published {
            Some(p) if p.identity == identity && p.commitment == commitment => {
                if now.saturating_duration_since(p.pushed_at) < self.refresh_interval {
                    return;
                }
                false
            }
            _ => true,
        };
        let encoded = if fresh {
            match index {
                0 => MlDsaIdentityBinding::new(identity, &key, timestamp()),
                // The next key, anchored now: a rotation binding endorsed by
                // the previous key, which peers that pinned it accept.
                _ => MlDsaIdentityBinding::new_rotation(identity, &key, &self.keys[0], timestamp()),
            }
            .encode()
        } else {
            self.published
                .take()
                .expect("refresh of a published binding")
                .encoded
        };
        match cluster_info.push_mldsa_identity_binding(&encoded) {
            Ok(num_chunks) => {
                if fresh {
                    info!(
                        "published ML-DSA identity binding {} for {} ({} bytes, {num_chunks} \
                         chunks)",
                        key.short(),
                        short_pubkey(&identity),
                        encoded.len()
                    );
                } else {
                    debug!("refreshed ML-DSA identity binding ({num_chunks} chunks)");
                }
                self.published = Some(Published {
                    identity,
                    commitment,
                    encoded,
                    pushed_at: now,
                });
            }
            Err(e) => warn!("ML-DSA identity binding not published: {e}"),
        }
    }

    /// Gap 7: `identity`'s anchored key, if its gossip binding (in the
    /// cache) opens its on-chain anchor.
    fn anchored_key(&self, identity: &Pubkey) -> Option<(x1_mldsa_identity::Level, Arc<Vec<u8>>)> {
        let cache = self.cache.read().unwrap();
        let bound = cache.get(identity)?;
        self.anchors
            .get(identity)?
            .iter()
            .any(|a| a.matches(identity, bound.level, &bound.public_key))
            .then(|| (bound.level, bound.public_key.clone()))
    }

    /// Gap 7: run the CRDS attestations once (`active`:
    /// `enable_mldsa_crds_attestation` and the binding gate on the root
    /// bank).
    pub(crate) fn run_attestations(
        &mut self,
        cluster_info: &ClusterInfo,
        active: bool,
        genesis_hash: &[u8; 32],
        now: Instant,
    ) {
        if active != cluster_info.mldsa_crds_attestation_active() {
            info!("enable_mldsa_crds_attestation active: {active}");
        }
        cluster_info.set_mldsa_crds_attestation_active(active);
        if !active {
            self.attested.clear();
            self.attested_origins.clear();
            self.checkable_origins.clear();
            return;
        }
        // SIGAUDIT GD5: fail closed. Every staked anchored origin's
        // ContactInfo and SnapshotHashes need an attestation, whether or not
        // its gossip binding has arrived here (a forger who keeps the binding
        // from assembling now only delays the origin's values, instead of
        // getting its own accepted). Review 15 M1: an anchored origin
        // without stake in the current epoch is not attested (its binding
        // and attestation chunks are not kept by staked-only gossip), so its
        // values stay Ed25519 only.
        let origins: HashSet<Pubkey> = self
            .anchors
            .keys()
            .filter(|identity| self.is_staked(identity))
            .copied()
            .collect();
        if origins != self.attested_origins {
            cluster_info.set_mldsa_attested_origins(origins.clone());
            self.attested_origins = origins;
        }
        // Attestations of origins whose key just became known (binding
        // arrived, or restored) may have arrived before: look at them again.
        let checkable: HashSet<Pubkey> = self
            .attested_origins
            .iter()
            .filter(|identity| self.anchored_key(identity).is_some())
            .copied()
            .collect();
        for origin in checkable.difference(&self.checkable_origins) {
            for kind in ATTESTED_KINDS {
                self.apply_attestation(cluster_info, genesis_hash, origin, kind);
            }
        }
        self.checkable_origins = checkable;
        self.publish_attestations(cluster_info, genesis_hash, now);
        for (origin, kind) in
            cluster_info.get_mldsa_crds_attestation_origins(&mut self.attestation_cursor)
        {
            self.apply_attestation(cluster_info, genesis_hash, &origin, kind);
        }
    }

    /// SIGAUDIT NC2: whether this node attests its own values as `identity`
    /// (its key is anchored for it).
    pub(crate) fn attests_own(&self, identity: &Pubkey) -> bool {
        // Review 15 M1: only a staked origin is attested by its peers.
        self.is_staked(identity) && self.own_anchored_key(identity).is_some()
    }

    /// This node's key anchored on chain for `identity`, if any.
    fn own_anchored_key(&self, identity: &Pubkey) -> Option<Arc<MlDsaIdentityKeypair>> {
        let key = self.keys.get(self.publish_index(identity))?;
        self.anchors
            .get(identity)?
            .iter()
            .any(|a| a.matches(identity, key.level(), key.public_key()))
            .then(|| key.clone())
    }

    /// Gap 8: the peer attestation state while `active`
    /// (`enable_mldsa_peer_attestation` and the binding gate): this node's
    /// anchored key, and the committee of the staked identities whose
    /// gossip binding opens their on-chain anchor. MF-2: the committee also
    /// lists the staked identities anchored on chain whose binding has not
    /// arrived; they must attest too and are refused until it arrives
    /// (fail closed, as gossip since SIGAUDIT GD5). Review M1: so do the
    /// anchored identities staked in the previous or the next epoch only
    /// (members and total stake stay the current epoch's); review M2: those
    /// whose binding is held are verified against it.
    pub(crate) fn peer_attestation_config(
        &self,
        active: bool,
        identity: Pubkey,
        genesis_hash: [u8; 32],
        staked_nodes: impl IntoIterator<Item = (Pubkey, u64)>,
    ) -> Option<PeerAttestationConfig> {
        active.then(|| {
            let cache = self.cache.read().unwrap();
            // MF-2 test hook (feature `x1-test-hooks`, off by default; empty
            // otherwise): bindings hidden as if they had not arrived.
            let mut committee = Committee::from_identity_cache_hiding(
                staked_nodes,
                &cache,
                x1_mldsa_pq::test_hooks::unknown_bindings(),
            );
            for staked in &self.other_epochs_staked {
                committee.record_other_epoch(
                    staked.iter().map(|(identity, stake)| (*identity, *stake)),
                    &cache,
                    x1_mldsa_pq::test_hooks::unknown_bindings(),
                );
            }
            drop(cache);
            PeerAttestationConfig {
                genesis_hash,
                identity,
                key: self.own_anchored_key(&identity),
                committee,
            }
        })
    }

    /// Gap 8, phase 3: the server attestation state, while
    /// `enable_mldsa_server_attestation` (activated in `activated_epoch`) and
    /// the binding gate are active. Servers attest to the staked identities
    /// of this epoch and the next; clients require attestations
    /// [`SERVER_ATTESTATION_GRACE_EPOCHS`] after the activation epoch.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn server_attestation_config(
        &self,
        active: bool,
        activated_epoch: Option<u64>,
        root_epoch: u64,
        identity: Pubkey,
        genesis_hash: [u8; 32],
        staked_nodes: &HashMap<Pubkey, u64>,
        next_epoch_staked_nodes: Option<&HashMap<Pubkey, u64>>,
    ) -> Option<ServerAttestationConfig> {
        let activated_epoch = activated_epoch.filter(|_| active)?;
        let staked = |nodes: &HashMap<Pubkey, u64>| {
            nodes
                .iter()
                .filter(|(_, stake)| **stake > 0)
                .map(|(identity, _)| *identity)
                .collect::<Vec<_>>()
        };
        let mut attested_clients: HashSet<Pubkey> = staked(staked_nodes).into_iter().collect();
        if let Some(next) = next_epoch_staked_nodes {
            attested_clients.extend(staked(next));
        }
        Some(ServerAttestationConfig {
            peer: self.peer_attestation_config(
                true,
                identity,
                genesis_hash,
                staked_nodes
                    .iter()
                    .map(|(identity, stake)| (*identity, *stake)),
            )?,
            attested_clients,
            enforce: root_epoch >= activated_epoch.saturating_add(SERVER_ATTESTATION_GRACE_EPOCHS),
        })
    }

    /// Gap 7: sign and push this node's ContactInfo and SnapshotHashes
    /// whenever their content changes (and every refresh interval), with
    /// the key anchored for this identity only (peers check the anchor).
    /// PR4 e2e M3: the content is this node's own (`my_contact_info`, the
    /// SnapshotHashes it last pushed), and only while gossip holds the same
    /// (`ClusterInfo::own_mldsa_attested_content`): a value of this identity
    /// received from the network is never signed, whether or not this
    /// identity is an attested origin yet (empty set right after a restart;
    /// staked in the next epoch only).
    fn publish_attestations(
        &mut self,
        cluster_info: &ClusterInfo,
        genesis_hash: &[u8; 32],
        now: Instant,
    ) {
        let identity = cluster_info.id();
        let Some(key) = self.own_anchored_key(&identity) else {
            return;
        };
        for kind in ATTESTED_KINDS {
            let Some(content) = cluster_info.own_mldsa_attested_content(kind) else {
                continue;
            };
            let value_hash = crds_value_hash(kind, &content);
            if let Some(p) = self.attested.get(&kind)
                && p.identity == identity
                && p.value_hash == value_hash
                && now.saturating_duration_since(p.pushed_at) < self.refresh_interval
            {
                continue;
            }
            let attestation =
                CrdsAttestation::sign(&key, genesis_hash, identity, kind, timestamp(), &content);
            match cluster_info.push_mldsa_crds_attestation(kind, &attestation.encode()) {
                Ok(num_chunks) => {
                    debug!("pushed ML-DSA attestation of own {kind:?} ({num_chunks} chunks)");
                    self.attested.insert(
                        kind,
                        PublishedAttestation {
                            identity,
                            value_hash,
                            pushed_at: now,
                        },
                    );
                }
                Err(e) => warn!("ML-DSA attestation of own {kind:?} not pushed: {e}"),
            }
        }
    }

    /// Gap 7: assemble, verify against the origin's anchored key and record
    /// the attestation chunks held for (`origin`, `kind`).
    fn apply_attestation(
        &self,
        cluster_info: &ClusterInfo,
        genesis_hash: &[u8; 32],
        origin: &Pubkey,
        kind: CrdsKind,
    ) {
        let Some((level, public_key)) = self.anchored_key(origin) else {
            return;
        };
        let chunks = cluster_info.get_mldsa_crds_attestation_chunks(origin, kind);
        let Some(encoded) = x1_mldsa_identity::chunks::assemble(&chunks) else {
            return;
        };
        let attestation = match CrdsAttestation::decode(&encoded) {
            Ok(a) if a.origin == *origin && a.kind == kind => a,
            Ok(_) => {
                warn!(
                    "ML-DSA attestation relayed by {} names another origin or kind",
                    short_pubkey(origin)
                );
                return;
            }
            Err(e) => {
                warn!(
                    "malformed ML-DSA attestation of {}: {e:?}",
                    short_pubkey(origin)
                );
                return;
            }
        };
        // SIGAUDIT GD5, external audit L5: no attestation older than the age
        // bound or more than a minute ahead.
        if attestation_outside_window(attestation.wallclock, timestamp()) {
            debug!(
                "ML-DSA attestation of {kind:?} of {} too old or future-dated",
                short_pubkey(origin)
            );
            return;
        }
        match attestation.verify_signature(genesis_hash, level, &public_key) {
            Ok(()) => {
                if cluster_info.record_mldsa_crds_attestation(
                    *origin,
                    kind,
                    attestation.wallclock,
                    attestation.value_hash,
                ) {
                    debug!(
                        "verified ML-DSA attestation of {kind:?} of {}",
                        short_pubkey(origin)
                    );
                }
            }
            Err(e) => warn!(
                "ML-DSA attestation of {kind:?} of {} refused: {e:?}",
                short_pubkey(origin)
            ),
        }
    }

    fn ingest(&mut self, cluster_info: &ClusterInfo) {
        for origin in cluster_info.get_mldsa_identity_binding_origins(&mut self.cursor) {
            // MF-2 review M3: an identity staked in no epoch is not cached
            // (the cursor moves past it; if it becomes staked and is
            // anchored, `apply_missing_bindings` brings its binding in).
            if !self.is_staked_in_any_epoch(&origin) {
                continue;
            }
            let chunks = cluster_info.get_mldsa_identity_binding_chunks(&origin);
            self.apply(&origin, &chunks);
        }
    }

    fn apply(&mut self, origin: &Pubkey, chunks: &[x1_mldsa_identity::chunks::BindingChunk]) {
        let origin = *origin;
        {
            let result = self.cache.write().unwrap().insert_chunks(&origin, chunks);
            match result {
                Ok(update) => {
                    let cache = self.cache.read().unwrap();
                    let bound = cache.get(&origin).expect("just inserted");
                    let what = match update {
                        CacheUpdate::New => "verified",
                        CacheUpdate::Rotated => "rotated",
                        CacheUpdate::Refreshed => {
                            debug!(
                                "ML-DSA identity binding of {} refreshed",
                                short_pubkey(&origin)
                            );
                            return;
                        }
                    };
                    info!(
                        "{what} ML-DSA identity binding: {} -> {}",
                        short_pubkey(&origin),
                        short_key(bound.level, &bound.public_key)
                    );
                }
                // A refresh of a known binding, or chunks still arriving.
                Err(IdentityError::Stale) => (),
                Err(IdentityError::Malformed("incomplete chunk set")) => (),
                Err(e) => warn!(
                    "ML-DSA identity binding of {} refused: {e}",
                    short_pubkey(&origin)
                ),
            }
        }
    }
}

pub struct MlDsaIdentityService {
    thread_hdl: JoinHandle<()>,
}

impl MlDsaIdentityService {
    pub fn new(
        cluster_info: Arc<ClusterInfo>,
        bank_forks: Arc<RwLock<BankForks>>,
        keys: Vec<Arc<MlDsaIdentityKeypair>>,
        cache: Arc<RwLock<MlDsaIdentityCache>>,
        peer_attestation: Arc<MlDsaPeerAttestation>,
        repair_sessions: Arc<MlDsaRepairSessions>,
        bindings_path: Option<PathBuf>,
        exit: Arc<AtomicBool>,
    ) -> Self {
        if x1_mldsa_pq::test_hooks::ENABLED {
            warn!(
                "x1-test-hooks compiled in: the test hooks ({}, {}, {}) are honored; never use \
                 this build outside a local test cluster",
                x1_mldsa_pq::test_hooks::UNKNOWN_BINDINGS_ENV,
                x1_mldsa_pq::test_hooks::SKIP_CLIENT_ATTESTATION_ENV,
                x1_mldsa_pq::test_hooks::DROP_TURBINE_FIRST_SLOT_ENV,
            );
        }
        let mut state = State::new(keys, cache);
        if let Some(path) = bindings_path {
            state = state.with_persistence(path);
        }
        let mut anchors_slot = u64::MAX;
        let mut pins_slot = u64::MAX;
        let mut last_report = Instant::now();
        let mut peer_readiness = PeerAttestationReadiness::default();
        let thread_hdl = Builder::new()
            .name("solMlDsaIdent".to_string())
            .spawn(move || {
                while !exit.load(Ordering::Relaxed) {
                    // NF1: before the keys and the identity this pass's
                    // attestation answer is computed from.
                    let identity_generation = cluster_info.mldsa_identity_generation();
                    let root_bank = bank_forks.read().unwrap().root_bank();
                    let active = root_bank
                        .feature_set
                        .is_active(&feature_set::enable_mldsa_identity_binding::id());
                    // SIGAUDIT NC6: the keys may have been replaced at run
                    // time (admin RPC `setMldsaIdentity` swaps the slot
                    // signer, which every other ML-DSA user reads).
                    if let Some(signer) = cluster_info.mldsa_slot_signer().read().unwrap().as_ref()
                    {
                        state.set_keys(signer.keys.clone());
                    }
                    // Review 15 M1: the staked set before the attested set.
                    // MF-2 review M1: the Votor peer list also admits the
                    // previous (trailing) and the next epoch's stakers;
                    // review M2: their bindings are kept; review S3: missing
                    // bindings are applied again when the sets change.
                    state.update_staked_nodes(
                        &cluster_info,
                        root_bank.current_epoch_staked_nodes(),
                        [
                            root_bank.epoch().checked_sub(1),
                            root_bank.epoch().checked_add(1),
                        ]
                        .into_iter()
                        .flatten()
                        .filter_map(|epoch| root_bank.epoch_staked_nodes(epoch))
                        .collect(),
                    );
                    state.run_once(&cluster_info, active, Instant::now());
                    // Gap 7: CRDS attestations need the binding gate too
                    // (the anchored key comes from the binding).
                    let attestation_active = active
                        && root_bank
                            .feature_set
                            .is_active(&feature_set::enable_mldsa_crds_attestation::id());
                    state.run_attestations(
                        &cluster_info,
                        attestation_active,
                        &root_bank.genesis_hash().to_bytes(),
                        Instant::now(),
                    );
                    // SIGAUDIT NC2: attestations of a duplicate instance are
                    // checked against this genesis hash; GD5: the anchored
                    // bindings are saved.
                    cluster_info.set_mldsa_genesis_hash(root_bank.genesis_hash().to_bytes());
                    state.persist(Instant::now());
                    if root_bank.slot() != anchors_slot {
                        anchors_slot = root_bank.slot();
                        let anchors = if root_bank
                            .feature_set
                            .is_active(&feature_set::enable_mldsa_identity_anchor::id())
                        {
                            onchain_anchors(
                                &root_bank.vote_accounts(),
                                [
                                    Some(root_bank.epoch()),
                                    root_bank.epoch().checked_add(1),
                                    root_bank.epoch().checked_sub(1),
                                ]
                                .map(|epoch| {
                                    epoch.and_then(|epoch| root_bank.epoch_vote_accounts(epoch))
                                }),
                                root_bank
                                    .feature_set
                                    .is_active(&feature_set::require_mldsa_identity_anchor::id()),
                            )
                        } else {
                            HashMap::new()
                        };
                        state.update_anchors(&cluster_info, anchors);
                    }
                    // SIGAUDIT NC2: whether this node attests its own
                    // ContactInfo. MF-1: after the anchors are loaded, so the
                    // first pass states it (and ends the startup hold of
                    // duplicate ContactInfos) with the anchors of this bank.
                    // NF1: not applied if the identity or the keys changed
                    // during the pass (a hold armed by set-identity stays).
                    cluster_info.set_mldsa_attests_own_contact_info(
                        attestation_active && state.attests_own(&cluster_info.id()),
                        identity_generation,
                    );
                    // Gap 8: the peer attestation state of the QUIC paths
                    // (it needs the binding gate: peers' keys come from it).
                    let peer_active = active
                        && root_bank
                            .feature_set
                            .is_active(&feature_set::enable_mldsa_peer_attestation::id());
                    if peer_active != peer_attestation.is_active() {
                        info!("enable_mldsa_peer_attestation active: {peer_active}");
                        if peer_active && !attestation_active {
                            warn!(
                                "X1 peer attestation readiness: enable_mldsa_crds_attestation is \
                                 not active, so no stake shows it can attest: peer attestation \
                                 refusals are not enforced (counted, served as upstream)"
                            );
                        }
                    }
                    let staked_nodes = root_bank.current_epoch_staked_nodes();
                    // Section 3 item 2: refusals are enforced only once
                    // enough stake shows it can attest (gap 7). Without the
                    // CRDS attestation gate nothing shows it: never.
                    let server_gate = active
                        && root_bank
                            .feature_set
                            .is_active(&feature_set::enable_mldsa_server_attestation::id());
                    // Review r1 S5: the share is measured whenever the CRDS
                    // attestation gate is active, so operators can read it
                    // (`peer_attesting_stake_bps`) before activating the
                    // peer gates; the hysteresis runs only under them.
                    let bps = if attestation_active {
                        let me = cluster_info.id();
                        let attests_own = state.attests_own(&me);
                        attesting_stake_bps(staked_nodes.iter(), |identity| {
                            if *identity == me {
                                attests_own
                            } else {
                                cluster_info
                                    .mldsa_crds_attestation(identity, CrdsKind::ContactInfo)
                                    .is_some()
                            }
                        })
                    } else {
                        0
                    };
                    if peer_active || server_gate {
                        match peer_readiness.update(bps, Instant::now()) {
                            Some(true) => info!(
                                "X1 peer attestation readiness: {}.{:02}% of the stake attests \
                                 (CRDS), at least {}% for {}s: peer attestation refusals are \
                                 enforced",
                                bps / 100,
                                bps % 100,
                                PEER_ATTESTATION_READY_BPS / 100,
                                PEER_ATTESTATION_READY_HOLD.as_secs(),
                            ),
                            Some(false) => warn!(
                                "X1 peer attestation readiness: {}.{:02}% of the stake attests \
                                 (CRDS), under {}%: peer attestation refusals are no longer \
                                 enforced (counted, served as upstream)",
                                bps / 100,
                                bps % 100,
                                PEER_ATTESTATION_UNREADY_BPS / 100,
                            ),
                            None => (),
                        }
                    } else {
                        peer_readiness = PeerAttestationReadiness {
                            bps,
                            ..PeerAttestationReadiness::default()
                        };
                    }
                    peer_attestation.set_readiness_pending(!peer_readiness.ready);
                    peer_attestation.set(
                        state.peer_attestation_config(
                            peer_active,
                            cluster_info.id(),
                            root_bank.genesis_hash().to_bytes(),
                            staked_nodes
                                .iter()
                                .map(|(identity, stake)| (*identity, *stake)),
                        ),
                    );
                    // Gap 8, phase 3: server attestations, under their own
                    // gate (and the binding gate).
                    let server_config = state.server_attestation_config(
                        active,
                        root_bank
                            .feature_set
                            .activated_slot(&feature_set::enable_mldsa_server_attestation::id())
                            .map(|slot| root_bank.epoch_schedule().get_epoch(slot)),
                        root_bank.epoch(),
                        cluster_info.id(),
                        root_bank.genesis_hash().to_bytes(),
                        &staked_nodes,
                        root_bank
                            .epoch_staked_nodes(root_bank.epoch().saturating_add(1))
                            .as_deref(),
                    );
                    let server_active = server_config.is_some();
                    if server_active != peer_attestation.server_config().is_some() {
                        info!("enable_mldsa_server_attestation active: {server_active}");
                    }
                    peer_attestation.set_server(server_config);
                    // Gap 8, phase 3: the hybrid key exchange of every QUIC
                    // endpoint (no keys: the gate alone).
                    let hybrid_kex = root_bank
                        .feature_set
                        .is_active(&feature_set::enable_mlkem_hybrid_kex::id());
                    // SIGAUDIT GD7: TPU identity pins (at most once per
                    // root) and hybrid-only clients.
                    let tpu_pin = server_active
                        && root_bank
                            .feature_set
                            .is_active(&feature_set::require_mldsa_tpu_identity::id());
                    solana_tls_utils::x1_hybrid_kex::set_required(tpu_pin);
                    if !tpu_pin {
                        pins_slot = u64::MAX;
                        peer_attestation.set_expected_identities(None::<Vec<_>>);
                    } else if pins_slot != root_bank.slot()
                        && let Some(config) = peer_attestation.config()
                    {
                        pins_slot = root_bank.slot();
                        let pairs: Vec<(Pubkey, std::net::SocketAddr)> = staked_nodes
                            .keys()
                            .filter(|identity| config.expects(identity))
                            .flat_map(|identity| {
                                cluster_info
                                    .lookup_contact_info(identity, |node| {
                                        [
                                            node.tpu(Protocol::QUIC),
                                            node.tpu_forwards(Protocol::QUIC),
                                            node.tpu_vote(Protocol::QUIC),
                                        ]
                                    })
                                    .into_iter()
                                    .flatten()
                                    .flatten()
                                    .map(|addr| (*identity, addr))
                                    .collect::<Vec<_>>()
                            })
                            .collect();
                        peer_attestation.set_expected_identities(Some(pairs));
                    }
                    if hybrid_kex != solana_tls_utils::x1_hybrid_kex::is_enabled() {
                        info!("enable_mlkem_hybrid_kex active: {hybrid_kex}");
                        solana_tls_utils::x1_hybrid_kex::set_enabled(hybrid_kex);
                    }
                    // Gap 9: the repair sessions, the same state under their
                    // own gate.
                    let repair_active = active
                        && root_bank
                            .feature_set
                            .is_active(&feature_set::enable_mldsa_repair_sessions::id());
                    if repair_active != repair_sessions.is_active() {
                        info!("enable_mldsa_repair_sessions active: {repair_active}");
                    }
                    // Gap 9, phase 3: ping gating of session grants, under
                    // its own gate (with the sessions').
                    let repair_ping = repair_active
                        && root_bank
                            .feature_set
                            .is_active(&feature_set::enable_mldsa_repair_ping::id());
                    if repair_ping != repair_sessions.is_ping_gating() {
                        info!("enable_mldsa_repair_ping active: {repair_ping}");
                    }
                    repair_sessions.set_ping_gating(repair_ping);
                    // SIGAUDIT GD10: anchored requesters' Ed25519 pongs.
                    repair_sessions.set_refuse_ed25519_pong(
                        repair_ping
                            && root_bank
                                .feature_set
                                .is_active(&feature_set::require_mldsa_repair_pong::id()),
                    );
                    repair_sessions.set(
                        state.peer_attestation_config(
                            repair_active,
                            cluster_info.id(),
                            root_bank.genesis_hash().to_bytes(),
                            staked_nodes
                                .iter()
                                .map(|(identity, stake)| (*identity, *stake)),
                        ),
                    );
                    // Review 2 nit: the gap 7, 8 and 9 counters as
                    // datapoints (only while one of the gates is active;
                    // R2-M3: the binding gate counts, for the readiness
                    // measure before `enable_mldsa_peer_attestation`).
                    if (active
                        || attestation_active
                        || peer_active
                        || repair_active
                        || server_active
                        || hybrid_kex)
                        && last_report.elapsed() >= REPORT_INTERVAL
                    {
                        last_report = Instant::now();
                        // Review R2-M3 readiness: from the committee the peer
                        // gate uses, also while that gate is off (what an
                        // operator checks before activating it).
                        let readiness = peer_attestation
                            .config()
                            .or_else(|| {
                                state
                                    .peer_attestation_config(
                                        active,
                                        cluster_info.id(),
                                        root_bank.genesis_hash().to_bytes(),
                                        staked_nodes
                                            .iter()
                                            .map(|(identity, stake)| (*identity, *stake)),
                                    )
                                    .map(Arc::new)
                            })
                            .map_or((0, 0), |config| readiness_bps(&config.committee));
                        report_counters(
                            &cluster_info,
                            &peer_attestation,
                            &repair_sessions,
                            readiness,
                            &peer_readiness,
                        );
                    }
                    thread::sleep(POLL_INTERVAL);
                }
            })
            .unwrap();
        Self { thread_hdl }
    }

    pub fn join(self) -> thread::Result<()> {
        self.thread_hdl.join()
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_gossip::{
            contact_info::ContactInfo,
            crds::GossipRoute,
            crds_data::{CrdsData, MlDsaIdentityBindingChunk},
            crds_value::CrdsValue,
        },
        solana_keypair::Keypair,
        solana_net_utils::SocketAddrSpace,
        solana_signer::Signer,
        x1_mldsa_identity::{Level, chunks},
        x1_mldsa_program::identity_anchor::AnchorRecord,
    };

    fn new_cluster_info(keypair: Arc<Keypair>) -> ClusterInfo {
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
        ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified)
    }

    fn key(level: Level, seed: u8) -> Arc<MlDsaIdentityKeypair> {
        Arc::new(MlDsaIdentityKeypair::from_seed(level, &[seed; 32]).unwrap())
    }

    fn num_chunks_in_crds(cluster_info: &ClusterInfo) -> usize {
        cluster_info
            .get_mldsa_identity_binding_origins(&mut Cursor::default())
            .iter()
            .map(|origin| cluster_info.get_mldsa_identity_binding_chunks(origin).len())
            .sum()
    }

    /// Chunk values of `binding`, signed in gossip by `signer`.
    fn chunk_values(signer: &Keypair, binding: &MlDsaIdentityBinding) -> Vec<CrdsValue> {
        chunks::split(&binding.encode(), timestamp())
            .unwrap()
            .into_iter()
            .map(|c| {
                let data = CrdsData::MlDsaIdentityBindingChunk(
                    MlDsaIdentityBindingChunk::from_chunk(signer.pubkey(), c),
                );
                CrdsValue::new(data, signer)
            })
            .collect()
    }

    fn insert(cluster_info: &ClusterInfo, values: Vec<CrdsValue>) {
        let mut crds = cluster_info.gossip.crds.write();
        for v in values {
            crds.insert(v, timestamp(), GossipRoute::LocalMessage)
                .unwrap();
        }
    }

    /// MF-1: a validator started with `--mldsa-identity` holds duplicate
    /// ContactInfos from before gossip starts (`Validator::new`) until the
    /// identity service's first pass, which states the gate and anchor state
    /// after loading the anchors. With the gate on and its own key anchored,
    /// there is no moment, from gossip's start on, in which an unattested
    /// duplicate ContactInfo would stop the node; with the gate off, the
    /// first pass ends the hold (the existing, upstream behavior).
    #[test]
    fn mf1_first_pass_states_the_duplicate_instance_state() {
        agave_logger::setup();
        for gate in [true, false] {
            let node = Arc::new(Keypair::new());
            let own = key(Level::MlDsa44, 1);
            let solana_runtime::genesis_utils::GenesisConfigInfo {
                mut genesis_config,
                voting_keypair,
                ..
            } = solana_runtime::genesis_utils::create_genesis_config_with_leader(
                1_000_000_000,
                &node.pubkey(),
                1_000_000,
            );
            solana_runtime::genesis_utils::anchor_genesis_vote_account(
                &mut genesis_config,
                &voting_keypair.pubkey(),
                own.level().as_u8(),
                own.public_key(),
            )
            .unwrap();
            // The binding and anchor gates are on; the CRDS attestation gate
            // (an X1 opt-in feature) as `gate`.
            for feature in [
                feature_set::enable_mldsa_identity_binding::id(),
                feature_set::enable_mldsa_identity_anchor::id(),
            ]
            .into_iter()
            .chain(gate.then(feature_set::enable_mldsa_crds_attestation::id))
            {
                solana_runtime::genesis_utils::activate_feature(&mut genesis_config, feature);
            }
            let bank = solana_runtime::bank::Bank::new_for_tests(&genesis_config);
            let bank_forks = BankForks::new_rw_arc(bank);
            let cluster_info = Arc::new(new_cluster_info(node.clone()));
            // As `Validator::new`, before gossip starts.
            cluster_info.hold_duplicate_instances_until_mldsa_state_known();
            cluster_info.set_mldsa_slot_signer(Some(
                solana_gossip::cluster_info::MlDsaSlotSigner {
                    keys: vec![own.clone()],
                    vote_account: voting_keypair.pubkey(),
                },
            ));
            let exit = Arc::new(AtomicBool::new(false));
            let service = MlDsaIdentityService::new(
                cluster_info.clone(),
                bank_forks,
                vec![own.clone()],
                Arc::new(RwLock::new(MlDsaIdentityCache::new())),
                Arc::new(MlDsaPeerAttestation::default()),
                Arc::new(MlDsaRepairSessions::default()),
                None,
                exit.clone(),
            );
            // Sample well past the first and second passes.
            let start = Instant::now();
            let mut not_held = 0;
            while start.elapsed() < POLL_INTERVAL * 5 / 2 {
                if !cluster_info.holds_unattested_duplicate_instances() {
                    not_held += 1;
                }
                thread::sleep(Duration::from_millis(1));
            }
            exit.store(true, Ordering::Relaxed);
            service.join().unwrap();
            if gate {
                assert_eq!(not_held, 0, "an unattested duplicate stops the node");
            } else {
                assert!(!cluster_info.holds_unattested_duplicate_instances());
            }
        }
    }

    #[test]
    fn load_identity_key_checks_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id.json");
        let k = MlDsaIdentityKeypair::generate(Level::MlDsa87).unwrap();
        k.write_key_file(&path, false).unwrap();
        let loaded = load_identity_key(&path).unwrap();
        assert_eq!(loaded.public_key(), k.public_key());
        // An Ed25519 keypair file is not an ML-DSA identity key.
        let ed = dir.path().join("ed.json");
        solana_keypair::write_keypair_file(&Keypair::new(), &ed).unwrap();
        assert!(load_identity_key(&ed).is_err());
        assert!(load_identity_key(&dir.path().join("missing.json")).is_err());
    }

    #[test]
    fn gate_off_nothing_is_produced() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let mut state = State::new(vec![key(Level::MlDsa87, 1)], cache.clone());
        state.run_once(&cluster_info, false, Instant::now());
        assert!(!cluster_info.mldsa_identity_binding_active());
        cluster_info.flush_push_queue();
        assert_eq!(num_chunks_in_crds(&cluster_info), 0);
        // Pushing directly is refused while the gate is off.
        let b = MlDsaIdentityBinding::new(node.pubkey(), &key(Level::MlDsa87, 1), 1);
        assert_eq!(cluster_info.push_mldsa_identity_binding(&b.encode()), Ok(0));
        cluster_info.flush_push_queue();
        assert_eq!(num_chunks_in_crds(&cluster_info), 0);
        assert!(cache.read().unwrap().is_empty());
    }

    #[test]
    fn gate_on_publishes_and_verifies_own_and_peer_bindings() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let own = key(Level::MlDsa87, 1);
        let mut state = State::new(vec![own.clone()], cache.clone());
        let t0 = Instant::now();
        state.run_once(&cluster_info, true, t0);
        assert!(cluster_info.mldsa_identity_binding_active());
        cluster_info.flush_push_queue();
        assert_eq!(num_chunks_in_crds(&cluster_info), 8);
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&node.pubkey())
                .unwrap()
                .commitment,
            own.commitment()
        );

        // A peer's ML-DSA-44 binding arrives through gossip.
        let peer = Keypair::new();
        let peer_key = key(Level::MlDsa44, 2);
        let binding = MlDsaIdentityBinding::new(peer.pubkey(), &peer_key, 10);
        let values = chunk_values(&peer, &binding);
        assert_eq!(values.len(), 4);
        insert(&cluster_info, values[..3].to_vec());
        state.run_once(&cluster_info, true, t0);
        assert!(cache.read().unwrap().get(&peer.pubkey()).is_none());
        insert(&cluster_info, values[3..].to_vec());
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            cache.read().unwrap().get(&peer.pubkey()).unwrap().level,
            Level::MlDsa44
        );

        // Somebody who can sign as the peer (Ed25519) re-binds it to their own
        // ML-DSA key with a newer binding: refused, the pin stays.
        let forged = MlDsaIdentityBinding::new(peer.pubkey(), &key(Level::MlDsa87, 3), 20);
        insert(&cluster_info, chunk_values(&peer, &forged));
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&peer.pubkey())
                .unwrap()
                .commitment,
            peer_key.commitment()
        );

        // A binding relayed under another node's gossip signature is refused.
        let other = Keypair::new();
        let stolen = MlDsaIdentityBinding::new(peer.pubkey(), &peer_key, 30);
        insert(&cluster_info, chunk_values(&other, &stolen));
        state.run_once(&cluster_info, true, t0);
        assert!(cache.read().unwrap().get(&other.pubkey()).is_none());

        // The peer rotates with its pinned key's signature: accepted.
        let next = key(Level::MlDsa87, 4);
        let rotated = MlDsaIdentityBinding::new_rotation(peer.pubkey(), &next, &peer_key, 40);
        insert(&cluster_info, chunk_values(&peer, &rotated));
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&peer.pubkey())
                .unwrap()
                .commitment,
            next.commitment()
        );
    }

    /// SIGAUDIT NC6: keys replaced at run time (admin RPC
    /// `setMldsaIdentity`) are published again; the same keys change
    /// nothing. The admin check refuses keys that do not open the anchor.
    #[test]
    fn identity_keys_replaced_at_run_time() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let (old, new) = (key(Level::MlDsa44, 7), key(Level::MlDsa44, 8));
        let mut state = State::new(vec![old.clone()], cache);
        let t0 = Instant::now();
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            state.published.as_ref().unwrap().commitment,
            old.commitment()
        );
        state.set_keys(vec![old.clone()]);
        assert!(state.published.is_some());
        state.set_keys(vec![new.clone()]);
        assert!(state.published.is_none());
        cluster_info.flush_push_queue();
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            state.published.as_ref().unwrap().commitment,
            new.commitment()
        );

        // The anchor check of the admin RPC.
        let solana_runtime::genesis_utils::GenesisConfigInfo {
            mut genesis_config,
            voting_keypair,
            validator_pubkey,
            ..
        } = solana_runtime::genesis_utils::create_genesis_config_with_leader(
            1_000_000_000,
            &node.pubkey(),
            1_000_000,
        );
        let vote = voting_keypair.pubkey();
        let bank = solana_runtime::bank::Bank::new_for_tests(&genesis_config);
        // Unanchored: any key.
        check_identity_keys_against_anchor(
            &bank,
            &validator_pubkey,
            &vote,
            std::slice::from_ref(&new),
        )
        .unwrap();
        solana_runtime::genesis_utils::anchor_genesis_vote_account(
            &mut genesis_config,
            &vote,
            old.level().as_u8(),
            old.public_key(),
        )
        .unwrap();
        let bank = solana_runtime::bank::Bank::new_for_tests(&genesis_config);
        check_identity_keys_against_anchor(
            &bank,
            &validator_pubkey,
            &vote,
            std::slice::from_ref(&old),
        )
        .unwrap();
        // Review 16 nit 14: the key that opens the record comes first.
        let ordered = check_identity_keys_against_anchor(
            &bank,
            &validator_pubkey,
            &vote,
            &[new.clone(), old.clone()],
        )
        .unwrap();
        assert_eq!(ordered[0].public_key(), old.public_key());
        assert_eq!(ordered[1].public_key(), new.public_key());
        assert!(
            check_identity_keys_against_anchor(
                &bank,
                &validator_pubkey,
                &vote,
                std::slice::from_ref(&new)
            )
            .is_err()
        );
        assert!(check_identity_keys_against_anchor(&bank, &validator_pubkey, &vote, &[]).is_err());
    }

    /// F-5: with `--mldsa-identity-next`, the service publishes the key
    /// anchored on chain for its identity: the first key until the rotation
    /// is on chain, then a rotation binding for the next key (endorsed by
    /// the first), which a cache that pinned the first key accepts. Unstaked
    /// identities are evicted from the cache.
    #[test]
    fn publishes_the_anchored_key_and_evicts_unstaked() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let (own, next) = (key(Level::MlDsa87, 1), key(Level::MlDsa44, 2));
        let mut state = State::new(vec![own.clone(), next.clone()], cache.clone());
        let vote = Pubkey::new_unique();
        let anchor = |k: &MlDsaIdentityKeypair| {
            HashMap::from([(
                node.pubkey(),
                vec![AnchoredKey {
                    vote_account: vote,
                    level: k.level().as_u8(),
                    commitment: x1_mldsa_identity::anchor::anchor_commitment(
                        k,
                        &node.pubkey(),
                        &vote,
                    ),
                }],
            )])
        };
        let t0 = Instant::now();
        // Unanchored: the first key.
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            state.published.as_ref().unwrap().commitment,
            own.commitment()
        );
        cluster_info.flush_push_queue();
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&node.pubkey())
                .unwrap()
                .commitment,
            own.commitment()
        );
        // Anchored to the first key: unchanged.
        state.update_anchors(&cluster_info, anchor(&own));
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            state.published.as_ref().unwrap().commitment,
            own.commitment()
        );
        // Rotation on chain: the rotation binding for the next key.
        state.update_anchors(&cluster_info, anchor(&next));
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(1));
        let published = state.published.as_ref().unwrap();
        assert_eq!(published.commitment, next.commitment());
        let binding = MlDsaIdentityBinding::decode(&published.encoded).unwrap();
        binding
            .verify_rotation(own.level(), own.public_key())
            .unwrap();
        cluster_info.flush_push_queue();
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(1));
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&node.pubkey())
                .unwrap()
                .commitment,
            next.commitment()
        );
        // The identity is no longer staked: evicted.
        state.evict_unstaked(|identity| *identity != node.pubkey());
        assert!(cache.read().unwrap().get(&node.pubkey()).is_none());
    }

    #[test]
    fn refresh_and_identity_change() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let own = key(Level::MlDsa87, 1);
        let mut state = State::new(vec![own.clone()], cache.clone());
        state.refresh_interval = Duration::from_secs(60);
        let t0 = Instant::now();
        state.run_once(&cluster_info, true, t0);
        let first = state.published.as_ref().unwrap().encoded.clone();
        cluster_info.flush_push_queue();
        let wallclock = |ci: &ClusterInfo| {
            ci.get_mldsa_identity_binding_chunks(&ci.id())
                .iter()
                .map(|c| c.wallclock)
                .max()
                .unwrap()
        };
        let w0 = wallclock(&cluster_info);
        // Within the interval nothing is pushed again.
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(30));
        assert!(
            cluster_info
                .get_mldsa_identity_binding_origins(&mut Cursor::default())
                .len()
                == 1
        );
        // After it, the same bytes are pushed with a newer wallclock.
        std::thread::sleep(Duration::from_millis(2));
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(61));
        cluster_info.flush_push_queue();
        assert_eq!(state.published.as_ref().unwrap().encoded, first);
        assert!(wallclock(&cluster_info) > w0);
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(61));

        // set-identity: a new binding for the new identity, same ML-DSA key.
        let new_identity = Arc::new(Keypair::new());
        cluster_info.set_keypair(new_identity.clone());
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(62));
        let published = state.published.as_ref().unwrap();
        assert_eq!(published.identity, new_identity.pubkey());
        assert_ne!(published.encoded, first);
        cluster_info.flush_push_queue();
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(62));
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&new_identity.pubkey())
                .unwrap()
                .commitment,
            own.commitment()
        );
    }

    /// X1 gap 7: node A signs its ContactInfo with its anchored key; node B
    /// (A's binding and anchor known) verifies the attestation chunks it
    /// receives and hands the attested content to gossip. Attestations by
    /// another ML-DSA key, or from another cluster, are not recorded.
    #[test]
    fn crds_attestations_end_to_end() {
        use solana_gossip::{crds_value::CrdsValueLabel, mldsa_crds_attestation::attested_content};
        let genesis = [7u8; 32];
        let a = Arc::new(Keypair::new());
        let ci_a = new_cluster_info(a.clone());
        let key_a = key(Level::MlDsa44, 1);
        let vote = Pubkey::new_unique();
        let anchors = HashMap::from([(
            a.pubkey(),
            vec![AnchoredKey {
                vote_account: vote,
                level: key_a.level().as_u8(),
                commitment: x1_mldsa_identity::anchor::anchor_commitment(
                    &key_a,
                    &a.pubkey(),
                    &vote,
                ),
            }],
        )]);
        let t0 = Instant::now();
        let mut state_a = State::new(
            vec![key_a.clone()],
            Arc::new(RwLock::new(MlDsaIdentityCache::new())),
        );
        state_a.run_once(&ci_a, true, t0);
        state_a.update_anchors(&ci_a, anchors.clone());
        // Gate off: nothing.
        state_a.run_attestations(&ci_a, false, &genesis, t0);
        ci_a.flush_push_queue();
        assert!(
            ci_a.get_mldsa_crds_attestation_chunks(&a.pubkey(), CrdsKind::ContactInfo)
                .is_empty()
        );
        state_a.run_attestations(&ci_a, true, &genesis, t0);
        ci_a.flush_push_queue();
        // 2,495 bytes at ML-DSA-44: 3 chunks; no SnapshotHashes yet.
        assert_eq!(
            ci_a.get_mldsa_crds_attestation_chunks(&a.pubkey(), CrdsKind::ContactInfo)
                .len(),
            3
        );
        assert!(
            ci_a.get_mldsa_crds_attestation_chunks(&a.pubkey(), CrdsKind::SnapshotHashes)
                .is_empty()
        );
        // Unchanged content within the refresh interval: not signed again.
        let pushed_at = state_a.attested[&CrdsKind::ContactInfo].pushed_at;
        state_a.run_attestations(&ci_a, true, &genesis, t0 + Duration::from_secs(5));
        assert_eq!(
            state_a.attested[&CrdsKind::ContactInfo].pushed_at,
            pushed_at
        );

        // A's values as B receives them.
        let a_values = |labels: Vec<CrdsValueLabel>| -> Vec<CrdsValue> {
            let crds = ci_a.gossip.crds.read();
            labels
                .iter()
                .filter_map(|label| crds.get::<&CrdsValue>(label).cloned())
                .collect()
        };
        let binding = a_values(
            (0..8)
                .map(|i| CrdsValueLabel::MlDsaIdentityBindingChunk(i, a.pubkey()))
                .collect(),
        );
        let attestation = a_values(
            (0..3)
                .map(|i| CrdsValueLabel::MlDsaCrdsAttestationChunk(1, i, a.pubkey()))
                .collect(),
        );
        assert_eq!(attestation.len(), 3);
        let own_content = ci_a
            .own_mldsa_attested_content(CrdsKind::ContactInfo)
            .unwrap();

        let receive = |genesis: &[u8; 32], attestation: Vec<CrdsValue>| {
            let b = new_cluster_info(Arc::new(Keypair::new()));
            let mut state_b = State::new(vec![], Arc::new(RwLock::new(MlDsaIdentityCache::new())));
            insert(&b, binding.clone());
            // The attestation arrives before the binding is processed: it
            // is checked once A becomes an attested origin.
            insert(&b, attestation);
            state_b.run_attestations(&b, true, genesis, t0);
            assert_eq!(
                b.mldsa_crds_attestation(&a.pubkey(), CrdsKind::ContactInfo),
                None
            );
            state_b.run_once(&b, true, t0);
            state_b.update_anchors(&b, anchors.clone());
            state_b.run_attestations(&b, true, genesis, t0);
            assert!(state_b.attested_origins.contains(&a.pubkey()));
            b.mldsa_crds_attestation(&a.pubkey(), CrdsKind::ContactInfo)
        };
        let (_, hash) = receive(&genesis, attestation.clone()).unwrap();
        assert_eq!(hash, crds_value_hash(CrdsKind::ContactInfo, &own_content));
        // The content of a forged ContactInfo does not match it.
        let mut forged = ci_a.my_contact_info();
        forged.set_shred_version(forged.shred_version().wrapping_add(1));
        let (_, forged_content) = attested_content(&forged.into()).unwrap();
        assert_ne!(
            hash,
            crds_value_hash(CrdsKind::ContactInfo, &forged_content)
        );
        // Another cluster's attestation: not recorded.
        assert_eq!(receive(&[8; 32], attestation), None);
        // An attestation signed by another ML-DSA key, relayed under A's
        // (forgeable) Ed25519 gossip signature: not recorded.
        let other = key(Level::MlDsa44, 9);
        let fake = CrdsAttestation::sign(
            &other,
            &genesis,
            a.pubkey(),
            CrdsKind::ContactInfo,
            timestamp(),
            &forged_content,
        );
        let fake_values: Vec<CrdsValue> = chunks::split(&fake.encode(), timestamp())
            .unwrap()
            .into_iter()
            .map(|c| {
                CrdsValue::new(
                    CrdsData::MlDsaCrdsAttestationChunk(
                        solana_gossip::crds_data::MlDsaCrdsAttestationChunk::from_chunk(
                            a.pubkey(),
                            CrdsKind::ContactInfo,
                            c,
                        ),
                    ),
                    &a,
                )
            })
            .collect();
        assert_eq!(receive(&genesis, fake_values), None);
    }

    /// PR4 e2e M3: `node`'s ML-DSA key anchored for its identity.
    fn own_anchor(node: &Keypair, key: &MlDsaIdentityKeypair) -> HashMap<Pubkey, Vec<AnchoredKey>> {
        let vote = Pubkey::new_unique();
        HashMap::from([(
            node.pubkey(),
            vec![AnchoredKey {
                vote_account: vote,
                level: key.level().as_u8(),
                commitment: x1_mldsa_identity::anchor::anchor_commitment(
                    key,
                    &node.pubkey(),
                    &vote,
                ),
            }],
        )])
    }

    /// PR4 e2e M3: forged ContactInfo and SnapshotHashes of `node`'s identity
    /// (other content, a later wallclock) in its CRDS table, as if received
    /// before the fix, are not attested by the pass that follows; once they
    /// are gone the node's own values are.
    fn assert_forged_own_values_not_attested(
        cluster_info: &ClusterInfo,
        node: &Keypair,
        state: &mut State,
        genesis: &[u8; 32],
        now: Instant,
    ) {
        use solana_gossip::{
            crds_data::SnapshotHashes, crds_value::CrdsValueLabel,
            mldsa_crds_attestation::attested_content,
        };
        cluster_info
            .push_snapshot_hashes((5, solana_hash::Hash::new_unique()), vec![])
            .unwrap();
        cluster_info.flush_push_queue();
        let wallclock = timestamp() + 10_000;
        let mut forged_node = cluster_info.my_contact_info();
        forged_node.set_shred_version(forged_node.shred_version().wrapping_add(1));
        forged_node.set_wallclock(wallclock);
        let forged = [
            CrdsData::SnapshotHashes(SnapshotHashes {
                from: node.pubkey(),
                full: (666, solana_hash::Hash::new_unique()),
                incremental: vec![],
                wallclock,
            }),
            CrdsData::ContactInfo(forged_node),
        ];
        {
            let mut crds = cluster_info.gossip.crds.write();
            for data in forged {
                crds.insert(
                    CrdsValue::new(data, node),
                    timestamp(),
                    GossipRoute::PullResponse,
                )
                .unwrap();
            }
        }
        state.run_attestations(cluster_info, true, genesis, now);
        cluster_info.flush_push_queue();
        for kind in ATTESTED_KINDS {
            assert!(
                cluster_info
                    .get_mldsa_crds_attestation_chunks(&node.pubkey(), kind)
                    .is_empty()
            );
            assert!(!state.attested.contains_key(&kind));
        }
        // The forged values gone and the node's own back: those are attested.
        {
            let mut crds = cluster_info.gossip.crds.write();
            crds.remove(&CrdsValueLabel::SnapshotHashes(node.pubkey()), timestamp());
            crds.remove(&CrdsValueLabel::ContactInfo(node.pubkey()), timestamp());
            let own = CrdsData::ContactInfo(cluster_info.my_contact_info());
            crds.insert(
                CrdsValue::new(own, node),
                timestamp(),
                GossipRoute::LocalMessage,
            )
            .unwrap();
        }
        cluster_info
            .push_snapshot_hashes((6, solana_hash::Hash::new_unique()), vec![])
            .unwrap();
        cluster_info.flush_push_queue();
        state.run_attestations(cluster_info, true, genesis, now);
        let own = [
            CrdsData::ContactInfo(cluster_info.my_contact_info()),
            CrdsData::SnapshotHashes(
                cluster_info
                    .get_snapshot_hashes_for_node(&node.pubkey())
                    .unwrap(),
            ),
        ];
        for data in own {
            let (kind, content) = attested_content(&data).unwrap();
            assert_eq!(
                state.attested[&kind].value_hash,
                crds_value_hash(kind, &content)
            );
        }
    }

    /// PR4 e2e M3, the window after a restart: the first pass runs before
    /// the anchors are loaded (no attested origin); the second sets the
    /// origins and signs in the same call. A forged value of this node's
    /// identity in its table then is not signed.
    #[test]
    fn pr4_m3_forged_own_values_not_attested_after_restart() {
        let genesis = [7u8; 32];
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        cluster_info.hold_duplicate_instances_until_mldsa_state_known();
        let key = key(Level::MlDsa44, 1);
        let t0 = Instant::now();
        let mut state = State::new(
            vec![key.clone()],
            Arc::new(RwLock::new(MlDsaIdentityCache::new())),
        );
        state.run_once(&cluster_info, true, t0);
        state.run_attestations(&cluster_info, true, &genesis, t0);
        assert!(state.attested_origins.is_empty());
        state.update_anchors(&cluster_info, own_anchor(&node, &key));
        assert_forged_own_values_not_attested(&cluster_info, &node, &mut state, &genesis, t0);
        assert!(state.attested_origins.contains(&node.pubkey()));
    }

    /// PR4 e2e M3, the window of a newly staked validator: its key anchored
    /// and staked in the next epoch only, so it signs its values while its
    /// identity is not an attested origin (current-epoch stakers). A forged
    /// value of its identity in its table is not signed.
    #[test]
    fn pr4_m3_forged_own_values_not_attested_while_staked_next_epoch() {
        let genesis = [7u8; 32];
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        cluster_info.hold_duplicate_instances_until_mldsa_state_known();
        let key = key(Level::MlDsa44, 1);
        let t0 = Instant::now();
        let mut state = State::new(
            vec![key.clone()],
            Arc::new(RwLock::new(MlDsaIdentityCache::new())),
        );
        state.set_staked_nodes(Arc::new(HashMap::from([(Pubkey::new_unique(), 10)])));
        state.set_other_epochs_staked_nodes(vec![Arc::new(HashMap::from([(node.pubkey(), 10)]))]);
        state.run_once(&cluster_info, true, t0);
        state.update_anchors(&cluster_info, own_anchor(&node, &key));
        assert_forged_own_values_not_attested(&cluster_info, &node, &mut state, &genesis, t0);
        assert!(!state.attested_origins.contains(&node.pubkey()));
    }

    /// X1 gap 8: the peer attestation state carries this node's key only
    /// while it is the anchored one, and the committee holds the staked
    /// identities whose binding opens their anchor.
    #[test]
    fn peer_attestation_config_uses_anchored_keys() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let own = key(Level::MlDsa44, 1);
        let mut state = State::new(vec![own.clone()], cache);
        let t0 = Instant::now();
        state.run_once(&cluster_info, true, t0);
        cluster_info.flush_push_queue();
        state.run_once(&cluster_info, true, t0);
        let staked = || [(node.pubkey(), 10), (Pubkey::new_unique(), 5)];
        let genesis = [3u8; 32];
        assert!(
            state
                .peer_attestation_config(false, node.pubkey(), genesis, staked())
                .is_none()
        );
        // Not anchored: nothing sent, nothing expected.
        let config = state
            .peer_attestation_config(true, node.pubkey(), genesis, staked())
            .unwrap();
        assert!(config.key.is_none());
        assert!(!config.expects(&node.pubkey()));
        // Anchored.
        let vote = Pubkey::new_unique();
        let anchor = |k: &MlDsaIdentityKeypair| {
            HashMap::from([(
                node.pubkey(),
                vec![AnchoredKey {
                    vote_account: vote,
                    level: k.level().as_u8(),
                    commitment: x1_mldsa_identity::anchor::anchor_commitment(
                        k,
                        &node.pubkey(),
                        &vote,
                    ),
                }],
            )])
        };
        state.update_anchors(&cluster_info, anchor(&own));
        let config = state
            .peer_attestation_config(true, node.pubkey(), genesis, staked())
            .unwrap();
        assert_eq!(config.key.as_ref().unwrap().public_key(), own.public_key());
        assert!(config.expects(&node.pubkey()));
        assert_eq!(config.committee.total_stake(), 15);
        assert_eq!(config.genesis_hash, genesis);
        // Anchored to another key: this one is neither used nor trusted.
        // MF-2: the identity is still anchored, so it must attest, and is
        // refused until a binding that opens the anchor arrives.
        state.update_anchors(&cluster_info, anchor(&key(Level::MlDsa44, 2)));
        let config = state
            .peer_attestation_config(true, node.pubkey(), genesis, staked())
            .unwrap();
        assert!(config.key.is_none());
        assert!(config.expects(&node.pubkey()));
        assert!(!config.knows_key(&node.pubkey()));
        assert_eq!(config.committee.num_unkeyed(), 1);
    }

    /// MF-2 review M1: an identity anchored on chain and staked only in the
    /// next (or previous) epoch, which the Votor peer list admits, must
    /// attest too: it is expected, its key is not known, and the committee's
    /// members and total stake stay the current epoch's.
    #[test]
    fn other_epoch_anchored_identities_must_attest() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let mut state = State::new(vec![key(Level::MlDsa44, 1)], cache);
        let (joining, leaving, unanchored) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let anchor_of = |identity: Pubkey, k: &MlDsaIdentityKeypair| {
            let vote = Pubkey::new_unique();
            (
                identity,
                vec![AnchoredKey {
                    vote_account: vote,
                    level: k.level().as_u8(),
                    commitment: x1_mldsa_identity::anchor::anchor_commitment(k, &identity, &vote),
                }],
            )
        };
        state.update_anchors(
            &cluster_info,
            HashMap::from([
                anchor_of(joining, &key(Level::MlDsa44, 2)),
                anchor_of(leaving, &key(Level::MlDsa44, 3)),
            ]),
        );
        let current = || [(node.pubkey(), 10)];
        let config = || {
            state
                .peer_attestation_config(true, node.pubkey(), [3; 32], current())
                .unwrap()
        };
        // Current epoch only (as before review M1): not expected.
        assert!(!config().expects(&joining));
        state.set_other_epochs_staked_nodes(vec![
            Arc::new(HashMap::from([(leaving, 5)])),
            Arc::new(HashMap::from([(joining, 7), (unanchored, 7)])),
        ]);
        let config = state
            .peer_attestation_config(true, node.pubkey(), [3; 32], current())
            .unwrap();
        for identity in [joining, leaving] {
            assert!(config.expects(&identity));
            assert!(!config.knows_key(&identity));
        }
        assert!(!config.expects(&unanchored));
        assert_eq!(config.committee.total_stake(), 10);
        assert_eq!(config.committee.len(), 0);
        assert_eq!(config.committee.num_unkeyed(), 2);
    }

    /// MF-2 review M3: bindings of identities staked in none of the
    /// previous, current or next epoch arrive over gossip (a cluster under
    /// 500 staked nodes keeps them) while the stakes stay equal. They must
    /// not fill the cache (8,192 identities) and keep a staked anchored
    /// validator's binding out, whether the root advances (each pass a new
    /// `Arc` of the same stakes) or is stalled (the same `Arc`).
    fn unstaked_flood_does_not_keep_a_staked_binding_out(new_root: bool) {
        use x1_mldsa_identity::cache::MAX_CACHED_IDENTITIES;
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let mut state = State::new(vec![key(Level::MlDsa44, 1)], cache.clone());
        let honest = Keypair::new();
        let honest_key = key(Level::MlDsa44, 2);
        let vote = Pubkey::new_unique();
        let same = Arc::new(HashMap::from([
            (node.pubkey(), 10u64),
            (honest.pubkey(), 10),
        ]));
        let staked = || {
            if new_root {
                Arc::new((*same).clone())
            } else {
                same.clone()
            }
        };
        let anchors = HashMap::from([(
            honest.pubkey(),
            vec![AnchoredKey {
                vote_account: vote,
                level: honest_key.level().as_u8(),
                commitment: x1_mldsa_identity::anchor::anchor_commitment(
                    &honest_key,
                    &honest.pubkey(),
                    &vote,
                ),
            }],
        )]);
        let t0 = Instant::now();
        // The service loop's order.
        let pass = |state: &mut State| {
            state.update_staked_nodes(&cluster_info, staked(), vec![staked()]);
            state.run_once(&cluster_info, true, t0);
            state.update_anchors(&cluster_info, anchors.clone());
            cluster_info.flush_push_queue();
        };
        pass(&mut state);
        // Throwaway Ed25519 identities and one ML-DSA key, 1,024 a pass.
        let attacker_key = key(Level::MlDsa44, 9);
        let mut sent = 0;
        let mut peak = 0;
        while sent < MAX_CACHED_IDENTITIES {
            for _ in 0..1024 {
                let throwaway = Keypair::new();
                let binding = MlDsaIdentityBinding::new(throwaway.pubkey(), &attacker_key, 1);
                insert(&cluster_info, chunk_values(&throwaway, &binding));
                sent += 1;
            }
            pass(&mut state);
            peak = peak.max(cache.read().unwrap().len());
        }
        // The honest validator's binding arrives now.
        let binding = MlDsaIdentityBinding::new(honest.pubkey(), &honest_key, 1);
        insert(&cluster_info, chunk_values(&honest, &binding));
        pass(&mut state);
        let config = state
            .peer_attestation_config(
                true,
                node.pubkey(),
                [3; 32],
                staked().iter().map(|(identity, stake)| (*identity, *stake)),
            )
            .unwrap();
        assert!(config.expects(&honest.pubkey()));
        assert!(
            config.knows_key(&honest.pubkey()),
            "new_root={new_root}: the staked binding was kept out (cache {}, peak {peak})",
            cache.read().unwrap().len(),
        );
        // At most the two staked identities' bindings (this node's own and
        // the honest one): unstaked bindings are never cached.
        assert!(
            peak <= 2,
            "new_root={new_root}: unstaked bindings cached (peak {peak})"
        );
    }

    #[test]
    fn unstaked_flood_does_not_keep_a_staked_binding_out_advancing_root() {
        unstaked_flood_does_not_keep_a_staked_binding_out(true);
    }

    #[test]
    fn unstaked_flood_does_not_keep_a_staked_binding_out_stalled_root() {
        unstaked_flood_does_not_keep_a_staked_binding_out(false);
    }

    /// Review R2-M3 readiness: the shares of anchored stake with and
    /// without a known key.
    #[test]
    fn readiness_shares_of_anchored_stake() {
        let mut cache = MlDsaIdentityCache::new();
        let (keyed, unkeyed, plain) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let (k1, k2) = (key(Level::MlDsa44, 1), key(Level::MlDsa44, 2));
        let anchor = |identity: &Pubkey, key: &MlDsaIdentityKeypair| {
            let vote_account = Pubkey::new_unique();
            AnchoredKey {
                vote_account,
                level: key.level().as_u8(),
                commitment: x1_mldsa_identity::anchor::anchor_commitment(
                    key,
                    identity,
                    &vote_account,
                ),
            }
        };
        let a1 = anchor(&keyed, &k1);
        cache.set_onchain_anchors(HashMap::from([
            (keyed, vec![a1]),
            (unkeyed, vec![anchor(&unkeyed, &k2)]),
        ]));
        cache
            .insert(&keyed, &MlDsaIdentityBinding::new(keyed, &k1, 1))
            .unwrap();
        let committee =
            Committee::from_identity_cache([(keyed, 50), (unkeyed, 30), (plain, 20)], &cache);
        assert_eq!(readiness_bps(&committee), (5_000, 3_000));
        assert_eq!(readiness_bps(&Committee::new(0)), (0, 0));
    }

    /// Section 3 item 2: the attesting share is of the whole epoch stake;
    /// refusals are enforced once it holds at or above 95% for 30 s, and
    /// stop being enforced only under 90%.
    #[test]
    fn peer_attestation_readiness_below_and_above_95_percent() {
        let nodes: Vec<(Pubkey, u64)> = (0..20).map(|_| (Pubkey::new_unique(), 50)).collect();
        let staked: HashMap<Pubkey, u64> = nodes.iter().copied().collect();
        let attesting = |n: usize| {
            let set: HashSet<Pubkey> = nodes.iter().take(n).map(|(id, _)| *id).collect();
            attesting_stake_bps(staked.iter(), |id| set.contains(id))
        };
        assert_eq!(attesting(20), 10_000);
        assert_eq!(attesting(19), 9_500);
        assert_eq!(attesting(18), 9_000);
        assert_eq!(attesting(17), 8_500);
        assert_eq!(attesting(0), 0);
        assert_eq!(attesting_stake_bps(HashMap::new().iter(), |_| true), 0);
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        let mut readiness = PeerAttestationReadiness::default();
        // Below 95%: never enforced.
        for secs in 0..100 {
            assert_eq!(readiness.update(9_499, at(secs)), None);
        }
        assert!(!readiness.ready);
        // At 95%: enforced after holding 30 s; a dip restarts the hold.
        assert_eq!(readiness.update(9_500, at(100)), None);
        assert_eq!(readiness.update(9_600, at(120)), None);
        assert_eq!(readiness.update(9_400, at(125)), None);
        assert_eq!(readiness.update(9_500, at(126)), None);
        assert_eq!(readiness.update(9_500, at(155)), None);
        assert!(!readiness.ready);
        assert_eq!(readiness.update(9_500, at(156)), Some(true));
        assert!(readiness.ready);
        // Between 90% and 95%: still enforced; under 90%: not.
        assert_eq!(readiness.update(9_000, at(157)), None);
        assert!(readiness.ready);
        assert_eq!(readiness.update(8_999, at(158)), Some(false));
        assert!(!readiness.ready);
        assert_eq!(readiness.bps, 8_999);
        // Back at 95%: the hold starts again.
        assert_eq!(readiness.update(10_000, at(159)), None);
        assert_eq!(readiness.update(10_000, at(189)), Some(true));
    }

    /// MF-2 review S5: the staked nodes count as changed only when their
    /// contents change, not at every new root (each bank builds its own
    /// `Arc` of them), so missing bindings are not applied again, and a
    /// refused one not warned about, on every pass.
    #[test]
    fn staked_nodes_are_compared_by_value() {
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let mut state = State::new(vec![key(Level::MlDsa44, 1)], cache);
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let nodes =
            |pairs: &[(Pubkey, u64)]| Arc::new(pairs.iter().copied().collect::<HashMap<_, _>>());
        assert!(state.set_staked_nodes(nodes(&[(a, 1)])));
        // Equal contents in a new Arc (the next root's bank): unchanged.
        assert!(!state.set_staked_nodes(nodes(&[(a, 1)])));
        assert!(state.set_staked_nodes(nodes(&[(a, 2)])));
        assert!(state.set_other_epochs_staked_nodes(vec![nodes(&[(b, 1)])]));
        assert!(!state.set_other_epochs_staked_nodes(vec![nodes(&[(b, 1)])]));
        assert!(state.set_other_epochs_staked_nodes(vec![nodes(&[(b, 1)]), nodes(&[(a, 1)])]));
        assert!(state.set_other_epochs_staked_nodes(vec![nodes(&[(b, 1)]), nodes(&[(a, 3)])]));
    }

    /// MF-2 review M2 and S3: the binding of an anchored identity staked
    /// only in the next epoch is kept when the staked nodes change, and its
    /// key is then a peer key (attestations verify, it is not a member);
    /// a binding evicted while its identity was not staked anywhere is
    /// applied again from the chunks gossip holds once it is staked, not
    /// at the publisher's hourly refresh.
    #[test]
    fn next_epoch_bindings_are_kept_and_missing_ones_reapplied() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let own = key(Level::MlDsa44, 1);
        let mut state = State::new(vec![own.clone()], cache.clone());
        let vote = Pubkey::new_unique();
        state.update_anchors(
            &cluster_info,
            HashMap::from([(
                node.pubkey(),
                vec![AnchoredKey {
                    vote_account: vote,
                    level: own.level().as_u8(),
                    commitment: x1_mldsa_identity::anchor::anchor_commitment(
                        &own,
                        &node.pubkey(),
                        &vote,
                    ),
                }],
            )]),
        );
        // The binding is published to this node's CRDS and applied.
        let t0 = Instant::now();
        state.run_once(&cluster_info, true, t0);
        cluster_info.flush_push_queue();
        state.run_once(&cluster_info, true, t0);
        let held = || cache.read().unwrap().get(&node.pubkey()).is_some();
        assert!(held());
        let other = Pubkey::new_unique();
        let nodes =
            |pairs: &[(Pubkey, u64)]| Arc::new(pairs.iter().copied().collect::<HashMap<_, _>>());

        // Review M2: staked in the next epoch only: the binding is kept and
        // the identity's attestations verify against it (not a member).
        state.update_staked_nodes(
            &cluster_info,
            nodes(&[(other, 10)]),
            vec![nodes(&[(node.pubkey(), 5)])],
        );
        assert!(held(), "a next-epoch staker's binding was evicted");
        // External audit L4: gossip keeps the chunks of the stakers of all
        // three epochs, and of them only.
        assert_eq!(
            cluster_info.mldsa_chunk_origins().as_deref(),
            Some(&HashSet::from([other, node.pubkey()]))
        );
        let config = state
            .peer_attestation_config(true, other, [3; 32], [(other, 10)])
            .unwrap();
        assert!(config.expects(&node.pubkey()));
        assert!(config.knows_key(&node.pubkey()));
        assert!(config.committee.get(&node.pubkey()).is_none());
        assert_eq!(config.committee.total_stake(), 10);

        // Staked nowhere: evicted (the chunks stay in CRDS).
        state.update_staked_nodes(&cluster_info, nodes(&[(other, 10)]), vec![]);
        assert!(!held());
        assert_eq!(
            cluster_info.mldsa_chunk_origins().as_deref(),
            Some(&HashSet::from([other]))
        );
        // Review S3: staked again: applied again from CRDS at once.
        state.update_staked_nodes(&cluster_info, nodes(&[(node.pubkey(), 5)]), vec![]);
        assert!(held(), "the binding was not applied again from CRDS");
    }

    /// X1 gap 8, phase 3: the server attestation state exists only with
    /// both gates, attests to this epoch's and the next epoch's staked
    /// identities, and is enforced by clients after the grace period.
    #[test]
    fn server_attestation_config_follows_gate_and_grace() {
        let node = Arc::new(Keypair::new());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let state = State::new(vec![key(Level::MlDsa44, 1)], cache);
        let (staked, next, unstaked) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let current = HashMap::from([(node.pubkey(), 10), (staked, 5), (unstaked, 0)]);
        let next_epoch = HashMap::from([(next, 7)]);
        let config = |active, activated, root| {
            state.server_attestation_config(
                active,
                activated,
                root,
                node.pubkey(),
                [4; 32],
                &current,
                Some(&next_epoch),
            )
        };
        assert!(config(true, None, 100).is_none());
        assert!(config(false, Some(10), 100).is_none());
        // Review 3 S2: a whole epoch of grace (activation epoch 10).
        let in_grace = config(true, Some(10), 10 + SERVER_ATTESTATION_GRACE_EPOCHS - 1).unwrap();
        assert!(!in_grace.enforce);
        let enforced = config(true, Some(10), 10 + SERVER_ATTESTATION_GRACE_EPOCHS).unwrap();
        assert!(enforced.enforce);
        assert_eq!(
            enforced.attested_clients,
            HashSet::from([node.pubkey(), staked, next])
        );
        assert_eq!(enforced.peer.genesis_hash, [4; 32]);
        // Not anchored: nothing to sign, no server attestation required.
        assert!(enforced.peer.key.is_none());
        assert!(!enforced.requires_server_attestation(&staked));
    }

    /// SIGAUDIT GD5: an anchored origin is attested whether or not its
    /// binding arrived (fail closed): before the binding, a ContactInfo of
    /// it is not inserted; once the binding arrives the held attestation is
    /// checked and the value accepted. The anchored binding is saved and a
    /// restarted node restores it once the anchors are loaded (not before,
    /// and not for a key no anchor names). Old attestations are refused.
    #[test]
    fn crds_attestation_fails_closed_and_bindings_persist() {
        use solana_gossip::crds_value::CrdsValueLabel;
        let genesis = [7u8; 32];
        let a = Arc::new(Keypair::new());
        let ci_a = new_cluster_info(a.clone());
        let key_a = key(Level::MlDsa44, 1);
        let vote = Pubkey::new_unique();
        let anchors = HashMap::from([(
            a.pubkey(),
            vec![AnchoredKey {
                vote_account: vote,
                level: key_a.level().as_u8(),
                commitment: x1_mldsa_identity::anchor::anchor_commitment(
                    &key_a,
                    &a.pubkey(),
                    &vote,
                ),
            }],
        )]);
        let t0 = Instant::now();
        let mut state_a = State::new(
            vec![key_a.clone()],
            Arc::new(RwLock::new(MlDsaIdentityCache::new())),
        );
        state_a.run_once(&ci_a, true, t0);
        state_a.update_anchors(&ci_a, anchors.clone());
        state_a.run_attestations(&ci_a, true, &genesis, t0);
        ci_a.flush_push_queue();
        let a_values = |labels: Vec<CrdsValueLabel>| -> Vec<CrdsValue> {
            let crds = ci_a.gossip.crds.read();
            labels
                .iter()
                .filter_map(|label| crds.get::<&CrdsValue>(label).cloned())
                .collect()
        };
        let binding = a_values(
            (0..8)
                .map(|i| CrdsValueLabel::MlDsaIdentityBindingChunk(i, a.pubkey()))
                .collect(),
        );
        let attestation = a_values(
            (0..3)
                .map(|i| CrdsValueLabel::MlDsaCrdsAttestationChunk(1, i, a.pubkey()))
                .collect(),
        );
        let contact_info = a_values(vec![CrdsValueLabel::ContactInfo(a.pubkey())]);
        assert_eq!(contact_info.len(), 1);

        // B knows A's anchor but not its binding.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(MLDSA_IDENTITY_BINDINGS_FILE);
        let b = new_cluster_info(Arc::new(Keypair::new()));
        let mut state_b = State::new(vec![], Arc::new(RwLock::new(MlDsaIdentityCache::new())))
            .with_persistence(path.clone());
        let lookup = |b: &ClusterInfo| b.lookup_contact_info(&a.pubkey(), |node| node.wallclock());
        // A's ContactInfo is in B's table before A is attested (received
        // earlier, or restored from contact-info.bin).
        insert(&b, contact_info);
        assert!(lookup(&b).is_some());
        state_b.update_anchors(&b, anchors.clone());
        state_b.run_once(&b, true, t0);
        insert(&b, attestation.clone());
        state_b.run_attestations(&b, true, &genesis, t0);
        assert!(state_b.attested_origins.contains(&a.pubkey()));
        assert!(!state_b.checkable_origins.contains(&a.pubkey()));
        // Attested without its binding: the value is purged (and held).
        assert_eq!(lookup(&b), None);
        assert_eq!(b.num_unattested_values_removed(), 1);
        // The binding arrives: the held attestation is checked, the held
        // ContactInfo goes in.
        insert(&b, binding.clone());
        state_b.run_once(&b, true, t0);
        state_b.run_attestations(&b, true, &genesis, t0);
        assert!(state_b.checkable_origins.contains(&a.pubkey()));
        assert!(
            b.mldsa_crds_attestation(&a.pubkey(), CrdsKind::ContactInfo)
                .is_some()
        );
        assert!(lookup(&b).is_some());

        // Review 15 M1: A loses its stake. Its binding is evicted, it is no
        // longer attested (staked-only gossip would drop its chunks), and a
        // new ContactInfo of it is accepted; A no longer counts itself as
        // attested (NC2).
        {
            let cache_e = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
            let e = new_cluster_info(Arc::new(Keypair::new()));
            let mut state_e = State::new(vec![], cache_e.clone());
            state_e.update_anchors(&e, anchors.clone());
            state_e.run_once(&e, true, t0);
            insert(&e, binding.clone());
            state_e.run_once(&e, true, t0);
            state_e.run_attestations(&e, true, &genesis, t0);
            assert!(state_e.attested_origins.contains(&a.pubkey()));
            state_e.set_staked_nodes(Arc::new(HashMap::from([(a.pubkey(), 0)])));
            assert!(cache_e.read().unwrap().get(&a.pubkey()).is_none());
            state_e.run_attestations(&e, true, &genesis, t0);
            assert!(!state_e.attested_origins.contains(&a.pubkey()));
            let contact_info = a_values(vec![CrdsValueLabel::ContactInfo(a.pubkey())]);
            insert(&e, contact_info);
            assert!(
                e.lookup_contact_info(&a.pubkey(), |node| node.wallclock())
                    .is_some()
            );
            assert!(state_a.attests_own(&a.pubkey()));
            state_a.set_staked_nodes(Arc::new(HashMap::from([(a.pubkey(), 0)])));
            assert!(!state_a.attests_own(&a.pubkey()));
            state_a.set_staked_nodes(Arc::new(HashMap::from([(a.pubkey(), 1)])));
            assert!(state_a.attests_own(&a.pubkey()));
        }

        // Saved, and restored by a restarted node once anchors are known.
        state_b.persist(t0);
        assert!(path.exists());
        let cache_c = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let c = new_cluster_info(Arc::new(Keypair::new()));
        let mut state_c = State::new(vec![], cache_c.clone()).with_persistence(path.clone());
        assert!(cache_c.read().unwrap().get(&a.pubkey()).is_none());
        state_c.update_anchors(&c, anchors.clone());
        assert_eq!(
            cache_c
                .read()
                .unwrap()
                .get(&a.pubkey())
                .unwrap()
                .public_key
                .as_slice(),
            key_a.public_key()
        );
        // A node whose anchors name another key restores nothing.
        let other_anchor = HashMap::from([(
            a.pubkey(),
            vec![AnchoredKey {
                vote_account: vote,
                level: 44,
                commitment: [1; 32],
            }],
        )]);
        let cache_d = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let d = new_cluster_info(Arc::new(Keypair::new()));
        let mut state_d = State::new(vec![], cache_d.clone()).with_persistence(path);
        state_d.update_anchors(&d, other_anchor);
        assert!(cache_d.read().unwrap().get(&a.pubkey()).is_none());

        // The age bound.
        let now = timestamp();
        assert!(!attestation_outside_window(now, now));
        assert!(!attestation_outside_window(
            now - MAX_CRDS_ATTESTATION_AGE_MS,
            now
        ));
        assert!(attestation_outside_window(
            now - MAX_CRDS_ATTESTATION_AGE_MS - 1,
            now
        ));
        // External audit L5: future-dated.
        assert!(!attestation_outside_window(
            now + MAX_CRDS_ATTESTATION_FUTURE_MS,
            now
        ));
        assert!(attestation_outside_window(
            now + MAX_CRDS_ATTESTATION_FUTURE_MS + 1,
            now
        ));
    }

    /// Artifact T1/T2: [`onchain_anchors`] fixtures. A V4 vote account
    /// naming `node`, with `record` written where the vote program keeps it.
    fn anchor_vote_account(
        node: &Pubkey,
        vote: &Pubkey,
        record: Option<AnchorRecord>,
    ) -> solana_vote::vote_account::VoteAccount {
        use solana_account::WritableAccount;
        let mut account = solana_vote_program::vote_state::create_v4_account_with_authorized(
            node,
            vote,
            [0; solana_bls_signatures::pubkey::BLS_PUBLIC_KEY_COMPRESSED_SIZE],
            vote,
            0,
            vote,
            0,
            node,
            1_000_000_000,
        );
        if let Some(record) = record {
            account.data_as_mut_slice()[x1_mldsa_program::identity_anchor::RECORD_OFFSET..]
                .copy_from_slice(&record.encode());
        }
        solana_vote::vote_account::VoteAccount::try_from(account).unwrap()
    }

    fn anchor_record(node: &Pubkey, seed: u8, anchored_slot: u64) -> AnchorRecord {
        AnchorRecord {
            level: 44,
            retired: false,
            sequence: 1,
            anchored_slot,
            node_identity: *node,
            commitment: [seed; 32],
        }
    }

    fn anchored_key(vote: &Pubkey, record: &AnchorRecord) -> AnchoredKey {
        AnchoredKey {
            vote_account: *vote,
            level: record.level,
            commitment: record.commitment,
        }
    }

    /// One vote account for [`anchors_of`]: address, its data in the root
    /// bank, its data in the stake snapshots, and its stake in the root's
    /// epoch, the next and the previous.
    type AnchorEntry = (
        Pubkey,
        solana_vote::vote_account::VoteAccount,
        solana_vote::vote_account::VoteAccount,
        [u64; 3],
    );

    /// An account whose snapshots hold the same data as the root bank.
    fn entry(
        vote: Pubkey,
        account: solana_vote::vote_account::VoteAccount,
        stakes: [u64; 3],
    ) -> AnchorEntry {
        (vote, account.clone(), account, stakes)
    }

    /// [`onchain_anchors`] over the root bank's vote accounts `current` and
    /// the three epochs' stake snapshots `epochs` (root's epoch, next,
    /// previous): `(vote account, stake, snapshot data)`.
    fn anchors_with(
        current: &[(Pubkey, solana_vote::vote_account::VoteAccount)],
        epochs: [Vec<(Pubkey, u64, solana_vote::vote_account::VoteAccount)>; 3],
        with_retired: bool,
    ) -> HashMap<Pubkey, Vec<AnchoredKey>> {
        let current: VoteAccountsHashMap = current
            .iter()
            .map(|(vote, account)| (*vote, (0, account.clone())))
            .collect();
        let epochs = epochs.map(|accounts| {
            accounts
                .into_iter()
                .map(|(vote, stake, account)| (vote, (stake, account)))
                .collect::<VoteAccountsHashMap>()
        });
        onchain_anchors(&current, epochs.each_ref().map(Some), with_retired)
    }

    /// [`anchors_with`] over `entries`.
    fn anchors_of(
        entries: &[AnchorEntry],
        with_retired: bool,
    ) -> HashMap<Pubkey, Vec<AnchoredKey>> {
        let current: Vec<_> = entries
            .iter()
            .map(|(vote, account, _, _)| (*vote, account.clone()))
            .collect();
        let epochs = std::array::from_fn(|epoch| {
            entries
                .iter()
                .map(|(vote, _, snapshot, stakes)| (*vote, stakes[epoch], snapshot.clone()))
                .collect()
        });
        anchors_with(&current, epochs, with_retired)
    }

    /// Artifact T1: the identity-keyed rule picks the staked account. A
    /// second, unstaked vote account naming the identity and anchored FIRST
    /// with another key (what a thief of the node identity key alone can
    /// do) never speaks for the identity: not over the staked account's
    /// anchor, and not while the staked account is unanchored either. Of
    /// two staked accounts the one with the most stake (this epoch, then
    /// the next, then the previous) wins; equal stake goes to the anchored
    /// one, then the earliest anchored.
    #[test]
    fn onchain_anchors_pick_the_staked_vote_account() {
        let node = Pubkey::new_unique();
        let (staked, thief, more) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let staked_record = anchor_record(&node, 1, 5);
        let thief_record = anchor_record(&node, 66, 1);
        let more_record = anchor_record(&node, 2, 9);
        let anchored = |vote: &Pubkey, record: AnchorRecord, stakes| {
            entry(
                *vote,
                anchor_vote_account(&node, vote, Some(record)),
                stakes,
            )
        };
        let unanchored =
            |vote: &Pubkey, stakes| entry(*vote, anchor_vote_account(&node, vote, None), stakes);
        let thief_account = anchored(&thief, thief_record, [0, 0, 0]);
        let staked_key = HashMap::from([(node, vec![anchored_key(&staked, &staked_record)])]);
        let more_key = HashMap::from([(node, vec![anchored_key(&more, &more_record)])]);
        // The staked account anchored later than the thief's: still it.
        assert_eq!(
            anchors_of(
                &[
                    anchored(&staked, staked_record, [100, 100, 100]),
                    thief_account.clone()
                ],
                false
            ),
            staked_key
        );
        // The staked account not anchored yet: no on-chain anchor at all.
        assert_eq!(
            anchors_of(
                &[unanchored(&staked, [100, 100, 100]), thief_account.clone()],
                false
            ),
            HashMap::new()
        );
        // Only the thief's unstaked account: nothing either.
        assert_eq!(
            anchors_of(std::slice::from_ref(&thief_account), false),
            HashMap::new()
        );
        // Stake in the next epoch only (a validator that just joined) and
        // in the previous epoch only (one that is leaving, review MF-2 M1)
        // count.
        for stakes in [[0, 100, 0], [0, 0, 100]] {
            assert_eq!(
                anchors_of(
                    &[
                        anchored(&staked, staked_record, stakes),
                        thief_account.clone()
                    ],
                    false
                ),
                staked_key
            );
        }
        // Two staked accounts: the most stake wins, this epoch first, then
        // the next, then the previous.
        assert_eq!(
            anchors_of(
                &[
                    anchored(&staked, staked_record, [100, 100, 900]),
                    anchored(&more, more_record, [200, 0, 0]),
                ],
                false
            ),
            more_key
        );
        assert_eq!(
            anchors_of(
                &[
                    anchored(&staked, staked_record, [100, 100, 900]),
                    anchored(&more, more_record, [100, 200, 0]),
                ],
                false
            ),
            more_key
        );
        assert_eq!(
            anchors_of(
                &[
                    anchored(&staked, staked_record, [0, 0, 100]),
                    anchored(&more, more_record, [0, 0, 200]),
                ],
                false
            ),
            more_key
        );
        // Equal stake: the anchored account, then the earliest anchored.
        assert_eq!(
            anchors_of(
                &[
                    unanchored(&staked, [100, 100, 100]),
                    anchored(&more, more_record, [100, 100, 100]),
                ],
                false
            ),
            more_key
        );
        assert_eq!(
            anchors_of(
                &[
                    anchored(&staked, staked_record, [100, 100, 100]),
                    anchored(&more, more_record, [100, 100, 100]),
                ],
                false
            ),
            staked_key
        );
    }

    /// artifact T1/T2 review r1 S1: an account's stake counts for the identity its
    /// epoch's snapshot names, not for the identity it names now. Identity
    /// `b` has `w` (10, anchored); `v` (100, identity `a` in the snapshots)
    /// is pointed at `b` in the root bank. `b` keeps `w`'s anchor (`v`'s
    /// stake still counts for `a`, which has no record on `v`: no anchor,
    /// as replay sees `a`'s slots keyed by `v`). Once the next epoch's
    /// snapshot names `b` for `v`, `w`'s current stake still comes first.
    /// Once the root's epoch's snapshot names `b`, `v` has the most stake for
    /// `b` and no record: `b` has no on-chain anchor (the remaining case,
    /// KNOWN-LIMITS).
    #[test]
    fn onchain_anchors_count_stake_for_the_snapshot_identity() {
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let (v, w) = (Pubkey::new_unique(), Pubkey::new_unique());
        let w_record = anchor_record(&b, 2, 9);
        let w_account = anchor_vote_account(&b, &w, Some(w_record));
        let (v_now, v_then) = (
            anchor_vote_account(&b, &v, None),
            anchor_vote_account(&a, &v, None),
        );
        let current = [(v, v_now.clone()), (w, w_account.clone())];
        let snapshot = |v_data: &solana_vote::vote_account::VoteAccount| {
            vec![(v, 100, v_data.clone()), (w, 10, w_account.clone())]
        };
        let b_key = HashMap::from([(b, vec![anchored_key(&w, &w_record)])]);
        // No snapshot names `b` for `v` yet.
        assert_eq!(
            anchors_with(
                &current,
                [snapshot(&v_then), snapshot(&v_then), snapshot(&v_then)],
                false
            ),
            b_key
        );
        // The next epoch's does.
        assert_eq!(
            anchors_with(
                &current,
                [snapshot(&v_then), snapshot(&v_now), snapshot(&v_then)],
                false
            ),
            b_key
        );
        // The root's epoch's does.
        assert_eq!(
            anchors_with(
                &current,
                [snapshot(&v_now), snapshot(&v_now), snapshot(&v_then)],
                false
            ),
            HashMap::new()
        );
    }

    /// Artifact T2 on the identity-keyed side: the staked account's record
    /// is retired (node identity changed to `new`; the snapshots still name
    /// `old`) and a thief anchors an unstaked account for the old identity
    /// LATER. Under `require_mldsa_identity_anchor` the old identity keeps
    /// the retired record's key (as replay does for its scheduled slots);
    /// without the gate it has no on-chain anchor. The thief's key never
    /// counts; `new` has no anchor (no snapshot names it).
    #[test]
    fn onchain_anchors_later_anchor_does_not_take_over_a_retired_record() {
        let (old, new) = (Pubkey::new_unique(), Pubkey::new_unique());
        let (staked, thief) = (Pubkey::new_unique(), Pubkey::new_unique());
        let retired = anchor_record(&old, 1, 5).retire();
        let thief_record = anchor_record(&old, 66, 9);
        let entries = [
            (
                staked,
                anchor_vote_account(&new, &staked, Some(retired)),
                anchor_vote_account(&old, &staked, Some(anchor_record(&old, 1, 5))),
                [100, 100, 100],
            ),
            entry(
                thief,
                anchor_vote_account(&old, &thief, Some(thief_record)),
                [0, 0, 0],
            ),
        ];
        assert_eq!(
            anchors_of(&entries, true),
            HashMap::from([(old, vec![anchored_key(&staked, &retired)])])
        );
        assert_eq!(anchors_of(&entries, false), HashMap::new());
    }

    /// artifact T1/T2 review r1 M1: an anchored validator staked only in the
    /// previous epoch (Votor still admits it just after a boundary) keeps
    /// its on-chain anchor, so the QUIC peer attestation expects it to
    /// attest (review MF-2 M1) instead of admitting it on Ed25519 alone.
    #[test]
    fn onchain_anchors_previous_epoch_identity_must_attest() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let mut state = State::new(vec![key(Level::MlDsa44, 1)], cache);
        let leaving = Pubkey::new_unique();
        let vote = Pubkey::new_unique();
        let leaving_key = key(Level::MlDsa44, 3);
        let record = AnchorRecord {
            commitment: x1_mldsa_identity::anchor::anchor_commitment(&leaving_key, &leaving, &vote),
            ..anchor_record(&leaving, 0, 7)
        };
        let anchors = anchors_of(
            &[entry(
                vote,
                anchor_vote_account(&leaving, &vote, Some(record)),
                [0, 0, 5],
            )],
            false,
        );
        assert_eq!(
            anchors,
            HashMap::from([(leaving, vec![anchored_key(&vote, &record)])])
        );
        state.update_anchors(&cluster_info, anchors);
        state.set_other_epochs_staked_nodes(vec![Arc::new(HashMap::from([(leaving, 5)]))]);
        let config = state
            .peer_attestation_config(true, node.pubkey(), [3; 32], [(node.pubkey(), 10)])
            .unwrap();
        assert!(config.expects(&leaving));
        assert!(!config.knows_key(&leaving));
    }
}
