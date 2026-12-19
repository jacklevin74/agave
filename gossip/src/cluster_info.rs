//! The `cluster_info` module defines a data structure that is shared by all the nodes in the network over
//! a gossip control plane.  The goal is to share small bits of off-chain information and detect and
//! repair partitions.
//!
//! This CRDT only supports a very limited set of types.  A map of Pubkey -> Versioned Struct.
//! The last version is always picked during an update.
//!
//! The network is arranged in layers:
//!
//! * layer 0 - Leader.
//! * layer 1 - As many nodes as we can fit
//! * layer 2 - Everyone else, if layer 1 is `2^10`, layer 2 should be able to fit `2^20` number of nodes.
//!
//! Bank needs to provide an interface for us to query the stake weight

use {
    crate::{
        cluster_info_metrics::{Counter, GossipStats, ScopedTimer, TimedGuard},
        contact_info::{self, ContactInfo, ContactInfoQuery, Error as ContactInfoError},
        crds::{Crds, Cursor, GossipRoute, LOCK_CHUNK_SIZE, NodesCursor, VersionedCrdsValue},
        crds_data::{
            self, CrdsData, EpochSlotsIndex, LowestSlot, MAX_VOTES, MlDsaCrdsAttestationChunk,
            MlDsaIdentityBindingChunk, SnapshotHashes, Vote,
        },
        crds_filter::{GossipFilterDirection, should_retain_crds_value_with_origins},
        crds_gossip::CrdsGossip,
        crds_gossip_error::CrdsGossipError,
        crds_gossip_pull::{
            self, CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS, CRDS_GOSSIP_PURGE_DURATION, CrdsFilter,
            CrdsTimeouts, ProcessPullStats, PullRequest, get_max_bloom_filter_bytes,
        },
        crds_value::{CrdsValue, CrdsValueLabel},
        duplicate_shred::DuplicateShred,
        epoch_slots::EpochSlots,
        epoch_specs::EpochSpecs,
        gossip_error::GossipError,
        mldsa_crds_attestation::{CrdsAttestationTable, attested_content, attested_value_hash},
        ping_pong::Pong,
        protocol::{
            DUPLICATE_SHRED_MAX_PAYLOAD_SIZE, GossipProtocolWincodeConfig,
            MAX_INCREMENTAL_SNAPSHOT_HASHES, MAX_PRUNE_DATA_NODES, PULL_RESPONSE_MAX_PAYLOAD_SIZE,
            PULL_RESPONSE_MIN_SERIALIZED_SIZE, PUSH_MESSAGE_MAX_PAYLOAD_SIZE, Ping, PingCache,
            Protocol, PruneData, deserialize_protocol, split_crds_values, split_gossip_messages,
        },
        sigverify_cache::SigVerifyCache,
        weighted_shuffle::WeightedShuffle,
    },
    agave_votor_messages::migration::MigrationStatus,
    arc_swap::ArcSwap,
    arrayvec::ArrayVec,
    crossbeam_channel::{Receiver, TrySendError},
    itertools::{Either, Itertools},
    parking_lot::{RwLock, RwLockReadGuard},
    rand::{CryptoRng, Rng, SeedableRng, prelude::IndexedMutRandom},
    rand_chacha::ChaCha8Rng,
    rayon::{ThreadPool, ThreadPoolBuilder, prelude::*},
    solana_clock::{DEFAULT_SLOTS_PER_EPOCH, Slot},
    solana_hash::Hash,
    solana_keypair::{Keypair, signable::Signable},
    solana_ledger::shred::Shred,
    solana_net_utils::{
        PortRange, SocketAddrSpace, VALIDATOR_PORT_RANGE, bind_in_range,
        multihomed_sockets::BindIpAddrs,
        sockets::{bind_gossip_port_in_range, bind_to_localhost_unique},
        token_bucket::{KeyedRateLimiter, TokenBucket},
    },
    solana_perf::{
        data_budget::DataBudget,
        packet::{BytesPacket, BytesPacketBatch, PacketBatch, bytes_packet_from_data_with_config},
    },
    solana_pubkey::Pubkey,
    solana_rayon_threadlimit::get_thread_count,
    solana_sanitize::Sanitize,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_streamer::{
        packet,
        streamer::{ChannelSend, PacketBatchReceiver},
    },
    solana_time_utils::timestamp,
    solana_transaction::Transaction,
    solana_vote::vote_parser,
    std::{
        borrow::Borrow,
        collections::{HashMap, HashSet},
        fmt::{Debug, Write as _},
        fs::{self, File},
        io::{BufReader, BufWriter, Write},
        iter::repeat,
        net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
        num::NonZeroUsize,
        ops::{Div, Range},
        path::{Path, PathBuf},
        rc::Rc,
        result::Result,
        sync::{
            Arc, Mutex, OnceLock,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        thread::{Builder, JoinHandle, sleep},
        time::{Duration, Instant},
    },
    thiserror::Error,
    x1_mldsa_pq::attestation::CrdsKind,
};

/// milliseconds we sleep for between gossip rounds
pub const GOSSIP_SLEEP_MILLIS: u64 = 100;
/// Interval between pull requests (in gossip rounds)
const PULL_REQUEST_PERIOD: usize = 5;

/// Max number of packet batches sigverified in one [`ClusterInfo::run_socket_consume`] iteration.
///
/// Bounds sigverify latency per iteration:
/// 64 batches * 64 packets * ~150us per packet / 8 threads = 80ms.
/// Here 150us is rough estimate of time to sigverify 1 Protocol instance.
const SIGVERIFY_BATCH_CAPACITY: usize = 64;

/// Min number of packets per rayon task in [`ClusterInfo::run_socket_consume`]. Fewer than
/// twice this many packets would make a single task, so they are sigverified on the calling
/// thread instead of waking up the thread pool.
const MIN_SIGVERIFY_PACKETS_PER_TASK: usize = 8;

/// Channel capacity for the gossip sigverify -> listen channel, and max number of
/// sigverified message sets processed per [`ClusterInfo::run_listen`] iteration.
///
/// Each message set is the output of one [`ClusterInfo::run_socket_consume`] iteration,
/// i.e. up to [`SIGVERIFY_BATCH_CAPACITY`] packet batches. [`ClusterInfo::run_listen`]
/// drains the whole channel in one iteration.
///
/// Value chosen empirically to allow slack to absorb small sets without evicting sigverified
/// packets, while under max load keeping listen queue latency to ~200ms.
pub(crate) const CHANNEL_CONSUME_CAPACITY: usize = 4;

/// Channel capacity for the gossip socket -> sigverify channel.
///
/// Holds enough packet batches for 2 sigverify iterations, bounding queueing
/// latency ahead of sigverify to ~200ms (2 rounds of 80-100ms).
pub(crate) const GOSSIP_INGRESS_CHANNEL_CAPACITY: usize = 2 * SIGVERIFY_BATCH_CAPACITY;

/// Channel capacity for the gossip egress channel.
///
/// Each element is the entire output of one producer iteration, but we do not
/// want to ever drop anything here, so this is deliberately overprovisioned.
pub(crate) const GOSSIP_CHANNEL_CAPACITY: usize = 4096;

const GOSSIP_PING_CACHE_CAPACITY: usize = 126976;
pub(crate) const GOSSIP_PING_CACHE_TTL: Duration = Duration::from_secs(1280);
/// Per-entry Pong wait timeout is drawn uniformly from this range (in milliseconds).
pub(crate) const GOSSIP_PING_CACHE_OUTSTANDING_PING_TIMEOUT_MS: Range<u64> = 1000..2000;
// Per-IP scan budget for incoming pull requests; validators are assumed not
// to share IPs. Mirrors the ping-pong cache capacity.
const GOSSIP_PULL_SCAN_BUDGET_CACHE_CAPACITY: usize = GOSSIP_PING_CACHE_CAPACITY;
const GOSSIP_PULL_SCAN_BUDGET_CAPACITY: u64 = 16 * crds_gossip_pull::MIN_NUM_BLOOM_ITEMS as u64;
const GOSSIP_PULL_SCAN_BUDGET_REFILL_PER_SEC: u64 =
    4 * crds_gossip_pull::MIN_NUM_BLOOM_ITEMS as u64;
const GOSSIP_PULL_SCAN_BUDGET_SHARD_COUNT: usize = 64;

#[inline]
fn pull_request_scan_cost(scan_entries: usize, bloom_hash_count: usize) -> u64 {
    let scan_entries = u64::try_from(scan_entries).unwrap_or(u64::MAX).max(1);
    let bloom_hash_count = u64::try_from(bloom_hash_count)
        .unwrap_or(u64::MAX)
        .max(crds_gossip_pull::KEYS as u64);
    scan_entries.saturating_mul(bloom_hash_count)
}

/// X1: an ML-DSA identity key a leader can sign its slots with.
pub type MlDsaSlotKey = Arc<x1_mldsa_identity::MlDsaIdentityKeypair>;

/// X1: the keys a leader signs its slots with (`--mldsa-identity`, then
/// `--mldsa-identity-next` during a rotation) and the vote account used when
/// the leader has no anchor. For each slot the broadcast stage signs with the
/// key anchored for it (`solana_ledger::shred::mldsa_slot_root::
/// select_slot_signing_key`).
#[derive(Clone)]
pub struct MlDsaSlotSigner {
    pub keys: Vec<MlDsaSlotKey>,
    pub vote_account: Pubkey,
}

/// X1: shared, replaceable [`MlDsaSlotSigner`].
pub type MlDsaSlotSignerHandle = Arc<std::sync::RwLock<Option<MlDsaSlotSigner>>>;

pub const DEFAULT_CONTACT_DEBUG_INTERVAL_MILLIS: u64 = 10_000;
pub const DEFAULT_CONTACT_SAVE_INTERVAL_MILLIS: u64 = 60_000;
// Limit number of unique pubkeys in the crds table.
pub(crate) const CRDS_UNIQUE_PUBKEY_CAPACITY: usize = 8192;

// Must have at least one socket to monitor the TVU port
pub const MINIMUM_NUM_TVU_RECEIVE_SOCKETS: NonZeroUsize = NonZeroUsize::new(1).unwrap();
pub const DEFAULT_NUM_TVU_RECEIVE_SOCKETS: NonZeroUsize = MINIMUM_NUM_TVU_RECEIVE_SOCKETS;
pub const MINIMUM_NUM_TVU_RETRANSMIT_SOCKETS: NonZeroUsize = NonZeroUsize::new(1).unwrap();
pub const DEFAULT_NUM_TVU_RETRANSMIT_SOCKETS: NonZeroUsize = NonZeroUsize::new(12).unwrap();

/// Number of QUIC endpoints for the votor datagram transport.
pub const DEFAULT_NUM_VOTOR_QUIC_ENDPOINTS: NonZeroUsize = NonZeroUsize::new(1).unwrap();

// Contact-info save/restore handles trusted local data, so disable wincode's
// default 4 MiB preallocation limit (which defends untrusted wire input).
type ContactInfoFileConfig =
    wincode::config::Configuration<true, { wincode::config::PREALLOCATION_SIZE_LIMIT_DISABLED }>;

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ClusterInfoError {
    #[error("NoPeers")]
    NoPeers,
    #[error("NoLeader")]
    NoLeader,
    #[error("BadContactInfo")]
    BadContactInfo,
    #[error("BadGossipAddress")]
    BadGossipAddress,
    #[error("TooManyIncrementalSnapshotHashes")]
    TooManyIncrementalSnapshotHashes,
}

pub struct ClusterInfo {
    /// The network
    pub gossip: CrdsGossip,
    /// set the keypair that will be used to sign crds values generated. It is unset only in tests.
    keypair: ArcSwap<Keypair>,
    /// Network entrypoints
    entrypoints: RwLock<Vec<ContactInfo>>,
    /// Additional pubkeys to preserve during CRDS table trimming.
    known_validators: OnceLock<HashSet<Pubkey>>,
    outbound_budget: DataBudget,
    my_contact_info: RwLock<ContactInfo>,
    ping_cache: Mutex<PingCache>,
    pull_request_budget: KeyedRateLimiter<IpAddr>,
    pub(crate) stats: GossipStats,
    local_message_pending_push_queue: Mutex<Vec<CrdsValue>>,
    contact_debug_interval: u64, // milliseconds, 0 = disabled
    contact_save_interval: u64,  // milliseconds, 0 = disabled
    contact_info_path: PathBuf,
    socket_addr_space: SocketAddrSpace,
    bind_ip_addrs: Arc<BindIpAddrs>,
    sigverify_cache: SigVerifyCache,
    /// Alpenglow migration status
    migration_status: OnceLock<Arc<MigrationStatus>>,
    /// X1: whether `enable_mldsa_identity_binding` is active on the root bank
    /// (set by the validator's ML-DSA identity service). While false, ML-DSA
    /// identity binding chunks are neither produced, nor accepted, nor
    /// forwarded.
    mldsa_identity_binding_active: AtomicBool,
    /// X1 gap 7: `enable_mldsa_crds_attestation` and the verified CRDS
    /// attestations (set by the validator's ML-DSA identity service; see
    /// `crate::mldsa_crds_attestation`).
    mldsa_crds_attestations: RwLock<CrdsAttestationTable>,
    /// Review 27 S1: origins newly attested by `set_mldsa_attested_origins`
    /// since the last `set_mldsa_crds_attestation_active`, purged a second
    /// time at the next `set_mldsa_crds_attestation_active(true)` (the
    /// service's next poll).
    mldsa_repurge: Mutex<Vec<Pubkey>>,
    /// External audit L4: the origins whose ML-DSA binding and attestation
    /// chunks gossip keeps (staked in the previous, current or next epoch),
    /// set by the ML-DSA identity service; `None` until then.
    mldsa_chunk_origins: RwLock<Option<Arc<HashSet<Pubkey>>>>,
    /// X1 gap 7: received ContactInfo / SnapshotHashes values of attested
    /// origins dropped for lack of a matching attestation.
    num_unattested_values_dropped: AtomicU64,
    /// X1 gap 7 (review 2 S2): held values removed when a non-matching
    /// attestation was recorded.
    num_unattested_values_removed: AtomicU64,
    /// X1: this node's ML-DSA slot signer (identity key and vote account),
    /// shared with the broadcast stage, which signs the slots this node leads
    /// once `enable_mldsa_slot_signatures` is active.
    mldsa_slot_signer: MlDsaSlotSignerHandle,
    /// X1 SIGAUDIT NC2: the genesis hash ML-DSA attestations are signed
    /// over (set by the validator's ML-DSA identity service).
    mldsa_genesis_hash: std::sync::RwLock<Option<[u8; 32]>>,
    /// X1 SIGAUDIT NC2: the last ContactInfo claiming to be a newer instance
    /// of this node, dropped because this node runs with an ML-DSA identity,
    /// and when it was seen (ms). It stops this node only once an
    /// attestation of it verifies under this node's own ML-DSA key.
    mldsa_pending_duplicate: std::sync::Mutex<Option<(ContactInfo, u64)>>,
    /// X1 SIGAUDIT NC2: such ContactInfos dropped.
    num_unverified_duplicate_instances: AtomicU64,
    /// X1 SIGAUDIT NC2: this node attests its own ContactInfo (CRDS
    /// attestation active, own key anchored; set by the identity service),
    /// so a real second instance would attest its own: only then does a
    /// duplicate need an attestation to stop the node.
    mldsa_attests_own_contact_info: AtomicBool,
    /// X1 MF-1: `--mldsa-identity` is configured and the identity service has
    /// not yet stated the gate and anchor state
    /// ([`Self::hold_duplicate_instances_until_mldsa_state_known`]).
    mldsa_duplicate_instance_startup_hold: AtomicBool,
    /// NF1: bumped when this node's identity or ML-DSA slot keys change
    /// ([`Self::set_keypair`], [`Self::set_mldsa_slot_signer`]); the lock
    /// orders those changes against
    /// [`Self::set_mldsa_attests_own_contact_info`], which only applies an
    /// answer computed for the current generation.
    mldsa_identity_generation: Mutex<u64>,
    /// PR4 e2e M3: `--mldsa-identity` is configured (set with the MF-1
    /// startup hold, before gossip starts, and kept). Received ContactInfo
    /// and SnapshotHashes of this node's own identity are then dropped
    /// ([`Self::drop_received_own_values`]).
    mldsa_identity_configured: AtomicBool,
    /// PR4 e2e M3: received ContactInfo / SnapshotHashes of this node's own
    /// identity dropped.
    num_own_values_dropped: AtomicU64,
    /// PR4 e2e M3: the SnapshotHashes this node last pushed
    /// ([`Self::push_snapshot_hashes`]); its own attestation is made from
    /// them, not from the CRDS table ([`Self::own_mldsa_attested_content`]).
    last_pushed_snapshot_hashes: RwLock<Option<SnapshotHashes>>,
}

/// X1 SIGAUDIT NC2: how long a dropped duplicate ContactInfo waits for an
/// attestation of it under this node's own key.
pub const MLDSA_DUPLICATE_INSTANCE_WAIT_MS: u64 = 60_000;

impl ClusterInfo {
    pub fn new(
        contact_info: ContactInfo,
        keypair: Arc<Keypair>,
        socket_addr_space: SocketAddrSpace,
    ) -> Self {
        assert_eq!(contact_info.pubkey(), &keypair.pubkey());
        let me = Self {
            gossip: CrdsGossip::default(),
            keypair: ArcSwap::from(keypair),
            entrypoints: RwLock::default(),
            known_validators: OnceLock::new(),
            outbound_budget: DataBudget::default(),
            my_contact_info: RwLock::new(contact_info),
            ping_cache: Mutex::new(PingCache::new(
                GOSSIP_PING_CACHE_TTL,
                GOSSIP_PING_CACHE_OUTSTANDING_PING_TIMEOUT_MS,
                GOSSIP_PING_CACHE_CAPACITY,
            )),
            pull_request_budget: KeyedRateLimiter::new(
                GOSSIP_PULL_SCAN_BUDGET_CACHE_CAPACITY,
                TokenBucket::new(
                    GOSSIP_PULL_SCAN_BUDGET_CAPACITY,
                    GOSSIP_PULL_SCAN_BUDGET_CAPACITY,
                    GOSSIP_PULL_SCAN_BUDGET_REFILL_PER_SEC as f64,
                ),
                GOSSIP_PULL_SCAN_BUDGET_SHARD_COUNT,
            ),
            stats: GossipStats::default(),
            local_message_pending_push_queue: Mutex::default(),
            contact_debug_interval: DEFAULT_CONTACT_DEBUG_INTERVAL_MILLIS,
            contact_info_path: PathBuf::default(),
            contact_save_interval: 0, // disabled
            socket_addr_space,
            bind_ip_addrs: Arc::new(BindIpAddrs::default()),
            sigverify_cache: SigVerifyCache::new(),
            migration_status: OnceLock::new(),
            mldsa_identity_binding_active: AtomicBool::new(false),
            mldsa_crds_attestations: RwLock::default(),
            mldsa_repurge: Mutex::default(),
            mldsa_chunk_origins: RwLock::default(),
            num_unattested_values_dropped: AtomicU64::default(),
            num_unattested_values_removed: AtomicU64::default(),
            mldsa_slot_signer: MlDsaSlotSignerHandle::default(),
            mldsa_genesis_hash: std::sync::RwLock::default(),
            mldsa_pending_duplicate: std::sync::Mutex::default(),
            num_unverified_duplicate_instances: AtomicU64::default(),
            mldsa_attests_own_contact_info: AtomicBool::default(),
            mldsa_duplicate_instance_startup_hold: AtomicBool::default(),
            mldsa_identity_generation: Mutex::default(),
            mldsa_identity_configured: AtomicBool::default(),
            num_own_values_dropped: AtomicU64::default(),
            last_pushed_snapshot_hashes: RwLock::default(),
        };
        me.refresh_my_gossip_contact_info();
        me
    }

    /// Wires in the Alpenglow MigrationStatus.
    pub fn set_migration_status(&self, migration_status: Arc<MigrationStatus>) {
        let _ = self.migration_status.set(migration_status);
    }

    /// Returns `true` iff the migration status has been wired AND the cluster
    /// has completed the full Alpenglow epoch transition.
    fn is_full_alpenglow_epoch(&self) -> bool {
        self.migration_status
            .get()
            .is_some_and(|m| m.is_full_alpenglow_epoch())
    }

    pub fn set_contact_debug_interval(&mut self, new: u64) {
        self.contact_debug_interval = new;
    }

    pub fn socket_addr_space(&self) -> &SocketAddrSpace {
        &self.socket_addr_space
    }

    pub fn set_bind_ip_addrs(&mut self, ip_addrs: Arc<BindIpAddrs>) {
        self.bind_ip_addrs = ip_addrs;
    }

    pub fn bind_ip_addrs(&self) -> Arc<BindIpAddrs> {
        self.bind_ip_addrs.clone()
    }

    fn refresh_push_active_set(
        &self,
        stakes: &HashMap<Pubkey, u64>,
        gossip_validators: Option<&HashSet<Pubkey>>,
        sender: &impl ChannelSend<PacketBatch>,
    ) {
        let shred_version = self.my_contact_info.read().shred_version();
        let mut pings = Vec::new();
        self.gossip.refresh_push_active_set(
            &self.keypair(),
            shred_version,
            stakes,
            gossip_validators,
            &self.ping_cache,
            &mut pings,
            &self.socket_addr_space,
        );
        let pings = pings
            .into_iter()
            .map(|(addr, ping)| (addr, Protocol::PingMessage(ping)));
        send_gossip_packets(pings, sender, &self.stats);
    }

    #[cfg(any(test, feature = "dev-context-only-utils"))]
    pub fn insert_info(&self, node: ContactInfo) {
        let entry = CrdsValue::new(CrdsData::ContactInfo(node), &self.keypair());
        let mut gossip_crds = self.gossip.crds.write();
        gossip_crds
            .insert(entry, timestamp(), GossipRoute::LocalMessage)
            .unwrap_or_else(|err| panic!("ClusterInfo::insert_info failed: {err:?}"));
    }

    pub fn set_entrypoint(&self, entrypoint: ContactInfo) {
        self.set_entrypoints(vec![entrypoint]);
    }

    pub fn set_entrypoints(&self, entrypoints: Vec<ContactInfo>) {
        *self.entrypoints.write() = entrypoints;
    }

    /// Pubkeys that should be preserved during CRDS trim.
    /// Returns `Err` when called more than once.
    pub fn set_trim_keep_pubkeys(
        &self,
        pubkeys: impl IntoIterator<Item = Pubkey>,
    ) -> Result<(), HashSet<Pubkey>> {
        let pubkeys = pubkeys.into_iter().collect();
        self.known_validators.set(pubkeys)
    }

    /// Attach a channel that receives an owned `ContactInfoSnapshot` for
    /// every contact info update accepted into the underlying CRDS table.
    /// See [`crate::contact_info_notifier`] for the snapshot type and
    /// channel construction. Intended to be called once at startup when
    /// at least one Geyser plugin has opted into contact info
    /// notifications; leaving it unset is the zero-cost default.
    pub fn set_contact_info_sender(&self, sender: crate::contact_info_notifier::ContactInfoSender) {
        self.gossip.crds.write().set_contact_info_sender(sender);
    }

    pub fn save_contact_info(&self) {
        let _st = ScopedTimer::from(&self.stats.save_contact_info_time);
        let nodes = {
            let entrypoint_gossip_addrs = self
                .entrypoints
                .read()
                .iter()
                .filter_map(ContactInfo::gossip)
                .collect::<HashSet<_>>();
            let self_pubkey = self.id();
            self.collect_nodes(|_, value| {
                // Don't save:
                // 1. Our ContactInfo. No point
                // 2. Entrypoint ContactInfo. This will avoid adopting the incorrect shred
                //    version on restart if the entrypoint shred version changes.  Also
                //    there's not much point in saving entrypoint ContactInfo since by
                //    definition that information is already available
                let contact_info = value.value.contact_info()?;
                if contact_info.pubkey() != &self_pubkey
                    && contact_info
                        .gossip()
                        .map(|addr| !entrypoint_gossip_addrs.contains(&addr))
                        .unwrap_or_default()
                {
                    return Some(value.value.clone());
                }
                None
            })
        };

        if nodes.is_empty() {
            return;
        }

        let filename = self.contact_info_path.join("contact-info.bin");
        let tmp_filename = &filename.with_extension("tmp");

        match File::create(tmp_filename) {
            Ok(file) => {
                let mut writer = BufWriter::new(file);
                if let Err(err) = wincode::config::serialize_into(
                    &mut writer,
                    &nodes,
                    ContactInfoFileConfig::new(),
                ) {
                    warn!(
                        "Failed to serialize contact info info {}: {}",
                        tmp_filename.display(),
                        err
                    );
                    return;
                }
                if let Err(err) = writer.flush() {
                    warn!("Failed to save contact info: {err}");
                }
            }
            Err(err) => {
                warn!("Failed to create {}: {}", tmp_filename.display(), err);
                return;
            }
        }

        match fs::rename(tmp_filename, &filename) {
            Ok(()) => {
                info!(
                    "Saved contact info for {} nodes into {}",
                    nodes.len(),
                    filename.display()
                );
            }
            Err(err) => {
                warn!(
                    "Failed to rename {} to {}: {}",
                    tmp_filename.display(),
                    filename.display(),
                    err
                );
            }
        }
    }

    pub fn restore_contact_info(&mut self, contact_info_path: &Path, contact_save_interval: u64) {
        self.contact_info_path = contact_info_path.into();
        self.contact_save_interval = contact_save_interval;

        let filename = contact_info_path.join("contact-info.bin");
        if !filename.exists() {
            return;
        }

        let nodes: Vec<CrdsValue> = match File::open(&filename) {
            Ok(file) => wincode::config::deserialize_from(
                &mut BufReader::new(file),
                ContactInfoFileConfig::new(),
            )
            .unwrap_or_else(|err| {
                warn!("Failed to deserialize {}: {}", filename.display(), err);
                vec![]
            }),
            Err(err) => {
                warn!("Failed to open {}: {}", filename.display(), err);
                vec![]
            }
        };

        info!(
            "Loaded contact info for {} nodes from {}",
            nodes.len(),
            filename.display()
        );
        let now = timestamp();
        let self_shred_version = self.my_shred_version();
        let mut gossip_crds = self.gossip.crds.write();
        for node in nodes {
            if node
                .contact_info()
                .is_none_or(|contact_info| contact_info.shred_version() != self_shred_version)
            {
                continue;
            }
            if let Err(err) = gossip_crds.insert(node, now, GossipRoute::LocalMessage) {
                warn!("crds insert failed {err:?}");
            }
        }
    }

    pub fn id(&self) -> Pubkey {
        self.keypair.load().pubkey()
    }

    pub fn keypair(&self) -> Arc<Keypair> {
        self.keypair.load_full()
    }

    pub fn set_keypair(&self, new_keypair: Arc<Keypair>) {
        self.set_keypair_and_mldsa_slot_signer(new_keypair, None);
    }

    /// [`Self::set_keypair`], and with `new_mldsa_slot_signer` (`None`: kept
    /// as is) the ML-DSA slot keys in the same step (NF1: admin RPC
    /// `setIdentity` with ML-DSA keys), so no identity service pass sees the
    /// new identity with the old keys.
    pub fn set_keypair_and_mldsa_slot_signer(
        &self,
        new_keypair: Arc<Keypair>,
        new_mldsa_slot_signer: Option<MlDsaSlotSigner>,
    ) {
        let id = new_keypair.pubkey();
        {
            // NF1: under the generation lock, so an identity service pass
            // that computed its answer before the change cannot end the
            // hold armed here (its generation is no longer current).
            let mut generation = self.mldsa_identity_generation.lock().unwrap();
            if let Some(signer) = new_mldsa_slot_signer {
                *self.mldsa_slot_signer.write().unwrap() = Some(signer);
            }
            // M2: whether this node attests its own ContactInfo was stated
            // for the old identity. With an ML-DSA identity configured, hold
            // duplicate-instance ContactInfos again (MF-1) until the identity
            // service's next pass states it for the new identity: else a
            // forged newer instance of the new identity would stop the node
            // meanwhile. Armed before the identity changes, so no duplicate
            // check of the new identity runs without it.
            if self.mldsa_identity_configured() {
                self.mldsa_duplicate_instance_startup_hold
                    .store(true, Ordering::Release);
            }
            self.keypair.store(new_keypair);
            *generation = generation.wrapping_add(1);
        }
        self.my_contact_info.write().hot_swap_pubkey(id);
        self.refresh_my_gossip_contact_info();
    }

    pub fn set_gossip_socket(&self, gossip_addr: SocketAddr) -> Result<(), ContactInfoError> {
        self.my_contact_info.write().set_gossip(gossip_addr)?;
        self.refresh_my_gossip_contact_info();
        Ok(())
    }

    pub fn set_tvu_socket(&self, tvu_addr: SocketAddr) -> Result<(), ContactInfoError> {
        self.my_contact_info
            .write()
            .set_tvu(contact_info::Protocol::UDP, tvu_addr)?;
        self.refresh_my_gossip_contact_info();
        Ok(())
    }

    pub fn set_tpu_quic(&self, tpu_addr: SocketAddr) -> Result<(), ContactInfoError> {
        self.my_contact_info
            .write()
            .set_tpu(contact_info::Protocol::QUIC, tpu_addr)?;
        self.refresh_my_gossip_contact_info();
        Ok(())
    }

    pub fn set_tpu_forwards_quic(
        &self,
        tpu_forwards_addr: SocketAddr,
    ) -> Result<(), ContactInfoError> {
        self.my_contact_info
            .write()
            .set_tpu_forwards(contact_info::Protocol::QUIC, tpu_forwards_addr)?;
        self.refresh_my_gossip_contact_info();
        Ok(())
    }

    pub fn set_tpu_vote(
        &self,
        protocol: contact_info::Protocol,
        tpu_vote_addr: SocketAddr,
    ) -> Result<(), ContactInfoError> {
        self.my_contact_info
            .write()
            .set_tpu_vote(protocol, tpu_vote_addr)?;
        self.refresh_my_gossip_contact_info();
        Ok(())
    }

    pub fn lookup_contact_info<R>(
        &self,
        id: &Pubkey,
        query: impl ContactInfoQuery<R>,
    ) -> Option<R> {
        let gossip_crds = self.gossip.crds.read();
        gossip_crds.get(*id).map(query)
    }

    /// Resolve `query` on ContactInfo for `peers`.
    /// Returns one entry per input pubkey in the same order, including duplicates,
    /// or `None` when the peer is absent. `peers` is collected before locking, and
    /// reads use bounded batches, which may observe different versions of the table.
    /// `query` runs under the read lock and should only extract the fields needed
    /// by the caller.
    pub fn query_contact_infos<'a, R>(
        &self,
        peers: impl IntoIterator<Item = &'a Pubkey, IntoIter: ExactSizeIterator>,
        query: impl ContactInfoQuery<R>,
    ) -> Vec<(Pubkey, Option<R>)> {
        let peers = peers.into_iter();
        let mut values = Vec::with_capacity(peers.len());
        values.extend(peers.map(|pubkey| (*pubkey, None)));
        for chunk in values.chunks_mut(LOCK_CHUNK_SIZE) {
            let gossip_crds = self.gossip.crds.read();
            for (pubkey, value) in chunk {
                *value = gossip_crds.get::<&ContactInfo>(*pubkey).map(&query);
            }
        }
        values
    }

    pub fn lookup_contact_info_by_gossip_addr(
        &self,
        gossip_addr: &SocketAddr,
    ) -> Option<ContactInfo> {
        let gossip_crds = self.gossip.crds.read();
        let mut nodes = gossip_crds.get_nodes_contact_info();
        nodes
            .find(|node| node.gossip() == Some(*gossip_addr))
            .cloned()
    }

    pub fn my_contact_info(&self) -> ContactInfo {
        self.my_contact_info.read().clone()
    }

    pub fn my_shred_version(&self) -> u16 {
        self.my_contact_info.read().shred_version()
    }

    fn lookup_epoch_slots(&self, ix: EpochSlotsIndex) -> EpochSlots {
        let self_pubkey = self.id();
        let label = CrdsValueLabel::EpochSlots(ix, self_pubkey);
        let gossip_crds = self.gossip.crds.read();
        gossip_crds
            .get::<&CrdsValue>(&label)
            .and_then(|v| v.epoch_slots())
            .cloned()
            .unwrap_or_else(|| EpochSlots::new(self_pubkey, timestamp()))
    }

    fn addr_to_string(&self, default_ip: &Option<IpAddr>, addr: &Option<SocketAddr>) -> String {
        addr.filter(|addr| self.socket_addr_space.check(addr))
            .map(|addr| {
                if &Some(addr.ip()) == default_ip {
                    addr.port().to_string()
                } else {
                    addr.to_string()
                }
            })
            .unwrap_or_else(|| String::from("none"))
    }

    fn trace_table(header: &str, num_rows: usize) -> String {
        let capacity = header
            .len()
            .saturating_mul(num_rows.saturating_add(2))
            .saturating_add(80);
        let mut output = String::with_capacity(capacity);
        output.push_str(header);
        // The separator between header and data
        output.extend(header.chars().map(|s| match s {
            '|' => '+',
            '\n' => '\n',
            _ => '-',
        }));
        output
    }

    pub fn rpc_info_trace(&self) -> String {
        // This sets the format string for the table, defining the columns and their widths
        // For reference, this is the header of the table:
        // RPC Address       |Age(ms)|               Node identifier                |       Version       | RPC  |PubSub|ShredVer
        macro_rules! format_string {
            () => {
                "{:15} {:2}|{:^7}| {:^44} |{:^21}|{:^6}|{:^6}|{:^8}\n"
            };
        }
        // Make sure format_string above has enough room for each column's title
        let header = format!(
            format_string!(),
            "RPC Address",
            "", // this is for "me" marker
            "Age(ms)",
            "Node identifier",
            "Version",
            "RPC",
            "PubSub",
            "ShredVer"
        );
        let now = timestamp();
        let my_pubkey = self.id();
        struct Node {
            pubkey: Pubkey,
            version: solana_version::Version,
            shred_version: u16,
            rpc: SocketAddr,
            rpc_pubsub: Option<SocketAddr>,
        }
        let nodes = self.contact_infos(|node| {
            let rpc = node
                .rpc()
                .filter(|addr| self.socket_addr_space.check(addr))?;
            Some(Node {
                pubkey: *node.pubkey(),
                version: node.version().clone(),
                shred_version: node.shred_version(),
                rpc,
                rpc_pubsub: node.rpc_pubsub(),
            })
        });
        let num_nodes = nodes.len();
        let mut output = Self::trace_table(&header, num_nodes);
        for (node, last_updated) in nodes {
            let rpc_addr = node.rpc.ip();
            write!(
                &mut output,
                format_string!(),
                rpc_addr,
                if node.pubkey == my_pubkey { "me" } else { "" },
                now.saturating_sub(last_updated),
                node.pubkey.to_string(),
                node.version.to_string(),
                node.rpc.port(),
                self.addr_to_string(&Some(rpc_addr), &node.rpc_pubsub),
                node.shred_version,
            )
            .unwrap();
        }
        writeln!(&mut output, "\nRPC Enabled Nodes: {num_nodes}").unwrap();
        output
    }

    pub fn contact_info_trace(&self) -> String {
        // This sets the format string for the table, defining the columns and their widths
        // For reference, this is the header of the table:
        // IP Address        |Age(ms)|               Node identifier                |       Version       |Gossip|TPUvote| TPU |TPUfwd| TVU |ServeR|Alpeng|ShredVer
        macro_rules! format_string {
            () => {
                "{:15} {:2}|{:^7}| {:^44} |{:^21}|{:^6}|{:^7}|{:^5}|{:^6}|{:^5}|{:^6}|{:^6}|{:^8}\n"
            };
        }
        // Make sure format_string above has enough room for each column's title
        let header = format!(
            format_string!(),
            "IP Address",
            "", // this is for "me" marker
            "Age(ms)",
            "Node identifier",
            "Version",
            "Gossip",
            "TPUvote",
            "TPU",
            "TPUfwd",
            "TVU",
            "ServeR",
            "Alpeng",
            "ShredVer"
        );

        let now = timestamp();
        let mut total_spy_nodes = 0usize;
        let my_pubkey = self.id();
        struct Node {
            pubkey: Pubkey,
            version: solana_version::Version,
            shred_version: u16,
            is_spy_node: bool,
            gossip: Option<SocketAddr>,
            tpu_vote: Option<SocketAddr>,
            tpu: Option<SocketAddr>,
            tpu_forwards: Option<SocketAddr>,
            tvu: Option<SocketAddr>,
            serve_repair: Option<SocketAddr>,
            alpenglow: Option<SocketAddr>,
        }
        let nodes = self.contact_infos(|node| {
            Some(Node {
                pubkey: *node.pubkey(),
                version: node.version().clone(),
                shred_version: node.shred_version(),
                is_spy_node: Self::is_spy_node(node, &self.socket_addr_space),
                gossip: node.gossip(),
                tpu_vote: node.tpu_vote(contact_info::Protocol::UDP),
                tpu: node.tpu(contact_info::Protocol::QUIC),
                tpu_forwards: node.tpu_forwards(contact_info::Protocol::QUIC),
                tvu: node.tvu(contact_info::Protocol::UDP),
                serve_repair: node.serve_repair(contact_info::Protocol::UDP),
                alpenglow: node.alpenglow(),
            })
        });
        let num_nodes = nodes.len();
        let mut output = Self::trace_table(&header, num_nodes);
        for (node, last_updated) in nodes {
            if node.is_spy_node {
                total_spy_nodes = total_spy_nodes.saturating_add(1);
            }
            let ip_addr = node.gossip.as_ref().map(SocketAddr::ip);
            write!(
                &mut output,
                format_string!(),
                node.gossip
                    .filter(|addr| self.socket_addr_space.check(addr))
                    .as_ref()
                    .map(SocketAddr::ip)
                    .as_ref()
                    .map(IpAddr::to_string)
                    .unwrap_or_else(|| String::from("none")),
                if node.pubkey == my_pubkey { "me" } else { "" },
                now.saturating_sub(last_updated),
                node.pubkey.to_string(),
                node.version.to_string(),
                self.addr_to_string(&ip_addr, &node.gossip),
                self.addr_to_string(&ip_addr, &node.tpu_vote),
                self.addr_to_string(&ip_addr, &node.tpu),
                self.addr_to_string(&ip_addr, &node.tpu_forwards),
                self.addr_to_string(&ip_addr, &node.tvu),
                self.addr_to_string(&ip_addr, &node.serve_repair),
                self.addr_to_string(&ip_addr, &node.alpenglow),
                node.shred_version,
            )
            .unwrap();
        }
        write!(
            &mut output,
            "Nodes: {}",
            num_nodes.saturating_sub(total_spy_nodes)
        )
        .unwrap();
        if total_spy_nodes > 0 {
            write!(&mut output, "\nSpies: {total_spy_nodes}").unwrap();
        }
        output
    }

    // TODO: This has a race condition if called from more than one thread.
    pub fn push_lowest_slot(&self, min: Slot) {
        let self_keypair = self.keypair();
        let self_pubkey = self_keypair.pubkey();
        let last = {
            let gossip_crds = self.gossip.crds.read();
            gossip_crds
                .get::<&LowestSlot>(self_pubkey)
                .map(|x| x.lowest)
                .unwrap_or_default()
        };
        if min > last {
            let now = timestamp();
            let entry = CrdsValue::new(
                CrdsData::LowestSlot(0, LowestSlot::new(self_pubkey, min, now)),
                &self_keypair,
            );
            self.push_message(entry);
        }
    }

    // TODO: If two threads call into this function then epoch_slot_index has a
    // race condition and the threads will overwrite each other in crds table.
    pub fn push_epoch_slots(&self, mut update: &[Slot]) {
        let self_keypair = self.keypair();
        let self_pubkey = self_keypair.pubkey();
        let current_slots: Vec<_> = {
            let gossip_crds =
                self.time_gossip_read_lock("lookup_epoch_slots", &self.stats.epoch_slots_lookup);
            (0..crds_data::MAX_EPOCH_SLOTS)
                .filter_map(|ix| {
                    let label = CrdsValueLabel::EpochSlots(ix, self_pubkey);
                    let crds_value = gossip_crds.get::<&CrdsValue>(&label)?;
                    let epoch_slots = crds_value.epoch_slots()?;
                    let first_slot = epoch_slots.first_slot()?;
                    Some((epoch_slots.wallclock, first_slot, ix))
                })
                .collect()
        };
        let min_slot: Slot = current_slots
            .iter()
            .map(|(_wallclock, slot, _index)| *slot)
            .min()
            .unwrap_or_default();
        let max_slot: Slot = update.iter().max().cloned().unwrap_or(0);
        let total_slots = max_slot as isize - min_slot as isize;
        // WARN if CRDS is not storing at least a full epoch worth of slots
        if DEFAULT_SLOTS_PER_EPOCH as isize > total_slots
            && crds_data::MAX_EPOCH_SLOTS as usize <= current_slots.len()
        {
            self.stats.epoch_slots_filled.add_relaxed(1);
            warn!(
                "EPOCH_SLOTS are filling up FAST {}/{}",
                total_slots,
                current_slots.len()
            );
        }
        let mut reset = false;
        let mut epoch_slot_index = match current_slots.iter().max() {
            Some((_wallclock, _slot, index)) => *index,
            None => 0,
        };
        let mut entries = Vec::default();
        while !update.is_empty() {
            let now = timestamp();
            let mut slots = if !reset {
                self.lookup_epoch_slots(epoch_slot_index)
            } else {
                EpochSlots::new(self_pubkey, now)
            };
            let n = slots.fill(update, now);
            update = &update[n..];
            if n > 0 {
                let epoch_slots = CrdsData::EpochSlots(epoch_slot_index, slots);
                let entry = CrdsValue::new(epoch_slots, &self_keypair);
                entries.push(entry);
            }
            epoch_slot_index = (epoch_slot_index + 1) % crds_data::MAX_EPOCH_SLOTS;
            reset = true;
        }
        let mut gossip_crds = self.gossip.crds.write();
        let now = timestamp();
        for entry in entries {
            if let Err(err) = gossip_crds.insert(entry, now, GossipRoute::LocalMessage) {
                error!("push_epoch_slots failed: {err:?}");
            }
        }
    }

    fn time_gossip_read_lock<'a>(
        &'a self,
        label: &'static str,
        counter: &'a Counter,
    ) -> TimedGuard<'a, RwLockReadGuard<'a, Crds>> {
        TimedGuard::new(self.gossip.crds.read(), label, counter)
    }

    fn push_message(&self, message: CrdsValue) {
        self.local_message_pending_push_queue
            .lock()
            .unwrap()
            .push(message);
    }

    /// X1: set (or clear) the ML-DSA slot signer used by the broadcast stage.
    pub fn set_mldsa_slot_signer(&self, signer: Option<MlDsaSlotSigner>) {
        let mut generation = self.mldsa_identity_generation.lock().unwrap();
        *self.mldsa_slot_signer.write().unwrap() = signer;
        // NF1: an answer computed with the old keys is stale.
        *generation = generation.wrapping_add(1);
    }

    /// NF1: the generation of this node's identity and ML-DSA slot keys.
    /// Read it before reading the identity and the keys an answer to
    /// [`Self::set_mldsa_attests_own_contact_info`] is computed from.
    pub fn mldsa_identity_generation(&self) -> u64 {
        *self.mldsa_identity_generation.lock().unwrap()
    }

    /// X1: the handle the broadcast stage reads the ML-DSA slot signer from.
    pub fn mldsa_slot_signer(&self) -> MlDsaSlotSignerHandle {
        self.mldsa_slot_signer.clone()
    }

    /// X1: record whether `enable_mldsa_identity_binding` is active.
    pub fn set_mldsa_identity_binding_active(&self, active: bool) {
        self.mldsa_identity_binding_active
            .store(active, Ordering::Relaxed);
    }

    /// X1: whether ML-DSA identity binding chunks are produced, accepted and
    /// forwarded.
    pub fn mldsa_identity_binding_active(&self) -> bool {
        self.mldsa_identity_binding_active.load(Ordering::Relaxed)
    }

    /// Whether `value` may pass the ML-DSA identity binding gate (and, X1
    /// gap 7, the CRDS attestation gate for attestation chunks), given the
    /// two gates' states. Review 23 M1: called under the CRDS lock, so the
    /// states are read by the caller beforehand; nothing takes the
    /// attestation table while it holds the CRDS table, or the reverse.
    fn mldsa_binding_gate_with(
        value: &CrdsValue,
        binding_active: bool,
        attestation_active: bool,
    ) -> bool {
        (value.mldsa_identity_binding_chunk().is_none() || binding_active)
            && (value.mldsa_crds_attestation_chunk().is_none() || attestation_active)
    }

    /// [`Self::mldsa_binding_gate_with`] with the gates' current states (not
    /// under the CRDS lock).
    #[cfg(test)]
    fn mldsa_binding_gate(&self, value: &CrdsValue) -> bool {
        Self::mldsa_binding_gate_with(
            value,
            self.mldsa_identity_binding_active(),
            self.mldsa_crds_attestation_active(),
        )
    }

    /// External audit L4: set the origins whose ML-DSA binding and
    /// attestation chunks are accepted and forwarded (the nodes staked in
    /// the previous, current or next epoch). Without a set, or with an empty
    /// one, a chunk is kept only from an origin with stake in the stake map
    /// gossip filters by, whatever the number of staked nodes, and every
    /// origin's while that map is empty (section 3 item 12).
    pub fn set_mldsa_chunk_origins(&self, origins: HashSet<Pubkey>) {
        *self.mldsa_chunk_origins.write() = Some(Arc::new(origins));
    }

    /// External audit L4: see [`Self::set_mldsa_chunk_origins`].
    pub fn mldsa_chunk_origins(&self) -> Option<Arc<HashSet<Pubkey>>> {
        self.mldsa_chunk_origins.read().clone()
    }

    /// X1 gap 7: record whether `enable_mldsa_crds_attestation` is active.
    /// Turning it off forgets every recorded attestation.
    ///
    /// Review 27 S1: the identity service calls this at every poll (1 s),
    /// before it sets the attested origins. With the gate on, the origins
    /// newly attested at the previous poll are purged a second time here: a
    /// value that passed `retain_attested` before its origin was attested
    /// and was inserted after the first purge looked at its label has been
    /// inserted long before this. No lock is held across the purge.
    pub fn set_mldsa_crds_attestation_active(&self, active: bool) {
        {
            let mut table = self.mldsa_crds_attestations.write();
            if table.is_active() != active {
                table.set_active(active);
            }
        }
        let repurge = std::mem::take(&mut *self.mldsa_repurge.lock().unwrap());
        if active && !repurge.is_empty() {
            self.purge_unattested(&repurge);
        }
    }

    /// X1 gap 7: whether ML-DSA CRDS attestations are produced, accepted,
    /// forwarded and enforced.
    pub fn mldsa_crds_attestation_active(&self) -> bool {
        self.mldsa_crds_attestations.read().is_active()
    }

    /// X1 gap 7: the origins (anchored on chain; SIGAUDIT GD5) whose
    /// ContactInfo and SnapshotHashes are accepted only with a matching
    /// attestation. Values of a newly attested origin already in the CRDS
    /// table (received before it was attested, or restored from
    /// `contact-info.bin`) that no recorded attestation matches are removed
    /// and held, so a matching one comes back when its attestation is
    /// recorded (SIGAUDIT GD5); this node's own values are never removed.
    pub fn set_mldsa_attested_origins(&self, origins: HashSet<Pubkey>) {
        let added = self
            .mldsa_crds_attestations
            .write()
            .set_attested_origins(origins);
        self.purge_unattested(&added);
        if !added.is_empty() {
            // Review 27 S1: purged again at the next poll.
            self.mldsa_repurge.lock().unwrap().extend(added);
        }
    }

    /// SIGAUDIT GD5: remove (and hold) the CRDS values of `origins` that
    /// the attestation table does not accept.
    ///
    /// Review 25 nit 1, residual: a value that passed `retain_attested`
    /// before its origin was attested and is inserted after this last
    /// looked at its label (the label was empty then, or the insert comes
    /// after the last pass) is not checked here. Review 27 S1: the origins
    /// newly attested are purged a second time at the identity service's
    /// next poll (`set_mldsa_crds_attestation_active`, at least 1 s later), which
    /// catches such a value; what is left is a batch held for more than
    /// that between `retain_attested` and its insert. With honest traffic a
    /// batch is in flight for milliseconds; a sender who can forge the
    /// origin's Ed25519 signature can send continuously to meet the moment.
    /// A value that gets in stays until the origin's next attestation is
    /// recorded (which removes a value that does not match): up to the
    /// attestation refresh (1 h) while the origin's attestations reach this
    /// node, and meanwhile a forged value with a newer outset keeps the
    /// origin's own refreshes out. A forger who also overwrites the origin's
    /// attestation chunks keeps it until the staked CRDS timeout (2 days,
    /// `CRDS_GOSSIP_PURGE_DURATION`), the bound in every case. One value per
    /// label (ContactInfo, SnapshotHashes) of each origin that became
    /// attested at that moment (all of them at start or gate activation),
    /// in this node's table; other nodes refuse it.
    fn purge_unattested(&self, origins: &[Pubkey]) {
        self.purge_unattested_with(origins, |_pass| ());
    }

    /// [`Self::purge_unattested`], with `before_write(pass)` called between
    /// each pass's table read and its CRDS write (Review 25 nit 3: a seam
    /// for tests; a no-op otherwise).
    fn purge_unattested_with(&self, origins: &[Pubkey], mut before_write: impl FnMut(usize)) {
        let id = self.id();
        let labels: Vec<CrdsValueLabel> = origins
            .iter()
            .filter(|origin| **origin != id)
            .flat_map(|origin| {
                [
                    CrdsValueLabel::ContactInfo(*origin),
                    CrdsValueLabel::SnapshotHashes(*origin),
                ]
            })
            .collect();
        if labels.is_empty() {
            return;
        }
        // Review 23 M1: neither lock is held while the other is taken, so a
        // value can replace the one checked between the reads and the
        // removal: one that passed `retain_attested` just before this origin
        // was attested. Review 24 nit 1: such a value is checked in another
        // pass; the last pass fails closed and removes whatever is there (an
        // attested value comes back with the origin's next refresh).
        const PURGE_PASSES: usize = 3;
        let mut labels = labels;
        let mut num_removed = 0u64;
        let mut dropped = Vec::new();
        for pass in 0..PURGE_PASSES {
            let last = pass + 1 == PURGE_PASSES;
            let present: Vec<(CrdsValueLabel, CrdsValue)> = {
                let crds = self.gossip.crds.read();
                labels
                    .into_iter()
                    .filter_map(|label| {
                        let value = crds.get::<&CrdsValue>(&label)?.clone();
                        Some((label, value))
                    })
                    .collect()
            };
            let refused: Vec<(CrdsValueLabel, CrdsValue)> = {
                let table = self.mldsa_crds_attestations.read();
                present
                    .into_iter()
                    .filter(|(_, value)| !table.retain(value))
                    .collect()
            };
            if refused.is_empty() {
                break;
            }
            before_write(pass);
            let mut replaced = Vec::new();
            let mut removed_unchecked = Vec::new();
            {
                let now = timestamp();
                let mut crds = self.gossip.crds.write();
                for (label, value) in &refused {
                    match crds.get::<&CrdsValue>(label) {
                        Some(current) if current.hash() == value.hash() || last => {
                            // Review 25 nit 2: on the last pass the value
                            // removed may not be the one read; it is held
                            // too, so a matching attestation brings it back.
                            if current.hash() != value.hash() {
                                removed_unchecked.push(current.clone());
                            }
                            crds.remove(label, now);
                            num_removed += 1;
                        }
                        Some(_) => replaced.push(label.clone()),
                        None => (),
                    }
                }
            }
            dropped.extend(refused.into_iter().map(|(_, value)| value));
            dropped.extend(removed_unchecked);
            if replaced.is_empty() {
                break;
            }
            labels = replaced;
        }
        if dropped.is_empty() {
            return;
        }
        self.num_unattested_values_removed
            .fetch_add(num_removed, Ordering::Relaxed);
        let mut table = self.mldsa_crds_attestations.write();
        for value in dropped {
            table.hold_dropped(value);
        }
    }

    /// X1 gap 7: record an attestation verified against `origin`'s anchored
    /// key (only a newer one replaces the held one). Then (review 2 S2) the
    /// CRDS value of that origin and kind is made to match it: a held value
    /// with other content is removed (inserted before the origin was
    /// attested, or outdated), and a matching value dropped earlier for
    /// lack of this attestation is inserted.
    pub fn record_mldsa_crds_attestation(
        &self,
        origin: Pubkey,
        kind: CrdsKind,
        wallclock: u64,
        value_hash: [u8; 32],
    ) -> bool {
        let mut table = self.mldsa_crds_attestations.write();
        if !table.record(origin, kind, wallclock, value_hash) {
            return false;
        }
        let held = table.take_held(&origin, kind, &value_hash);
        drop(table);
        // This node's own values are its own: never removed here.
        if origin == self.id() {
            return true;
        }
        let label = match kind {
            CrdsKind::ContactInfo => CrdsValueLabel::ContactInfo(origin),
            CrdsKind::SnapshotHashes => CrdsValueLabel::SnapshotHashes(origin),
        };
        let now = timestamp();
        let mut crds = self.gossip.crds.write();
        let current = crds.get::<&CrdsValue>(&label).map(|value| {
            attested_value_hash(value.data()).map(|(_, hash)| hash) == Some(value_hash)
        });
        if current == Some(false) {
            crds.remove(&label, now);
            self.num_unattested_values_removed
                .fetch_add(1, Ordering::Relaxed);
        }
        if current != Some(true)
            && let Some(value) = held
        {
            let _ = crds.insert(value, now, GossipRoute::PullResponse);
        }
        true
    }

    /// X1 SIGAUDIT NC2: set the genesis hash attestations are signed over.
    pub fn set_mldsa_genesis_hash(&self, genesis_hash: [u8; 32]) {
        *self.mldsa_genesis_hash.write().unwrap() = Some(genesis_hash);
    }

    /// X1 SIGAUDIT NC2: whether this node attests its own ContactInfo
    /// (`enable_mldsa_crds_attestation` active and its ML-DSA key anchored).
    /// MF-1: the first call states the gate and anchor state and ends the
    /// startup hold ([`Self::hold_duplicate_instances_until_mldsa_state_known`]).
    ///
    /// NF1: `generation` is [`Self::mldsa_identity_generation`] read before
    /// the identity and keys `attests` was computed for. If the identity or
    /// the keys changed since, the answer is stale: nothing is stored and a
    /// hold armed by the change stays (the next pass states it). Returns
    /// whether the answer was applied.
    pub fn set_mldsa_attests_own_contact_info(&self, attests: bool, generation: u64) -> bool {
        let current = self.mldsa_identity_generation.lock().unwrap();
        if *current != generation {
            debug!(
                "ML-DSA own ContactInfo attestation state computed for identity generation \
                 {generation}, now {}: not applied",
                *current
            );
            return false;
        }
        self.mldsa_attests_own_contact_info
            .store(attests, Ordering::Relaxed);
        // Release: a reader that sees the hold ended sees `attests`.
        if self
            .mldsa_duplicate_instance_startup_hold
            .swap(false, Ordering::Release)
        {
            info!(
                "ML-DSA gate and anchor state known (own ContactInfo attested: {attests}): \
                 duplicate-instance ContactInfos are no longer held for startup"
            );
        }
        true
    }

    /// X1 MF-1: `--mldsa-identity` is configured, and gossip starts before the
    /// gate and anchor state is known (the bootstrap gossip node of the
    /// snapshot fetch, which has no identity service, and gossip until the
    /// identity service's first pass): hold duplicate-instance ContactInfos
    /// (drop and remember them, as [`Self::filter_duplicate_instances`] does
    /// when this node attests its own ContactInfo) instead of stopping the
    /// node, until [`Self::set_mldsa_attests_own_contact_info`] states the
    /// state. Call before gossip starts.
    ///
    /// PR4 e2e M3: it also records, for good, that `--mldsa-identity` is
    /// configured ([`Self::drop_received_own_values`]).
    pub fn hold_duplicate_instances_until_mldsa_state_known(&self) {
        self.mldsa_identity_configured
            .store(true, Ordering::Relaxed);
        self.mldsa_duplicate_instance_startup_hold
            .store(true, Ordering::Relaxed);
    }

    /// PR4 e2e M3: this node runs with an ML-DSA identity: `--mldsa-identity`
    /// ([`Self::hold_duplicate_instances_until_mldsa_state_known`], called
    /// before gossip starts), or ML-DSA slot keys set later.
    fn mldsa_identity_configured(&self) -> bool {
        self.mldsa_identity_configured.load(Ordering::Relaxed)
            || self
                .mldsa_slot_signer
                .read()
                .unwrap()
                .as_ref()
                .is_some_and(|signer| !signer.keys.is_empty())
    }

    /// PR4 e2e M3: received ContactInfo and SnapshotHashes values claiming
    /// to be this node's own, dropped.
    pub fn num_own_values_dropped(&self) -> u64 {
        self.num_own_values_dropped.load(Ordering::Relaxed)
    }

    /// PR4 e2e M3: with an ML-DSA identity configured, drop the received
    /// ContactInfo and SnapshotHashes whose origin is this node, whatever
    /// the gate or anchor state; returns their hashes. This node publishes
    /// its own (`refresh_my_gossip_contact_info`, [`Self::push_snapshot_hashes`]):
    /// a copy from the network is at best an older one of these, else a
    /// value signed by someone who forged the identity's Ed25519 signature.
    /// Accepted, a forged value with a later wallclock would displace this
    /// node's own and be attested by its ML-DSA key. The attested-origin set
    /// does not cover this node right after a restart (anchors not loaded
    /// yet) nor while it is staked only in the next epoch, and the purge
    /// skips it. Called after the duplicate-instance check
    /// ([`Self::filter_duplicate_instances`], in `process_packets`), which
    /// sees a ContactInfo of a newer instance of this node first.
    fn drop_received_own_values(&self, values: &mut Vec<CrdsValue>) -> Vec<Hash> {
        if !self.mldsa_identity_configured() {
            return Vec::new();
        }
        let id = self.id();
        let mut dropped = Vec::new();
        values.retain(|value| {
            let own = value.pubkey() == id
                && matches!(
                    value.data(),
                    CrdsData::ContactInfo(_) | CrdsData::SnapshotHashes(_)
                );
            if own {
                dropped.push(*value.hash());
            }
            !own
        });
        if !dropped.is_empty() {
            self.num_own_values_dropped
                .fetch_add(dropped.len() as u64, Ordering::Relaxed);
        }
        dropped
    }

    /// X1 SIGAUDIT NC2, MF-1: whether a duplicate-instance ContactInfo is
    /// dropped and remembered ([`Self::filter_duplicate_instances`]) rather
    /// than stopping the node.
    pub fn holds_unattested_duplicate_instances(&self) -> bool {
        // MF-1: the gate and anchor state is not known yet.
        if self
            .mldsa_duplicate_instance_startup_hold
            .load(Ordering::Acquire)
        {
            return true;
        }
        // X1 SIGAUDIT NC2: when this node attests its own ContactInfo (so a
        // real second instance does too), a duplicate is dropped and stops
        // the node only with an attestation by its key.
        self.mldsa_attests_own_contact_info.load(Ordering::Relaxed)
            && self
                .mldsa_slot_signer
                .read()
                .unwrap()
                .as_ref()
                .is_some_and(|signer| !signer.keys.is_empty())
    }

    /// X1 SIGAUDIT NC2: duplicate-instance ContactInfos dropped because this
    /// node runs with an ML-DSA identity and they carried no attestation by
    /// its key (yet).
    pub fn num_unverified_duplicate_instances(&self) -> u64 {
        self.num_unverified_duplicate_instances
            .load(Ordering::Relaxed)
    }

    /// X1 SIGAUDIT NC2: the duplicate-instance check of received values.
    /// Upstream, a ContactInfo of this node's identity with a newer outset
    /// stops the node; anyone who can forge the identity's Ed25519 signature
    /// could stop any validator that way. With `hold`
    /// ([`Self::holds_unattested_duplicate_instances`]) such a ContactInfo is
    /// dropped and remembered instead
    /// ([`Self::check_mldsa_duplicate_instance`] stops the node once an
    /// attestation of it verifies under the node's own ML-DSA key: a real
    /// second instance runs with the same key and attests its ContactInfo).
    /// `hold` is set while this node attests its own ContactInfo (an ML-DSA
    /// identity, `--mldsa-identity`, the gate on and its key anchored) and,
    /// MF-1, with `--mldsa-identity` until the gate and anchor state is known
    /// (the startup hold). Otherwise, as upstream.
    fn filter_duplicate_instances(
        &self,
        my_contact_info: &ContactInfo,
        hold: bool,
        values: &mut Vec<CrdsValue>,
    ) -> Result<(), GossipError> {
        let is_duplicate = |value: &CrdsValue| {
            value
                .contact_info()
                .is_some_and(|other| my_contact_info.check_duplicate(other))
        };
        if !values.iter().any(is_duplicate) {
            return Ok(());
        }
        if !hold {
            return Err(GossipError::DuplicateNodeInstance);
        }
        values.retain(|value| {
            if !is_duplicate(value) {
                return true;
            }
            let other = value.contact_info().expect("duplicate is a ContactInfo");
            self.num_unverified_duplicate_instances
                .fetch_add(1, Ordering::Relaxed);
            let first = self
                .mldsa_pending_duplicate
                .lock()
                .unwrap()
                .replace((other.clone(), timestamp()))
                .is_none();
            if !first {
                return false;
            }
            // Review 15 S12: a second instance started without the ML-DSA
            // key never attests, so it never stops this one; make it loud
            // (once per pending duplicate).
            error!(
                "ContactInfo of a newer instance of this node ({}) dropped: it stops this node \
                 only with an attestation by its ML-DSA key. If another instance of this identity \
                 is running (possibly without --mldsa-identity), stop one of them",
                self.id()
            );
            solana_metrics::datapoint_error!(
                "x1-gossip-unattested-duplicate-instance",
                ("identity", self.id().to_string(), String),
            );
            false
        });
        Ok(())
    }

    /// X1 SIGAUDIT NC2: `Err(DuplicateNodeInstance)` if the last dropped
    /// duplicate ContactInfo ([`Self::filter_duplicate_instances`]) has an
    /// attestation (ContactInfo kind, this node's identity, its content
    /// hash) in the CRDS table that verifies under one of this node's own
    /// ML-DSA keys. A pending duplicate is forgotten after
    /// [`MLDSA_DUPLICATE_INSTANCE_WAIT_MS`].
    pub fn check_mldsa_duplicate_instance(&self) -> Result<(), GossipError> {
        let pending = {
            let mut pending = self.mldsa_pending_duplicate.lock().unwrap();
            match &*pending {
                Some((_, seen))
                    if timestamp() > seen.saturating_add(MLDSA_DUPLICATE_INSTANCE_WAIT_MS) =>
                {
                    *pending = None;
                    None
                }
                other => other.clone(),
            }
        };
        let Some((other, _)) = pending else {
            return Ok(());
        };
        if self.duplicate_instance_attested(&other) {
            Err(GossipError::DuplicateNodeInstance)
        } else {
            Ok(())
        }
    }

    fn duplicate_instance_attested(&self, other: &ContactInfo) -> bool {
        let Some(genesis_hash) = *self.mldsa_genesis_hash.read().unwrap() else {
            return false;
        };
        let keys: Vec<MlDsaSlotKey> = self
            .mldsa_slot_signer
            .read()
            .unwrap()
            .as_ref()
            .map(|signer| signer.keys.clone())
            .unwrap_or_default();
        let id = self.id();
        let Some((_, value_hash)) = attested_value_hash(&CrdsData::ContactInfo(other.clone()))
        else {
            return false;
        };
        let chunks = self.get_mldsa_crds_attestation_chunks(&id, CrdsKind::ContactInfo);
        let Some(encoded) = x1_mldsa_identity::chunks::assemble(&chunks) else {
            return false;
        };
        let Ok(attestation) = x1_mldsa_pq::attestation::CrdsAttestation::decode(&encoded) else {
            return false;
        };
        attestation.origin == id
            && attestation.kind == CrdsKind::ContactInfo
            && attestation.value_hash == value_hash
            && keys.iter().any(|key| {
                attestation
                    .verify_signature(&genesis_hash, key.level(), key.public_key())
                    .is_ok()
            })
    }

    /// X1 gap 7: held values removed when an attestation that they do not
    /// match was recorded.
    pub fn num_unattested_values_removed(&self) -> u64 {
        self.num_unattested_values_removed.load(Ordering::Relaxed)
    }

    /// X1 gap 7: the newest verified attestation of `origin`'s value of
    /// `kind` (attestation wallclock, value hash).
    pub fn mldsa_crds_attestation(
        &self,
        origin: &Pubkey,
        kind: CrdsKind,
    ) -> Option<(u64, [u8; 32])> {
        self.mldsa_crds_attestations.read().verified(origin, kind)
    }

    /// X1 gap 7: received values dropped for lack of an attestation.
    pub fn num_unattested_values_dropped(&self) -> u64 {
        self.num_unattested_values_dropped.load(Ordering::Relaxed)
    }

    /// X1 gap 7: keep only the received values the attestation table
    /// accepts (`CrdsAttestationTable::retain`).
    fn retain_attested(&self, values: &mut Vec<CrdsValue>) {
        let mut dropped = Vec::new();
        {
            let table = self.mldsa_crds_attestations.read();
            if !table.is_active() {
                return;
            }
            values.retain(|value| {
                let keep = table.retain(value);
                if !keep {
                    dropped.push(value.clone());
                }
                keep
            });
        }
        if dropped.is_empty() {
            return;
        }
        self.num_unattested_values_dropped
            .fetch_add(dropped.len() as u64, Ordering::Relaxed);
        // Kept for an attestation recorded later (review 2 S2).
        let mut table = self.mldsa_crds_attestations.write();
        for value in dropped {
            table.hold_dropped(value);
        }
    }

    /// X1 gap 7: the attested content of this node's own value of `kind`
    /// (`crate::mldsa_crds_attestation::attested_content`).
    ///
    /// PR4 e2e M3: made from local state, [`Self::my_contact_info`] and the
    /// SnapshotHashes last pushed ([`Self::push_snapshot_hashes`]), not from
    /// the CRDS table, which may hold a value received from the network. It
    /// is returned only while the table's value of this node has the same
    /// content (what peers receive and check the attestation against); else
    /// `None`, nothing is attested (a pushed value not flushed yet, or a
    /// foreign one in the table).
    pub fn own_mldsa_attested_content(&self, kind: CrdsKind) -> Option<Vec<u8>> {
        let id = self.id();
        let (label, local) = match kind {
            CrdsKind::ContactInfo => {
                let node = self.my_contact_info();
                if node.pubkey() != &id {
                    return None;
                }
                (CrdsValueLabel::ContactInfo(id), CrdsData::ContactInfo(node))
            }
            CrdsKind::SnapshotHashes => {
                let hashes = self.last_pushed_snapshot_hashes.read().clone()?;
                if hashes.from != id {
                    return None;
                }
                (
                    CrdsValueLabel::SnapshotHashes(id),
                    CrdsData::SnapshotHashes(hashes),
                )
            }
        };
        let (_, content) = attested_content(&local)?;
        let in_table = {
            let gossip_crds = self.gossip.crds.read();
            let value = gossip_crds.get::<&CrdsValue>(&label)?;
            attested_content(value.data())?.1
        };
        (in_table == content).then_some(content)
    }

    /// X1 gap 7: push an encoded ML-DSA CRDS attestation of this node's
    /// value of `kind` as chunk values. Refused (returns 0) while the gate
    /// is inactive. Returns the number of chunks pushed.
    pub fn push_mldsa_crds_attestation(
        &self,
        kind: CrdsKind,
        encoded_attestation: &[u8],
    ) -> Result<usize, x1_mldsa_identity::IdentityError> {
        if !self.mldsa_crds_attestation_active() {
            return Ok(0);
        }
        let self_keypair = self.keypair();
        let from = self_keypair.pubkey();
        let chunks = x1_mldsa_identity::chunks::split(encoded_attestation, timestamp())?;
        let num_chunks = chunks.len();
        for chunk in chunks {
            let data = CrdsData::MlDsaCrdsAttestationChunk(MlDsaCrdsAttestationChunk::from_chunk(
                from, kind, chunk,
            ));
            self.push_message(CrdsValue::new(data, &self_keypair));
        }
        Ok(num_chunks)
    }

    /// X1 gap 7: (origin, kind) of ML-DSA CRDS attestation chunks inserted
    /// since `cursor`.
    pub fn get_mldsa_crds_attestation_origins(
        &self,
        cursor: &mut Cursor,
    ) -> Vec<(Pubkey, CrdsKind)> {
        let gossip_crds = self.gossip.crds.read();
        let mut origins: Vec<(Pubkey, CrdsKind)> = gossip_crds
            .get_entries(cursor)
            .filter_map(|entry| entry.value.mldsa_crds_attestation_chunk())
            .filter_map(|chunk| Some((chunk.from, CrdsKind::from_tag(chunk.kind)?)))
            .collect();
        origins.sort_unstable_by_key(|(origin, kind)| (*origin, *kind as u8));
        origins.dedup();
        origins
    }

    /// X1 gap 7: every ML-DSA CRDS attestation chunk held for `origin`'s
    /// value of `kind`.
    pub fn get_mldsa_crds_attestation_chunks(
        &self,
        origin: &Pubkey,
        kind: CrdsKind,
    ) -> Vec<x1_mldsa_identity::chunks::BindingChunk> {
        let gossip_crds = self.gossip.crds.read();
        (0..x1_mldsa_identity::chunks::MAX_CHUNKS)
            .filter_map(|index| {
                let label = CrdsValueLabel::MlDsaCrdsAttestationChunk(kind as u8, index, *origin);
                gossip_crds.get::<&CrdsValue>(&label)
            })
            .filter_map(CrdsValue::mldsa_crds_attestation_chunk)
            .map(MlDsaCrdsAttestationChunk::to_chunk)
            .collect()
    }

    /// X1: push an encoded ML-DSA identity binding of this node
    /// (`x1_mldsa_identity::MlDsaIdentityBinding::encode`) as chunk values
    /// signed by the node identity. Refused (returns 0) while the gate is
    /// inactive. Returns the number of chunks pushed.
    pub fn push_mldsa_identity_binding(
        &self,
        encoded_binding: &[u8],
    ) -> Result<usize, x1_mldsa_identity::IdentityError> {
        if !self.mldsa_identity_binding_active() {
            return Ok(0);
        }
        let self_keypair = self.keypair();
        let from = self_keypair.pubkey();
        let chunks = x1_mldsa_identity::chunks::split(encoded_binding, timestamp())?;
        let num_chunks = chunks.len();
        for chunk in chunks {
            let data = CrdsData::MlDsaIdentityBindingChunk(MlDsaIdentityBindingChunk::from_chunk(
                from, chunk,
            ));
            self.push_message(CrdsValue::new(data, &self_keypair));
        }
        Ok(num_chunks)
    }

    /// X1: origins of ML-DSA identity binding chunks inserted since `cursor`.
    pub fn get_mldsa_identity_binding_origins(&self, cursor: &mut Cursor) -> Vec<Pubkey> {
        let gossip_crds = self.gossip.crds.read();
        let mut origins: Vec<Pubkey> = gossip_crds
            .get_entries(cursor)
            .filter_map(|entry| entry.value.mldsa_identity_binding_chunk())
            .map(|chunk| chunk.from)
            .collect();
        origins.sort_unstable();
        origins.dedup();
        origins
    }

    /// X1: every ML-DSA identity binding chunk held for `origin`.
    pub fn get_mldsa_identity_binding_chunks(
        &self,
        origin: &Pubkey,
    ) -> Vec<x1_mldsa_identity::chunks::BindingChunk> {
        let gossip_crds = self.gossip.crds.read();
        (0..x1_mldsa_identity::chunks::MAX_CHUNKS)
            .filter_map(|index| {
                let label = CrdsValueLabel::MlDsaIdentityBindingChunk(index, *origin);
                gossip_crds.get::<&CrdsValue>(&label)
            })
            .filter_map(CrdsValue::mldsa_identity_binding_chunk)
            .map(MlDsaIdentityBindingChunk::to_chunk)
            .collect()
    }

    pub fn push_snapshot_hashes(
        &self,
        full: (Slot, Hash),
        incremental: Vec<(Slot, Hash)>,
    ) -> Result<(), ClusterInfoError> {
        if incremental.len() > MAX_INCREMENTAL_SNAPSHOT_HASHES {
            return Err(ClusterInfoError::TooManyIncrementalSnapshotHashes);
        }

        let self_keypair = self.keypair();

        let hashes = SnapshotHashes {
            from: self_keypair.pubkey(),
            full,
            incremental,
            wallclock: timestamp(),
        };
        // PR4 e2e M3: kept, to attest from.
        *self.last_pushed_snapshot_hashes.write() = Some(hashes.clone());
        let message = CrdsData::SnapshotHashes(hashes);
        self.push_message(CrdsValue::new(message, &self_keypair));

        Ok(())
    }

    /// X1 (external audit M5): remove this node's SnapshotHashes from its
    /// own CRDS, when the archive they name is gone. S6: this does not
    /// withdraw them from the cluster: peers holding a copy keep serving it
    /// while this node's ContactInfo is fresh, and without an ML-DSA
    /// identity this node takes its own value back by pull (doc 01 §6,
    /// KNOWN-LIMITS).
    pub fn withdraw_snapshot_hashes(&self) {
        *self.last_pushed_snapshot_hashes.write() = None;
        self.flush_push_queue();
        let label = CrdsValueLabel::SnapshotHashes(self.id());
        self.gossip.crds.write().remove(&label, timestamp());
    }

    pub fn push_vote_at_index(&self, vote: Transaction, vote_index: u8, self_keypair: &Keypair) {
        assert!(vote_index < MAX_VOTES);
        let self_pubkey = self_keypair.pubkey();
        let now = timestamp();
        let vote = Vote::new(self_pubkey, vote, now).unwrap();
        let vote = CrdsData::Vote(vote_index, vote);
        let vote = CrdsValue::new(vote, self_keypair);
        let mut gossip_crds = self.gossip.crds.write();
        if let Err(err) = gossip_crds.insert(vote, now, GossipRoute::LocalMessage) {
            error!("push_vote failed: {err:?}");
        }
    }

    /// If there are less than `MAX_LOCKOUT_HISTORY` votes present, returns the next index
    /// without a vote. If there are `MAX_LOCKOUT_HISTORY` votes:
    /// - Finds the oldest wallclock vote and returns its index
    /// - Otherwise returns the total amount of observed votes
    ///
    /// If there exists a newer vote in gossip than `new_vote_slot` return `None` as this indicates
    /// that we might be submitting slashable votes after an improper restart
    fn find_vote_index_to_evict(&self, new_vote_slot: Slot) -> Option<u8> {
        let self_pubkey = self.id();
        let mut num_crds_votes = 0;
        let mut exists_newer_vote = false;
        let vote_index = {
            let gossip_crds =
                self.time_gossip_read_lock("gossip_read_push_vote", &self.stats.push_vote_read);
            (0..MAX_VOTES)
                .filter_map(|ix| {
                    let vote = CrdsValueLabel::Vote(ix, self_pubkey);
                    let vote: &CrdsData = gossip_crds.get(&vote)?;
                    num_crds_votes += 1;
                    match &vote {
                        CrdsData::Vote(_, vote) if vote.slot() < Some(new_vote_slot) => {
                            Some((vote.wallclock, ix))
                        }
                        CrdsData::Vote(_, _) => {
                            exists_newer_vote = true;
                            None
                        }
                        _ => panic!("this should not happen!"),
                    }
                })
                .min() // Boot the oldest evicted vote by wallclock.
                .map(|(_ /*wallclock*/, ix)| ix)
        };
        if exists_newer_vote {
            return None;
        }
        if num_crds_votes < MAX_VOTES {
            // Do not evict if there is space in crds
            Some(num_crds_votes)
        } else {
            vote_index
        }
    }

    pub fn push_vote(&self, tower: &[Slot], vote: Transaction) {
        let self_keypair = self.keypair();
        debug_assert!(tower.iter().tuple_windows().all(|(a, b)| a < b));
        // Find the oldest crds vote by wallclock that has a lower slot than `tower`
        // and recycle its vote-index. If the crds buffer is not full we instead add a new vote-index.
        let Some(vote_index) =
            self.find_vote_index_to_evict(tower.last().copied().expect("Cannot push empty vote"))
        else {
            // In this case we have restarted with a mangled/missing tower and are attempting
            // to push an old vote. This could be a slashable offense so better to panic here.
            let (_, vote, hash, _) = vote_parser::parse_vote_transaction(&vote).unwrap();
            panic!(
                "Submitting old vote, switch: {}, vote slots: {:?}, tower: {:?}. The local \
                 tower.bin was out of date or missing, and we are attempting to submit slashable \
                 votes. Another possibility is that the node was not correctly started with wait \
                 for supermajority during a cluster restart, and then later started with wait for \
                 supermajority, causing the tower.bin to be pruned. To progress, either download \
                 a newer snapshot or set --wait-to-vote-slot higher than the last vote present in \
                 gossip",
                hash.is_some(),
                vote.slots(),
                tower
            );
        };
        debug_assert!(vote_index < MAX_VOTES);
        self.push_vote_at_index(vote, vote_index, &self_keypair);
    }

    pub fn refresh_vote(&self, refresh_vote: Transaction, refresh_vote_slot: Slot) {
        let self_keypair = self.keypair();
        let vote_index = {
            let gossip_crds =
                self.time_gossip_read_lock("gossip_read_push_vote", &self.stats.push_vote_read);
            (0..MAX_VOTES).find(|ix| {
                let vote = CrdsValueLabel::Vote(*ix, self_keypair.pubkey());
                let Some(vote) = gossip_crds.get::<&CrdsData>(&vote) else {
                    return false;
                };
                let CrdsData::Vote(_, prev_vote) = &vote else {
                    panic!("this should not happen!");
                };
                match prev_vote.slot() {
                    Some(prev_vote_slot) => prev_vote_slot == refresh_vote_slot,
                    None => {
                        error!("crds vote with no slots!");
                        false
                    }
                }
            })
        };

        // We don't write to an arbitrary index, because it may replace one of this validator's
        // existing votes on the network.
        if let Some(vote_index) = vote_index {
            self.push_vote_at_index(refresh_vote, vote_index, &self_keypair);
        } else {
            // If you don't see a vote with the same slot yet, this means you probably
            // restarted, and need to repush and evict the oldest vote
            let Some(vote_index) = self.find_vote_index_to_evict(refresh_vote_slot) else {
                warn!(
                    "trying to refresh slot {refresh_vote_slot} but all votes in gossip table are \
                     for newer slots",
                );
                return;
            };
            debug_assert!(vote_index < MAX_VOTES);
            self.push_vote_at_index(refresh_vote, vote_index, &self_keypair);
        }
    }

    /// Returns votes inserted since the given cursor.
    pub fn get_votes(&self, cursor: &mut Cursor) -> Vec<Transaction> {
        let txs: Vec<Transaction> = self
            .time_gossip_read_lock("get_votes", &self.stats.get_votes)
            .get_votes(cursor)
            .map(|vote| {
                let CrdsData::Vote(_, vote) = vote.value.data() else {
                    panic!("this should not happen!");
                };
                vote.transaction().clone()
            })
            .collect();
        self.stats.get_votes_count.add_relaxed(txs.len() as u64);
        txs
    }

    /// Returns votes and the associated labels inserted since the given cursor.
    pub fn get_votes_with_labels(
        &self,
        cursor: &mut Cursor,
    ) -> (Vec<CrdsValueLabel>, Vec<Transaction>) {
        let (labels, txs): (_, Vec<_>) = self
            .time_gossip_read_lock("get_votes", &self.stats.get_votes)
            .get_votes(cursor)
            .map(|vote| {
                let label = vote.value.label();
                let CrdsData::Vote(_, vote) = vote.value.data() else {
                    panic!("this should not happen!");
                };
                (label, vote.transaction().clone())
            })
            .unzip();
        self.stats.get_votes_count.add_relaxed(txs.len() as u64);
        (labels, txs)
    }

    pub fn push_duplicate_shred(
        &self,
        shred: &Shred,
        other_payload: &[u8],
    ) -> Result<(), GossipError> {
        if self.is_full_alpenglow_epoch() {
            // Alpenglow does not propagate duplicate-shred proofs via gossip.
            return Ok(());
        }
        self.gossip.push_duplicate_shred(
            &self.keypair(),
            shred,
            other_payload,
            None::<fn(Slot) -> Option<Pubkey>>, // Leader schedule
            DUPLICATE_SHRED_MAX_PAYLOAD_SIZE,
            self.my_shred_version(),
        )?;
        Ok(())
    }

    pub fn get_snapshot_hashes_for_node(&self, pubkey: &Pubkey) -> Option<SnapshotHashes> {
        self.gossip
            .crds
            .read()
            .get::<&SnapshotHashes>(*pubkey)
            .cloned()
    }

    /// Returns epoch-slots inserted since the given cursor.
    pub fn get_epoch_slots(&self, cursor: &mut Cursor) -> Vec<EpochSlots> {
        let gossip_crds = self.gossip.crds.read();
        gossip_crds
            .get_epoch_slots(cursor)
            .map(|entry| match entry.value.data() {
                CrdsData::EpochSlots(_, slots) => slots.clone(),
                _ => panic!("this should not happen!"),
            })
            .collect()
    }

    /// Returns duplicate-shreds inserted since the given cursor.
    pub(crate) fn get_duplicate_shreds(&self, cursor: &mut Cursor) -> Vec<DuplicateShred> {
        let gossip_crds = self.gossip.crds.read();
        gossip_crds
            .get_duplicate_shreds(cursor)
            .map(|entry| match entry.value.data() {
                CrdsData::DuplicateShred(_, dup) => dup.clone(),
                _ => panic!("this should not happen!"),
            })
            .collect()
    }

    pub fn get_node_version(&self, pubkey: &Pubkey) -> Option<solana_version::Version> {
        let gossip_crds = self.gossip.crds.read();
        gossip_crds
            .get::<&ContactInfo>(*pubkey)
            .map(ContactInfo::version)
            .cloned()
    }

    fn check_socket_addr_space(&self, addr: &Option<SocketAddr>) -> bool {
        addr.as_ref()
            .map(|addr| self.socket_addr_space.check(addr))
            .unwrap_or_default()
    }

    // Returns the values f returns for the nodes' contact-infos, taking the crds
    // read lock once per chunk of nodes.
    fn collect_nodes<T>(&self, f: impl FnMut(&Crds, &VersionedCrdsValue) -> Option<T>) -> Vec<T> {
        NodesCursor::collect(&self.gossip.crds, f)
            .map(|(_, value)| value)
            .collect()
    }

    /// all validators that have a valid rpc port.
    pub fn rpc_peers(&self) -> Vec<ContactInfo> {
        let self_pubkey = self.id();
        self.collect_nodes(|_, value| {
            value
                .value
                .contact_info()
                .filter(|node| {
                    node.pubkey() != &self_pubkey && self.check_socket_addr_space(&node.rpc())
                })
                .cloned()
        })
    }

    // All nodes in gossip (including spy nodes) and the last time we heard about them
    pub fn all_peers(&self) -> Vec<(ContactInfo, u64)> {
        self.contact_infos(|node| Some(node.clone()))
    }

    /// Projects all contact infos, including spies, with their receive timestamps.
    /// Runs `query` under batched read locks, so keep it to cheap copies and
    /// filters; format afterward.
    /// Nodes for which `query` returns `None` are skipped.
    pub fn contact_infos<R>(&self, query: impl ContactInfoQuery<Option<R>>) -> Vec<(R, u64)> {
        self.collect_nodes(|_, value| {
            let node = value.value.contact_info()?;
            Some((query(node)?, value.local_timestamp))
        })
    }

    pub fn gossip_peers(&self) -> Vec<ContactInfo> {
        let me = self.id();
        self.collect_nodes(|_, value| {
            value
                .value
                .contact_info()
                .filter(|node| node.pubkey() != &me && self.check_socket_addr_space(&node.gossip()))
                .cloned()
        })
    }

    /// all validators that have a valid tvu port.
    pub fn tvu_peers<R>(&self, query: impl ContactInfoQuery<R>) -> Vec<R> {
        let _st = ScopedTimer::from(&self.stats.tvu_peers);
        let self_pubkey = self.id();
        self.collect_nodes(|_, value| {
            let node = value.value.contact_info()?;
            (node.pubkey() != &self_pubkey
                && self.check_socket_addr_space(&node.tvu(contact_info::Protocol::UDP)))
            .then(|| query(node))
        })
    }

    /// all tvu peers with valid serve-repair addresses
    pub fn repair_peers(&self) -> Vec<ContactInfo> {
        let _st = ScopedTimer::from(&self.stats.repair_peers);
        let self_pubkey = self.id();
        self.collect_nodes(|_, value| {
            value
                .value
                .contact_info()
                .filter(|node| {
                    node.pubkey() != &self_pubkey
                        && self.check_socket_addr_space(&node.tvu(contact_info::Protocol::UDP))
                        && self.check_socket_addr_space(
                            &node.serve_repair(contact_info::Protocol::UDP),
                        )
                })
                .cloned()
        })
    }

    fn is_spy_node(node: &ContactInfo, socket_addr_space: &SocketAddrSpace) -> bool {
        ![
            node.tpu(contact_info::Protocol::QUIC),
            node.gossip(),
            node.tvu(contact_info::Protocol::UDP),
        ]
        .into_iter()
        .all(|addr| {
            addr.map(|addr| socket_addr_space.check(&addr))
                .unwrap_or_default()
        })
    }

    /// compute broadcast table
    pub fn tpu_peers(&self) -> Vec<ContactInfo> {
        let self_pubkey = self.id();
        self.collect_nodes(|_, value| {
            value
                .value
                .contact_info()
                .filter(|node| {
                    node.pubkey() != &self_pubkey
                        && self.check_socket_addr_space(&node.tpu(contact_info::Protocol::QUIC))
                })
                .cloned()
        })
    }

    fn refresh_my_gossip_contact_info(&self) {
        let keypair = self.keypair();
        let node = {
            let mut node = self.my_contact_info.write();
            node.set_wallclock(timestamp());
            node.clone()
        };
        let node = CrdsValue::new(CrdsData::ContactInfo(node), &keypair);
        if let Err(err) = {
            let mut gossip_crds = self.gossip.crds.write();
            gossip_crds.insert(node, timestamp(), GossipRoute::LocalMessage)
        } {
            error!("refresh_my_gossip_contact_info failed: {err:?}");
        }
    }

    // Appends a pull request to a random entrypoint while it is not in CRDS, or while
    // there is nothing else to pull from. Returns its address if it is not in CRDS,
    // so the caller can push our contact info to it.
    fn append_entrypoint_to_pulls<T: Iterator<Item = (SocketAddr, CrdsFilter)> + Clone>(
        &self,
        thread_pool: &ThreadPool,
        max_bloom_filter_bytes: usize,
        pulls: T,
    ) -> (
        impl Iterator<Item = (SocketAddr, CrdsFilter)> + use<T>,
        Option<SocketAddr>,
    ) {
        const THROTTLE_DELAY: u64 = CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS / 2;
        let mut pulls = pulls.peekable();
        let has_peers = pulls.peek().is_some();
        let entrypoint = {
            let mut entrypoints = self.entrypoints.write();
            let Some(entrypoint) = entrypoints.choose_mut(&mut rand::rng()) else {
                return (Either::Left(pulls), None);
            };
            let Some(entrypoint_gossip) = entrypoint.gossip() else {
                return (Either::Left(pulls), None);
            };
            if has_peers {
                let now = timestamp();
                if now <= entrypoint.wallclock().saturating_add(THROTTLE_DELAY) {
                    return (Either::Left(pulls), None);
                }
                entrypoint.set_wallclock(now);
            }
            entrypoint_gossip
        };
        let known = self
            .time_gossip_read_lock("entrypoint", &self.stats.entrypoint)
            .get_nodes_contact_info()
            .any(|node| node.gossip() == Some(entrypoint));
        if has_peers && known {
            // Found the entrypoint, no need to pull from it.
            return (Either::Left(pulls), None);
        }
        let filters = if !has_peers {
            let _st = ScopedTimer::from(&self.stats.entrypoint2);
            Either::Left(
                self.gossip
                    .pull
                    .build_crds_filters(thread_pool, &self.gossip.crds, max_bloom_filter_bytes)
                    .into_iter(),
            )
        } else {
            Either::Right(pulls.clone().map(|(_, filter)| filter))
        };
        self.stats.pull_from_entrypoint_count.add_relaxed(1);
        let unknown_entrypoint = (!known).then_some(entrypoint);
        (
            Either::Right(pulls.chain(repeat(entrypoint).zip(filters))),
            unknown_entrypoint,
        )
    }

    fn new_pull_requests(
        &self,
        thread_pool: &ThreadPool,
        gossip_validators: Option<&HashSet<Pubkey>>,
        stakes: &HashMap<Pubkey, u64>,
    ) -> impl Iterator<Item = (SocketAddr, Protocol)> + use<> {
        let now = timestamp();
        let keypair = self.keypair();
        let mut contact_info = self.my_contact_info();
        contact_info.set_wallclock(now);
        let self_info = CrdsValue::new(CrdsData::from(contact_info), &keypair);
        let max_bloom_filter_bytes = get_max_bloom_filter_bytes(&self_info);
        let mut pings = Vec::new();
        let pulls = {
            let _st = ScopedTimer::from(&self.stats.new_pull_requests);
            self.gossip
                .new_pull_request(
                    thread_pool,
                    &keypair,
                    self.my_shred_version(),
                    now,
                    gossip_validators,
                    stakes,
                    max_bloom_filter_bytes,
                    &self.ping_cache,
                    &mut pings,
                    &self.socket_addr_space,
                )
                .into_iter()
                .flatten()
        };
        let (pulls, unknown_entrypoint) =
            self.append_entrypoint_to_pulls(thread_pool, max_bloom_filter_bytes, pulls);
        let pulls: Vec<_> = pulls.collect();
        // X1 (cold-start deadlock): also pull from peers whose ContactInfo is
        // held for its attestation, once they answered a ping.
        let held_pulls =
            self.mldsa_held_pulls(thread_pool, max_bloom_filter_bytes, now, &pulls, &mut pings);
        let pings = pings
            .into_iter()
            .map(|(addr, ping)| (addr, Protocol::PingMessage(ping)));
        // Push our contact info along with the pull request to an entrypoint not yet in CRDS.
        let intro = unknown_entrypoint.and_then(|addr| {
            let label = CrdsValueLabel::ContactInfo(keypair.pubkey());
            let value = self.gossip.crds.read().get::<&CrdsValue>(&label)?.clone();
            Some((addr, Protocol::PushMessage(keypair.pubkey(), vec![value])))
        });
        let pulls = pulls
            .into_iter()
            .chain(held_pulls)
            .map(move |(gossip_addr, filter)| {
                let request = Protocol::PullRequest(filter, self_info.clone());
                (gossip_addr, request)
            });
        intro.into_iter().chain(pulls).chain(pings)
    }

    /// X1 (cold-start deadlock): pull requests to peers whose ContactInfo,
    /// with this node's shred version, is held for lack of an attestation.
    /// Their pull responses carry their attestation chunks, which a held
    /// ContactInfo admits (`matches_shred_version`); without this a node
    /// that learned a peer only from its pushed ContactInfo never got them.
    ///
    /// Up to 8 attempts a round, each origin at most every 7.5 s (the
    /// entrypoint throttle) and for at most `MAX_HELD_PULL_MS` after its
    /// newest held ContactInfo was first seen (Review 22 S2). An origin
    /// already in the CRDS table (an ordinary pull peer, Review 22 S2) or
    /// with an address outside the address space is skipped without taking
    /// an attempt (Review 23 nit 3). As upstream for any pull peer, an
    /// attempt pulls only from an address that answered a ping as that
    /// origin, and else sends the ping (Review 22 S1). A pulled peer gets
    /// every filter of this round (at least 8), as a round with that one
    /// peer would; the filters are this round's (Review 22 nit 2), built
    /// only if the round has none. Counted in `x1_held_pull_pings` and
    /// `x1_held_pulls` (Review 23 nit 4).
    fn mldsa_held_pulls(
        &self,
        thread_pool: &ThreadPool,
        max_bloom_filter_bytes: usize,
        now: u64,
        pulls: &[(SocketAddr, CrdsFilter)],
        pings: &mut Vec<(SocketAddr, Ping)>,
    ) -> Vec<(SocketAddr, CrdsFilter)> {
        const THROTTLE_MS: u64 = CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS / 2;
        const MAX_ATTEMPTS: usize = 8;
        // Review 23 M1: neither the attestation table nor the CRDS table is
        // held while the other is taken (the pull-response and push paths
        // hold the CRDS table for a whole batch).
        if !self.mldsa_crds_attestation_active() {
            return Vec::new();
        }
        let shred_version = self.my_shred_version();
        let held = self
            .mldsa_crds_attestations
            .read()
            .held_contact_info_origins(shred_version);
        if held.is_empty() {
            return Vec::new();
        }
        let in_table: HashSet<Pubkey> = {
            let crds = self.gossip.crds.read();
            held.into_iter()
                .filter(|origin| crds.get::<&ContactInfo>(*origin).is_some())
                .collect()
        };
        let keypair = self.keypair();
        let mut rng = rand::rng();
        let instant = Instant::now();
        let mut num_pings = 0u64;
        let targets = {
            // Nothing takes the attestation table or the CRDS table while
            // holding the ping cache (Review 24 nit 4).
            let mut table = self.mldsa_crds_attestations.write();
            let mut ping_cache = self.ping_cache.lock().unwrap();
            table.take_held_pull_targets(
                shred_version,
                now,
                THROTTLE_MS,
                MAX_ATTEMPTS,
                // Review 22 S2, Review 23 nit 3: not an attempt.
                |origin, gossip| {
                    !in_table.contains(origin) && self.socket_addr_space.check(&gossip)
                },
                |origin, gossip| {
                    let (check, ping) =
                        ping_cache.check(&mut rng, &keypair, instant, (*origin, gossip));
                    if let Some(ping) = ping {
                        pings.push((gossip, ping));
                        num_pings += 1;
                    }
                    check
                },
            )
        };
        self.stats.x1_held_pull_pings.add_relaxed(num_pings);
        if targets.is_empty() {
            return Vec::new();
        }
        self.stats.x1_held_pulls.add_relaxed(targets.len() as u64);
        let mut masks = HashSet::new();
        let mut filters: Vec<CrdsFilter> = pulls
            .iter()
            .filter(|(_, filter)| masks.insert(filter.x1_mask()))
            .map(|(_, filter)| filter.clone())
            .collect();
        if filters.is_empty() {
            filters = self.gossip.pull.build_crds_filters(
                thread_pool,
                &self.gossip.crds,
                max_bloom_filter_bytes,
            );
        }
        targets
            .into_iter()
            .flat_map(|addr| filters.iter().cloned().map(move |filter| (addr, filter)))
            .collect()
    }

    pub fn flush_push_queue(&self) {
        let entries: Vec<CrdsValue> =
            std::mem::take(&mut *self.local_message_pending_push_queue.lock().unwrap());
        if !entries.is_empty() {
            let mut gossip_crds = self.gossip.crds.write();
            let now = timestamp();
            for entry in entries {
                let _ = gossip_crds.insert(entry, now, GossipRoute::LocalMessage);
            }
        }
    }
    fn new_push_requests(
        &self,
        stakes: &HashMap<Pubkey, u64>,
    ) -> impl Iterator<Item = (SocketAddr, Protocol)> + use<> {
        let self_id = self.id();
        // Review 23 M1: read before the CRDS lock is taken.
        let binding_active = self.mldsa_identity_binding_active();
        let attestation_active = self.mldsa_crds_attestation_active();
        let chunk_origins = self.mldsa_chunk_origins();
        let (entries, push_messages, num_pushes) = {
            let _st = ScopedTimer::from(&self.stats.new_push_requests);
            self.flush_push_queue();
            self.gossip
                .new_push_messages(&self_id, timestamp(), stakes, |value| {
                    Self::mldsa_binding_gate_with(value, binding_active, attestation_active)
                        && should_retain_crds_value_with_origins(
                            value,
                            stakes,
                            GossipFilterDirection::EgressPush,
                            chunk_origins.as_deref(),
                        )
                })
        };
        self.stats
            .push_fanout_num_entries
            .add_relaxed(entries.len() as u64);
        self.stats
            .push_fanout_num_nodes
            .add_relaxed(num_pushes as u64);
        let push_messages: Vec<_> = {
            let gossip_crds =
                self.time_gossip_read_lock("push_req_lookup", &self.stats.new_push_requests2);
            push_messages
                .into_iter()
                .filter_map(|(pubkey, messages)| {
                    let addr = get_node_addr(
                        pubkey,
                        ContactInfo::gossip,
                        &gossip_crds,
                        &self.socket_addr_space,
                    )?;
                    Some((addr, messages))
                })
                .collect()
        };
        let entries = Rc::new(entries);
        push_messages
            .into_iter()
            .flat_map(move |(peer, msgs): (SocketAddr, Vec<usize>)| {
                let entries = Rc::clone(&entries);
                let msgs = msgs.into_iter().map(move |k| entries[k].clone());
                let msgs = split_crds_values(PUSH_MESSAGE_MAX_PAYLOAD_SIZE, msgs)
                    .map(move |msgs| Protocol::PushMessage(self_id, msgs));
                repeat(peer).zip(msgs)
            })
    }

    // Generate new push and pull requests
    fn generate_new_gossip_requests(
        &self,
        thread_pool: &ThreadPool,
        gossip_validators: Option<&HashSet<Pubkey>>,
        stakes: &HashMap<Pubkey, u64>,
        generate_pull_requests: bool,
    ) -> impl Iterator<Item = (SocketAddr, Protocol)> + use<> {
        self.trim_crds_table(CRDS_UNIQUE_PUBKEY_CAPACITY, stakes);
        // This will flush local pending push messages before generating
        // pull-request bloom filters, preventing pull responses to return the
        // same values back to the node itself. Note that packets will arrive
        // and are processed out of order.
        let out = self.new_push_requests(stakes);
        if generate_pull_requests {
            let reqs = self.new_pull_requests(thread_pool, gossip_validators, stakes);
            Either::Right(out.chain(reqs))
        } else {
            Either::Left(out)
        }
    }

    /// At random pick a node and try to get updated changes from them
    fn run_gossip(
        &self,
        thread_pool: &ThreadPool,
        gossip_validators: Option<&HashSet<Pubkey>>,
        stakes: &HashMap<Pubkey, u64>,
        sender: &impl ChannelSend<PacketBatch>,
        generate_pull_requests: bool,
    ) -> Result<(), GossipError> {
        let _st = ScopedTimer::from(&self.stats.gossip_transmit_loop_time);
        let mut packet_batch = BytesPacketBatch::new();
        self.generate_new_gossip_requests(
            thread_pool,
            gossip_validators,
            stakes,
            generate_pull_requests,
        )
        .filter_map(|(addr, data)| make_gossip_packet(addr, &data, &self.stats))
        .for_each(|pkt| packet_batch.push(pkt));
        if !packet_batch.is_empty()
            && let Err(TrySendError::Full(packet_batch)) = sender.try_send(packet_batch.into())
        {
            self.stats
                .gossip_transmit_packets_dropped_count
                .add_relaxed(packet_batch.len() as u64);
        }
        self.stats
            .gossip_transmit_loop_iterations_since_last_report
            .add_relaxed(1);
        Ok(())
    }

    fn process_entrypoints(&self) -> bool {
        let mut entrypoints = self.entrypoints.write();
        if entrypoints.is_empty() {
            // No entrypoint specified.  Nothing more to process
            return true;
        }
        for entrypoint in entrypoints.iter_mut() {
            if entrypoint.pubkey() == &Pubkey::default() {
                // If a pull from the entrypoint was successful it should exist in the CRDS table
                if let Some(entrypoint_from_gossip) = entrypoint
                    .gossip()
                    .and_then(|addr| self.lookup_contact_info_by_gossip_addr(&addr))
                {
                    // Update the entrypoint's id so future entrypoint pulls correctly reference it
                    *entrypoint = entrypoint_from_gossip;
                }
            }
        }
        entrypoints
            .iter()
            .all(|entrypoint| entrypoint.pubkey() != &Pubkey::default())
    }

    fn handle_purge(&self, thread_pool: &ThreadPool, stakes: &HashMap<Pubkey, u64>) {
        let self_pubkey = self.id();
        let timeouts = self
            .gossip
            .make_timeouts(self_pubkey, stakes, CRDS_GOSSIP_PURGE_DURATION);
        let num_purged = {
            let _st = ScopedTimer::from(&self.stats.purge);
            self.gossip
                .purge(&self_pubkey, thread_pool, timestamp(), &timeouts)
        };
        self.stats.purge_count.add_relaxed(num_purged as u64);
    }

    // Trims the CRDS table by dropping all values associated with the pubkeys
    // with the lowest stake, so that the number of unique pubkeys are bounded.
    fn trim_crds_table(&self, cap: usize, stakes: &HashMap<Pubkey, u64>) {
        if !self.gossip.crds.read().should_trim(cap) {
            return;
        }
        let keep: HashSet<_> = self
            .entrypoints
            .read()
            .iter()
            .map(ContactInfo::pubkey)
            .copied()
            .chain(std::iter::once(self.id()))
            .chain(self.known_validators.get().into_iter().flatten().copied())
            .collect();
        self.stats.trim_crds_table.add_relaxed(1);
        let mut gossip_crds = self.gossip.crds.write();
        let num_purged = gossip_crds.trim(cap, &keep, stakes, timestamp());
        self.stats
            .trim_crds_table_purged_values_count
            .add_relaxed(num_purged as u64);
    }

    /// randomly pick a node and ask them for updates asynchronously
    pub fn gossip(
        self: Arc<Self>,
        mut epoch_specs: Option<Box<dyn EpochSpecs>>,
        sender: impl ChannelSend<PacketBatch>,
        gossip_validators: Option<HashSet<Pubkey>>,
        exit: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        let thread_pool = ThreadPoolBuilder::new()
            .num_threads(std::cmp::min(get_thread_count(), 4))
            .thread_name(|i| format!("solGossipRun{i:02}"))
            .build()
            .unwrap();
        Builder::new()
            .name("solGossip".to_string())
            .spawn(move || {
                let mut last_push = 0;
                let mut last_contact_info_trace = timestamp();
                let mut last_contact_info_save = timestamp();
                let mut entrypoints_processed = false;

                for gossip_round in 0usize.. {
                    if exit.load(Ordering::Relaxed) {
                        break;
                    }
                    let start = timestamp();
                    if self.contact_debug_interval != 0
                        && start - last_contact_info_trace > self.contact_debug_interval
                    {
                        // Log contact info
                        info!(
                            "\n{}\n\n{}",
                            self.contact_info_trace(),
                            self.rpc_info_trace()
                        );
                        last_contact_info_trace = start;
                    }

                    if self.contact_save_interval != 0
                        && start - last_contact_info_save > self.contact_save_interval
                    {
                        self.save_contact_info();
                        last_contact_info_save = start;
                    }
                    let stakes = epoch_specs
                        .as_mut()
                        .map(|es| es.current_epoch_staked_nodes())
                        .unwrap_or_default();

                    let _ = self.run_gossip(
                        &thread_pool,
                        gossip_validators.as_ref(),
                        &stakes,
                        &sender,
                        // Make pull requests every PULL_REQUEST_PERIOD rounds
                        gossip_round % PULL_REQUEST_PERIOD == 0,
                    );
                    self.handle_purge(&thread_pool, &stakes);
                    entrypoints_processed = entrypoints_processed || self.process_entrypoints();
                    //TODO: possibly tune this parameter
                    //we saw a deadlock passing an self.read().unwrap().timeout into sleep
                    if start - last_push > CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS / 2 {
                        self.refresh_my_gossip_contact_info();
                        self.refresh_push_active_set(&stakes, gossip_validators.as_ref(), &sender);
                        last_push = timestamp();
                    }
                    let elapsed = timestamp() - start;
                    if GOSSIP_SLEEP_MILLIS > elapsed {
                        let time_left = GOSSIP_SLEEP_MILLIS - elapsed;
                        sleep(Duration::from_millis(time_left));
                    }
                }
            })
            .unwrap()
    }

    fn handle_batch_prune_messages(&self, messages: Vec<PruneData>, stakes: &HashMap<Pubkey, u64>) {
        let _st = ScopedTimer::from(&self.stats.handle_batch_prune_messages_time);
        if messages.is_empty() {
            return;
        }
        self.stats
            .prune_message_len
            .add_relaxed(messages.iter().map(|data| data.prunes.len() as u64).sum());
        let mut prune_message_timeout = 0;
        let mut bad_prune_destination = 0;
        let self_pubkey = self.id();
        {
            let _st = ScopedTimer::from(&self.stats.process_prune);
            let now = timestamp();
            for data in messages {
                match self.gossip.process_prune_msg(
                    &self_pubkey,
                    &data.pubkey,
                    &data.destination,
                    &data.prunes,
                    data.wallclock,
                    now,
                    stakes,
                ) {
                    Err(CrdsGossipError::PruneMessageTimeout) => {
                        prune_message_timeout += 1;
                    }
                    Err(CrdsGossipError::BadPruneDestination) => {
                        bad_prune_destination += 1;
                    }
                    _ => (),
                }
            }
        }
        if prune_message_timeout != 0 {
            self.stats
                .prune_message_timeout
                .add_relaxed(prune_message_timeout);
        }
        if bad_prune_destination != 0 {
            self.stats
                .bad_prune_destination
                .add_relaxed(bad_prune_destination);
        }
    }

    fn handle_batch_pull_requests(
        &self,
        requests: Vec<PullRequest>,
        stakes: &HashMap<Pubkey, u64>,
        response_sender: &impl ChannelSend<PacketBatch>,
    ) {
        let _st = ScopedTimer::from(&self.stats.handle_batch_pull_requests_time);
        if !requests.is_empty() {
            let response = self.handle_pull_requests(requests, stakes);
            if !response.is_empty()
                && let Err(TrySendError::Full(response)) = response_sender.try_send(response.into())
            {
                self.stats
                    .gossip_packets_dropped_count
                    .add_relaxed(response.len() as u64);
            }
        }
    }

    fn update_data_budget(&self, num_staked: usize) -> usize {
        const INTERVAL_MS: u64 = 100;
        // epoch slots + votes ~= 1.5kB/slot ~= 4kB/s
        // Allow 10kB/s per staked validator.
        const BYTES_PER_INTERVAL: usize = 1024;
        const MAX_BUDGET_MULTIPLE: usize = 5; // allow budget build-up to 5x the interval default
        let num_staked = num_staked.max(2);
        self.outbound_budget.update(INTERVAL_MS, |bytes| {
            std::cmp::min(
                bytes + num_staked * BYTES_PER_INTERVAL,
                MAX_BUDGET_MULTIPLE * num_staked * BYTES_PER_INTERVAL,
            )
        })
    }

    // Returns a predicate checking if the pull request is from a valid
    // address, and if the address have responded to a ping request. Also
    // appends ping packets for the addresses which need to be (re)verified.
    fn check_pull_request<'a, R>(
        &'a self,
        now: Instant,
        rng: &'a mut R,
        packet_batch: &'a mut BytesPacketBatch,
    ) -> impl FnMut(&PullRequest) -> bool + 'a
    where
        R: Rng + CryptoRng,
    {
        let mut cache = HashMap::<(Pubkey, SocketAddr), bool>::new();
        let mut ping_cache = self.ping_cache.lock().unwrap();
        let mut hard_check = move |node| {
            let (check, ping) = ping_cache.check(rng, &self.keypair(), now, node);
            if let Some(ping) = ping {
                let ping = Protocol::PingMessage(ping);
                if let Some(pkt) = make_gossip_packet(node.1, &ping, &self.stats) {
                    packet_batch.push(pkt);
                }
            }
            if !check {
                self.stats
                    .pull_request_ping_pong_check_failed_count
                    .add_relaxed(1)
            }
            check
        };
        // Because pull-responses are sent back to packet.meta().socket_addr() of
        // incoming pull-requests, pings are also sent to request.from_addr (as
        // opposed to caller.gossip address).
        move |request| {
            ContactInfo::is_valid_address(&request.addr, &self.socket_addr_space) && {
                let node = (request.pubkey, request.addr);
                *cache.entry(node).or_insert_with(|| hard_check(node))
            }
        }
    }

    fn try_consume_pull_request_scan_budget(
        &self,
        request: &PullRequest,
        scan_entries: usize,
    ) -> bool {
        let cost = pull_request_scan_cost(scan_entries, request.filter.bloom_hash_count());
        if self
            .pull_request_budget
            .consume_tokens(request.addr.ip(), cost)
            .is_ok()
        {
            true
        } else {
            self.stats.pull_request_scan_budget_exhausted.add_relaxed(1);
            false
        }
    }

    // Pull requests take an incoming bloom filter of contained entries from a node
    // and tries to send back to them the values it detects are missing.
    fn handle_pull_requests(
        &self,
        mut requests: Vec<PullRequest>,
        stakes: &HashMap<Pubkey, u64>,
    ) -> BytesPacketBatch {
        let output_size_limit =
            self.update_data_budget(stakes.len()) / PULL_RESPONSE_MIN_SERIALIZED_SIZE;
        let mut packet_batch = BytesPacketBatch::with_capacity(64);
        let mut rng = rand::rng();
        requests.retain({
            let now = Instant::now();
            self.check_pull_request(now, &mut rng, &mut packet_batch)
        });
        let now = timestamp();
        let self_id = self.id();
        // Review 23 M1: read before the CRDS lock is taken.
        let binding_active = self.mldsa_identity_binding_active();
        let attestation_active = self.mldsa_crds_attestation_active();
        let chunk_origins = self.mldsa_chunk_origins();
        let pull_responses = {
            let _st = ScopedTimer::from(&self.stats.generate_pull_responses);
            self.gossip.generate_pull_responses(
                &requests,
                output_size_limit,
                now,
                |value| {
                    Self::mldsa_binding_gate_with(value, binding_active, attestation_active)
                        && should_retain_crds_value_with_origins(
                            value,
                            stakes,
                            GossipFilterDirection::EgressPullResponse,
                            chunk_origins.as_deref(),
                        )
                },
                |request, scan_entries| {
                    self.try_consume_pull_request_scan_budget(request, scan_entries)
                },
                &self.stats,
            )
        };
        // Prioritize more recent values, staked values and ContactInfos.
        let get_score = |value: &CrdsValue| -> u64 {
            let age = now.saturating_sub(value.wallclock());
            // score CrdsValue: 2x score if staked; 2x score if ContactInfo
            let score = (CRDS_GOSSIP_PURGE_DURATION.as_millis() as u64)
                .saturating_sub(age)
                .div(CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS)
                .max(1);
            let score = if stakes.contains_key(&value.pubkey()) {
                2 * score
            } else {
                score
            };
            match value.data() {
                CrdsData::ContactInfo(_) => 2 * score,
                _ => score,
            }
        };
        let mut num_crds_values = 0;
        let (scores, mut pull_responses): (Vec<_>, Vec<_>) = pull_responses
            .into_iter()
            .flat_map(|(addr, values)| {
                num_crds_values += values.len();
                split_crds_values(PULL_RESPONSE_MAX_PAYLOAD_SIZE, values).map(move |values| {
                    let score = values.iter().map(get_score).max().unwrap_or_default();
                    (score, (addr, values))
                })
            })
            .collect();
        let (total_bytes, sent_crds_values) = WeightedShuffle::new("handle-pull-requests", scores)
            .shuffle(&mut ChaCha8Rng::from_rng(&mut rng))
            .filter_map(|k| {
                let (addr, values) = &mut pull_responses[k];
                let num_values = values.len();
                let response = Protocol::PullResponse(self_id, std::mem::take(values));
                let packet = make_gossip_packet(*addr, &response, &self.stats)?;
                Some((packet, num_values))
            })
            .take_while(|(packet, _)| {
                if self.outbound_budget.take(packet.meta().size) {
                    true
                } else {
                    self.stats.gossip_pull_request_no_budget.add_relaxed(1);
                    false
                }
            })
            .map(|(packet, num_values)| {
                let num_bytes = packet.meta().size;
                packet_batch.push(packet);
                (num_bytes, num_values)
            })
            .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
        let dropped_responses = num_crds_values.saturating_sub(sent_crds_values);
        self.stats
            .gossip_pull_request_dropped_requests
            .add_relaxed(dropped_responses as u64);
        self.stats
            .gossip_pull_request_sent_bytes
            .add_relaxed(total_bytes as u64);
        packet_batch
    }

    fn handle_batch_pull_responses(
        &self,
        responses: Vec<CrdsValue>,
        stakes: &HashMap<Pubkey, u64>,
    ) {
        let _st = ScopedTimer::from(&self.stats.handle_batch_pull_responses_time);
        if !responses.is_empty() {
            let self_pubkey = self.id();
            let timeouts =
                self.gossip
                    .make_timeouts(self_pubkey, stakes, CRDS_GOSSIP_PURGE_DURATION);
            self.handle_pull_response(responses, &timeouts);
        }
    }

    // Returns (failed, timeout, success)
    fn handle_pull_response(
        &self,
        mut crds_values: Vec<CrdsValue>,
        timeouts: &CrdsTimeouts,
    ) -> (usize, usize, usize) {
        let len = crds_values.len();
        // PR4 e2e M3: this node's own values are its own. Recorded as failed
        // inserts, so pull requests stop asking for them.
        let own_dropped = self.drop_received_own_values(&mut crds_values);
        // X1 gap 7: unattested values of attested origins are not inserted.
        self.retain_attested(&mut crds_values);
        let mut pull_stats = ProcessPullStats::default();
        let (filtered_pulls, filtered_pulls_expired_timeout, mut failed_inserts) = {
            let _st = ScopedTimer::from(&self.stats.filter_pull_response);
            self.gossip
                .filter_pull_responses(timeouts, crds_values, timestamp(), &mut pull_stats)
        };
        failed_inserts.extend(own_dropped);
        if !filtered_pulls.is_empty()
            || !filtered_pulls_expired_timeout.is_empty()
            || !failed_inserts.is_empty()
        {
            let _st = ScopedTimer::from(&self.stats.process_pull_response);
            self.gossip.process_pull_responses(
                filtered_pulls,
                filtered_pulls_expired_timeout,
                failed_inserts,
                timestamp(),
                &mut pull_stats,
            );
        }
        self.stats.process_pull_response_count.add_relaxed(1);
        self.stats.process_pull_response_len.add_relaxed(len as u64);
        self.stats
            .process_pull_response_fail_insert
            .add_relaxed(pull_stats.failed_insert as u64);
        self.stats
            .process_pull_response_fail_timeout
            .add_relaxed(pull_stats.failed_timeout as u64);
        self.stats
            .process_pull_response_success
            .add_relaxed(pull_stats.success as u64);

        (
            pull_stats.failed_insert,
            pull_stats.failed_timeout,
            pull_stats.success,
        )
    }

    fn handle_batch_ping_messages<S: Borrow<SocketAddr>>(
        &self,
        pings: impl IntoIterator<Item = (S, Ping), IntoIter: ExactSizeIterator>,
        response_sender: &impl ChannelSend<PacketBatch>,
    ) {
        let _st = ScopedTimer::from(&self.stats.handle_batch_ping_messages_time);
        let keypair = self.keypair();
        let pongs = pings.into_iter().map(|(addr, ping)| {
            let pong = Pong::new(&ping, &keypair);
            (addr, Protocol::PongMessage(pong))
        });
        send_gossip_packets(pongs, response_sender, &self.stats);
    }

    fn handle_batch_pong_messages<I>(&self, pongs: I, now: Instant)
    where
        I: IntoIterator<Item = (SocketAddr, Pong)>,
    {
        let _st = ScopedTimer::from(&self.stats.handle_batch_pong_messages_time);
        let mut pongs = pongs.into_iter().peekable();
        if pongs.peek().is_some() {
            let mut ping_cache = self.ping_cache.lock().unwrap();
            for (addr, pong) in pongs {
                ping_cache.add(&pong, addr, now);
            }
        }
    }

    fn handle_batch_push_messages(
        &self,
        mut messages: Vec<(Pubkey, Vec<CrdsValue>)>,
        thread_pool: &ThreadPool,
        stakes: &HashMap<Pubkey, u64>,
        response_sender: &impl ChannelSend<PacketBatch>,
    ) {
        let _st = ScopedTimer::from(&self.stats.handle_batch_push_messages_time);
        for (_, values) in &mut messages {
            // PR4 e2e M3: this node's own values are its own.
            self.drop_received_own_values(values);
            // X1 gap 7: unattested values of attested origins are not inserted.
            self.retain_attested(values);
        }
        messages.retain(|(_, values)| !values.is_empty());
        if messages.is_empty() {
            return;
        }
        // Origins' pubkeys of upserted crds values.
        let origins: HashSet<_> = {
            let _st = ScopedTimer::from(&self.stats.process_push_message);
            let now = timestamp();
            self.gossip.process_push_message(messages, now)
        };
        // Generate prune messages.
        let prune_messages = self.generate_prune_messages(thread_pool, origins, stakes);
        let mut packet_batch = make_gossip_packet_batch(prune_messages, &self.stats);
        self.new_push_requests(stakes)
            .filter_map(|(addr, data)| make_gossip_packet(addr, &data, &self.stats))
            .for_each(|pkt| packet_batch.push(pkt));
        if !packet_batch.is_empty()
            && let Err(TrySendError::Full(packet_batch)) =
                response_sender.try_send(packet_batch.into())
        {
            self.stats
                .gossip_packets_dropped_count
                .add_relaxed(packet_batch.len() as u64);
        }
    }

    fn generate_prune_messages(
        &self,
        thread_pool: &ThreadPool,
        // Unique origin pubkeys of upserted CRDS values from push messages.
        origins: impl IntoIterator<Item = Pubkey>,
        stakes: &HashMap<Pubkey, u64>,
    ) -> Vec<(SocketAddr, Protocol /*::PruneMessage*/)> {
        let _st = ScopedTimer::from(&self.stats.generate_prune_messages);
        let self_keypair = self.keypair();
        let self_pubkey = self_keypair.pubkey();
        // Obtain redundant gossip links which can be pruned.
        let prunes: HashMap</*gossip peer:*/ Pubkey, /*origins:*/ Vec<Pubkey>> = {
            let _st = ScopedTimer::from(&self.stats.prune_received_cache);
            self.gossip
                .prune_received_cache(&self_pubkey, origins, stakes)
        };
        if prunes.is_empty() {
            return vec![];
        }
        // Look up gossip addresses of destination nodes.
        let prunes: Vec<(
            Pubkey,      // gossip peer to be pruned
            SocketAddr,  // gossip socket-addr of peer
            Vec<Pubkey>, // CRDS value origins
        )> = {
            let gossip_crds = self.gossip.crds.read();
            thread_pool.install(|| {
                prunes
                    .into_par_iter()
                    .filter_map(|(pubkey, prunes)| {
                        let addr = get_node_addr(
                            pubkey,
                            ContactInfo::gossip,
                            &gossip_crds,
                            &self.socket_addr_space,
                        )?;
                        Some((pubkey, addr, prunes))
                    })
                    .collect()
            })
        };
        // Create and sign Protocol::PruneMessages.
        thread_pool.install(|| {
            let wallclock = timestamp();
            prunes
                .into_par_iter()
                .flat_map(|(destination, addr, prunes)| {
                    // Chunk up origins so that each chunk fits into a packet.
                    let prunes = prunes.into_par_iter().chunks(MAX_PRUNE_DATA_NODES);
                    rayon::iter::repeat((destination, addr)).zip(prunes)
                })
                .map(|((destination, addr), prunes)| {
                    let mut prune_data = PruneData {
                        pubkey: self_pubkey,
                        prunes,
                        signature: Signature::default(),
                        destination,
                        wallclock,
                    };
                    prune_data.sign(&self_keypair);
                    let prune_message = Protocol::PruneMessage(self_pubkey, prune_data);
                    (addr, prune_message)
                })
                .collect()
        })
    }

    // Discards values from nodes with a different shred-version. Takes the crds
    // read lock once per chunk of values, and frees the discarded values after
    // releasing it.
    fn retain_matching_shred_versions(
        &self,
        packets: &mut [Vec<(SocketAddr, Protocol)>],
        self_shred_version: u16,
    ) {
        let mut msgs = packets
            .iter_mut()
            .flatten()
            .filter_map(|(_, msg)| match msg {
                Protocol::PushMessage(_, values) => {
                    Some((values, &self.stats.skip_push_message_shred_version))
                }
                Protocol::PullResponse(_, values) => {
                    Some((values, &self.stats.skip_pull_response_shred_version))
                }
                // Pull-request callers are checked by
                // check_pull_request_shred_version.
                Protocol::PullRequest(..) => None,
                // No values in prune, ping and pong messages.
                Protocol::PruneMessage(..)
                | Protocol::PingMessage(_)
                | Protocol::PongMessage(_) => None,
            })
            .peekable();
        // X1: taken and released before the crds lock (Review 23 M1: neither
        // the attestation table nor the crds table is held while the other
        // is taken).
        let held_origins = self
            .mldsa_crds_attestations
            .read()
            .held_contact_info_origins(self_shred_version);
        let mut chunk = ArrayVec::<_, LOCK_CHUNK_SIZE>::new();
        let mut keep_flags = [false; LOCK_CHUNK_SIZE];
        loop {
            // Take messages while their values fit in keep_flags.
            let mut num_values = 0;
            while !chunk.is_full()
                && let Some(msg) =
                    msgs.next_if(|(values, _)| num_values + values.len() <= LOCK_CHUNK_SIZE)
            {
                num_values += msg.0.len();
                chunk.push(msg);
            }
            if chunk.is_empty() {
                // The next message, if any, has more values than keep_flags
                // holds, which the decoder rules out. Discard its values.
                let Some((values, skip_counter)) = msgs.next() else {
                    break;
                };
                skip_counter.add_relaxed(values.len() as u64);
                values.clear();
                continue;
            }
            {
                let gossip_crds = self.gossip.crds.read();
                for (keep, value) in keep_flags
                    .iter_mut()
                    .zip(chunk.iter().flat_map(|(values, _)| values.iter()))
                {
                    *keep = matches_shred_version(
                        value,
                        self_shred_version,
                        &gossip_crds,
                        &held_origins,
                    );
                }
            }
            let mut keep = keep_flags.iter().copied();
            for (values, skip_counter) in chunk.drain(..) {
                let num_values = values.len();
                values.retain(|_| keep.next().expect("one flag per value"));
                let num_skipped = num_values - values.len();
                if num_skipped != 0 {
                    skip_counter.add_relaxed(num_skipped as u64);
                }
            }
        }
    }

    fn process_packets(
        &self,
        packets: &mut Vec<Vec<(/*from:*/ SocketAddr, Protocol)>>,
        thread_pool: &ThreadPool,
        response_sender: &impl ChannelSend<PacketBatch>,
        stakes: &HashMap<Pubkey, u64>,
        should_check_duplicate_instance: bool,
    ) -> Result<(), GossipError> {
        let _st = ScopedTimer::from(&self.stats.process_gossip_packets_time);
        let self_keypair = self.keypair();
        let self_pubkey = self_keypair.pubkey();
        let self_shred_version = self.my_shred_version();
        self.retain_matching_shred_versions(packets, self_shred_version);
        // Check if there is a duplicate instance of
        // this node with more recent timestamp.
        let check_duplicate_instance = {
            let my_contact_info = self.my_contact_info();
            let hold = self.holds_unattested_duplicate_instances();
            move |values: &mut Vec<CrdsValue>| {
                self.filter_duplicate_instances(&my_contact_info, hold, values)
            }
        };
        let mut pings = Vec::new();
        let mut rng = rand::rng();
        let mut verify_gossip_addr = |value: &CrdsValue| {
            if verify_gossip_addr(
                &mut rng,
                &self_keypair,
                value,
                &self.socket_addr_space,
                &self.ping_cache,
                &mut pings,
            ) {
                true
            } else {
                self.stats.num_unverifed_gossip_addrs.add_relaxed(1);
                false
            }
        };
        // Split packets based on their types.
        let mut pull_requests = vec![];
        let mut pull_responses = vec![];
        let mut push_messages = vec![];
        let mut prune_messages = vec![];
        let mut ping_messages = vec![];
        let mut pong_messages = vec![];
        for (from_addr, packet) in packets.drain(..).flatten() {
            match packet {
                Protocol::PullRequest(filter, caller) => {
                    if !check_pull_request_shred_version(self_shred_version, &caller) {
                        self.stats.skip_pull_shred_version.add_relaxed(1);
                        continue;
                    }
                    let request = PullRequest {
                        pubkey: caller.pubkey(),
                        addr: from_addr,
                        wallclock: caller.wallclock(),
                        filter,
                    };
                    if request.pubkey == self_pubkey {
                        self.stats.window_request_loopback.add_relaxed(1);
                    } else {
                        pull_requests.push(request);
                    }
                }
                Protocol::PullResponse(_, mut data) => {
                    if should_check_duplicate_instance {
                        check_duplicate_instance(&mut data)?;
                    }
                    data.retain(&mut verify_gossip_addr);
                    if !data.is_empty() {
                        pull_responses.append(&mut data);
                    }
                }
                Protocol::PushMessage(from, mut data) => {
                    if should_check_duplicate_instance {
                        check_duplicate_instance(&mut data)?;
                    }
                    data.retain(&mut verify_gossip_addr);
                    if !data.is_empty() {
                        self.stats
                            .push_message_value_count
                            .add_relaxed(data.len() as u64);
                        push_messages.push((from, data));
                    }
                }
                Protocol::PruneMessage(_from, data) => prune_messages.push(data),
                Protocol::PingMessage(ping) => ping_messages.push((from_addr, ping)),
                Protocol::PongMessage(pong) => pong_messages.push((from_addr, pong)),
            }
        }
        let pings = pings
            .into_iter()
            .map(|(addr, ping)| (addr, Protocol::PingMessage(ping)));
        send_gossip_packets(pings, response_sender, &self.stats);
        self.handle_batch_ping_messages(ping_messages, response_sender);
        self.handle_batch_prune_messages(prune_messages, stakes);
        self.handle_batch_push_messages(push_messages, thread_pool, stakes, response_sender);
        self.handle_batch_pull_responses(pull_responses, stakes);
        self.trim_crds_table(CRDS_UNIQUE_PUBKEY_CAPACITY, stakes);
        self.handle_batch_pong_messages(pong_messages, Instant::now());
        self.handle_batch_pull_requests(pull_requests, stakes, response_sender);
        Ok(())
    }

    // Consumes packets received from the socket, deserializing, sanitizing and
    // verifying them and then sending them down the channel for the actual
    // handling of requests/messages.
    fn run_socket_consume(
        &self,
        thread_pool: &ThreadPool,
        epoch_specs: Option<&mut Box<dyn EpochSpecs>>,
        receiver: &PacketBatchReceiver,
        sender: &impl ChannelSend<Vec<(/*from:*/ SocketAddr, Protocol)>>,
        packet_buf: &mut Vec<PacketBatch>,
    ) -> Result<(), GossipError> {
        let mut num_packets = 0;
        for packet_batch in receiver
            .recv()
            .map(std::iter::once)?
            .chain(receiver.try_iter())
        {
            num_packets += packet_batch.len();
            packet_buf.push(packet_batch);
            if packet_buf.len() == SIGVERIFY_BATCH_CAPACITY {
                break;
            }
        }
        self.stats
            .packets_received_count
            .add_relaxed(num_packets as u64);
        fn verify_packet(
            packet: &BytesPacket,
            stakes: &HashMap<Pubkey, u64>,
            stats: &GossipStats,
            sigverify_cache: &SigVerifyCache,
            mldsa_identity_binding_active: bool,
            mldsa_crds_attestation_active: bool,
            mldsa_chunk_origins: Option<&HashSet<Pubkey>>,
        ) -> Option<(SocketAddr, Protocol)> {
            let result: wincode::ReadResult<Protocol> = packet
                .data(..)
                .ok_or(wincode::ReadError::Custom("packet discarded"))
                .and_then(deserialize_protocol);
            let mut protocol: Protocol = stats.record_received_packet(result)?;
            protocol.sanitize().ok()?;
            if let Protocol::PullResponse(_, values) | Protocol::PushMessage(_, values) =
                &mut protocol
            {
                values.retain(|value| {
                    retain_ingress_value(
                        value,
                        stakes,
                        mldsa_identity_binding_active,
                        mldsa_crds_attestation_active,
                        mldsa_chunk_origins,
                    )
                });
                if values.is_empty() {
                    return None;
                }
            }
            protocol.verify(sigverify_cache).then(|| {
                stats.packets_received_verified_count.add_relaxed(1);
                (packet.meta().socket_addr(), protocol)
            })
        }
        let stakes = epoch_specs
            .map(|es| es.current_epoch_staked_nodes())
            .unwrap_or_default();
        let mldsa_binding_active = self.mldsa_identity_binding_active();
        let mldsa_attestation_active = self.mldsa_crds_attestation_active();
        let mldsa_chunk_origins = self.mldsa_chunk_origins();
        let packets_verified: Vec<_> = {
            let _st = ScopedTimer::from(&self.stats.verify_gossip_packets_time);
            if num_packets < 2 * MIN_SIGVERIFY_PACKETS_PER_TASK {
                packet_buf
                    .iter()
                    .flatten()
                    .filter_map(|packet| {
                        verify_packet(
                            packet,
                            &stakes,
                            &self.stats,
                            &self.sigverify_cache,
                            mldsa_binding_active,
                            mldsa_attestation_active,
                            mldsa_chunk_origins.as_deref(),
                        )
                    })
                    .collect()
            } else {
                thread_pool.install(|| {
                    packet_buf
                        .par_iter()
                        .flat_map(|packet_batch| {
                            packet_batch
                                .par_iter()
                                .with_min_len(MIN_SIGVERIFY_PACKETS_PER_TASK)
                        })
                        .filter_map(|packet| {
                            verify_packet(
                                packet,
                                &stakes,
                                &self.stats,
                                &self.sigverify_cache,
                                mldsa_binding_active,
                                mldsa_attestation_active,
                                mldsa_chunk_origins.as_deref(),
                            )
                        })
                        .collect()
                })
            }
        };
        if !packets_verified.is_empty()
            && let Err(TrySendError::Full(_)) = sender.try_send(packets_verified)
        {
            self.stats.gossip_packets_dropped_count.add_relaxed(
                packet_buf
                    .iter()
                    .fold(0, |acc, packet_batch| acc + packet_batch.len()) as u64,
            );
        }
        packet_buf.clear();
        Ok(())
    }

    /// Process messages from the network
    fn run_listen(
        &self,
        epoch_specs: &mut Option<Box<dyn EpochSpecs>>,
        receiver: &Receiver<Vec<(/*from:*/ SocketAddr, Protocol)>>,
        response_sender: &impl ChannelSend<PacketBatch>,
        thread_pool: &ThreadPool,
        should_check_duplicate_instance: bool,
        packet_buf: &mut Vec<Vec<(/*from:*/ SocketAddr, Protocol)>>,
    ) -> Result<(), GossipError> {
        let _st = ScopedTimer::from(&self.stats.gossip_listen_loop_time);
        for pkts in receiver
            .recv()
            .map(std::iter::once)?
            .chain(receiver.try_iter())
        {
            packet_buf.push(pkts);
            if packet_buf.len() == CHANNEL_CONSUME_CAPACITY {
                break;
            }
        }
        let stakes = epoch_specs
            .as_deref_mut()
            .map(|es| es.current_epoch_staked_nodes())
            .unwrap_or_default();
        self.process_packets(
            packet_buf,
            thread_pool,
            response_sender,
            &stakes,
            should_check_duplicate_instance,
        )?;
        packet_buf.clear();
        self.stats
            .gossip_listen_loop_iterations_since_last_report
            .add_relaxed(1);
        Ok(())
    }

    pub(crate) fn start_socket_consume_thread(
        self: Arc<Self>,
        mut epoch_specs: Option<Box<dyn EpochSpecs>>,
        receiver: PacketBatchReceiver,
        sender: impl ChannelSend<Vec<(/*from:*/ SocketAddr, Protocol)>>,
        exit: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        let thread_pool = ThreadPoolBuilder::new()
            .num_threads(get_thread_count().min(8))
            .thread_name(|i| format!("solGossipCons{i:02}"))
            .build()
            .unwrap();
        let mut packet_buf = Vec::with_capacity(SIGVERIFY_BATCH_CAPACITY);
        let run_consume = move || {
            while !exit.load(Ordering::Relaxed) {
                let result = self.run_socket_consume(
                    &thread_pool,
                    epoch_specs.as_mut(),
                    &receiver,
                    &sender,
                    &mut packet_buf,
                );
                match result {
                    // A recv operation can only fail if the sending end of a
                    // channel is disconnected.
                    Err(GossipError::RecvError(_)) => break,
                    // A send operation can only fail if the receiving end of a
                    // channel is disconnected.
                    Err(GossipError::SendError) => break,
                    Err(err) => error!("gossip consume: {err}"),
                    Ok(()) => (),
                }
            }
        };
        let thread_name = String::from("solGossipConsum");
        Builder::new().name(thread_name).spawn(run_consume).unwrap()
    }

    pub(crate) fn listen(
        self: Arc<Self>,
        mut epoch_specs: Option<Box<dyn EpochSpecs>>,
        requests_receiver: Receiver<Vec<(/*from:*/ SocketAddr, Protocol)>>,
        response_sender: impl ChannelSend<PacketBatch>,
        should_check_duplicate_instance: bool,
        exit: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        let thread_pool = ThreadPoolBuilder::new()
            .num_threads(get_thread_count().min(2))
            .thread_name(|i| format!("solGossipWork{i:02}"))
            .build()
            .unwrap();
        let mut packet_buf = Vec::with_capacity(CHANNEL_CONSUME_CAPACITY);
        Builder::new()
            .name("solGossipListen".to_string())
            .spawn(move || {
                while !exit.load(Ordering::Relaxed) {
                    let result = self
                        .run_listen(
                            &mut epoch_specs,
                            &requests_receiver,
                            &response_sender,
                            &thread_pool,
                            should_check_duplicate_instance,
                            &mut packet_buf,
                        )
                        .and_then(|()| {
                            if should_check_duplicate_instance {
                                self.check_mldsa_duplicate_instance()
                            } else {
                                Ok(())
                            }
                        });
                    if let Err(err) = result {
                        match err {
                            GossipError::RecvError(_) => break,
                            GossipError::DuplicateNodeInstance => {
                                error!(
                                    "duplicate running instances of the same validator node: {}",
                                    self.id()
                                );
                                exit.store(true, Ordering::Relaxed);
                                // TODO: Pass through Exit here so
                                // that this will exit cleanly.
                                std::process::exit(1);
                            }
                            _ => error!("gossip run_listen failed: {err}"),
                        }
                    }
                }
            })
            .unwrap()
    }

    pub fn gossip_contact_info(id: Pubkey, gossip: SocketAddr, shred_version: u16) -> ContactInfo {
        let mut node = ContactInfo::new(id, /*wallclock:*/ timestamp(), shred_version);
        let _ = node.set_gossip(gossip);
        node
    }

    /// An alternative to Spy Node that has a valid gossip address and fully participate in Gossip.
    pub fn gossip_node(
        id: Pubkey,
        gossip_addr: &SocketAddr,
        shred_version: u16,
    ) -> (ContactInfo, UdpSocket, Option<TcpListener>) {
        let bind_ip_addr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let (port, (gossip_socket, ip_echo)) =
            bind_gossip_port_in_range(gossip_addr, VALIDATOR_PORT_RANGE, bind_ip_addr);
        let contact_info =
            Self::gossip_contact_info(id, SocketAddr::new(gossip_addr.ip(), port), shred_version);

        (contact_info, gossip_socket, Some(ip_echo))
    }

    /// A Node with dummy ports to spy on gossip via pull requests
    pub fn spy_node(
        id: Pubkey,
        shred_version: u16,
    ) -> (ContactInfo, UdpSocket, Option<TcpListener>) {
        let bind_ip_addr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let (port, gossip_socket) = bind_in_range(bind_ip_addr, VALIDATOR_PORT_RANGE).unwrap();
        let contact_info = Self::gossip_contact_info(
            id,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            shred_version,
        );
        (contact_info, gossip_socket, None)
    }
}

#[derive(Debug)]
pub struct Sockets {
    pub gossip: Arc<[UdpSocket]>,     // udp read/write
    pub ip_echo: Option<TcpListener>, // read/write (tcp)
    pub tvu: Vec<UdpSocket>,          // udp read only
    pub tpu_vote: Vec<UdpSocket>,     // udp read only
    pub broadcast: Vec<UdpSocket>,    // udp write only
    // Socket sending out local repair requests,
    // and receiving repair responses from the cluster.
    pub repair: UdpSocket,                  // udp read/write
    pub retransmit_sockets: Vec<UdpSocket>, // udp write only
    // Socket receiving remote repair requests from the cluster,
    // and sending back repair responses.
    pub serve_repair: UdpSocket, // udp read/write
    // Socket sending out local RepairProtocol::AncestorHashes,
    // and receiving AncestorHashesResponse from the cluster.
    pub ancestor_hashes_requests: UdpSocket, // udp read/write
    pub tpu_quic: Vec<UdpSocket>,            // quic read only
    pub tpu_forwards_quic: Vec<UdpSocket>,   // quic read only
    pub tpu_vote_quic: Vec<UdpSocket>,       // quic read only
    // Socket sending out BlockIdRepairType requests,
    // and receiving BlockIdRepairResponse from the cluster.
    pub block_id_repair: UdpSocket,

    /// Client-side socket for ForwardingStage vote transactions
    pub tpu_vote_forwarding_client: UdpSocket, // udp write only
    /// Client-side socket for ForwardingStage non-vote transactions
    pub tpu_transaction_forwarding_clients: Box<[UdpSocket]>, // quic write only
    /// UDP sockets for the alpenglow votor QUIC server endpoints.
    pub votor_server: Vec<UdpSocket>, // quic read only
    /// Connection cache endpoint for QUIC-based Vote
    pub quic_vote_client: UdpSocket, // quic write only
    /// Client-side socket for the alpenglow votor QUIC endpoint.
    pub quic_votor_client: UdpSocket, // quic write only
    /// Client-side socket for RPC/SendTransactionService.
    pub rpc_sts_client: UdpSocket, // quic write only
}

pub struct NodeConfig {
    /// The IP address advertised to the cluster in gossip
    pub advertised_ip: IpAddr,
    /// The gossip port advertised to the cluster
    pub gossip_port: u16,
    pub port_range: PortRange,
    /// Multihoming: The IP addresses the node can bind to
    pub bind_ip_addrs: BindIpAddrs,
    pub public_tpu_addr: Option<SocketAddr>,
    pub public_tpu_forwards_addr: Option<SocketAddr>,
    pub public_tvu_addr: Option<SocketAddr>,

    /// The number of TVU receive sockets to create
    pub num_tvu_receive_sockets: NonZeroUsize,
    /// The number of TVU retransmit sockets to create
    pub num_tvu_retransmit_sockets: NonZeroUsize,
    /// The number of QUIC tpu endpoints
    pub num_quic_endpoints: NonZeroUsize,
    /// The number of QUIC endpoints for the votor transport.
    pub num_votor_quic_endpoints: NonZeroUsize,
}

/// Ingress filter for received gossip values: X1 ML-DSA identity binding
/// chunks only while `enable_mldsa_identity_binding` is active, then the
/// usual per-type rules.
fn retain_ingress_value(
    value: &CrdsValue,
    stakes: &HashMap<Pubkey, u64>,
    mldsa_identity_binding_active: bool,
    mldsa_crds_attestation_active: bool,
    mldsa_chunk_origins: Option<&HashSet<Pubkey>>,
) -> bool {
    (mldsa_identity_binding_active || value.mldsa_identity_binding_chunk().is_none())
        && (mldsa_crds_attestation_active || value.mldsa_crds_attestation_chunk().is_none())
        && should_retain_crds_value_with_origins(
            value,
            stakes,
            GossipFilterDirection::Ingress,
            mldsa_chunk_origins,
        )
}

pub fn push_messages_to_peer_for_tests(
    messages: Vec<CrdsValue>,
    self_id: Pubkey,
    peer_gossip: SocketAddr,
    socket_addr_space: &SocketAddrSpace,
) -> Result<(), GossipError> {
    let reqs: Vec<_> = split_gossip_messages(PUSH_MESSAGE_MAX_PAYLOAD_SIZE, messages)
        .map(move |payload| (peer_gossip, Protocol::PushMessage(self_id, payload)))
        .collect();
    let packet_batch = make_gossip_packet_batch(reqs, &GossipStats::default());
    let sock = bind_to_localhost_unique().expect("should bind");
    packet::send_to(&packet_batch, &sock, socket_addr_space)?;
    Ok(())
}

// Checks shred-version of a pull-request caller and returns false if the
// pull-request should be ignored and discarded.
#[inline]
#[must_use]
fn check_pull_request_shred_version(self_shred_version: u16, caller: &CrdsValue) -> bool {
    let shred_version = match caller.data() {
        CrdsData::ContactInfo(node) => node.shred_version(),
        _ => return false,
    };
    shred_version == self_shred_version
}

// Returns false if the value is from a node with a different shred-version, or
// isn't a ContactInfo and the table has nothing from its node.
//
// X1 (cold-start deadlock): `held_origins` are the attested origins whose
// ContactInfo, with this node's shred version, is held out of the table until
// its ML-DSA attestation verifies (`CrdsAttestationTable::
// held_contact_info_origins`). Their attestation and binding chunks count it
// as the record; without that, the chunks that verify the ContactInfo were
// never admitted, and validators that are all anchored never met. Once one
// chunk is in the table, `has_records` admits the origin's other values too
// (votes, EpochSlots) while its ContactInfo is still held: the standard
// upstream applies (a signed ContactInfo with this shred version was seen);
// no attested kind passes this way (Review 22 nit 1).
fn matches_shred_version(
    value: &CrdsValue,
    self_shred_version: u16,
    crds: &Crds,
    held_origins: &HashSet<Pubkey>,
) -> bool {
    match value.data() {
        CrdsData::ContactInfo(ci) => ci.shred_version() == self_shred_version,
        CrdsData::MlDsaCrdsAttestationChunk(_) | CrdsData::MlDsaIdentityBindingChunk(_)
            if held_origins.contains(&value.pubkey()) =>
        {
            true
        }
        // for any other CRDS types we check if we store anything already
        // for this pubkey, if we do we allow more values in
        _ => crds.has_records(&value.pubkey()),
    }
}

#[inline]
fn get_node_addr(
    pubkey: Pubkey,
    query: impl Fn(&ContactInfo) -> Option<SocketAddr>,
    crds: &Crds,
    socket_addr_space: &SocketAddrSpace,
) -> Option<SocketAddr> {
    let node = crds.get::<&ContactInfo>(pubkey)?;
    query(node).filter(|addr| socket_addr_space.check(addr))
}

// If the CRDS value is an unstaked contact-info, verifies if
// it has responded to ping on its gossip socket address.
// Returns false if the CRDS value should be discarded.
#[must_use]
fn verify_gossip_addr<R: Rng + CryptoRng>(
    rng: &mut R,
    keypair: &Keypair,
    value: &CrdsValue,
    socket_addr_space: &SocketAddrSpace,
    ping_cache: &Mutex<PingCache>,
    pings: &mut Vec<(SocketAddr, Ping)>,
) -> bool {
    let (pubkey, addr) = match value.data() {
        CrdsData::ContactInfo(node) => (node.pubkey(), node.gossip()),
        _ => return true, // If not a contact-info, nothing to verify.
    };
    // Invalid addresses are not verifiable.
    let Some(addr) = addr.filter(|addr| socket_addr_space.check(addr)) else {
        return false;
    };
    let (out, ping) = {
        let node = (*pubkey, addr);
        let mut ping_cache = ping_cache.lock().unwrap();
        ping_cache.check(rng, keypair, Instant::now(), node)
    };
    if let Some(ping) = ping {
        pings.push((addr, ping));
    }
    out
}

fn send_gossip_packets<S: Borrow<SocketAddr>>(
    pkts: impl IntoIterator<Item = (S, Protocol), IntoIter: ExactSizeIterator>,
    sender: &impl ChannelSend<PacketBatch>,
    stats: &GossipStats,
) {
    let pkts = pkts.into_iter();
    if pkts.len() != 0 {
        let pkts = make_gossip_packet_batch(pkts, stats);
        if let Err(TrySendError::Full(pkts)) = sender.try_send(pkts.into()) {
            stats
                .gossip_packets_dropped_count
                .add_relaxed(pkts.len() as u64);
        }
    }
}

fn make_gossip_packet_batch<S: Borrow<SocketAddr>>(
    pkts: impl IntoIterator<Item = (S, Protocol), IntoIter: ExactSizeIterator>,
    stats: &GossipStats,
) -> BytesPacketBatch {
    let pkts = pkts.into_iter();
    let mut batch = BytesPacketBatch::with_capacity(pkts.len());
    for (addr, pkt) in pkts {
        let addr = addr.borrow();
        if !addr.ip().is_unspecified() && addr.port() != 0 {
            if let Some(packet) = make_gossip_packet(addr, &pkt, stats) {
                batch.push(packet);
            }
        } else {
            trace!("Dropping packet, as destination is unknown");
        }
    }
    batch
}

#[inline]
fn make_gossip_packet(
    addr: impl Borrow<SocketAddr>,
    pkt: &Protocol,
    stats: &GossipStats,
) -> Option<BytesPacket> {
    let packet = bytes_packet_from_data_with_config(
        Some(addr.borrow()),
        pkt,
        GossipProtocolWincodeConfig::new(),
    )
    .inspect_err(|err| error!("failed to write gossip packet: {err:?}"))
    .ok()?;
    stats.record_gossip_packet(pkt);
    Some(packet)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            crds_gossip_pull::tests::MIN_NUM_BLOOM_FILTERS,
            crds_value::{CrdsValue, CrdsValueLabel},
            duplicate_shred::tests::new_rand_shred,
            node::Node,
            protocol::{MAX_CRDS_VALUES_PER_PACKET, tests::new_rand_remote_node},
            socketaddr,
        },
        itertools::izip,
        rand::{SeedableRng, rngs::StdRng},
        solana_keypair::Keypair,
        solana_ledger::shred::Shredder,
        solana_net_utils::sockets::localhost_port_range_for_tests,
        solana_signer::Signer,
        solana_streamer::quic::DEFAULT_QUIC_ENDPOINTS,
        solana_vote_program::{
            vote_instruction,
            vote_state::{MAX_LOCKOUT_HISTORY, Vote},
        },
        std::{
            iter::repeat_with,
            net::{IpAddr, Ipv4Addr},
            ops::Deref,
            panic,
            sync::Arc,
        },
        test_case::test_case,
    };
    const DEFAULT_NUM_QUIC_ENDPOINTS: NonZeroUsize =
        NonZeroUsize::new(DEFAULT_QUIC_ENDPOINTS).unwrap();

    impl ClusterInfo {
        // Wrapper for ClusterInfo.new_pull_requests replicating old return
        // type for legacy tests.
        #[allow(clippy::type_complexity)]
        fn old_pull_requests(
            &self,
            thread_pool: &ThreadPool,
            gossip_validators: Option<&HashSet<Pubkey>>,
            stakes: &HashMap<Pubkey, u64>,
        ) -> (
            Vec<(SocketAddr, Ping)>,     // Ping packets
            Vec<(SocketAddr, Protocol)>, // Pull requests
        ) {
            self.new_pull_requests(thread_pool, gossip_validators, stakes)
                .filter(|(_, protocol)| !matches!(protocol, Protocol::PushMessage(..)))
                .partition_map(|(addr, protocol)| {
                    if let Protocol::PingMessage(ping) = protocol {
                        Either::Left((addr, ping))
                    } else {
                        Either::Right((addr, protocol))
                    }
                })
        }
    }

    #[test]
    fn test_pull_request_scan_cost() {
        assert_eq!(pull_request_scan_cost(0, 0), 8);
        assert_eq!(pull_request_scan_cost(16, 8), 128);
        assert_eq!(pull_request_scan_cost(16, 12), 192);
        assert_eq!(pull_request_scan_cost(2, 8), 16);
    }

    #[test]
    fn test_pull_request_scan_budget_production_config() {
        assert_eq!(GOSSIP_PULL_SCAN_BUDGET_CAPACITY, 1_048_576);
        assert_eq!(GOSSIP_PULL_SCAN_BUDGET_REFILL_PER_SEC, 262_144);
    }

    #[test]
    fn test_pull_request_scan_budget_exhaustion_isolated_per_ip() {
        let keypair = Arc::new(Keypair::new());
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
        let mut cluster_info =
            ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified);
        // Keep the test independent of wall-clock refill.
        cluster_info.pull_request_budget = KeyedRateLimiter::new(
            GOSSIP_PULL_SCAN_BUDGET_CACHE_CAPACITY,
            TokenBucket::new(
                GOSSIP_PULL_SCAN_BUDGET_CAPACITY,
                GOSSIP_PULL_SCAN_BUDGET_CAPACITY,
                f64::MIN_POSITIVE,
            ),
            GOSSIP_PULL_SCAN_BUDGET_SHARD_COUNT,
        );
        let request = PullRequest {
            pubkey: Pubkey::new_unique(),
            addr: SocketAddr::from(([127, 0, 0, 1], 12_345)),
            wallclock: timestamp(),
            filter: CrdsFilter::new_rand(
                crds_gossip_pull::MIN_NUM_BLOOM_ITEMS,
                solana_packet::PACKET_DATA_SIZE,
            ),
        };
        let second_ip_request = PullRequest {
            pubkey: request.pubkey,
            addr: SocketAddr::from(([127, 0, 0, 2], request.addr.port())),
            wallclock: request.wallclock,
            filter: request.filter.clone(),
        };
        request.filter.sanitize().unwrap();
        let crds_len = crds_gossip_pull::MIN_NUM_BLOOM_ITEMS;
        let cost = pull_request_scan_cost(crds_len, request.filter.bloom_hash_count());
        let successful_requests = GOSSIP_PULL_SCAN_BUDGET_CAPACITY / cost;

        assert!(cost <= GOSSIP_PULL_SCAN_BUDGET_CAPACITY);
        assert_eq!(
            cluster_info
                .stats
                .pull_request_scan_budget_exhausted
                .load_relaxed(),
            0,
        );
        for _ in 0..successful_requests {
            assert!(cluster_info.try_consume_pull_request_scan_budget(&request, crds_len));
        }
        assert!(!cluster_info.try_consume_pull_request_scan_budget(&request, crds_len));
        assert!(cluster_info.try_consume_pull_request_scan_budget(&second_ip_request, crds_len));
        assert_eq!(
            cluster_info
                .stats
                .pull_request_scan_budget_exhausted
                .load_relaxed(),
            1,
        );
    }

    #[test]
    fn test_gossip_node() {
        //check that a gossip nodes always show up as spies
        let (node, _, _) = ClusterInfo::spy_node(solana_pubkey::new_rand(), 0);
        assert!(ClusterInfo::is_spy_node(
            &node,
            &SocketAddrSpace::Unspecified
        ));
        let (node, _, _) =
            ClusterInfo::gossip_node(solana_pubkey::new_rand(), &"1.1.1.1:0".parse().unwrap(), 0);
        assert!(ClusterInfo::is_spy_node(
            &node,
            &SocketAddrSpace::Unspecified
        ));
    }

    #[test]
    fn test_handle_pull() {
        agave_logger::setup();
        let cluster_info = Arc::new({
            let keypair = Arc::new(Keypair::new());
            let node = Node::new_localhost_with_pubkey(&keypair.pubkey());
            ClusterInfo::new(node.info, keypair, SocketAddrSpace::Unspecified)
        });
        let stakes = HashMap::from([(Pubkey::new_unique(), 1u64)]);
        let timeouts = CrdsTimeouts::new(
            cluster_info.id(),
            CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS, // default_timeout
            CRDS_GOSSIP_PURGE_DURATION,
            &stakes,
        );

        // Generate CRDS value w/ expired timestamp.
        let entrypoint_pubkey = solana_pubkey::new_rand();
        let entrypoint_ci = ContactInfo::new_localhost(&entrypoint_pubkey, 0);
        let entrypoint_crdsvalue = CrdsValue::new_unsigned(CrdsData::from(entrypoint_ci));
        let data = vec![entrypoint_crdsvalue];

        // Should fail for expired timestamp.
        assert_eq!(
            (1, 1, 0),
            cluster_info.handle_pull_response(data, &timeouts)
        );

        // Expect pull response to be successfully inserted.
        let data = test_crds_values(entrypoint_pubkey);
        assert_eq!(
            (0, 0, 1),
            cluster_info.handle_pull_response(data.clone(), &timeouts)
        );

        // Should fail insertion because it was already inserted.
        assert_eq!(
            (1, 0, 0),
            cluster_info.handle_pull_response(data, &timeouts)
        );
    }

    #[test]
    fn test_handle_pong_messages() {
        let now = Instant::now();
        let mut rng = rand::rng();
        let this_node = Arc::new(Keypair::new());
        let cluster_info = ClusterInfo::new(
            ContactInfo::new_localhost(&this_node.pubkey(), timestamp()),
            this_node.clone(),
            SocketAddrSpace::Unspecified,
        );
        let remote_nodes: Vec<(Keypair, SocketAddr)> =
            repeat_with(|| new_rand_remote_node(&mut rng))
                .take(128)
                .collect();
        let pings: Vec<_> = {
            let mut ping_cache = cluster_info.ping_cache.lock().unwrap();
            remote_nodes
                .iter()
                .map(|(keypair, socket)| {
                    let node = (keypair.pubkey(), *socket);
                    let (check, ping) = ping_cache.check(&mut rng, &this_node, now, node);
                    // Assert that initially remote nodes will not pass the
                    // ping/pong check.
                    assert!(!check);
                    ping.unwrap()
                })
                .collect()
        };
        let pongs: Vec<(SocketAddr, Pong)> = pings
            .iter()
            .zip(&remote_nodes)
            .map(|(ping, (keypair, socket))| (*socket, Pong::new(ping, keypair)))
            .collect();
        let now = now + Duration::from_millis(1);
        cluster_info.handle_batch_pong_messages(pongs, now);
        // Assert that remote nodes now pass the ping/pong check.
        {
            let mut ping_cache = cluster_info.ping_cache.lock().unwrap();
            for (keypair, socket) in &remote_nodes {
                let node = (keypair.pubkey(), *socket);
                let (check, _) = ping_cache.check(&mut rng, &this_node, now, node);
                assert!(check);
            }
        }
        // Assert that a new random remote node still will not pass the check.
        {
            let mut ping_cache = cluster_info.ping_cache.lock().unwrap();
            let (keypair, socket) = new_rand_remote_node(&mut rng);
            let node = (keypair.pubkey(), socket);
            let (check, _) = ping_cache.check(&mut rng, &this_node, now, node);
            assert!(!check);
        }
    }

    #[test]
    fn test_handle_ping_messages() {
        let mut rng = rand::rng();
        let this_node = Arc::new(Keypair::new());
        let cluster_info = ClusterInfo::new(
            ContactInfo::new_localhost(&this_node.pubkey(), timestamp()),
            this_node.clone(),
            SocketAddrSpace::Unspecified,
        );
        let remote_nodes: Vec<(Keypair, SocketAddr)> =
            repeat_with(|| new_rand_remote_node(&mut rng))
                .filter(|(_, socket)| socket.port() != 0)
                .take(128)
                .collect();
        let pings: Vec<_> = remote_nodes
            .iter()
            .map(|(keypair, _)| Ping::new(rng.random(), keypair))
            .collect();
        let pongs: Vec<_> = pings
            .iter()
            .map(|ping| Pong::new(ping, &this_node))
            .collect();
        let packets = {
            let (sender, receiver) = crossbeam_channel::bounded(1024);
            cluster_info.handle_batch_ping_messages(
                remote_nodes.iter().map(|(_, socket)| socket).zip(pings),
                &sender,
            );
            receiver.recv().unwrap()
        };
        assert_eq!(remote_nodes.len(), packets.len());
        for (packet, (_, socket), pong) in izip!(
            packets.into_iter(),
            remote_nodes.into_iter(),
            pongs.into_iter()
        ) {
            assert_eq!(packet.meta().socket_addr(), socket);
            let bytes = wincode::serialize(&pong).unwrap();
            match deserialize_protocol(packet.data(..).unwrap_or_default()).unwrap() {
                Protocol::PongMessage(pong) => {
                    let pong_bytes = wincode::serialize(&pong).unwrap();
                    assert_eq!(pong_bytes, bytes);
                }
                _ => panic!("invalid packet!"),
            }
        }
    }

    fn test_crds_values(pubkey: Pubkey) -> Vec<CrdsValue> {
        let entrypoint = ContactInfo::new_localhost(&pubkey, timestamp());
        let entrypoint_crdsvalue = CrdsValue::new_unsigned(CrdsData::from(entrypoint));
        vec![entrypoint_crdsvalue]
    }

    #[test]
    fn test_cluster_spy_gossip() {
        let thread_pool = ThreadPoolBuilder::new().build().unwrap();
        //check that gossip doesn't try to push to invalid addresses
        let (spy, _, _) = ClusterInfo::spy_node(solana_pubkey::new_rand(), 0);
        let cluster_info = Arc::new({
            let keypair = Arc::new(Keypair::new());
            let node = Node::new_localhost_with_pubkey(&keypair.pubkey());
            ClusterInfo::new(node.info, keypair, SocketAddrSpace::Unspecified)
        });
        cluster_info.insert_info(spy);
        cluster_info.gossip.refresh_push_active_set(
            &cluster_info.keypair(),
            cluster_info.my_shred_version(),
            &HashMap::new(), // stakes
            None,            // gossip validators
            &cluster_info.ping_cache,
            &mut Vec::new(), // pings
            &SocketAddrSpace::Unspecified,
        );
        let mut reqs = cluster_info.generate_new_gossip_requests(
            &thread_pool,
            None,            // gossip_validators
            &HashMap::new(), // stakes
            true,            // generate_pull_requests
        );
        //assert none of the addrs are invalid.
        assert!(reqs.all(|(addr, _)| {
            ContactInfo::is_valid_address(&addr, &SocketAddrSpace::Unspecified)
        }));
    }

    #[test]
    fn test_cluster_info_new() {
        let keypair = Arc::new(Keypair::new());
        let d = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
        let cluster_info = ClusterInfo::new(d.clone(), keypair, SocketAddrSpace::Unspecified);
        assert_eq!(d.pubkey(), &cluster_info.id());
    }

    #[test]
    fn insert_info_test() {
        let keypair = Arc::new(Keypair::new());
        let d = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
        let cluster_info = ClusterInfo::new(d, keypair, SocketAddrSpace::Unspecified);
        let d = ContactInfo::new_localhost(&solana_pubkey::new_rand(), timestamp());
        let label = CrdsValueLabel::ContactInfo(*d.pubkey());
        cluster_info.insert_info(d);
        let gossip_crds = cluster_info.gossip.crds.read();
        assert!(gossip_crds.get::<&CrdsValue>(&label).is_some());
    }

    #[test]
    fn test_save_restore_contact_info_round_trip() {
        let tmpdir = tempfile::tempdir().unwrap();

        let self_keypair = Arc::new(Keypair::new());
        let self_ci = ContactInfo::new_localhost(&self_keypair.pubkey(), timestamp());
        let mut cluster_info_a =
            ClusterInfo::new(self_ci, self_keypair, SocketAddrSpace::Unspecified);
        // Sets contact_info_path; no file to load yet.
        cluster_info_a.restore_contact_info(tmpdir.path(), 0);

        let peer1 = ContactInfo::new_localhost(&solana_pubkey::new_rand(), timestamp());
        let peer2 = ContactInfo::new_localhost(&solana_pubkey::new_rand(), timestamp());
        let peer1_pubkey = *peer1.pubkey();
        let peer2_pubkey = *peer2.pubkey();
        cluster_info_a.insert_info(peer1);
        cluster_info_a.insert_info(peer2);
        cluster_info_a.save_contact_info();

        let other_keypair = Arc::new(Keypair::new());
        let other_ci = ContactInfo::new_localhost(&other_keypair.pubkey(), timestamp());
        let mut cluster_info_b =
            ClusterInfo::new(other_ci, other_keypair, SocketAddrSpace::Unspecified);
        cluster_info_b.restore_contact_info(tmpdir.path(), 0);

        let gossip_crds = cluster_info_b.gossip.crds.read();
        assert!(
            gossip_crds
                .get::<&CrdsValue>(&CrdsValueLabel::ContactInfo(peer1_pubkey))
                .is_some(),
            "peer1 missing after restore"
        );
        assert!(
            gossip_crds
                .get::<&CrdsValue>(&CrdsValueLabel::ContactInfo(peer2_pubkey))
                .is_some(),
            "peer2 missing after restore"
        );
    }

    fn assert_in_range(x: u16, range: (u16, u16)) {
        assert!(x >= range.0);
        assert!(x < range.1);
    }

    fn check_sockets<T>(sockets: &[T], ip: IpAddr, range: (u16, u16))
    where
        T: Borrow<UdpSocket>,
    {
        assert!(!sockets.is_empty());
        let port = sockets[0].borrow().local_addr().unwrap().port();
        for s in sockets {
            let s = s.borrow();
            let local_addr = s.local_addr().unwrap();
            assert_eq!(local_addr.ip(), ip);
            assert_in_range(local_addr.port(), range);
            assert_eq!(local_addr.port(), port);
        }
    }

    fn check_socket<T>(socket: &T, ip: IpAddr, range: (u16, u16))
    where
        T: Borrow<UdpSocket>,
    {
        check_sockets(std::slice::from_ref(socket), ip, range);
    }

    fn check_node_sockets(node: &Node, ip: IpAddr, range: (u16, u16)) {
        check_socket(&node.sockets.repair, ip, range);
        check_sockets(&node.sockets.votor_server, ip, range);
        check_sockets(&node.sockets.gossip, ip, range);
        check_sockets(&node.sockets.tvu, ip, range);
        check_sockets(&node.sockets.tpu_quic, ip, range);
    }

    #[test]
    fn new_with_external_ip_test_random() {
        let ip = Ipv4Addr::LOCALHOST;
        let port_range = localhost_port_range_for_tests();
        let config = NodeConfig {
            advertised_ip: IpAddr::V4(ip),
            gossip_port: 0,
            port_range,
            bind_ip_addrs: BindIpAddrs::new(vec![IpAddr::V4(ip)]).unwrap(),
            public_tpu_addr: None,
            public_tpu_forwards_addr: None,
            public_tvu_addr: None,
            num_tvu_receive_sockets: MINIMUM_NUM_TVU_RECEIVE_SOCKETS,
            num_tvu_retransmit_sockets: MINIMUM_NUM_TVU_RECEIVE_SOCKETS,
            num_quic_endpoints: DEFAULT_NUM_QUIC_ENDPOINTS,
            num_votor_quic_endpoints: DEFAULT_NUM_VOTOR_QUIC_ENDPOINTS,
        };

        let node = Node::new_with_external_ip(&solana_pubkey::new_rand(), config);

        check_node_sockets(&node, IpAddr::V4(ip), port_range);
    }

    #[test]
    fn new_with_external_ip_test_gossip() {
        // Can't use VALIDATOR_PORT_RANGE because if this test runs in parallel with others, the
        // port returned by `bind_in_range()` might be snatched up before `Node::new_with_external_ip()` runs
        let port_range = localhost_port_range_for_tests();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let port = port_range.0;
        let config = NodeConfig {
            advertised_ip: ip,
            gossip_port: port,
            port_range,
            bind_ip_addrs: BindIpAddrs::new(vec![ip]).unwrap(),
            public_tpu_addr: None,
            public_tpu_forwards_addr: None,
            public_tvu_addr: None,
            num_tvu_receive_sockets: MINIMUM_NUM_TVU_RECEIVE_SOCKETS,
            num_tvu_retransmit_sockets: MINIMUM_NUM_TVU_RECEIVE_SOCKETS,
            num_quic_endpoints: DEFAULT_NUM_QUIC_ENDPOINTS,
            num_votor_quic_endpoints: DEFAULT_NUM_VOTOR_QUIC_ENDPOINTS,
        };

        let node = Node::new_with_external_ip(&solana_pubkey::new_rand(), config);

        check_node_sockets(&node, ip, port_range);
        check_sockets(&node.sockets.gossip, ip, port_range);
    }

    //test that all cluster_info objects only generate signed messages
    //when constructed with keypairs
    #[test]
    fn test_gossip_signature_verification() {
        let thread_pool = ThreadPoolBuilder::new().build().unwrap();
        //create new cluster info, leader, and peer
        let keypair = Keypair::new();
        let peer_keypair = Keypair::new();
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), 0);
        let peer = ContactInfo::new_localhost(&peer_keypair.pubkey(), 0);
        let cluster_info = ClusterInfo::new(
            contact_info,
            Arc::new(keypair),
            SocketAddrSpace::Unspecified,
        );
        let stakes = HashMap::<Pubkey, u64>::default();
        cluster_info.ping_cache.lock().unwrap().mock_pong(
            *peer.pubkey(),
            peer.gossip().unwrap(),
            Instant::now(),
        );
        cluster_info.insert_info(peer);
        cluster_info.gossip.refresh_push_active_set(
            &cluster_info.keypair(),
            cluster_info.my_shred_version(),
            &stakes,
            None, // gossip validators
            &cluster_info.ping_cache,
            &mut Vec::new(), // pings
            &SocketAddrSpace::Unspecified,
        );
        //check that all types of gossip messages are signed correctly
        cluster_info.flush_push_queue();
        let (entries, push_messages, _) = cluster_info.gossip.new_push_messages(
            &cluster_info.id(),
            timestamp(),
            &stakes,
            |_| true, // should_retain_crds_value
        );
        let push_messages = push_messages
            .into_iter()
            .map(|(pubkey, indices)| {
                let values = indices.into_iter().map(|k| entries[k].clone()).collect();
                (pubkey, values)
            })
            .collect::<HashMap<_, Vec<_>>>();
        // there should be some pushes ready
        assert!(!push_messages.is_empty());
        let sigverify_cache = SigVerifyCache::new();
        push_messages.values().for_each(|v| {
            v.par_iter()
                .for_each(|v| assert!(v.verify_with_cache(&sigverify_cache)))
        });

        let mut pings = Vec::new();
        let _ = cluster_info
            .gossip
            .new_pull_request(
                &thread_pool,
                cluster_info.keypair().deref(),
                cluster_info.my_shred_version(),
                timestamp(),
                None,
                &HashMap::new(),
                992, // max_bloom_filter_bytes
                &cluster_info.ping_cache,
                &mut pings,
                &cluster_info.socket_addr_space,
            )
            .ok()
            .unwrap();
    }

    #[test]
    fn test_refresh_vote_eviction() {
        let keypair = Arc::new(Keypair::new());
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), 0);
        let cluster_info = ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified);

        // Push MAX_LOCKOUT_HISTORY votes into gossip, one for each slot between
        // [lowest_vote_slot, lowest_vote_slot + MAX_LOCKOUT_HISTORY)
        let lowest_vote_slot = 1;
        let max_vote_slot = lowest_vote_slot + MAX_LOCKOUT_HISTORY as Slot;
        let mut first_vote = None;
        let mut prev_votes = vec![];
        for slot in lowest_vote_slot..max_vote_slot {
            prev_votes.push(slot);
            let unrefresh_vote = Vote::new(vec![slot], Hash::new_unique());
            let vote_ix = vote_instruction::vote(
                &Pubkey::new_unique(), // vote_pubkey
                &Pubkey::new_unique(), // authorized_voter_pubkey
                unrefresh_vote,
            );
            let vote_tx = Transaction::new_with_payer(
                &[vote_ix], // instructions
                None,       // payer
            );
            if first_vote.is_none() {
                first_vote = Some(vote_tx.clone());
            }
            cluster_info.push_vote(&prev_votes, vote_tx);
            // Sleep to avoid votes with same timestamp causing the insert to
            // fail when wallclocks collide (find_vote_index_to_evict breaks
            // ties by ms timestamp during eviction).
            // Since we only store MAX_VOTES, when conflict occurs we may end up evicting
            // the newer votes if all timestamps are the same.
            std::thread::sleep(Duration::from_millis(2));
        }

        // We should now have the MAX_VOTES most recent votes in CRDS, for slots
        // [max_vote_slot - MAX_VOTES, max_vote_slot)
        let initial_votes = cluster_info.get_votes(&mut Cursor::default());
        assert_eq!(initial_votes.len(), MAX_VOTES as usize);

        // Trying to refresh a vote less than all votes in gossip should do nothing
        let refresh_slot = lowest_vote_slot - 1;
        let refresh_vote = Vote::new(vec![refresh_slot], Hash::new_unique());
        let refresh_ix = vote_instruction::vote(
            &Pubkey::new_unique(), // vote_pubkey
            &Pubkey::new_unique(), // authorized_voter_pubkey
            refresh_vote,
        );
        let refresh_tx = Transaction::new_with_payer(
            &[refresh_ix], // instructions
            None,          // payer
        );
        cluster_info.refresh_vote(refresh_tx.clone(), refresh_slot);
        let current_votes = cluster_info.get_votes(&mut Cursor::default());
        assert_eq!(initial_votes, current_votes);
        assert!(
            !current_votes.contains(&refresh_tx),
            "Refresh on outdated vote should fail"
        );

        // Trying to refresh a vote should evict the first slot less than the refreshed vote slot
        let refresh_slot = max_vote_slot + 1;
        let refresh_vote = Vote::new(vec![refresh_slot], Hash::new_unique());
        let refresh_ix = vote_instruction::vote(
            &Pubkey::new_unique(), // vote_pubkey
            &Pubkey::new_unique(), // authorized_voter_pubkey
            refresh_vote,
        );
        let refresh_tx = Transaction::new_with_payer(
            &[refresh_ix], // instructions
            None,          // payer
        );
        cluster_info.refresh_vote(refresh_tx.clone(), refresh_slot);

        // This should evict the latest vote since it's for a slot less than refresh_slot
        let votes = cluster_info.get_votes(&mut Cursor::default());
        assert_eq!(votes.len(), MAX_VOTES as usize);
        assert!(votes.contains(&refresh_tx), "Refresh vote not found");
        assert!(!votes.contains(&first_vote.unwrap()));
    }

    #[test]
    fn test_refresh_vote() {
        let keypair = Arc::new(Keypair::new());
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), 0);
        let cluster_info = ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified);

        // Construct and push a vote for some other slot
        let unrefresh_slot = 5;
        let unrefresh_tower = vec![1, 3, unrefresh_slot];
        let unrefresh_vote = Vote::new(unrefresh_tower.clone(), Hash::new_unique());
        let unrefresh_ix = vote_instruction::vote(
            &Pubkey::new_unique(), // vote_pubkey
            &Pubkey::new_unique(), // authorized_voter_pubkey
            unrefresh_vote,
        );
        let unrefresh_tx = Transaction::new_with_payer(
            &[unrefresh_ix], // instructions
            None,            // payer
        );
        cluster_info.push_vote(&unrefresh_tower, unrefresh_tx.clone());
        let mut cursor = Cursor::default();
        let votes = cluster_info.get_votes(&mut cursor);
        assert_eq!(votes, vec![unrefresh_tx.clone()]);

        // Now construct vote for the slot to be refreshed later.
        let refresh_slot = unrefresh_slot + 1;
        let refresh_tower = vec![1, 3, unrefresh_slot, refresh_slot];
        let refresh_vote = Vote::new(refresh_tower, Hash::new_unique());
        let refresh_ix = vote_instruction::vote(
            &Pubkey::new_unique(), // vote_pubkey
            &Pubkey::new_unique(), // authorized_voter_pubkey
            refresh_vote.clone(),
        );
        let refresh_tx = Transaction::new_with_payer(
            &[refresh_ix], // instructions
            None,          // payer
        );

        // Trying to refresh vote when it doesn't yet exist in gossip
        // should add the vote without eviction if there is room in the gossip table.
        cluster_info.refresh_vote(refresh_tx.clone(), refresh_slot);

        // Should be two votes in gossip
        cursor = Cursor::default();
        let votes = cluster_info.get_votes(&mut cursor);
        assert_eq!(votes.len(), 2);
        assert!(votes.contains(&unrefresh_tx));
        assert!(votes.contains(&refresh_tx));

        // Refresh a few times, we should only have the latest update
        let mut latest_refresh_tx = refresh_tx;
        for _ in 0..10 {
            let latest_refreshed_recent_blockhash = Hash::new_unique();
            let new_signer = Keypair::new();
            let refresh_ix = vote_instruction::vote(
                &new_signer.pubkey(), // vote_pubkey
                &new_signer.pubkey(), // authorized_voter_pubkey
                refresh_vote.clone(),
            );
            latest_refresh_tx = Transaction::new_signed_with_payer(
                &[refresh_ix],
                None,
                &[&new_signer],
                latest_refreshed_recent_blockhash,
            );
            cluster_info.refresh_vote(latest_refresh_tx.clone(), refresh_slot);
            // Sleep to avoid votes with same timestamp causing later vote to not override prior vote
            std::thread::sleep(Duration::from_millis(1));
        }
        // The diff since `max_ts` should only be the latest refreshed vote
        let votes = cluster_info.get_votes(&mut cursor);
        assert_eq!(votes.len(), 1);
        assert_eq!(votes[0], latest_refresh_tx);

        // Should still be two votes in gossip
        let votes = cluster_info.get_votes(&mut Cursor::default());
        assert_eq!(votes.len(), 2);
        assert!(votes.contains(&unrefresh_tx));
        assert!(votes.contains(&latest_refresh_tx));
    }

    #[test]
    fn test_push_vote() {
        let keypair = Arc::new(Keypair::new());
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), 0);
        let cluster_info =
            ClusterInfo::new(contact_info, keypair.clone(), SocketAddrSpace::Unspecified);

        // make sure empty crds is handled correctly
        let mut cursor = Cursor::default();
        let votes = cluster_info.get_votes(&mut cursor);
        assert_eq!(votes, vec![]);

        // add a vote
        let vote = Vote::new(
            vec![1, 3, 7], // slots
            Hash::new_unique(),
        );
        let ix = vote_instruction::vote(
            &Pubkey::new_unique(), // vote_pubkey
            &Pubkey::new_unique(), // authorized_voter_pubkey
            vote,
        );
        let tx = Transaction::new_with_payer(
            &[ix], // instructions
            None,  // payer
        );
        let tower = vec![7]; // Last slot in the vote.
        cluster_info.push_vote(&tower, tx.clone());

        let (labels, votes) = cluster_info.get_votes_with_labels(&mut cursor);
        assert_eq!(votes, vec![tx]);
        assert_eq!(labels.len(), 1);
        match labels[0] {
            CrdsValueLabel::Vote(_, pubkey) => {
                assert_eq!(pubkey, keypair.pubkey());
            }

            _ => panic!("Bad match"),
        }
        // make sure timestamp filter works
        let votes = cluster_info.get_votes(&mut cursor);
        assert_eq!(votes, vec![]);
    }

    fn new_vote_transaction(slots: Vec<Slot>) -> Transaction {
        let vote = Vote::new(slots, Hash::new_unique());
        let ix = vote_instruction::vote(
            &Pubkey::new_unique(), // vote_pubkey
            &Pubkey::new_unique(), // authorized_voter_pubkey
            vote,
        );
        Transaction::new_with_payer(
            &[ix], // instructions
            None,  // payer
        )
    }

    #[test]
    fn test_push_votes_with_tower() {
        let get_vote_slots = |cluster_info: &ClusterInfo| -> Vec<Slot> {
            let (labels, _) = cluster_info.get_votes_with_labels(&mut Cursor::default());
            let gossip_crds = cluster_info.gossip.crds.read();
            let mut vote_slots = HashSet::new();
            for label in labels {
                let CrdsData::Vote(_, vote) = &gossip_crds.get::<&CrdsData>(&label).unwrap() else {
                    panic!("this should not happen!");
                };
                assert!(vote_slots.insert(vote.slot().unwrap()));
            }
            vote_slots.into_iter().sorted().collect()
        };
        let keypair = Arc::new(Keypair::new());
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), 0);
        let cluster_info = ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified);
        let mut tower = Vec::new();

        // Evict the oldest vote
        for k in 0..2 * MAX_LOCKOUT_HISTORY {
            let slot = k as Slot;
            tower.push(slot);
            let vote = new_vote_transaction(vec![slot]);
            cluster_info.push_vote(&tower, vote);

            let vote_slots = get_vote_slots(&cluster_info);
            let min_vote = k.saturating_sub(MAX_VOTES as usize - 1) as u64;
            assert!(vote_slots.into_iter().eq(min_vote..=(k as u64)));
            sleep(Duration::from_millis(1));
        }

        // Attempting to push an older vote will panic
        let slot = 30;
        tower.clear();
        tower.extend(0..=slot);
        let vote = new_vote_transaction(vec![slot]);
        // `KeyedRateLimiter` is not unwind-safe; this test only checks the panic.
        assert!(
            panic::catch_unwind(panic::AssertUnwindSafe(|| {
                cluster_info.push_vote(&tower, vote)
            }))
            .err()
            .and_then(|a| a
                .downcast_ref::<String>()
                .map(|s| { s.starts_with("Submitting old vote") }))
            .unwrap_or_default()
        );
    }

    #[test]
    fn test_push_epoch_slots() {
        let keypair = Arc::new(Keypair::new());
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), 0);
        let cluster_info = ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified);
        let slots = cluster_info.get_epoch_slots(&mut Cursor::default());
        assert!(slots.is_empty());
        cluster_info.push_epoch_slots(&[0]);

        let mut cursor = Cursor::default();
        let slots = cluster_info.get_epoch_slots(&mut cursor);
        assert_eq!(slots.len(), 1);

        let slots = cluster_info.get_epoch_slots(&mut cursor);
        assert!(slots.is_empty());
    }

    #[test]
    fn test_push_epoch_slots_wraps() {
        let keypair = Arc::new(Keypair::new());
        let pubkey = keypair.pubkey();
        let contact_info = ContactInfo::new_localhost(&pubkey, 0);
        let cluster_info =
            ClusterInfo::new(contact_info, keypair.clone(), SocketAddrSpace::Unspecified);
        let mut rng = StdRng::seed_from_u64(0);
        let slots: Vec<Slot> = repeat_with(|| rng.random_range(1..32))
            .scan(0, |slot, step| {
                *slot += step;
                Some(*slot)
            })
            .take(32_000)
            .collect();
        let mut epoch_slots = EpochSlots::new(pubkey, timestamp());
        let num_slots = epoch_slots.fill(&slots, timestamp());
        assert!(num_slots < slots.len());
        let next_slot = slots[num_slots];
        assert_eq!(epoch_slots.clone().fill(&[next_slot], timestamp()), 0);

        let value = CrdsValue::new(
            CrdsData::EpochSlots(crds_data::MAX_EPOCH_SLOTS - 1, epoch_slots),
            keypair.as_ref(),
        );
        cluster_info
            .gossip
            .crds
            .write()
            .insert(value, timestamp(), GossipRoute::LocalMessage)
            .unwrap();
        cluster_info.push_epoch_slots(&[next_slot]);

        let crds = cluster_info.gossip.crds.read();
        let label = CrdsValueLabel::EpochSlots(0, pubkey);
        let value = crds.get::<&CrdsValue>(&label).unwrap();
        assert!(value.sanitize().is_ok());
        assert_eq!(
            value.epoch_slots().unwrap().to_slots(next_slot).next(),
            Some(next_slot)
        );
        let invalid_label = CrdsValueLabel::EpochSlots(crds_data::MAX_EPOCH_SLOTS, pubkey);
        assert!(crds.get::<&CrdsValue>(&invalid_label).is_none());
    }

    #[test]
    fn test_append_entrypoint_to_pulls() {
        let thread_pool = ThreadPoolBuilder::new().build().unwrap();
        let node_keypair = Arc::new(Keypair::new());
        let cluster_info = ClusterInfo::new(
            ContactInfo::new_localhost(&node_keypair.pubkey(), timestamp()),
            node_keypair,
            SocketAddrSpace::Unspecified,
        );
        let entrypoint_pubkey = solana_pubkey::new_rand();
        let entrypoint = ContactInfo::new_localhost(&entrypoint_pubkey, timestamp());
        cluster_info.set_entrypoint(entrypoint.clone());
        let (pings, pulls) = cluster_info.old_pull_requests(&thread_pool, None, &HashMap::new());
        assert!(pings.is_empty());
        assert_eq!(pulls.len(), MIN_NUM_BLOOM_FILTERS);
        for (addr, msg) in pulls {
            assert_eq!(addr, entrypoint.gossip().unwrap());
            match msg {
                Protocol::PullRequest(_, value) => {
                    assert!(value.verify_with_cache(&SigVerifyCache::new()));
                    assert_eq!(value.pubkey(), cluster_info.id())
                }
                _ => panic!("wrong protocol"),
            }
        }
        // now add this message back to the table and make sure after the next pull, the entrypoint is unset
        let entrypoint_crdsvalue = CrdsValue::new_unsigned(CrdsData::from(&entrypoint));
        let cluster_info = Arc::new(cluster_info);
        let stakes = HashMap::from([(Pubkey::new_unique(), 1u64)]);
        let timeouts = cluster_info.gossip.make_timeouts(
            cluster_info.id(),
            &stakes,
            Duration::from_millis(cluster_info.gossip.pull.crds_timeout),
        );
        cluster_info.handle_pull_response(vec![entrypoint_crdsvalue], &timeouts);
        let (pings, pulls) = cluster_info.old_pull_requests(&thread_pool, None, &HashMap::new());
        assert_eq!(pings.len(), 1);
        assert_eq!(pulls.len(), MIN_NUM_BLOOM_FILTERS);
        assert_eq!(*cluster_info.entrypoints.read(), vec![entrypoint]);
    }

    /// The intro push goes to an entrypoint only while its contact info is absent from CRDS.
    /// Once it is there, with or without a cached pong, pull rounds send no push to it.
    #[test_case(false; "without_cached_pong")]
    #[test_case(true; "with_cached_pong")]
    fn test_push_contact_info_to_unknown_entrypoint(cached_pong: bool) {
        let thread_pool = ThreadPoolBuilder::new().build().unwrap();
        let node_keypair = Arc::new(Keypair::new());
        let cluster_info = ClusterInfo::new(
            ContactInfo::new_localhost(&node_keypair.pubkey(), timestamp()),
            node_keypair,
            SocketAddrSpace::Unspecified,
        );
        let mut entrypoint = ContactInfo::new_localhost(&solana_pubkey::new_rand(), timestamp());
        entrypoint
            .set_gossip(socketaddr!("127.0.0.2:1234"))
            .unwrap();
        let entrypoint_addr = entrypoint.gossip().unwrap();
        let pushes = |cluster_info: &ClusterInfo| {
            cluster_info
                .new_pull_requests(&thread_pool, None, &HashMap::new())
                .filter_map(|(addr, msg)| match msg {
                    Protocol::PushMessage(from, values) => Some((addr, from, values)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };

        // The entrypoint's contact info is not in CRDS: our contact info is pushed to it.
        let mut entrypoint_entry = ContactInfo::new_gossip_entry_point(&entrypoint_addr);
        entrypoint_entry.set_wallclock(0); // never throttled
        cluster_info.set_entrypoint(entrypoint_entry);
        let [(addr, from, values)] = pushes(&cluster_info).try_into().unwrap();
        assert_eq!(addr, entrypoint_addr);
        assert_eq!(from, cluster_info.id());
        let [value] = values.try_into().unwrap();
        assert_eq!(value.contact_info().unwrap().pubkey(), &cluster_info.id());

        // The entrypoint's contact info is in CRDS, with or without a pong: nothing is pushed.
        let entrypoint_pubkey = *entrypoint.pubkey();
        cluster_info.insert_info(entrypoint);
        if cached_pong {
            cluster_info.ping_cache.lock().unwrap().mock_pong(
                entrypoint_pubkey,
                entrypoint_addr,
                Instant::now(),
            );
        }
        cluster_info.entrypoints.write()[0].set_wallclock(0); // never throttled
        assert!(
            pushes(&cluster_info).is_empty(),
            "entrypoint in CRDS, should not push own contact info (cached_pong={cached_pong})"
        );
    }

    /// An entrypoint whose address fails the socket sanitizer gets neither a pull request
    /// nor the intro push.
    #[test]
    fn test_entrypoint_without_gossip_addr_is_skipped() {
        let thread_pool = ThreadPoolBuilder::new().build().unwrap();
        let node_keypair = Arc::new(Keypair::new());
        let cluster_info = ClusterInfo::new(
            ContactInfo::new_localhost(&node_keypair.pubkey(), timestamp()),
            node_keypair,
            SocketAddrSpace::Unspecified,
        );
        // `--entrypoint 0.0.0.0:8001` passes the CLI check but not the socket
        // sanitizer, so the entry has no gossip address to pull from or push to.
        let entrypoint = ContactInfo::new_gossip_entry_point(&socketaddr!("0.0.0.0:8001"));
        assert_eq!(entrypoint.gossip(), None);
        cluster_info.set_entrypoint(entrypoint);
        assert_eq!(
            cluster_info
                .new_pull_requests(&thread_pool, None, &HashMap::new())
                .count(),
            0
        );
    }

    #[test]
    fn test_tvu_peers_and_stakes() {
        let keypair = Arc::new(Keypair::new());
        let d = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
        let cluster_info = ClusterInfo::new(d.clone(), keypair, SocketAddrSpace::Unspecified);
        let mut stakes = HashMap::new();

        // no stake
        let id = Pubkey::from([1u8; 32]);
        let contact_info = ContactInfo::new_localhost(&id, timestamp());
        cluster_info.insert_info(contact_info);

        // normal
        let id2 = Pubkey::from([2u8; 32]);
        let mut contact_info = ContactInfo::new_localhost(&id2, timestamp());
        cluster_info.insert_info(contact_info.clone());
        stakes.insert(id2, 10);

        // duplicate
        contact_info.set_wallclock(timestamp() + 1);
        cluster_info.insert_info(contact_info);

        // no tvu
        let id3 = Pubkey::from([3u8; 32]);
        let mut contact_info = ContactInfo::new_localhost(&id3, timestamp());
        contact_info.remove_tvu();
        cluster_info.insert_info(contact_info);
        stakes.insert(id3, 10);

        // normal but with different shred version
        let id4 = Pubkey::from([4u8; 32]);
        let mut contact_info = ContactInfo::new_localhost(&id4, timestamp());
        contact_info.set_shred_version(1);
        assert_ne!(contact_info.shred_version(), d.shred_version());
        cluster_info.insert_info(contact_info);
        stakes.insert(id4, 10);
    }

    #[test]
    fn test_pull_from_entrypoint_if_not_present() {
        let thread_pool = ThreadPoolBuilder::new().build().unwrap();
        let node_keypair = Arc::new(Keypair::new());
        let cluster_info = ClusterInfo::new(
            ContactInfo::new_localhost(&node_keypair.pubkey(), timestamp()),
            node_keypair,
            SocketAddrSpace::Unspecified,
        );
        let entrypoint_pubkey = solana_pubkey::new_rand();
        let mut entrypoint = ContactInfo::new_localhost(&entrypoint_pubkey, timestamp());
        entrypoint
            .set_gossip(socketaddr!("127.0.0.2:1234"))
            .unwrap();
        cluster_info.set_entrypoint(entrypoint.clone());

        let mut stakes = HashMap::new();

        let other_node_pubkey = solana_pubkey::new_rand();
        let other_node = ContactInfo::new_localhost(&other_node_pubkey, timestamp());
        assert_ne!(other_node.gossip().unwrap(), entrypoint.gossip().unwrap());
        cluster_info.ping_cache.lock().unwrap().mock_pong(
            *other_node.pubkey(),
            other_node.gossip().unwrap(),
            Instant::now(),
        );
        cluster_info.insert_info(other_node.clone());
        stakes.insert(other_node_pubkey, 10);

        // Pull request 1:  `other_node` is present but `entrypoint` was just added (so it has a
        // fresh timestamp).  There should only be one pull request to `other_node`
        let (pings, pulls) = cluster_info.old_pull_requests(&thread_pool, None, &stakes);
        assert!(pings.is_empty());
        assert_eq!(pulls.len(), MIN_NUM_BLOOM_FILTERS);
        assert!(
            pulls
                .into_iter()
                .all(|(addr, _)| addr == other_node.gossip().unwrap())
        );

        // Pull request 2: pretend it's been a while since we've pulled from `entrypoint`.  There should
        // now be two pull requests
        cluster_info.entrypoints.write()[0].set_wallclock(0);
        let (pings, pulls) = cluster_info.old_pull_requests(&thread_pool, None, &stakes);
        assert!(pings.is_empty());
        assert_eq!(pulls.len(), 2 * MIN_NUM_BLOOM_FILTERS);
        for node in [&other_node, &entrypoint] {
            assert_eq!(
                pulls
                    .iter()
                    .filter(|(addr, _)| *addr == node.gossip().unwrap())
                    .count(),
                MIN_NUM_BLOOM_FILTERS
            );
        }
        // Pull request 3:  `other_node` is present and `entrypoint` was just pulled from.  There should
        // only be one pull request to `other_node`
        let (pings, pulls) = cluster_info.old_pull_requests(&thread_pool, None, &stakes);
        assert!(pings.is_empty());
        assert_eq!(pulls.len(), MIN_NUM_BLOOM_FILTERS);
        assert!(
            pulls
                .into_iter()
                .all(|(addr, _)| addr == other_node.gossip().unwrap())
        );
    }

    #[test]
    fn test_query_contact_infos() {
        let keypair = Arc::new(Keypair::new());
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
        let cluster_info = ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified);
        let present = Pubkey::new_unique();
        cluster_info.insert_info(ContactInfo::new_localhost(&present, timestamp()));
        let absent = Pubkey::new_unique();
        let non_contact = Pubkey::new_unique();
        cluster_info
            .gossip
            .crds
            .write()
            .insert(
                CrdsValue::new_unsigned(CrdsData::EpochSlots(0, EpochSlots::new(non_contact, 0))),
                0,
                GossipRoute::LocalMessage,
            )
            .expect("the first EpochSlots value for this pubkey should be accepted");
        let peers = [absent, present, cluster_info.id(), present, non_contact];
        let results = cluster_info.query_contact_infos(&peers, |node| *node.pubkey());
        assert_eq!(
            results,
            vec![
                (absent, None),
                (present, Some(present)),
                (cluster_info.id(), Some(cluster_info.id())),
                (present, Some(present)),
                (non_contact, None),
            ],
            "results must preserve input order, duplicates, and missing ContactInfo"
        );
        assert!(
            cluster_info
                .query_contact_infos([], |_| {
                    unreachable!("an empty peer list must not invoke the query")
                })
                .is_empty(),
            "an empty peer list must yield no results"
        );
    }

    #[test]
    fn test_collect_nodes() {
        let keypair = Arc::new(Keypair::new());
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
        let cluster_info = ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified);
        // More nodes than fit in one chunk.
        let pubkeys: Vec<Pubkey> = repeat_with(Pubkey::new_unique)
            .take(LOCK_CHUNK_SIZE + 1)
            .collect();
        for pubkey in &pubkeys {
            cluster_info.insert_info(ContactInfo::new_localhost(pubkey, timestamp()));
        }
        let mut expected = pubkeys.clone();
        expected.sort_unstable();
        let check = |nodes: Vec<ContactInfo>| {
            let mut nodes: Vec<Pubkey> = nodes.iter().map(|node| *node.pubkey()).collect();
            nodes.sort_unstable();
            assert_eq!(
                nodes, expected,
                "query must return each other node exactly once"
            );
        };
        check(cluster_info.rpc_peers());
        check(cluster_info.gossip_peers());
        check(cluster_info.tvu_peers(ContactInfo::clone));
        check(cluster_info.repair_peers());
        check(cluster_info.tpu_peers());
        let all_peers = cluster_info.all_peers();
        assert_eq!(
            all_peers.len(),
            pubkeys.len() + 1,
            "all_peers must include this node"
        );
        check(
            all_peers
                .into_iter()
                .map(|(node, _)| node)
                .filter(|node| node.pubkey() != &cluster_info.id())
                .collect(),
        );
    }

    #[test]
    fn test_repair_peers() {
        let node_keypair = Arc::new(Keypair::new());
        let cluster_info = ClusterInfo::new(
            ContactInfo::new_localhost(&node_keypair.pubkey(), timestamp()),
            node_keypair,
            SocketAddrSpace::Unspecified,
        );
        for _ in 0..10 {
            let other_node_pubkey = solana_pubkey::new_rand();
            let other_node = ContactInfo::new_localhost(&other_node_pubkey, timestamp());
            cluster_info.insert_info(other_node);
        }
        assert_eq!(cluster_info.repair_peers().len(), 10);
    }

    #[test]
    fn test_push_epoch_slots_large() {
        let node_keypair = Arc::new(Keypair::new());
        let cluster_info = ClusterInfo::new(
            ContactInfo::new_localhost(&node_keypair.pubkey(), timestamp()),
            node_keypair,
            SocketAddrSpace::Unspecified,
        );
        //random should be hard to compress
        let mut rng = rand::rng();
        let range: Vec<Slot> = repeat_with(|| rng.random_range(1..32))
            .scan(0, |slot, step| {
                *slot += step;
                Some(*slot)
            })
            .take(32000)
            .collect();
        cluster_info.push_epoch_slots(&range[..16000]);
        cluster_info.push_epoch_slots(&range[16000..]);
        let slots = cluster_info.get_epoch_slots(&mut Cursor::default());
        let slots: Vec<_> = slots.iter().flat_map(|x| x.to_slots(0)).collect();
        assert_eq!(slots, range);
    }

    #[test]
    fn test_process_entrypoint_without_adopt_shred_version() {
        let node_keypair = Arc::new(Keypair::new());
        let cluster_info = Arc::new(ClusterInfo::new(
            {
                let mut contact_info =
                    ContactInfo::new_localhost(&node_keypair.pubkey(), timestamp());
                contact_info.set_shred_version(2);
                contact_info
            },
            node_keypair,
            SocketAddrSpace::Unspecified,
        ));
        assert_eq!(cluster_info.my_shred_version(), 2);

        // Simulating starting up with default entrypoint, no known id, only a gossip
        // address
        let entrypoint_gossip_addr = socketaddr!("127.0.0.2:1234");
        let mut entrypoint = ContactInfo::new_localhost(&Pubkey::default(), timestamp());
        entrypoint.set_gossip(entrypoint_gossip_addr).unwrap();
        assert_eq!(entrypoint.shred_version(), 0);
        cluster_info.set_entrypoint(entrypoint);

        // Simulate getting entrypoint ContactInfo from gossip
        let mut gossiped_entrypoint_info =
            ContactInfo::new_localhost(&solana_pubkey::new_rand(), timestamp());
        gossiped_entrypoint_info
            .set_gossip(entrypoint_gossip_addr)
            .unwrap();
        gossiped_entrypoint_info.set_shred_version(1);
        cluster_info.insert_info(gossiped_entrypoint_info.clone());

        // Adopt the entrypoint's gossiped contact info and verify
        let entrypoints_processed = ClusterInfo::process_entrypoints(&cluster_info);
        assert_eq!(cluster_info.entrypoints.read().len(), 1);
        assert_eq!(cluster_info.entrypoints.read()[0], gossiped_entrypoint_info,);
        assert!(entrypoints_processed);
        assert_eq!(cluster_info.my_shred_version(), 2); // <--- No change to shred version
    }

    #[test]
    fn test_get_duplicate_shreds() {
        let host1_key = Arc::new(Keypair::new());
        let node = Node::new_localhost_with_pubkey(&host1_key.pubkey());
        let cluster_info = Arc::new(ClusterInfo::new(
            node.info,
            host1_key.clone(),
            SocketAddrSpace::Unspecified,
        ));
        let mut cursor = Cursor::default();
        assert!(cluster_info.get_duplicate_shreds(&mut cursor).is_empty());

        let mut rng = rand::rng();
        let (slot, parent_slot, reference_tick, version) = (53084024, 53084023, 0, 0);
        let shredder = Shredder::new(slot, parent_slot, reference_tick, version).unwrap();
        let next_shred_index = 352;
        let leader = Arc::new(Keypair::new());
        let shred1 = new_rand_shred(&mut rng, next_shred_index, &shredder, &leader);
        let shred2 = new_rand_shred(&mut rng, next_shred_index, &shredder, &leader);
        assert!(
            cluster_info
                .push_duplicate_shred(&shred1, shred2.payload())
                .is_ok()
        );
        cluster_info.flush_push_queue();
        let entries = cluster_info.get_duplicate_shreds(&mut cursor);
        // One duplicate shred proof is split into 3 chunks.
        assert_eq!(3, entries.len());
        for (i, shred_data) in entries.iter().enumerate() {
            assert_eq!(shred_data.from, host1_key.pubkey());
            assert_eq!(shred_data.slot, 53084024);
            assert_eq!(shred_data.chunk_index() as usize, i);
        }

        let slot = 53084025;
        let shredder = Shredder::new(slot, parent_slot, reference_tick, version).unwrap();
        let next_shred_index = 384;
        let shred3 = new_rand_shred(&mut rng, next_shred_index, &shredder, &leader);
        let shred4 = new_rand_shred(&mut rng, next_shred_index, &shredder, &leader);
        assert!(
            cluster_info
                .push_duplicate_shred(&shred3, shred4.payload())
                .is_ok()
        );
        cluster_info.flush_push_queue();
        let entries1 = cluster_info.get_duplicate_shreds(&mut cursor);
        // One duplicate shred proof is split into 3 chunks.
        assert_eq!(3, entries1.len());
        for (i, shred_data) in entries1.iter().enumerate() {
            assert_eq!(shred_data.from, host1_key.pubkey());
            assert_eq!(shred_data.slot, 53084025);
            assert_eq!(shred_data.chunk_index() as usize, i);
        }
    }

    #[test]
    fn test_contact_trace() {
        agave_logger::setup();
        let keypair44 = Arc::new(
            Keypair::try_from(
                [
                    66, 88, 3, 70, 228, 215, 125, 64, 130, 183, 180, 98, 22, 166, 201, 234, 89, 80,
                    135, 24, 228, 35, 20, 52, 105, 130, 50, 51, 46, 229, 244, 108, 70, 57, 45, 247,
                    57, 177, 39, 126, 190, 238, 50, 96, 186, 208, 28, 168, 148, 56, 9, 106, 92,
                    213, 63, 205, 252, 225, 244, 101, 77, 182, 4, 2,
                ]
                .as_ref(),
            )
            .unwrap(),
        );

        let cluster_info44 = Arc::new({
            let node = Node::new_localhost_with_pubkey(&keypair44.pubkey());
            ClusterInfo::new(node.info, keypair44.clone(), SocketAddrSpace::Unspecified)
        });

        fn check_table_layout(trace: String) {
            let line_lengths = trace.lines().map(|l| l.len()).collect::<Vec<_>>();
            for &ll in line_lengths.iter().take(3) {
                assert_eq!(
                    ll, line_lengths[0],
                    "Line length mismatch, check table layout!"
                );
            }
        }

        let trace = cluster_info44.contact_info_trace();
        info!("cluster:\n{trace}");
        check_table_layout(trace);

        let trace = cluster_info44.rpc_info_trace();
        info!("rpc:\n{trace}");
        check_table_layout(trace);
    }

    #[test]
    fn test_rpc_info_trace() {
        let mut rpc_node = ContactInfo::new_localhost(&Pubkey::new_unique(), timestamp());
        rpc_node.set_rpc((Ipv4Addr::new(1, 2, 3, 4), 1234)).unwrap();
        rpc_node
            .set_rpc_pubsub((Ipv4Addr::new(5, 6, 7, 8), 5678))
            .unwrap();
        let rpc_info_trace = |socket_addr_space| {
            let keypair = Arc::new(Keypair::new());
            let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
            let cluster_info = ClusterInfo::new(contact_info, keypair, socket_addr_space);
            // More nodes than fit in one chunk.
            for _ in 0..LOCK_CHUNK_SIZE {
                let node = ContactInfo::new_localhost(&Pubkey::new_unique(), timestamp());
                cluster_info.insert_info(node);
                let (spy, _, _) = ClusterInfo::spy_node(Pubkey::new_unique(), 0);
                cluster_info.insert_info(spy);
            }
            cluster_info.insert_info(rpc_node.clone());
            cluster_info.rpc_info_trace()
        };
        let is_rpc_node_row = |line: &str| {
            line.starts_with("1.2.3.4 ")
                && line.contains(&rpc_node.pubkey().to_string())
                && line.contains("| 1234 |5.6.7.8:5678|")
        };

        let trace = rpc_info_trace(SocketAddrSpace::Unspecified);
        let lines: Vec<_> = trace.lines().collect();
        let rows = &lines[2..lines.len() - 2];
        assert_eq!(rows.len(), LOCK_CHUNK_SIZE + 2, "{trace}");
        assert_eq!(rows.iter().filter(|l| is_rpc_node_row(l)).count(), 1);
        assert_eq!(rows.iter().filter(|l| l.contains(" me|")).count(), 1);
        for line in rows.iter().filter(|l| !is_rpc_node_row(l)) {
            assert!(line.starts_with("127.0.0.1 "), "{line}");
            assert_eq!(line.len(), lines[0].len(), "{line}");
        }
        let footer = format!("\nRPC Enabled Nodes: {}\n", LOCK_CHUNK_SIZE + 2);
        assert!(trace.ends_with(&footer), "{trace}");

        let trace = rpc_info_trace(SocketAddrSpace::Global);
        let lines: Vec<_> = trace.lines().collect();
        assert_eq!(lines.len(), 5, "{trace}");
        assert!(is_rpc_node_row(lines[2]), "{trace}");
        assert!(trace.ends_with("\nRPC Enabled Nodes: 1\n"), "{trace}");
    }

    #[test]
    fn test_retain_matching_shred_versions() {
        let self_shred_version = 5555;
        let keypair = Arc::new(Keypair::new());
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), 0);
        let caller = CrdsValue::new(CrdsData::from(contact_info.clone()), &keypair);
        let cluster_info =
            ClusterInfo::new(contact_info, keypair.clone(), SocketAddrSpace::Unspecified);
        let known_pubkey = Pubkey::new_unique();
        let unknown_pubkey = Pubkey::new_unique();
        // Four reusable values and whether the filter must keep each one.
        let fixtures = [
            (
                CrdsData::from(ContactInfo::new(unknown_pubkey, 0, self_shred_version)),
                true,
            ),
            (
                CrdsData::from(ContactInfo::new(known_pubkey, 0, self_shred_version + 1)),
                false,
            ),
            (
                CrdsData::EpochSlots(0, EpochSlots::new(known_pubkey, 0)),
                true,
            ),
            (
                CrdsData::EpochSlots(0, EpochSlots::new(unknown_pubkey, 0)),
                false,
            ),
        ]
        .map(|(data, keep)| (CrdsValue::new_unsigned(data), keep));
        cluster_info
            .gossip
            .crds
            .write()
            .insert(fixtures[1].0.clone(), 0, GossipRoute::LocalMessage)
            .unwrap();
        // The first two chunks span batch boundaries and fill both scratch
        // buffers. Include more empty messages than fit in a chunk and end
        // with a partial chunk.
        let message_lengths = [
            vec![1; LOCK_CHUNK_SIZE - 1],
            vec![MAX_CRDS_VALUES_PER_PACKET],
            vec![1; LOCK_CHUNK_SIZE - 1],
            vec![MAX_CRDS_VALUES_PER_PACKET],
            vec![0; LOCK_CHUNK_SIZE + 1],
            vec![0, 1, 2, 3, 4, 0],
            vec![LOCK_CHUNK_SIZE + 1],
        ];
        let addr = SocketAddr::from(([127, 0, 0, 1], 8000));
        let mut packets = vec![];
        let mut expected = vec![];
        let mut num_push_skipped = 0;
        let mut num_pull_skipped = 0;
        for lengths in message_lengths {
            let mut batch = vec![];
            for (k, num_values) in lengths.into_iter().enumerate() {
                let mut values = vec![];
                let mut kept = vec![];
                for (value, keep) in fixtures
                    .iter()
                    .cycle()
                    .skip(k % fixtures.len())
                    .take(num_values)
                {
                    if *keep {
                        kept.push(value.clone());
                    }
                    values.push(value.clone());
                }
                if values.len() > LOCK_CHUNK_SIZE {
                    kept.clear();
                }
                let num_skipped = (values.len() - kept.len()) as u64;
                expected.push(kept);
                let msg = if k % 2 == 0 {
                    num_push_skipped += num_skipped;
                    Protocol::PushMessage(keypair.pubkey(), values)
                } else {
                    num_pull_skipped += num_skipped;
                    Protocol::PullResponse(keypair.pubkey(), values)
                };
                batch.push((addr, msg));
            }
            let ping = Ping::new([0; 32], &keypair);
            batch.push((addr, Protocol::PongMessage(Pong::new(&ping, &keypair))));
            batch.push((addr, Protocol::PingMessage(ping)));
            let request = Protocol::PullRequest(CrdsFilter::default(), caller.clone());
            batch.push((addr, request));
            batch.push((
                addr,
                Protocol::PruneMessage(Pubkey::default(), PruneData::default()),
            ));
            packets.push(batch);
        }
        let layout = |packets: &[Vec<(SocketAddr, Protocol)>]| -> Vec<Vec<_>> {
            packets
                .iter()
                .map(|batch| {
                    batch
                        .iter()
                        .map(|(addr, msg)| (*addr, std::mem::discriminant(msg)))
                        .collect()
                })
                .collect()
        };
        let expected_layout = layout(&packets);
        cluster_info.retain_matching_shred_versions(&mut packets, self_shred_version);
        assert_eq!(
            layout(&packets),
            expected_layout,
            "filter must keep every message, in order and of the same type"
        );
        let retained: Vec<Vec<CrdsValue>> = packets
            .into_iter()
            .flatten()
            .filter_map(|(_, msg)| match msg {
                Protocol::PushMessage(_, values) | Protocol::PullResponse(_, values) => {
                    Some(values)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            retained, expected,
            "filter must keep exactly the values marked to keep"
        );
        let stats = &cluster_info.stats;
        assert_eq!(
            (
                stats.skip_push_message_shred_version.load_relaxed(),
                stats.skip_pull_response_shred_version.load_relaxed(),
            ),
            (num_push_skipped, num_pull_skipped),
            "skip counts must match the values discarded"
        );
    }

    #[test]
    fn test_matches_shred_version() {
        let self_shred_version = 5555;
        let mut crds = Crds::default();
        let mut rng = rand::rng();
        let keypair = Keypair::new();

        // create contact info with matching shred version
        let contact_info = ContactInfo::new(
            keypair.pubkey(),
            /*wallclock:*/ 1234567890,
            self_shred_version,
        );
        let ci = CrdsValue::new(CrdsData::ContactInfo(contact_info), &keypair);

        assert!(
            matches_shred_version(&ci, self_shred_version, &crds, &HashSet::new()),
            "ContactInfo with a matching shred version must be kept"
        );

        let contact_info_wrong_shred_version =
            ContactInfo::new(keypair.pubkey(), /*wallclock:*/ 1234567890, 1);
        let ci_wrong_shred_version = CrdsValue::new(
            CrdsData::ContactInfo(contact_info_wrong_shred_version),
            &keypair,
        );

        assert!(
            !matches_shred_version(
                &ci_wrong_shred_version,
                self_shred_version,
                &crds,
                &HashSet::new()
            ),
            "ContactInfo with a different shred version must be discarded"
        );

        let epoch_slots = EpochSlots::new_rand(&mut rng, Some(keypair.pubkey()));
        let es = CrdsValue::new_unsigned(CrdsData::EpochSlots(0, epoch_slots));
        assert!(
            !matches_shred_version(&es, self_shred_version, &crds, &HashSet::new()),
            "EpochSlots must be discarded while the table has nothing from its node"
        );

        // Insert ContactInfo with different pubkey than EpochSlot
        let keypair2 = Keypair::new();
        let ci_wrong_pubkey = CrdsValue::new(
            CrdsData::ContactInfo(ContactInfo::new(
                keypair2.pubkey(),
                /*wallclock:*/ 1234567890,
                self_shred_version,
            )),
            &keypair2,
        );
        crds.insert(ci_wrong_pubkey, /*now=*/ 0, GossipRoute::LocalMessage)
            .expect("table has nothing from keypair2");

        let epoch_slots = EpochSlots::new_rand(&mut rng, Some(keypair.pubkey()));
        let es: CrdsValue = CrdsValue::new_unsigned(CrdsData::EpochSlots(0, epoch_slots));
        assert!(
            !matches_shred_version(&es, self_shred_version, &crds, &HashSet::new()),
            "EpochSlots must be discarded while the table only has other nodes' values"
        );

        // Now insert ContactInfo with same pubkey as EpochSlot
        crds.insert(ci.clone(), /*now=*/ 0, GossipRoute::LocalMessage)
            .expect("table has nothing from keypair");
        assert!(
            matches_shred_version(&es, self_shred_version, &crds, &HashSet::new()),
            "EpochSlots must be kept once the table has a value from its node"
        );

        // Test multiple ContactInfo/EpochSlot with various shred versions. Crds table contains ContactInfo from `keypair`
        let keypair3 = Keypair::new();
        let keypair4 = Keypair::new();
        let entries = [
            CrdsValue::new(
                CrdsData::ContactInfo(ContactInfo::new(
                    keypair2.pubkey(),
                    /*wallclock:*/ 1234567890,
                    self_shred_version,
                )),
                &keypair2,
            ),
            CrdsValue::new(
                CrdsData::ContactInfo(ContactInfo::new(
                    keypair3.pubkey(),
                    /*wallclock:*/ 1234567890,
                    1,
                )),
                &keypair3,
            ),
            CrdsValue::new_unsigned(CrdsData::EpochSlots(
                0,
                EpochSlots::new_rand(&mut rng, Some(keypair.pubkey())),
            )),
            CrdsValue::new(
                CrdsData::ContactInfo(ContactInfo::new(
                    keypair.pubkey(),
                    /*wallclock:*/ 1234567890,
                    self_shred_version,
                )),
                &keypair4,
            ),
        ];
        assert_eq!(
            entries.map(|value| matches_shred_version(
                &value,
                self_shred_version,
                &crds,
                &HashSet::new()
            )),
            [true, false, true, true],
            "only the ContactInfo with a different shred version must be discarded"
        );

        // Remove ContactInfo with matching pubkey as EpochSlot
        crds.remove(&ci.label(), /* now */ 0);

        // Test multiple ContactInfo with various shred versions. Crds table has nothing from `keypair`
        let entries = [
            CrdsValue::new(
                CrdsData::ContactInfo(ContactInfo::new(
                    keypair2.pubkey(),
                    /*wallclock:*/ 1234567890,
                    self_shred_version,
                )),
                &keypair2,
            ),
            CrdsValue::new(
                CrdsData::ContactInfo(ContactInfo::new(
                    keypair3.pubkey(),
                    /*wallclock:*/ 1234567890,
                    1,
                )),
                &keypair3,
            ),
            CrdsValue::new_unsigned(CrdsData::EpochSlots(
                0,
                EpochSlots::new_rand(&mut rng, Some(keypair.pubkey())),
            )),
            CrdsValue::new(
                CrdsData::ContactInfo(ContactInfo::new(
                    keypair.pubkey(),
                    /*wallclock:*/ 1234567890,
                    self_shred_version,
                )),
                &keypair,
            ),
        ];
        assert_eq!(
            entries.map(|value| matches_shred_version(
                &value,
                self_shred_version,
                &crds,
                &HashSet::new()
            )),
            [true, false, false, true],
            "the ContactInfo with a different shred version and the EpochSlots must be discarded"
        );
    }
}

#[cfg(test)]
mod mldsa_identity_tests {
    use {
        super::*,
        crate::{
            crds_data::MlDsaIdentityBindingChunk,
            crds_filter::should_retain_crds_value,
            protocol::{PUSH_MESSAGE_MAX_PAYLOAD_SIZE, split_crds_values, split_gossip_messages},
        },
        solana_packet::PACKET_DATA_SIZE,
        x1_mldsa_identity::{
            Level, MlDsaIdentityBinding, MlDsaIdentityKeypair,
            chunks::{self, MAX_CHUNK_BYTES},
        },
    };

    fn new_cluster_info(keypair: Arc<Keypair>) -> ClusterInfo {
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
        ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified)
    }

    fn key(level: Level, seed: u8) -> MlDsaIdentityKeypair {
        MlDsaIdentityKeypair::from_seed(level, &[seed; 32]).unwrap()
    }

    fn chunk_values(signer: &Keypair, encoded: &[u8]) -> Vec<CrdsValue> {
        chunks::split(encoded, timestamp())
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

    #[test]
    fn chunk_values_fit_one_packet_sanitize_and_verify() {
        let node = Keypair::new();
        let rotated = MlDsaIdentityBinding::new_rotation(
            node.pubkey(),
            &key(Level::MlDsa87, 2),
            &key(Level::MlDsa87, 1),
            7,
        );
        let values = chunk_values(&node, &rotated.encode());
        assert_eq!(values.len(), 12);
        for value in &values {
            let size = value.serialized_size();
            assert!(size <= PUSH_MESSAGE_MAX_PAYLOAD_SIZE, "{size}");
            let message = Protocol::PushMessage(node.pubkey(), vec![value.clone()]);
            let bytes = wincode::serialize(&message).unwrap();
            assert!(bytes.len() <= PACKET_DATA_SIZE);
            let back: Protocol = wincode::deserialize(&bytes).unwrap();
            back.sanitize().unwrap();
            assert!(back.verify(&crate::sigverify_cache::SigVerifyCache::new()));
            value.sanitize().unwrap();
        }
        // A full chunk is 1,150 bytes.
        assert_eq!(values[0].serialized_size(), 1150);
        assert_eq!(
            values[0]
                .mldsa_identity_binding_chunk()
                .unwrap()
                .bytes
                .len(),
            MAX_CHUNK_BYTES
        );
        assert_eq!(
            values[0].label(),
            CrdsValueLabel::MlDsaIdentityBindingChunk(0, node.pubkey())
        );

        // Malformed chunks do not sanitize.
        let good = values[0].mldsa_identity_binding_chunk().unwrap().clone();
        let bad = |f: &dyn Fn(&mut MlDsaIdentityBindingChunk)| {
            let mut c = good.clone();
            f(&mut c);
            CrdsValue::new(CrdsData::MlDsaIdentityBindingChunk(c), &node)
                .sanitize()
                .is_err()
        };
        assert!(bad(&|c| c.index = c.num_chunks));
        assert!(bad(&|c| c.num_chunks = 17));
        assert!(bad(&|c| c.num_chunks = 0));
        assert!(bad(&|c| c.bytes.push(0)));
        assert!(bad(&|c| {
            c.bytes.pop();
        }));
        assert!(bad(&|c| c.wallclock = u64::MAX));
    }

    #[test]
    fn split_isolates_chunks_and_is_unchanged_without_them() {
        let mut rng = rand::rng();
        let node = Keypair::new();
        let others: Vec<CrdsValue> = (0..64)
            .map(|_| CrdsValue::new_rand(&mut rng, Some(&node)))
            .collect();
        // Without chunks: exactly split_gossip_messages.
        let a: Vec<_> = split_crds_values(PUSH_MESSAGE_MAX_PAYLOAD_SIZE, others.clone()).collect();
        let b: Vec<_> =
            split_gossip_messages(PUSH_MESSAGE_MAX_PAYLOAD_SIZE, others.clone()).collect();
        assert_eq!(a, b);
        // With chunks: every message holding a chunk holds nothing else, and
        // every value is sent once.
        let binding = MlDsaIdentityBinding::new(node.pubkey(), &key(Level::MlDsa44, 1), 1);
        let chunks = chunk_values(&node, &binding.encode());
        let mut mixed = others.clone();
        for (i, c) in chunks.iter().enumerate() {
            mixed.insert(i * 7, c.clone());
        }
        let messages: Vec<_> =
            split_crds_values(PUSH_MESSAGE_MAX_PAYLOAD_SIZE, mixed.clone()).collect();
        for m in &messages {
            if m.iter().any(|v| v.mldsa_identity_binding_chunk().is_some()) {
                assert_eq!(m.len(), 1);
            }
            let size: usize = m.iter().map(CrdsValue::serialized_size).sum();
            assert!(size <= PUSH_MESSAGE_MAX_PAYLOAD_SIZE);
        }
        assert_eq!(messages.iter().map(Vec::len).sum::<usize>(), mixed.len());
        assert_eq!(
            messages
                .iter()
                .filter(|m| m.len() == 1 && m[0].mldsa_identity_binding_chunk().is_some())
                .count(),
            chunks.len()
        );
    }

    /// Why chunks travel alone: a node that does not know the variant (a
    /// v4.1 node has CrdsData tags 0..=13; the chunk is tag 14) fails to
    /// decode the whole packet, so any value sharing the packet would be
    /// lost with it.
    #[test]
    fn unknown_variant_drops_the_whole_packet() {
        let node = Keypair::new();
        let binding = MlDsaIdentityBinding::new(node.pubkey(), &key(Level::MlDsa44, 1), 1);
        let chunk = chunk_values(&node, &binding.encode()).remove(3);
        let other = CrdsValue::new(
            CrdsData::ContactInfo(ContactInfo::new_localhost(&node.pubkey(), timestamp())),
            &node,
        );
        let message = Protocol::PushMessage(node.pubkey(), vec![chunk, other]);
        let mut bytes = wincode::serialize(&message).unwrap();
        deserialize_protocol(&bytes).unwrap();
        // Protocol tag (4) + origin (32) + vec length (8) + signature (64),
        // then the CrdsData tag of the chunk.
        let tag = 4 + 32 + 8 + 64;
        assert_eq!(bytes[tag..tag + 4], 14u32.to_le_bytes());
        // A node built without the variant sees an unknown tag: the whole message fails to decode.
        bytes[tag..tag + 4].copy_from_slice(&99u32.to_le_bytes());
        assert!(deserialize_protocol(&bytes).is_err());
    }

    /// Why the binding is not a ContactInfo extension: a v4.1 node keeps only
    /// the TLV extensions it knows when it decodes a ContactInfo, so the
    /// bytes it relays differ from the bytes the origin signed.
    #[test]
    fn unknown_contact_info_extension_is_dropped_on_relay() {
        let node = ContactInfo::new_localhost(&Pubkey::new_unique(), timestamp());
        let bytes = wincode::serialize(&node).unwrap();
        assert_eq!(*bytes.last().unwrap(), 0, "empty extensions vector");
        let mut with_extension = bytes[..bytes.len() - 1].to_vec();
        // One TLV record: type 200, 2 bytes.
        with_extension.extend_from_slice(&[1, 200, 2, 0xaa, 0xbb]);
        let decoded: ContactInfo = wincode::deserialize(&with_extension).unwrap();
        let relayed = wincode::serialize(&decoded).unwrap();
        assert_eq!(relayed, bytes);
        assert_ne!(relayed, with_extension);
    }

    #[test]
    fn gate_controls_produce_accept_forward() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let encoded = MlDsaIdentityBinding::new(node.pubkey(), &key(Level::MlDsa87, 1), 1).encode();
        let peer = Keypair::new();
        let peer_chunk = chunk_values(&peer, &encoded).remove(0);
        let mut rng = rand::rng();
        let other = CrdsValue::new_rand(&mut rng, Some(&peer));
        let stakes = HashMap::new();

        // Gate inactive (the default).
        assert!(!cluster_info.mldsa_identity_binding_active());
        assert_eq!(cluster_info.push_mldsa_identity_binding(&encoded), Ok(0));
        cluster_info.flush_push_queue();
        assert!(
            cluster_info
                .get_mldsa_identity_binding_origins(&mut Cursor::default())
                .is_empty()
        );
        assert!(!retain_ingress_value(
            &peer_chunk,
            &stakes,
            false,
            false,
            None
        ));
        assert!(!cluster_info.mldsa_binding_gate(&peer_chunk));
        assert_eq!(
            retain_ingress_value(&other, &stakes, false, false, None),
            should_retain_crds_value(&other, &stakes, GossipFilterDirection::Ingress)
        );
        assert!(cluster_info.mldsa_binding_gate(&other));

        // Gate active.
        cluster_info.set_mldsa_identity_binding_active(true);
        assert_eq!(cluster_info.push_mldsa_identity_binding(&encoded), Ok(8));
        cluster_info.flush_push_queue();
        assert_eq!(
            cluster_info.get_mldsa_identity_binding_origins(&mut Cursor::default()),
            vec![node.pubkey()]
        );
        let held = cluster_info.get_mldsa_identity_binding_chunks(&node.pubkey());
        assert_eq!(held.len(), 8);
        assert_eq!(chunks::assemble(&held).unwrap(), encoded);
        assert!(retain_ingress_value(
            &peer_chunk,
            &stakes,
            true,
            false,
            None
        ));
        assert!(cluster_info.mldsa_binding_gate(&peer_chunk));
        // Oversized bindings are refused.
        assert!(
            cluster_info
                .push_mldsa_identity_binding(&vec![0; chunks::MAX_ENCODED_BINDING_SIZE + 1])
                .is_err()
        );
    }

    /// External audit L4: with the staked origins set (any of the three
    /// epochs), an ML-DSA chunk of another origin is dropped in every
    /// direction even below 500 staked nodes; other values are unaffected.
    /// Section 3 item 12: without the set (or an empty one), a chunk of an
    /// origin without stake is dropped too, below 500 staked nodes.
    #[test]
    fn chunks_only_from_staked_origins_once_set() {
        let peer = Keypair::new();
        let encoded = MlDsaIdentityBinding::new(peer.pubkey(), &key(Level::MlDsa44, 1), 1).encode();
        let chunk = chunk_values(&peer, &encoded).remove(0);
        let contact_info = CrdsValue::new(
            CrdsData::ContactInfo(ContactInfo::new_localhost(&peer.pubkey(), 0)),
            &peer,
        );
        let stakes: HashMap<Pubkey, u64> = [(Pubkey::new_unique(), 10)].into_iter().collect();
        let others: HashSet<Pubkey> = [Pubkey::new_unique()].into_iter().collect();
        let with_peer: HashSet<Pubkey> = [peer.pubkey()].into_iter().collect();
        for i in 0..3 {
            let direction = || match i {
                0 => GossipFilterDirection::Ingress,
                1 => GossipFilterDirection::EgressPush,
                _ => GossipFilterDirection::EgressPullResponse,
            };
            assert!(!should_retain_crds_value(&chunk, &stakes, direction()));
            assert!(!should_retain_crds_value_with_origins(
                &chunk,
                &stakes,
                direction(),
                Some(&others)
            ));
            assert!(should_retain_crds_value_with_origins(
                &chunk,
                &stakes,
                direction(),
                Some(&with_peer)
            ));
            assert!(!should_retain_crds_value_with_origins(
                &chunk,
                &stakes,
                direction(),
                Some(&HashSet::new())
            ));
            assert!(should_retain_crds_value_with_origins(
                &contact_info,
                &stakes,
                direction(),
                Some(&others)
            ));
        }
        assert!(!retain_ingress_value(
            &chunk,
            &stakes,
            true,
            true,
            Some(&others)
        ));
        // Through ClusterInfo's setter.
        let node = Keypair::new();
        let cluster_info = ClusterInfo::new(
            ContactInfo::new_localhost(&node.pubkey(), 0),
            Arc::new(node),
            SocketAddrSpace::Unspecified,
        );
        assert!(cluster_info.mldsa_chunk_origins().is_none());
        cluster_info.set_mldsa_chunk_origins(with_peer.clone());
        assert_eq!(
            cluster_info.mldsa_chunk_origins().as_deref(),
            Some(&with_peer)
        );
    }

    /// Section 3 item 12: below 500 staked nodes (X1 has fewer), without the
    /// identity service's origins, an ML-DSA chunk of an unstaked origin is
    /// dropped in every direction and a staked origin's is kept; while the
    /// stake map is empty (cold start: no bank yet) every origin's chunks
    /// are kept, so the bindings a starting node needs are not lost. Other
    /// values keep the staked-gossip rule (an unstaked origin's
    /// `LowestSlot` is kept below 500 staked nodes).
    #[test]
    fn mldsa_chunks_need_stake_below_500_nodes_but_not_at_cold_start() {
        let peer = Keypair::new();
        let staked = Keypair::new();
        let encoded = MlDsaIdentityBinding::new(peer.pubkey(), &key(Level::MlDsa44, 1), 1).encode();
        let chunk = chunk_values(&peer, &encoded).remove(0);
        let staked_chunk = chunk_values(&staked, &encoded).remove(0);
        let attestation = CrdsValue::new(
            CrdsData::MlDsaCrdsAttestationChunk(crate::crds_data::MlDsaCrdsAttestationChunk {
                from: peer.pubkey(),
                wallclock: 1,
                kind: 0,
                attestation_hash: solana_hash::Hash::default(),
                index: 0,
                num_chunks: 1,
                bytes: vec![1; 16],
            }),
            &peer,
        );
        let lowest_slot = CrdsValue::new(
            CrdsData::LowestSlot(0, crate::crds_data::LowestSlot::new(peer.pubkey(), 1, 0)),
            &peer,
        );
        let stakes: HashMap<Pubkey, u64> = (0..360)
            .map(|_| (Pubkey::new_unique(), 10))
            .chain([(staked.pubkey(), 10)])
            .collect();
        let cold: HashMap<Pubkey, u64> = HashMap::new();
        for direction in [
            || GossipFilterDirection::Ingress,
            || GossipFilterDirection::EgressPush,
            || GossipFilterDirection::EgressPullResponse,
        ] {
            for origins in [None, Some(HashSet::new())] {
                let origins = origins.as_ref();
                for value in [&chunk, &attestation] {
                    assert!(!should_retain_crds_value_with_origins(
                        value,
                        &stakes,
                        direction(),
                        origins
                    ));
                    // Cold start: kept.
                    assert!(should_retain_crds_value_with_origins(
                        value,
                        &cold,
                        direction(),
                        origins
                    ));
                }
                assert!(should_retain_crds_value_with_origins(
                    &staked_chunk,
                    &stakes,
                    direction(),
                    origins
                ));
            }
        }
        assert!(should_retain_crds_value(
            &lowest_slot,
            &stakes,
            GossipFilterDirection::Ingress
        ));
    }

    #[test]
    fn chunks_are_staked_only_once_the_cluster_is_staked() {
        let peer = Keypair::new();
        let encoded = MlDsaIdentityBinding::new(peer.pubkey(), &key(Level::MlDsa44, 1), 1).encode();
        let chunk = chunk_values(&peer, &encoded).remove(0);
        let mut stakes: HashMap<Pubkey, u64> = (0..600)
            .map(|_| {
                (
                    Pubkey::new_unique(),
                    10 * solana_native_token::LAMPORTS_PER_SOL,
                )
            })
            .collect();
        for direction in [
            GossipFilterDirection::Ingress,
            GossipFilterDirection::EgressPush,
            GossipFilterDirection::EgressPullResponse,
        ] {
            assert!(!should_retain_crds_value(&chunk, &stakes, direction));
        }
        stakes.insert(peer.pubkey(), 10 * solana_native_token::LAMPORTS_PER_SOL);
        for direction in [
            GossipFilterDirection::Ingress,
            GossipFilterDirection::EgressPush,
            GossipFilterDirection::EgressPullResponse,
        ] {
            assert!(should_retain_crds_value(&chunk, &stakes, direction));
        }
    }
}

/// X1 gap 7: ML-DSA CRDS attestations (`crate::mldsa_crds_attestation`).
#[cfg(test)]
mod mldsa_crds_attestation_tests {
    use {
        super::*,
        crate::protocol::{PUSH_MESSAGE_MAX_PAYLOAD_SIZE, split_crds_values},
        solana_packet::PACKET_DATA_SIZE,
        x1_mldsa_identity::{Level, MlDsaIdentityKeypair, chunks},
        x1_mldsa_pq::attestation::{CrdsAttestation, crds_value_hash},
    };

    fn new_cluster_info(keypair: Arc<Keypair>) -> ClusterInfo {
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
        ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified)
    }

    fn chunk_values(signer: &Keypair, kind: CrdsKind, encoded: &[u8]) -> Vec<CrdsValue> {
        chunks::split(encoded, timestamp())
            .unwrap()
            .into_iter()
            .map(|c| {
                let data = CrdsData::MlDsaCrdsAttestationChunk(
                    MlDsaCrdsAttestationChunk::from_chunk(signer.pubkey(), kind, c),
                );
                CrdsValue::new(data, signer)
            })
            .collect()
    }

    fn contact_info_value(origin: &Keypair, wallclock: u64, shred_version: u16) -> CrdsValue {
        let mut node = ContactInfo::new_localhost(&origin.pubkey(), wallclock);
        node.set_shred_version(shred_version);
        CrdsValue::new(CrdsData::ContactInfo(node), origin)
    }

    fn content_hash(value: &CrdsValue) -> (CrdsKind, [u8; 32]) {
        let (kind, content) = attested_content(value.data()).unwrap();
        (kind, crds_value_hash(kind, &content))
    }

    /// Cold-start deadlock (3-node benchmark, every genesis validator
    /// anchored, `enable_mldsa_crds_attestation` on): a peer's ContactInfo
    /// is held until its attestation verifies, and upstream's shred-version
    /// check admitted its attestation and binding chunks only once the CRDS
    /// table had a record of the peer, which the held ContactInfo never
    /// became. The pull responses below are what each node received again
    /// and again; before the fix the chunks were dropped every round (and
    /// `skip_pull_response_shred_version` rose), so the ContactInfo was never
    /// inserted. Now a held ContactInfo with this node's shred version counts
    /// as the record for those chunks only; chunks of an origin without one,
    /// and its other values, are dropped as upstream.
    #[test]
    fn held_contact_info_admits_its_attestation_chunks_cold_start() {
        use crate::protocol::Protocol;
        let me = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(me);
        cluster_info.set_mldsa_crds_attestation_active(true);
        let shred_version = cluster_info.my_shred_version();
        let peer = Keypair::new();
        let stranger = Keypair::new();
        cluster_info.set_mldsa_attested_origins(HashSet::from([peer.pubkey(), stranger.pubkey()]));
        let stakes = HashMap::from([(peer.pubkey(), 1), (stranger.pubkey(), 1)]);
        let contact_info = contact_info_value(&peer, timestamp(), shred_version);
        let (kind, hash) = content_hash(&contact_info);
        // The peer's attestation chunks (their content is checked by the
        // identity service against the anchored key, not here).
        let attestation = chunk_values(&peer, kind, &[5; 2_500]);
        let binding = chunks::split(&[6; 2_500], timestamp())
            .unwrap()
            .into_iter()
            .map(|c| {
                CrdsValue::new(
                    CrdsData::MlDsaIdentityBindingChunk(MlDsaIdentityBindingChunk::from_chunk(
                        peer.pubkey(),
                        c,
                    )),
                    &peer,
                )
            })
            .collect::<Vec<_>>();
        let stranger_chunks = chunk_values(&stranger, kind, &[7; 2_500]);
        let pull_round = |values: Vec<CrdsValue>| {
            let from = "127.0.0.1:8001".parse().unwrap();
            let mut packets = vec![vec![(from, Protocol::PullResponse(peer.pubkey(), values))]];
            cluster_info.retain_matching_shred_versions(&mut packets, shred_version);
            let Some((_, Protocol::PullResponse(_, values))) = packets[0].pop() else {
                unreachable!()
            };
            cluster_info.handle_batch_pull_responses(values, &stakes);
        };
        let chunks_held = |origin: &Pubkey| {
            cluster_info
                .get_mldsa_crds_attestation_chunks(origin, kind)
                .len()
        };
        let mut everything = vec![contact_info.clone()];
        everything.extend(attestation.iter().cloned());
        everything.extend(binding.iter().cloned());
        everything.extend(stranger_chunks.iter().cloned());
        // Round 1: the ContactInfo passes the shred-version check and is
        // held (no attestation yet); the chunks in the same batch were
        // checked before it was held.
        pull_round(everything.clone());
        assert_eq!(
            cluster_info.lookup_contact_info(&peer.pubkey(), |node| node.shred_version()),
            None
        );
        assert_eq!(chunks_held(&peer.pubkey()), 0);
        // Second half: a node that knows the peer only by its held
        // ContactInfo (a bootstrap node, no entrypoint) pulls from it, at
        // most every 7.5 s, once the peer answered a ping (Review 22 S1).
        let thread_pool = ThreadPoolBuilder::new().num_threads(1).build().unwrap();
        let peer_gossip = match contact_info.data() {
            CrdsData::ContactInfo(node) => node.gossip().unwrap(),
            _ => unreachable!(),
        };
        let throttle = CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS / 2;
        let held_pulls = |now: u64, round: &[(SocketAddr, CrdsFilter)]| {
            let mut pings = vec![];
            let pulls = cluster_info.mldsa_held_pulls(&thread_pool, 1_000, now, round, &mut pings);
            (pulls, pings)
        };
        let now = timestamp();
        // No pong yet: a ping, no pull request.
        let (pulls, pings) = held_pulls(now, &[]);
        assert!(pulls.is_empty());
        assert_eq!(pings.len(), 1);
        assert_eq!(pings[0].0, peer_gossip);
        // Within the throttle: neither.
        let (pulls, more_pings) = held_pulls(now + 1, &[]);
        assert!(pulls.is_empty() && more_pings.is_empty());
        // Another key answering from that address does not count.
        let pong = Pong::new(&pings[0].1, &stranger);
        assert!(
            !cluster_info
                .ping_cache
                .lock()
                .unwrap()
                .add(&pong, peer_gossip, Instant::now())
        );
        // The peer answers; the next attempt pulls, with every filter.
        let pong = Pong::new(&pings[0].1, &peer);
        assert!(
            cluster_info
                .ping_cache
                .lock()
                .unwrap()
                .add(&pong, peer_gossip, Instant::now())
        );
        let (pulls, more_pings) = held_pulls(now + throttle, &[]);
        assert!(more_pings.is_empty());
        assert!(pulls.len() >= 8);
        assert!(pulls.iter().all(|(addr, _)| *addr == peer_gossip));
        // Review 22 nit 2: the round's filters are reused, each once (the
        // entrypoint gets copies of the peers' filters).
        let filters = cluster_info.gossip.pull.build_crds_filters(
            &thread_pool,
            &cluster_info.gossip.crds,
            1_000,
        );
        let entrypoint: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let round: Vec<_> = filters
            .iter()
            .chain(filters.iter())
            .map(|filter| (entrypoint, filter.clone()))
            .collect();
        let (pulls, _) = held_pulls(now + 2 * throttle, &round);
        assert_eq!(pulls.len(), filters.len());
        // Review 22 S2: pulled for at most MAX_HELD_PULL_MS ...
        let late = now + crate::mldsa_crds_attestation::MAX_HELD_PULL_MS;
        let (pulls, more_pings) = held_pulls(late, &[]);
        assert!(pulls.is_empty() && more_pings.is_empty());
        // ... unless a newer ContactInfo of the peer (only its key signs one)
        // is held: a validator that comes up later is pulled from again.
        let newer = contact_info_value(&peer, timestamp() + 1_000, shred_version);
        pull_round(vec![newer]);
        let (pulls, _) = held_pulls(late + throttle, &[]);
        assert!(!pulls.is_empty());
        // Round 2 (the next pull): the chunks of the held peer are
        // admitted, its binding too; the stranger's (no ContactInfo
        // anywhere) are still dropped.
        pull_round(everything.clone());
        assert_eq!(chunks_held(&peer.pubkey()), attestation.len());
        assert_eq!(chunks_held(&stranger.pubkey()), 0);
        assert_eq!(
            cluster_info
                .get_mldsa_identity_binding_chunks(&peer.pubkey())
                .len(),
            binding.len()
        );
        // The identity service verifies the assembled attestation and
        // records it: the held ContactInfo is inserted, and the peers met.
        assert!(cluster_info.record_mldsa_crds_attestation(peer.pubkey(), kind, 10, hash));
        assert_eq!(
            cluster_info.lookup_contact_info(&peer.pubkey(), |node| node.shred_version()),
            Some(shred_version)
        );
        // Not held any more: no more pulls by this path (the upstream pull
        // peers include it now).
        let (pulls, more_pings) = held_pulls(late + 2 * throttle, &[]);
        assert!(pulls.is_empty() && more_pings.is_empty());
        // Review 22 S2: a ContactInfo of it held again (an older copy, one
        // before its attestation, a forgery) is not pulled from either: the
        // origin is in the table.
        pull_round(vec![contact_info_value(
            &peer,
            timestamp() + 5_000,
            shred_version,
        )]);
        assert_eq!(
            cluster_info
                .mldsa_crds_attestations
                .read()
                .held_contact_info_origins(shred_version),
            HashSet::from([peer.pubkey()])
        );
        let (pulls, more_pings) = held_pulls(late + 3 * throttle, &[]);
        assert!(pulls.is_empty() && more_pings.is_empty());
        // A ContactInfo held with another shred version admits nothing (the
        // shred-version check drops it before it can be held).
        let other = Keypair::new();
        cluster_info.set_mldsa_attested_origins(HashSet::from([
            peer.pubkey(),
            stranger.pubkey(),
            other.pubkey(),
        ]));
        let mut values = vec![contact_info_value(
            &other,
            timestamp(),
            shred_version.wrapping_add(1),
        )];
        values.extend(chunk_values(&other, kind, &[8; 2_500]));
        pull_round(values.clone());
        pull_round(values);
        assert_eq!(chunks_held(&other.pubkey()), 0);
    }

    /// Review 23 M1: the held pulls (attestation table, CRDS table) and the
    /// push and pull-response paths (CRDS table held for a whole batch, the
    /// binding gate per value) must not take the two locks in opposite
    /// orders. Three threads, as on a busy node with the gate on: one
    /// building push messages over fresh attestation chunks, one inserting
    /// them (a CRDS writer, which parking_lot queues ahead of later
    /// readers), one running the held pulls. Fails on a timeout.
    #[test]
    fn held_pulls_and_push_path_do_not_deadlock() {
        use std::sync::mpsc;
        let cluster_info = Arc::new(new_cluster_info(Arc::new(Keypair::new())));
        cluster_info.set_mldsa_crds_attestation_active(true);
        let shred_version = cluster_info.my_shred_version();
        let peer = Arc::new(Keypair::new());
        cluster_info.set_mldsa_attested_origins(HashSet::from([peer.pubkey()]));
        // A held ContactInfo, so the held pulls take the table every round.
        cluster_info.retain_attested(&mut vec![contact_info_value(
            &peer,
            timestamp(),
            shred_version,
        )]);
        assert!(
            !cluster_info
                .mldsa_crds_attestations
                .read()
                .held_contact_info_origins(shred_version)
                .is_empty()
        );
        let (kind, _) = content_hash(&contact_info_value(&peer, 0, shred_version));
        let stakes = Arc::new(HashMap::from([(peer.pubkey(), 1)]));
        let deadline = Instant::now() + Duration::from_secs(3);
        let (done, finished) = mpsc::channel();
        let mut handles = vec![];
        {
            let (cluster_info, stakes, done) = (cluster_info.clone(), stakes.clone(), done.clone());
            handles.push(std::thread::spawn(move || {
                while Instant::now() < deadline {
                    let _ = cluster_info.new_push_requests(&stakes).count();
                }
                done.send(()).unwrap();
            }));
        }
        {
            let (cluster_info, peer, done) = (cluster_info.clone(), peer.clone(), done.clone());
            handles.push(std::thread::spawn(move || {
                let mut i = 0u32;
                while Instant::now() < deadline {
                    i = i.wrapping_add(1);
                    let mut content = vec![0u8; 2_500];
                    content[..4].copy_from_slice(&i.to_le_bytes());
                    let now = timestamp();
                    let mut crds = cluster_info.gossip.crds.write();
                    for value in chunk_values(&peer, kind, &content) {
                        let _ = crds.insert(value, now, GossipRoute::LocalMessage);
                    }
                }
                done.send(()).unwrap();
            }));
        }
        {
            let (cluster_info, done) = (cluster_info.clone(), done.clone());
            handles.push(std::thread::spawn(move || {
                let thread_pool = ThreadPoolBuilder::new().num_threads(1).build().unwrap();
                while Instant::now() < deadline {
                    let mut pings = vec![];
                    let _ = cluster_info.mldsa_held_pulls(
                        &thread_pool,
                        1_000,
                        timestamp(),
                        &[],
                        &mut pings,
                    );
                }
                done.send(()).unwrap();
            }));
        }
        for _ in 0..handles.len() {
            finished
                .recv_timeout(Duration::from_secs(60))
                .expect("gossip locks deadlocked");
        }
        for handle in handles {
            handle.join().unwrap();
        }
    }

    /// Review 25 nit 3: passes 2 and 3 of `purge_unattested`, with a value
    /// replacing the checked one between the table read and the CRDS write.
    #[test]
    fn purge_unattested_rechecks_replaced_values() {
        let cluster_info = new_cluster_info(Arc::new(Keypair::new()));
        cluster_info.set_mldsa_crds_attestation_active(true);
        let shred_version = cluster_info.my_shred_version();
        let base = timestamp();
        let insert = |value: &CrdsValue| {
            assert!(
                cluster_info
                    .gossip
                    .crds
                    .write()
                    .insert(value.clone(), timestamp(), GossipRoute::LocalMessage)
                    .is_ok()
            );
        };
        let in_table = |origin: &Pubkey| {
            cluster_info
                .gossip
                .crds
                .read()
                .get::<&CrdsValue>(&CrdsValueLabel::ContactInfo(*origin))
                .map(|value| value.hash())
                .copied()
        };
        let removed = || {
            cluster_info
                .num_unattested_values_removed
                .load(Ordering::Relaxed)
        };
        let held = |origin: &Pubkey, value: &CrdsValue| {
            let (kind, hash) = content_hash(value);
            cluster_info
                .mldsa_crds_attestations
                .write()
                .take_held(origin, kind, &hash)
                .is_some()
        };
        // Attest the origin in the table only, so the purge is driven here.
        let attest = |origin: &Pubkey| {
            cluster_info
                .mldsa_crds_attestations
                .write()
                .set_attested_origins(HashSet::from([*origin]))
        };

        // One replacement: removed in pass 2 and held (the first value is
        // held too; `take_held` empties the list, so only one is asserted).
        let peer = Keypair::new();
        let first = contact_info_value(&peer, base, shred_version);
        let second = contact_info_value(&peer, base + 1, shred_version);
        insert(&first);
        attest(&peer.pubkey());
        let before = removed();
        let mut passes = vec![];
        cluster_info.purge_unattested_with(&[peer.pubkey()], |pass| {
            passes.push(pass);
            if pass == 0 {
                insert(&second);
            }
        });
        assert_eq!(passes, vec![0, 1]);
        assert_eq!(in_table(&peer.pubkey()), None);
        assert_eq!(removed() - before, 1);
        assert!(held(&peer.pubkey(), &second));

        // An attested replacement stays.
        let peer = Keypair::new();
        let first = contact_info_value(&peer, base, shred_version);
        let second = contact_info_value(&peer, base + 1, shred_version);
        insert(&first);
        attest(&peer.pubkey());
        let before = removed();
        cluster_info.purge_unattested_with(&[peer.pubkey()], |pass| {
            if pass == 0 {
                insert(&second);
                let (kind, hash) = content_hash(&second);
                assert!(cluster_info.mldsa_crds_attestations.write().record(
                    peer.pubkey(),
                    kind,
                    10,
                    hash
                ));
            }
        });
        assert_eq!(in_table(&peer.pubkey()), Some(*second.hash()));
        assert_eq!(removed() - before, 0);
        assert!(held(&peer.pubkey(), &first));

        // A replacement before every write: the third pass removes whatever
        // is there (fail closed) and holds it (nit 2).
        let peer = Keypair::new();
        let values: Vec<_> = (0..4)
            .map(|i| contact_info_value(&peer, base + i, shred_version))
            .collect();
        insert(&values[0]);
        attest(&peer.pubkey());
        let before = removed();
        let mut passes = vec![];
        cluster_info.purge_unattested_with(&[peer.pubkey()], |pass| {
            passes.push(pass);
            insert(&values[pass + 1]);
        });
        assert_eq!(passes, vec![0, 1, 2]);
        assert_eq!(in_table(&peer.pubkey()), None);
        assert_eq!(removed() - before, 1);
        assert!(held(&peer.pubkey(), &values[3]));
    }

    /// Review 27 S1: a value inserted after the first purge of a newly
    /// attested origin (a batch that passed `retain_attested` before) is
    /// removed and held by the second purge at the service's next poll.
    #[test]
    fn newly_attested_origins_are_purged_again_at_the_next_poll() {
        let cluster_info = new_cluster_info(Arc::new(Keypair::new()));
        cluster_info.set_mldsa_crds_attestation_active(true);
        let shred_version = cluster_info.my_shred_version();
        let peer = Keypair::new();
        let first = contact_info_value(&peer, timestamp(), shred_version);
        let late = contact_info_value(&peer, timestamp() + 1, shred_version);
        let label = CrdsValueLabel::ContactInfo(peer.pubkey());
        let insert = |value: &CrdsValue| {
            assert!(
                cluster_info
                    .gossip
                    .crds
                    .write()
                    .insert(value.clone(), timestamp(), GossipRoute::LocalMessage)
                    .is_ok()
            );
        };
        let in_table = || {
            cluster_info
                .gossip
                .crds
                .read()
                .get::<&CrdsValue>(&label)
                .map(|value| *value.hash())
        };
        insert(&first);
        cluster_info.set_mldsa_attested_origins(HashSet::from([peer.pubkey()]));
        assert_eq!(in_table(), None);
        // The late batch lands after the first purge.
        insert(&late);
        assert_eq!(in_table(), Some(*late.hash()));
        // The service's next poll.
        cluster_info.set_mldsa_crds_attestation_active(true);
        assert_eq!(in_table(), None);
        let (kind, hash) = content_hash(&late);
        assert!(
            cluster_info
                .mldsa_crds_attestations
                .write()
                .take_held(&peer.pubkey(), kind, &hash)
                .is_some()
        );
        // Only once: a value inserted after the second purge (the attested
        // origins unchanged) is not purged by later polls.
        assert!(cluster_info.mldsa_repurge.lock().unwrap().is_empty());
        insert(&contact_info_value(&peer, timestamp() + 2, shred_version));
        cluster_info.set_mldsa_crds_attestation_active(true);
        assert!(in_table().is_some());
        // Another origin newly attested: at the next poll only it is purged
        // again (a late value of it is removed and held), not `peer`, whose
        // third value stays.
        let other = Keypair::new();
        cluster_info.set_mldsa_attested_origins(HashSet::from([peer.pubkey(), other.pubkey()]));
        assert_eq!(cluster_info.mldsa_repurge.lock().unwrap().len(), 1);
        let other_late = contact_info_value(&other, timestamp(), shred_version);
        insert(&other_late);
        cluster_info.set_mldsa_crds_attestation_active(true);
        assert!(
            cluster_info
                .gossip
                .crds
                .read()
                .get::<&CrdsValue>(&CrdsValueLabel::ContactInfo(other.pubkey()))
                .is_none()
        );
        let (kind, hash) = content_hash(&other_late);
        assert!(
            cluster_info
                .mldsa_crds_attestations
                .write()
                .take_held(&other.pubkey(), kind, &hash)
                .is_some()
        );
        assert!(in_table().is_some());
        // Gate off: the list is dropped.
        let third = Keypair::new();
        cluster_info.set_mldsa_attested_origins(HashSet::from([
            peer.pubkey(),
            other.pubkey(),
            third.pubkey(),
        ]));
        assert_eq!(cluster_info.mldsa_repurge.lock().unwrap().len(), 1);
        cluster_info.set_mldsa_crds_attestation_active(false);
        assert!(cluster_info.mldsa_repurge.lock().unwrap().is_empty());
    }

    /// Sizes: an ML-DSA-87 attestation (4,702 bytes) is 5 chunk values, an
    /// ML-DSA-44 one (2,495 bytes) 3; a full chunk value is 1,151 bytes and
    /// every chunk travels alone in a gossip packet (≤ 1,232 bytes).
    #[test]
    fn attestation_chunks_fit_one_packet_sanitize_and_verify() {
        let node = Keypair::new();
        let value = contact_info_value(&node, timestamp(), 1);
        let (kind, content) = attested_content(value.data()).unwrap();
        assert_eq!(kind, CrdsKind::ContactInfo);
        for (level, size, num_chunks) in [(Level::MlDsa87, 4702, 5), (Level::MlDsa44, 2495, 3)] {
            let key = MlDsaIdentityKeypair::from_seed(level, &[1; 32]).unwrap();
            let attestation =
                CrdsAttestation::sign(&key, &[9; 32], node.pubkey(), kind, 5, &content);
            let encoded = attestation.encode();
            assert_eq!(encoded.len(), size);
            let values = chunk_values(&node, kind, &encoded);
            assert_eq!(values.len(), num_chunks);
            for value in &values {
                assert!(value.serialized_size() <= PUSH_MESSAGE_MAX_PAYLOAD_SIZE);
                let message = Protocol::PushMessage(node.pubkey(), vec![value.clone()]);
                let bytes = wincode::serialize(&message).unwrap();
                assert!(bytes.len() <= PACKET_DATA_SIZE, "{}", bytes.len());
                let back: Protocol = wincode::deserialize(&bytes).unwrap();
                back.sanitize().unwrap();
                assert!(back.verify(&crate::sigverify_cache::SigVerifyCache::new()));
            }
            assert_eq!(values[0].serialized_size(), 1151);
            assert_eq!(
                values[1].label(),
                CrdsValueLabel::MlDsaCrdsAttestationChunk(kind as u8, 1, node.pubkey())
            );
            // Every chunk travels alone.
            let messages: Vec<_> =
                split_crds_values(PUSH_MESSAGE_MAX_PAYLOAD_SIZE, values.clone()).collect();
            assert_eq!(messages.len(), num_chunks);
            // Assembled back and verified.
            let chunks: Vec<_> = values
                .iter()
                .map(|v| v.mldsa_crds_attestation_chunk().unwrap().to_chunk())
                .collect();
            let decoded = CrdsAttestation::decode(&chunks::assemble(&chunks).unwrap()).unwrap();
            decoded
                .verify_signature(&[9; 32], level, key.public_key())
                .unwrap();
            // Another cluster (genesis hash): refused.
            assert!(
                decoded
                    .verify_signature(&[8; 32], level, key.public_key())
                    .is_err()
            );
        }
        // An unknown kind does not sanitize.
        let mut chunk = chunk_values(&node, CrdsKind::SnapshotHashes, &[1; 10])
            .remove(0)
            .mldsa_crds_attestation_chunk()
            .unwrap()
            .clone();
        chunk.kind = 3;
        assert!(
            CrdsValue::new(CrdsData::MlDsaCrdsAttestationChunk(chunk), &node)
                .sanitize()
                .is_err()
        );
    }

    #[test]
    fn attestation_chunks_only_pass_with_the_gate() {
        let me = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(me);
        let origin = Keypair::new();
        let chunk = chunk_values(&origin, CrdsKind::ContactInfo, &[1; 10]).remove(0);
        let stakes = HashMap::from([(origin.pubkey(), 1)]);
        assert!(!cluster_info.mldsa_binding_gate(&chunk));
        assert!(!retain_ingress_value(&chunk, &stakes, true, false, None));
        assert_eq!(
            cluster_info.push_mldsa_crds_attestation(CrdsKind::ContactInfo, &[1; 10]),
            Ok(0)
        );
        cluster_info.set_mldsa_crds_attestation_active(true);
        assert!(cluster_info.mldsa_binding_gate(&chunk));
        assert!(retain_ingress_value(&chunk, &stakes, false, true, None));
        // Staked origins only, once the cluster is staked (500+ nodes).
        let others: HashMap<Pubkey, u64> = (0..600)
            .map(|_| (Pubkey::new_unique(), solana_native_token::LAMPORTS_PER_SOL))
            .collect();
        assert!(!retain_ingress_value(&chunk, &others, false, true, None));
        assert_eq!(
            cluster_info.push_mldsa_crds_attestation(CrdsKind::ContactInfo, &[1; 2500]),
            Ok(3)
        );
    }

    /// Review 2 S2 and SIGAUDIT GD5: a forged ContactInfo inserted before
    /// its origin was attested (with a newer wallclock than the honest one)
    /// is removed as soon as the origin becomes attested (it was kept until
    /// an attestation was recorded before GD5); the honest value, dropped
    /// for lack of the attestation, is inserted when it is recorded; a
    /// SnapshotHashes that arrived before its attestation is inserted once
    /// the attestation is recorded.
    #[test]
    fn recorded_attestations_check_held_values() {
        let me = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(me);
        cluster_info.set_mldsa_crds_attestation_active(true);
        let origin = Keypair::new();
        let stakes = HashMap::from([(origin.pubkey(), 1)]);
        let lookup =
            || cluster_info.lookup_contact_info(&origin.pubkey(), |node| node.shred_version());
        let now = timestamp();
        // Before the origin is attested: a forged value gets in.
        let forged = contact_info_value(&origin, now + 5_000, 7);
        cluster_info.handle_batch_pull_responses(vec![forged], &stakes);
        assert_eq!(lookup(), Some(7));
        cluster_info.set_mldsa_attested_origins(HashSet::from([origin.pubkey()]));
        // SIGAUDIT GD5: the origin is attested now; the forged value is
        // removed at once (and held, in case an attestation matches it).
        assert_eq!(lookup(), None);
        assert_eq!(cluster_info.num_unattested_values_removed(), 1);
        // The honest value (older wallclock) arrives before its
        // attestation: dropped and held.
        let honest = contact_info_value(&origin, now, 1);
        cluster_info.handle_batch_pull_responses(vec![honest.clone()], &stakes);
        assert_eq!(lookup(), None);
        // The attestation: the honest value is inserted.
        let (kind, hash) = content_hash(&honest);
        assert!(cluster_info.record_mldsa_crds_attestation(origin.pubkey(), kind, 10, hash));
        assert_eq!(lookup(), Some(1));
        assert_eq!(cluster_info.num_unattested_values_removed(), 1);
        // A matching held value is left alone by a newer attestation of it.
        assert!(cluster_info.record_mldsa_crds_attestation(origin.pubkey(), kind, 11, hash));
        assert_eq!(lookup(), Some(1));
        assert_eq!(cluster_info.num_unattested_values_removed(), 1);
        // SnapshotHashes pushed before their attestation.
        let snapshot = CrdsValue::new(
            CrdsData::SnapshotHashes(SnapshotHashes {
                from: origin.pubkey(),
                full: (5, Hash::new_unique()),
                incremental: vec![],
                wallclock: now,
            }),
            &origin,
        );
        cluster_info.handle_batch_pull_responses(vec![snapshot.clone()], &stakes);
        assert!(
            cluster_info
                .get_snapshot_hashes_for_node(&origin.pubkey())
                .is_none()
        );
        let (kind, hash) = content_hash(&snapshot);
        assert!(cluster_info.record_mldsa_crds_attestation(origin.pubkey(), kind, 12, hash));
        assert_eq!(
            cluster_info
                .get_snapshot_hashes_for_node(&origin.pubkey())
                .unwrap()
                .full
                .0,
            5
        );
        // Gate off: everything is forgotten.
        cluster_info.set_mldsa_crds_attestation_active(false);
        assert_eq!(
            cluster_info.mldsa_crds_attestation(&origin.pubkey(), kind),
            None
        );
    }

    /// Gossip accepts a ContactInfo / SnapshotHashes of an attested origin
    /// only if it matches the newest verified attestation; a forged value
    /// (Ed25519-signed, as a quantum attacker could) is not inserted.
    #[test]
    fn unattested_values_of_attested_origins_are_not_inserted() {
        let me = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(me);
        cluster_info.set_mldsa_crds_attestation_active(true);
        let origin = Keypair::new();
        let stakes = HashMap::from([(origin.pubkey(), 1)]);
        let lookup =
            || cluster_info.lookup_contact_info(&origin.pubkey(), |node| node.shred_version());
        let honest = contact_info_value(&origin, timestamp(), 1);
        let retain = |value: &CrdsValue| {
            let mut values = vec![value.clone()];
            cluster_info.retain_attested(&mut values);
            values.len() == 1
        };
        // Not (yet) an attested origin: as upstream.
        assert!(retain(&honest));
        cluster_info.set_mldsa_attested_origins(HashSet::from([origin.pubkey()]));
        // Attested origin, no attestation: dropped (pull responses too).
        assert!(!retain(&honest));
        cluster_info.handle_batch_pull_responses(vec![honest.clone()], &stakes);
        assert_eq!(lookup(), None);
        assert_eq!(cluster_info.num_unattested_values_dropped(), 2);
        // With the attestation of its content.
        let (kind, hash) = content_hash(&honest);
        assert!(cluster_info.record_mldsa_crds_attestation(origin.pubkey(), kind, 10, hash));
        assert!(retain(&honest));
        cluster_info.handle_batch_pull_responses(vec![honest.clone()], &stakes);
        assert_eq!(lookup(), Some(1));
        // Re-pushed with a newer wallclock: same content, still attested.
        let mut node = honest.contact_info().unwrap().clone();
        node.set_wallclock(timestamp() + 1_000);
        let refreshed = CrdsValue::new(CrdsData::ContactInfo(node), &origin);
        assert!(retain(&refreshed));
        // A forged ContactInfo (other content, newer wallclock): dropped, the
        // attested one stays.
        let forged = contact_info_value(&origin, timestamp() + 2_000, 7);
        assert!(!retain(&forged));
        cluster_info.handle_batch_pull_responses(vec![forged.clone()], &stakes);
        assert_eq!(lookup(), Some(1));
        // An older attestation does not replace the newer one (no rollback).
        let (_, forged_hash) = content_hash(&forged);
        assert!(!cluster_info.record_mldsa_crds_attestation(origin.pubkey(), kind, 9, forged_hash));
        // SnapshotHashes are attested separately.
        let snapshot = CrdsValue::new(
            CrdsData::SnapshotHashes(SnapshotHashes {
                from: origin.pubkey(),
                full: (5, Hash::new_unique()),
                incremental: vec![],
                wallclock: timestamp(),
            }),
            &origin,
        );
        assert!(!retain(&snapshot));
        let (snapshot_kind, snapshot_hash) = content_hash(&snapshot);
        assert_eq!(snapshot_kind, CrdsKind::SnapshotHashes);
        cluster_info.record_mldsa_crds_attestation(
            origin.pubkey(),
            snapshot_kind,
            11,
            snapshot_hash,
        );
        assert!(retain(&snapshot));
        // Other values and other origins are unaffected.
        let other = Keypair::new();
        assert!(retain(&contact_info_value(&other, timestamp(), 7)));
        // Gate off: as upstream, and the records are gone.
        cluster_info.set_mldsa_crds_attestation_active(false);
        assert!(retain(&forged));
        assert_eq!(
            cluster_info.mldsa_crds_attestation(&origin.pubkey(), kind),
            None
        );
    }

    /// The node's own attested content is its CRDS ContactInfo with the
    /// wallclock zeroed.
    #[test]
    fn own_attested_content_ignores_the_wallclock() {
        let me = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(me.clone());
        let own = cluster_info
            .own_mldsa_attested_content(CrdsKind::ContactInfo)
            .unwrap();
        let mut node = cluster_info.my_contact_info();
        node.set_wallclock(timestamp() + 5_000);
        let (_, content) = attested_content(&CrdsData::ContactInfo(node)).unwrap();
        assert_eq!(own, content);
        assert_eq!(
            cluster_info.own_mldsa_attested_content(CrdsKind::SnapshotHashes),
            None
        );
    }

    /// PR4 e2e M3: the node attests its own values from local state, and
    /// only while the CRDS table holds the same content: a value of its
    /// identity from elsewhere (later wallclock, other content) is never
    /// attested, even though the node's own refresh then loses to it.
    #[test]
    fn pr4_m3_own_attested_content_is_local_state() {
        let me = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(me.clone());
        let snapshot_content = |cluster_info: &ClusterInfo| {
            let hashes = cluster_info.get_snapshot_hashes_for_node(&me.pubkey())?;
            attested_content(&CrdsData::SnapshotHashes(hashes)).map(|(_, content)| content)
        };
        let insert = |value: CrdsValue| {
            cluster_info
                .gossip
                .crds
                .write()
                .insert(value, timestamp(), GossipRoute::PullResponse)
                .unwrap();
        };
        cluster_info
            .push_snapshot_hashes((5, Hash::new_unique()), vec![])
            .unwrap();
        // Pushed but not in the table yet: nothing to attest.
        assert_eq!(
            cluster_info.own_mldsa_attested_content(CrdsKind::SnapshotHashes),
            None
        );
        cluster_info.flush_push_queue();
        let own = cluster_info
            .own_mldsa_attested_content(CrdsKind::SnapshotHashes)
            .unwrap();
        assert_eq!(Some(own), snapshot_content(&cluster_info));

        // Forged values of this node with a later wallclock in the table.
        let wallclock = timestamp() + 10_000;
        insert(CrdsValue::new(
            CrdsData::SnapshotHashes(SnapshotHashes {
                from: me.pubkey(),
                full: (666, Hash::new_unique()),
                incremental: vec![],
                wallclock,
            }),
            &me,
        ));
        let mut node = cluster_info.my_contact_info();
        node.set_shred_version(node.shred_version().wrapping_add(1));
        node.set_wallclock(wallclock);
        insert(CrdsValue::new(CrdsData::ContactInfo(node), &me));
        for kind in [CrdsKind::ContactInfo, CrdsKind::SnapshotHashes] {
            assert_eq!(cluster_info.own_mldsa_attested_content(kind), None);
        }
        // The node's next SnapshotHashes lose to the forged wallclock: still
        // nothing attested.
        cluster_info
            .push_snapshot_hashes((6, Hash::new_unique()), vec![])
            .unwrap();
        cluster_info.flush_push_queue();
        assert_eq!(
            cluster_info
                .get_snapshot_hashes_for_node(&me.pubkey())
                .unwrap()
                .full
                .0,
            666
        );
        assert_eq!(
            cluster_info.own_mldsa_attested_content(CrdsKind::SnapshotHashes),
            None
        );
        // Withdrawn: nothing to attest.
        cluster_info.withdraw_snapshot_hashes();
        assert_eq!(
            cluster_info.own_mldsa_attested_content(CrdsKind::SnapshotHashes),
            None
        );
    }
}

/// X1 SIGAUDIT NC2: a forged duplicate ContactInfo no longer stops a node
/// that runs with an ML-DSA identity.
#[cfg(test)]
mod mldsa_duplicate_instance_tests {
    use {
        super::*,
        x1_mldsa_identity::{Level, MlDsaIdentityKeypair, chunks},
        x1_mldsa_pq::attestation::CrdsAttestation,
    };

    const GENESIS: [u8; 32] = [9; 32];

    fn setup(with_mldsa: bool) -> (Arc<Keypair>, ClusterInfo, Arc<MlDsaIdentityKeypair>) {
        let me = Arc::new(Keypair::new());
        let contact_info = ContactInfo::new_localhost(&me.pubkey(), timestamp());
        let cluster_info = ClusterInfo::new(contact_info, me.clone(), SocketAddrSpace::Unspecified);
        let key = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[7; 32]).unwrap());
        if with_mldsa {
            cluster_info.set_mldsa_slot_signer(Some(MlDsaSlotSigner {
                keys: vec![key.clone()],
                vote_account: Pubkey::new_unique(),
            }));
            cluster_info.set_mldsa_genesis_hash(GENESIS);
            cluster_info
                .set_mldsa_attests_own_contact_info(true, cluster_info.mldsa_identity_generation());
        }
        (me, cluster_info, key)
    }

    /// A ContactInfo of `me` with a newer outset (a second instance).
    fn duplicate(me: &Keypair) -> CrdsValue {
        std::thread::sleep(Duration::from_millis(2));
        let node = ContactInfo::new_localhost(&me.pubkey(), timestamp());
        CrdsValue::new(CrdsData::ContactInfo(node), me)
    }

    fn has_mldsa(cluster_info: &ClusterInfo) -> bool {
        cluster_info.mldsa_slot_signer.read().unwrap().is_some()
    }

    /// Put the attestation chunks of `node` signed by `key` in the table.
    fn insert_attestation(
        cluster_info: &ClusterInfo,
        me: &Keypair,
        key: &MlDsaIdentityKeypair,
        node: &ContactInfo,
    ) {
        let (kind, content) = attested_content(&CrdsData::ContactInfo(node.clone())).unwrap();
        let attestation =
            CrdsAttestation::sign(key, &GENESIS, me.pubkey(), kind, timestamp(), &content);
        let now = timestamp();
        let mut crds = cluster_info.gossip.crds.write();
        for chunk in chunks::split(&attestation.encode(), now).unwrap() {
            let value = CrdsValue::new(
                CrdsData::MlDsaCrdsAttestationChunk(MlDsaCrdsAttestationChunk::from_chunk(
                    me.pubkey(),
                    kind,
                    chunk,
                )),
                me,
            );
            crds.insert(value, now, GossipRoute::LocalMessage).unwrap();
        }
    }

    #[test]
    fn without_mldsa_identity_a_duplicate_stops_the_node() {
        let (me, cluster_info, _) = setup(false);
        let mut values = vec![duplicate(&me)];
        assert!(matches!(
            cluster_info.filter_duplicate_instances(
                &cluster_info.my_contact_info(),
                has_mldsa(&cluster_info),
                &mut values
            ),
            Err(GossipError::DuplicateNodeInstance)
        ));
    }

    #[test]
    fn forged_duplicate_is_dropped_and_an_attested_one_stops_the_node() {
        let (me, cluster_info, key) = setup(true);
        let my_contact_info = cluster_info.my_contact_info();
        let other = Keypair::new();
        let unrelated = CrdsValue::new(
            CrdsData::ContactInfo(ContactInfo::new_localhost(&other.pubkey(), timestamp())),
            &other,
        );
        let forged = duplicate(&me);
        let mut values = vec![forged.clone(), unrelated.clone()];
        // Dropped, not fatal.
        assert!(
            cluster_info
                .filter_duplicate_instances(&my_contact_info, true, &mut values)
                .is_ok()
        );
        assert_eq!(values, vec![unrelated]);
        assert_eq!(cluster_info.num_unverified_duplicate_instances(), 1);
        // No attestation: the node keeps running.
        assert!(cluster_info.check_mldsa_duplicate_instance().is_ok());
        // An attestation of it by another ML-DSA key (a forger's): still
        // running.
        let forger = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[8; 32]).unwrap();
        let node = forged.contact_info().unwrap().clone();
        insert_attestation(&cluster_info, &me, &forger, &node);
        assert!(cluster_info.check_mldsa_duplicate_instance().is_ok());
        // An attestation of another ContactInfo by this node's key (its own
        // value): still running.
        insert_attestation(&cluster_info, &me, &key, &my_contact_info);
        assert!(cluster_info.check_mldsa_duplicate_instance().is_ok());
        // An attestation of the duplicate by this node's own key: a real
        // second instance; the node stops.
        insert_attestation(&cluster_info, &me, &key, &node);
        assert!(matches!(
            cluster_info.check_mldsa_duplicate_instance(),
            Err(GossipError::DuplicateNodeInstance)
        ));
    }

    /// Received gossip: `values` as a push message and as a pull response
    /// from another node, through `process_packets` (the listen thread stops
    /// the process on `Err(DuplicateNodeInstance)`).
    fn receive(cluster_info: &ClusterInfo, values: Vec<CrdsValue>) -> Result<(), GossipError> {
        let from = Pubkey::new_unique();
        let addr = SocketAddr::from(([127, 0, 0, 1], 8001));
        let mut packets = vec![vec![
            (addr, Protocol::PushMessage(from, values.clone())),
            (addr, Protocol::PullResponse(from, values)),
        ]];
        let thread_pool = ThreadPoolBuilder::new().num_threads(1).build().unwrap();
        let (sender, _receiver) = crossbeam_channel::unbounded();
        cluster_info.process_packets(
            &mut packets,
            &thread_pool,
            &sender,
            &HashMap::new(),
            true, // should_check_duplicate_instance
        )
    }

    /// MF-1, the bootstrap snapshot-fetch phase: the bootstrap gossip node of
    /// a validator started with `--mldsa-identity` has no slot signer, no
    /// genesis hash and no identity service. A duplicate ContactInfo of its
    /// identity (here only Ed25519 signed, no attestation) is dropped and
    /// remembered; the node keeps running.
    #[test]
    fn mf1_bootstrap_phase_holds_an_unattested_duplicate() {
        let (me, cluster_info, _) = setup(false);
        cluster_info.hold_duplicate_instances_until_mldsa_state_known();
        let dup = duplicate(&me);
        assert!(receive(&cluster_info, vec![dup.clone()]).is_ok());
        assert_eq!(cluster_info.num_unverified_duplicate_instances(), 2);
        assert!(cluster_info.check_mldsa_duplicate_instance().is_ok());
        // Not inserted: the node's own ContactInfo is not replaced.
        assert!(
            cluster_info
                .lookup_contact_info(&me.pubkey(), |ci| ci.clone())
                .is_none_or(|ci| ci != *dup.contact_info().unwrap())
        );
        // Still held later in the phase (nothing states the gate).
        assert!(receive(&cluster_info, vec![duplicate(&me)]).is_ok());
        assert_eq!(cluster_info.num_unverified_duplicate_instances(), 4);
    }

    /// MF-1, the first passes after normal gossip starts: the slot signer
    /// and genesis hash are set but the identity service has not yet stated
    /// whether this node attests its own ContactInfo. An unattested duplicate
    /// is held; the node keeps running.
    #[test]
    fn mf1_early_window_holds_an_unattested_duplicate() {
        let (me, cluster_info, key) = setup(false);
        cluster_info.hold_duplicate_instances_until_mldsa_state_known();
        cluster_info.set_mldsa_slot_signer(Some(MlDsaSlotSigner {
            keys: vec![key],
            vote_account: Pubkey::new_unique(),
        }));
        cluster_info.set_mldsa_genesis_hash(GENESIS);
        assert!(receive(&cluster_info, vec![duplicate(&me)]).is_ok());
        assert_eq!(cluster_info.num_unverified_duplicate_instances(), 2);
        assert!(cluster_info.check_mldsa_duplicate_instance().is_ok());
    }

    /// MF-1: once the identity service states the gate and anchor state,
    /// the existing behavior applies: not attesting its own ContactInfo (gate
    /// off or key not anchored), a duplicate stops the node as upstream; the
    /// remembered copy of a duplicate held before is not judged again (but a
    /// peer that holds the value can send it again, and that repeat stops the
    /// node as upstream). Attesting it, a duplicate is held and stops the node
    /// once attested by its own key.
    #[test]
    fn mf1_existing_behavior_once_the_state_is_known() {
        // Gate off.
        let (me, cluster_info, _) = setup(false);
        cluster_info.hold_duplicate_instances_until_mldsa_state_known();
        assert!(receive(&cluster_info, vec![duplicate(&me)]).is_ok());
        cluster_info
            .set_mldsa_attests_own_contact_info(false, cluster_info.mldsa_identity_generation());
        assert!(cluster_info.check_mldsa_duplicate_instance().is_ok());
        assert!(matches!(
            receive(&cluster_info, vec![duplicate(&me)]),
            Err(GossipError::DuplicateNodeInstance)
        ));
        // Stated again later: no hold.
        cluster_info
            .set_mldsa_attests_own_contact_info(false, cluster_info.mldsa_identity_generation());
        assert!(matches!(
            receive(&cluster_info, vec![duplicate(&me)]),
            Err(GossipError::DuplicateNodeInstance)
        ));

        // Gate on and own key anchored: a verified duplicate instance (an
        // attestation by this node's own key) stops the node.
        let (me, cluster_info, key) = setup(false);
        cluster_info.hold_duplicate_instances_until_mldsa_state_known();
        cluster_info.set_mldsa_slot_signer(Some(MlDsaSlotSigner {
            keys: vec![key.clone()],
            vote_account: Pubkey::new_unique(),
        }));
        cluster_info.set_mldsa_genesis_hash(GENESIS);
        cluster_info
            .set_mldsa_attests_own_contact_info(true, cluster_info.mldsa_identity_generation());
        let dup = duplicate(&me);
        assert!(receive(&cluster_info, vec![dup.clone()]).is_ok());
        assert!(cluster_info.check_mldsa_duplicate_instance().is_ok());
        insert_attestation(&cluster_info, &me, &key, dup.contact_info().unwrap());
        assert!(matches!(
            cluster_info.check_mldsa_duplicate_instance(),
            Err(GossipError::DuplicateNodeInstance)
        ));
    }

    /// M2: set-identity on a node with an ML-DSA identity whose own
    /// ContactInfo is not attested (junk standby identity): until the
    /// identity service states the state for the new identity, an
    /// unattested duplicate of the new identity is held, not fatal; after
    /// it, the existing behavior applies.
    #[test]
    fn m2_set_identity_rearms_the_duplicate_instance_hold() {
        let (_standby, cluster_info, key) = setup(false);
        cluster_info.hold_duplicate_instances_until_mldsa_state_known();
        cluster_info.set_mldsa_slot_signer(Some(MlDsaSlotSigner {
            keys: vec![key],
            vote_account: Pubkey::new_unique(),
        }));
        cluster_info.set_mldsa_genesis_hash(GENESIS);
        cluster_info
            .set_mldsa_attests_own_contact_info(false, cluster_info.mldsa_identity_generation());
        assert!(!cluster_info.holds_unattested_duplicate_instances());
        // set-identity V: held again.
        let staked = Arc::new(Keypair::new());
        cluster_info.set_keypair(staked.clone());
        assert!(cluster_info.holds_unattested_duplicate_instances());
        assert!(receive(&cluster_info, vec![duplicate(&staked)]).is_ok());
        assert!(cluster_info.check_mldsa_duplicate_instance().is_ok());
        // The identity service states it for V (not attested): as before.
        cluster_info
            .set_mldsa_attests_own_contact_info(false, cluster_info.mldsa_identity_generation());
        assert!(!cluster_info.holds_unattested_duplicate_instances());
        assert!(matches!(
            receive(&cluster_info, vec![duplicate(&staked)]),
            Err(GossipError::DuplicateNodeInstance)
        ));
    }

    /// M2: without an ML-DSA identity, set-identity arms no hold (as
    /// upstream).
    #[test]
    fn m2_set_identity_without_mldsa_identity_arms_no_hold() {
        let (_me, cluster_info, _) = setup(false);
        let new_identity = Arc::new(Keypair::new());
        cluster_info.set_keypair(new_identity.clone());
        assert!(!cluster_info.holds_unattested_duplicate_instances());
        assert!(matches!(
            receive(&cluster_info, vec![duplicate(&new_identity)]),
            Err(GossipError::DuplicateNodeInstance)
        ));
    }

    /// NF1: an identity service pass that computed its answer for the old
    /// identity (or the old ML-DSA keys) and states it after set-identity
    /// does not end the hold armed by set-identity, nor store its answer;
    /// the next pass, for the new identity, does.
    #[test]
    fn nf1_stale_identity_service_answer_does_not_end_the_rearmed_hold() {
        let (_standby, cluster_info, key) = setup(false);
        cluster_info.hold_duplicate_instances_until_mldsa_state_known();
        cluster_info.set_mldsa_slot_signer(Some(MlDsaSlotSigner {
            keys: vec![key.clone()],
            vote_account: Pubkey::new_unique(),
        }));
        cluster_info.set_mldsa_genesis_hash(GENESIS);
        assert!(
            cluster_info.set_mldsa_attests_own_contact_info(
                false,
                cluster_info.mldsa_identity_generation()
            )
        );
        assert!(!cluster_info.holds_unattested_duplicate_instances());

        // A pass starts for the standby identity...
        let generation = cluster_info.mldsa_identity_generation();
        // ...set-identity V runs while it computes...
        let staked = Arc::new(Keypair::new());
        cluster_info.set_keypair(staked.clone());
        assert!(cluster_info.holds_unattested_duplicate_instances());
        // ...and it states the standby's answer: stale, not applied.
        assert!(!cluster_info.set_mldsa_attests_own_contact_info(false, generation));
        assert!(cluster_info.holds_unattested_duplicate_instances());
        assert!(receive(&cluster_info, vec![duplicate(&staked)]).is_ok());
        assert!(cluster_info.check_mldsa_duplicate_instance().is_ok());
        // The next pass, for V, ends the hold.
        assert!(
            cluster_info.set_mldsa_attests_own_contact_info(
                false,
                cluster_info.mldsa_identity_generation()
            )
        );
        assert!(!cluster_info.holds_unattested_duplicate_instances());

        // setIdentity with ML-DSA keys: identity and keys change in one
        // step; an answer computed before it is stale.
        let generation = cluster_info.mldsa_identity_generation();
        let other = Arc::new(Keypair::new());
        let other_key =
            Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[8; 32]).unwrap());
        cluster_info.set_keypair_and_mldsa_slot_signer(
            other.clone(),
            Some(MlDsaSlotSigner {
                keys: vec![other_key.clone()],
                vote_account: Pubkey::new_unique(),
            }),
        );
        assert_eq!(cluster_info.id(), other.pubkey());
        assert!(
            cluster_info
                .mldsa_slot_signer
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
                .keys[0]
                .public_key()
                == other_key.public_key()
        );
        assert!(cluster_info.holds_unattested_duplicate_instances());
        assert!(!cluster_info.set_mldsa_attests_own_contact_info(true, generation));
        assert!(cluster_info.holds_unattested_duplicate_instances());

        // Keys alone replaced (setMldsaIdentity): an answer computed with the
        // old keys is not stored.
        assert!(
            cluster_info.set_mldsa_attests_own_contact_info(
                false,
                cluster_info.mldsa_identity_generation()
            )
        );
        let generation = cluster_info.mldsa_identity_generation();
        cluster_info.set_mldsa_slot_signer(Some(MlDsaSlotSigner {
            keys: vec![key],
            vote_account: Pubkey::new_unique(),
        }));
        assert!(!cluster_info.set_mldsa_attests_own_contact_info(true, generation));
        assert!(
            !cluster_info
                .mldsa_attests_own_contact_info
                .load(Ordering::Relaxed)
        );
    }

    /// MF-1: without `--mldsa-identity` (no hold), as upstream from the start.
    #[test]
    fn mf1_without_mldsa_identity_a_duplicate_stops_the_node() {
        let (me, cluster_info, _) = setup(false);
        assert!(matches!(
            receive(&cluster_info, vec![duplicate(&me)]),
            Err(GossipError::DuplicateNodeInstance)
        ));
    }

    /// PR4 e2e M3: a SnapshotHashes and a ContactInfo of this node's identity
    /// (the same outset, so not a newer instance; other sockets), Ed25519
    /// signed by a forger with a later wallclock than the node's own.
    fn forged_own_values(me: &Keypair, cluster_info: &ClusterInfo) -> Vec<CrdsValue> {
        let wallclock = timestamp() + 10_000;
        let snapshot = CrdsValue::new(
            CrdsData::SnapshotHashes(SnapshotHashes {
                from: me.pubkey(),
                full: (666, Hash::new_unique()),
                incremental: vec![],
                wallclock,
            }),
            me,
        );
        let mut node = cluster_info.my_contact_info();
        node.set_tvu(
            contact_info::Protocol::UDP,
            SocketAddr::from(([10, 0, 0, 66], 8001)),
        )
        .unwrap();
        node.set_wallclock(wallclock);
        assert!(!cluster_info.my_contact_info().check_duplicate(&node));
        vec![snapshot, CrdsValue::new(CrdsData::ContactInfo(node), me)]
    }

    /// PR4 e2e M3: `values` through `process_packets` (push and pull, after
    /// the duplicate-instance check; a ContactInfo there waits for a ping of
    /// its gossip address) and through the push and pull handlers.
    fn deliver(cluster_info: &ClusterInfo, values: Vec<CrdsValue>) {
        receive(cluster_info, values.clone()).unwrap();
        let thread_pool = ThreadPoolBuilder::new().num_threads(1).build().unwrap();
        let (sender, _receiver) = crossbeam_channel::unbounded();
        cluster_info.handle_batch_push_messages(
            vec![(Pubkey::new_unique(), values.clone())],
            &thread_pool,
            &HashMap::new(),
            &sender,
        );
        cluster_info.handle_batch_pull_responses(values, &HashMap::new());
    }

    /// PR4 e2e M3: the node keeps its own ContactInfo and SnapshotHashes
    /// (`slot`) and attests exactly them.
    fn assert_own_values_kept(cluster_info: &ClusterInfo, me: &Keypair, slot: Slot) {
        let node = cluster_info.my_contact_info();
        assert_eq!(
            cluster_info.lookup_contact_info(&me.pubkey(), |ci| ci.clone()),
            Some(node.clone())
        );
        let hashes = cluster_info
            .get_snapshot_hashes_for_node(&me.pubkey())
            .unwrap();
        assert_eq!(hashes.full.0, slot);
        for (kind, value) in [
            (CrdsKind::ContactInfo, CrdsData::ContactInfo(node)),
            (CrdsKind::SnapshotHashes, CrdsData::SnapshotHashes(hashes)),
        ] {
            assert_eq!(
                cluster_info.own_mldsa_attested_content(kind),
                attested_content(&value).map(|(_, content)| content)
            );
        }
    }

    /// PR4 e2e M3, the window after a restart: `--mldsa-identity` configured,
    /// the gate on, the anchors not loaded yet (no attested origin). Forged
    /// values of this node's identity are dropped (push and pull), and the
    /// duplicate-instance check still sees a newer instance first.
    #[test]
    fn pr4_m3_forged_own_values_dropped_after_restart() {
        let (me, cluster_info, _) = setup(false);
        cluster_info.hold_duplicate_instances_until_mldsa_state_known();
        cluster_info.set_mldsa_crds_attestation_active(true);
        cluster_info.set_mldsa_attested_origins(HashSet::new());
        cluster_info
            .push_snapshot_hashes((5, Hash::new_unique()), vec![])
            .unwrap();
        cluster_info.flush_push_queue();
        deliver(&cluster_info, forged_own_values(&me, &cluster_info));
        assert_own_values_kept(&cluster_info, &me, 5);
        assert_eq!(cluster_info.num_own_values_dropped(), 6);
        // Not attesting its own ContactInfo once the state is known: a newer
        // instance of this node still stops it (checked before the drop).
        cluster_info
            .set_mldsa_attests_own_contact_info(false, cluster_info.mldsa_identity_generation());
        assert!(matches!(
            receive(&cluster_info, vec![duplicate(&me)]),
            Err(GossipError::DuplicateNodeInstance)
        ));
        // Still dropped after the hold ended.
        deliver(&cluster_info, forged_own_values(&me, &cluster_info));
        assert_own_values_kept(&cluster_info, &me, 5);
    }

    /// PR4 e2e M3, the window of a newly staked validator: its key anchored
    /// (staked in the next epoch only), its identity not among the attested
    /// origins (current-epoch stakers). Forged values of it are dropped.
    #[test]
    fn pr4_m3_forged_own_values_dropped_while_not_an_attested_origin() {
        let (me, cluster_info, _) = setup(true);
        cluster_info.set_mldsa_crds_attestation_active(true);
        cluster_info.set_mldsa_attested_origins(HashSet::from([Pubkey::new_unique()]));
        cluster_info
            .push_snapshot_hashes((5, Hash::new_unique()), vec![])
            .unwrap();
        cluster_info.flush_push_queue();
        deliver(&cluster_info, forged_own_values(&me, &cluster_info));
        assert_own_values_kept(&cluster_info, &me, 5);
        assert_eq!(cluster_info.num_own_values_dropped(), 6);
        // The node's next SnapshotHashes replace its own as before.
        std::thread::sleep(Duration::from_millis(2));
        cluster_info
            .push_snapshot_hashes((6, Hash::new_unique()), vec![])
            .unwrap();
        cluster_info.flush_push_queue();
        assert_own_values_kept(&cluster_info, &me, 6);
    }

    /// PR4 e2e M3: without an ML-DSA identity, as upstream: a forged value
    /// of this node with a later wallclock is inserted (and nothing is
    /// attested).
    #[test]
    fn pr4_m3_without_mldsa_identity_own_values_as_upstream() {
        let (me, cluster_info, _) = setup(false);
        cluster_info
            .push_snapshot_hashes((5, Hash::new_unique()), vec![])
            .unwrap();
        cluster_info.flush_push_queue();
        deliver(&cluster_info, forged_own_values(&me, &cluster_info));
        assert_eq!(cluster_info.num_own_values_dropped(), 0);
        assert_eq!(
            cluster_info
                .get_snapshot_hashes_for_node(&me.pubkey())
                .unwrap()
                .full
                .0,
            666
        );
        assert_eq!(
            cluster_info.own_mldsa_attested_content(CrdsKind::SnapshotHashes),
            None
        );
    }
}
