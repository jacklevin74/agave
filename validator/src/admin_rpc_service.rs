use {
    agave_event_system::stream_policy::StreamPolicy,
    agave_votor::{
        event::VotorEvent, vote_history::VoteHistory, vote_history_storage::VoteHistoryStorage,
    },
    crossbeam_channel::Sender,
    jsonrpc_core::{BoxFuture, ErrorCode, MetaIoHandler, Metadata, Result},
    jsonrpc_core_client::{RpcError, transports::ipc},
    jsonrpc_derive::rpc,
    jsonrpc_ipc_server::{
        RequestContext, ServerBuilder, tokio::sync::oneshot::channel as oneshot_channel,
    },
    log::*,
    serde::{Deserialize, Serialize, de::Deserializer},
    solana_clock::{Epoch, Slot},
    solana_core::{
        admin_rpc_post_init::AdminRpcRequestMetadataPostInit,
        banking_stage::{
            BankingControlMsg, BankingStage,
            transaction_scheduler::scheduler_controller::SchedulerConfig,
        },
        consensus::tower_storage::TowerStorage,
        repair::repair_service,
        validator::{
            BlockProductionMethod, SchedulerPacing, TransactionStructure, ValidatorStartProgress,
            should_require_vote_history_file,
        },
    },
    solana_geyser_plugin_manager::GeyserPluginManagerRequest,
    solana_gossip::contact_info::{ContactInfo, Protocol, SOCKET_ADDR_UNSPECIFIED},
    solana_keypair::{Keypair, read_keypair_file},
    solana_metrics::{datapoint_info, datapoint_warn},
    solana_pubkey::Pubkey,
    solana_runtime::{bank::VATHealthError, snapshot_controller::SnapshotController},
    solana_signer::Signer,
    solana_validator_exit::Exit,
    std::{
        collections::{HashMap, HashSet},
        env, error,
        fmt::{self, Display},
        net::{IpAddr, SocketAddr},
        num::NonZeroUsize,
        path::{Path, PathBuf},
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, Builder},
        time::{Duration, Instant, SystemTime},
    },
    tokio::runtime::Runtime,
};

#[derive(Clone)]
pub struct AdminRpcRequestMetadata {
    pub rpc_addr: Option<SocketAddr>,
    pub start_time: SystemTime,
    pub start_progress: Arc<RwLock<ValidatorStartProgress>>,
    pub validator_exit: Arc<RwLock<Exit>>,
    pub validator_exit_backpressure: HashMap<String, Arc<AtomicBool>>,
    pub authorized_voter_keypairs: Arc<RwLock<Vec<Arc<Keypair>>>>,
    /// X1 (gap 3, SIGAUDIT NC6): the configured BLS voting keypairs.
    pub authorized_voter_bls_keypairs: agave_votor::voting_utils::SharedBlsKeypairs,
    pub tower_storage: Arc<dyn TowerStorage>,
    pub vote_history_storage: Arc<dyn VoteHistoryStorage>,
    pub staked_nodes_overrides: Arc<RwLock<HashMap<Pubkey, u64>>>,
    pub post_init: Arc<RwLock<Option<AdminRpcRequestMetadataPostInit>>>,
    pub rpc_to_plugin_manager_sender: Option<Sender<GeyserPluginManagerRequest>>,
}

impl Metadata for AdminRpcRequestMetadata {}

impl AdminRpcRequestMetadata {
    fn with_post_init<F, R>(&self, func: F) -> Result<R>
    where
        F: FnOnce(&AdminRpcRequestMetadataPostInit) -> Result<R>,
    {
        if let Some(post_init) = self.post_init.read().unwrap().as_ref() {
            func(post_init)
        } else {
            Err(jsonrpc_core::error::Error::invalid_params(
                "Retry once validator start up is complete",
            ))
        }
    }

    fn snapshot_controller(&self) -> Option<Arc<SnapshotController>> {
        self.with_post_init(|post_init| Ok(post_init.snapshot_controller.clone()))
            .map_err(|_| {
                // The error from with_post_init is not relevant, as it is meant for RPC callers
                warn!("snapshot_controller unavailable, shutting down without taking snapshot");
            })
            .ok()
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AdminRpcContactInfo {
    pub id: String,
    pub gossip: SocketAddr,
    pub tvu: SocketAddr,
    pub serve_repair_quic: SocketAddr,
    pub tpu: SocketAddr,
    pub tpu_quic: Option<SocketAddr>,
    pub tpu_forwards: SocketAddr,
    pub tpu_vote: SocketAddr,
    pub rpc: SocketAddr,
    pub rpc_pubsub: SocketAddr,
    pub serve_repair: SocketAddr,
    pub last_updated_timestamp: u64,
    pub shred_version: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AdminRpcRepairWhitelist {
    pub whitelist: Vec<Pubkey>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AdminRpcValidatorAdmissionTicketStatus {
    pub vote_account: Pubkey,
    pub voting_enabled: bool,
    pub current_epoch: Epoch,
    pub in_current_epoch_vat: bool,
    pub current_epoch_vote_account_stake: u64,
    pub current_epoch_vote_accounts: usize,
    pub next_epoch_vat_failure_reason: Option<VATHealthError>,
}

impl From<ContactInfo> for AdminRpcContactInfo {
    fn from(node: ContactInfo) -> Self {
        macro_rules! unwrap_socket {
            ($name:ident) => {
                node.$name().unwrap_or(SOCKET_ADDR_UNSPECIFIED)
            };
            ($name:ident, $protocol:expr) => {
                node.$name($protocol).unwrap_or(SOCKET_ADDR_UNSPECIFIED)
            };
        }
        Self {
            id: node.pubkey().to_string(),
            last_updated_timestamp: node.wallclock(),
            gossip: unwrap_socket!(gossip),
            tvu: unwrap_socket!(tvu, Protocol::UDP),
            serve_repair_quic: unwrap_socket!(serve_repair, Protocol::QUIC),
            tpu: unwrap_socket!(tpu, Protocol::UDP),
            tpu_quic: node.tpu(Protocol::QUIC),
            tpu_forwards: unwrap_socket!(tpu_forwards, Protocol::UDP),
            tpu_vote: unwrap_socket!(tpu_vote, Protocol::UDP),
            rpc: unwrap_socket!(rpc),
            rpc_pubsub: unwrap_socket!(rpc_pubsub),
            serve_repair: unwrap_socket!(serve_repair, Protocol::UDP),
            shred_version: node.shred_version(),
            version: Some(node.version().as_detailed_string()),
        }
    }
}

impl Display for AdminRpcContactInfo {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "Identity: {}", self.id)?;
        writeln!(f, "Gossip: {}", self.gossip)?;
        writeln!(f, "TVU: {}", self.tvu)?;
        writeln!(f, "TPU: {}", self.tpu)?;
        if let Some(tpu_quic) = self.tpu_quic {
            writeln!(f, "TPU QUIC: {tpu_quic}")?;
        }
        writeln!(f, "TPU Forwards: {}", self.tpu_forwards)?;
        writeln!(f, "TPU Votes: {}", self.tpu_vote)?;
        writeln!(f, "RPC: {}", self.rpc)?;
        writeln!(f, "RPC Pubsub: {}", self.rpc_pubsub)?;
        writeln!(f, "Serve Repair: {}", self.serve_repair)?;
        writeln!(f, "Last Updated Timestamp: {}", self.last_updated_timestamp)?;
        writeln!(f, "Shred Version: {}", self.shred_version)
    }
}
impl solana_cli_output::VerboseDisplay for AdminRpcContactInfo {}
impl solana_cli_output::QuietDisplay for AdminRpcContactInfo {}

impl Display for AdminRpcRepairWhitelist {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "Repair whitelist: {:?}", self.whitelist)
    }
}
impl solana_cli_output::VerboseDisplay for AdminRpcRepairWhitelist {}
impl solana_cli_output::QuietDisplay for AdminRpcRepairWhitelist {}

#[rpc]
pub trait AdminRpc {
    type Metadata;

    /// Initiates validator exit; exit is asynchronous so the validator
    /// will almost certainly still be running when this method returns
    #[rpc(meta, name = "exit")]
    fn exit(&self, meta: Self::Metadata) -> Result<()>;

    /// Return the process id (pid)
    #[rpc(meta, name = "pid")]
    fn pid(&self, meta: Self::Metadata) -> Result<u32>;

    #[rpc(meta, name = "reloadPlugin")]
    fn reload_plugin(
        &self,
        meta: Self::Metadata,
        name: String,
        config_file: String,
    ) -> BoxFuture<Result<()>>;

    #[rpc(meta, name = "unloadPlugin")]
    fn unload_plugin(&self, meta: Self::Metadata, name: String) -> BoxFuture<Result<()>>;

    #[rpc(meta, name = "loadPlugin")]
    fn load_plugin(&self, meta: Self::Metadata, config_file: String) -> BoxFuture<Result<String>>;

    #[rpc(meta, name = "listPlugins")]
    fn list_plugins(&self, meta: Self::Metadata) -> BoxFuture<Result<Vec<String>>>;

    #[rpc(meta, name = "rpcAddress")]
    fn rpc_addr(&self, meta: Self::Metadata) -> Result<Option<SocketAddr>>;

    #[rpc(name = "setLogFilter")]
    fn set_log_filter(&self, filter: String) -> Result<()>;

    #[rpc(meta, name = "setEventFilter")]
    fn set_event_filter(&self, meta: Self::Metadata, filter: String) -> Result<()>;

    #[rpc(meta, name = "startTime")]
    fn start_time(&self, meta: Self::Metadata) -> Result<SystemTime>;

    #[rpc(meta, name = "startProgress")]
    fn start_progress(&self, meta: Self::Metadata) -> Result<ValidatorStartProgress>;

    #[rpc(meta, name = "addAuthorizedVoter")]
    fn add_authorized_voter(&self, meta: Self::Metadata, keypair_file: String) -> Result<()>;

    #[rpc(meta, name = "addAuthorizedVoterFromBytes")]
    fn add_authorized_voter_from_bytes(&self, meta: Self::Metadata, keypair: Vec<u8>)
    -> Result<()>;

    #[rpc(meta, name = "removeAllAuthorizedVoters")]
    fn remove_all_authorized_voters(&self, meta: Self::Metadata) -> Result<()>;

    /// X1 SIGAUDIT NC6 / GD8: add a standalone BLS voting keypair (file).
    #[rpc(meta, name = "addAuthorizedVoterBls")]
    fn add_authorized_voter_bls(&self, meta: Self::Metadata, keypair_file: String) -> Result<()>;

    /// X1 SIGAUDIT NC6: replace the ML-DSA identity key (and optionally the
    /// next key) at run time. Refused unless one of them opens one of the node
    /// identity's anchors, if it has any (artifact T8: active, or retired
    /// under `require_mldsa_identity_anchor`; the identity-keyed anchor or a
    /// staked vote account's, else the configured vote account's, see
    /// [`check_keys_against_pinned_anchor`]).
    #[rpc(meta, name = "setMldsaIdentity")]
    fn set_mldsa_identity(
        &self,
        meta: Self::Metadata,
        key_file: String,
        next_key_file: Option<String>,
    ) -> Result<()>;

    /// X1 (artifact T8): runs the ML-DSA identity key check with the
    /// default [`SetIdentityMlDsaOptions`]; the parameters are unchanged, so
    /// a client of either version can call a server of either version.
    #[rpc(meta, name = "setIdentity")]
    fn set_identity(
        &self,
        meta: Self::Metadata,
        keypair_file: String,
        require_tower: bool,
        require_vote_history: bool,
    ) -> Result<()>;

    /// X1 (artifact T8): see `setIdentity`.
    #[rpc(meta, name = "setIdentityFromBytes")]
    fn set_identity_from_bytes(
        &self,
        meta: Self::Metadata,
        identity_keypair: Vec<u8>,
        require_tower: bool,
        require_vote_history: bool,
    ) -> Result<()>;

    /// X1 (artifact T8): `setIdentity` with [`SetIdentityMlDsaOptions`]
    /// (the CLI calls it only when an ML-DSA option is given).
    #[rpc(meta, name = "setIdentityWithMlDsaOptions")]
    fn set_identity_with_mldsa_options(
        &self,
        meta: Self::Metadata,
        keypair_file: String,
        require_tower: bool,
        require_vote_history: bool,
        mldsa: SetIdentityMlDsaOptions,
    ) -> Result<()>;

    /// X1 (artifact T8): `setIdentityFromBytes` with
    /// [`SetIdentityMlDsaOptions`] (the CLI calls it only when an ML-DSA
    /// option is given).
    #[rpc(meta, name = "setIdentityFromBytesWithMlDsaOptions")]
    fn set_identity_from_bytes_with_mldsa_options(
        &self,
        meta: Self::Metadata,
        identity_keypair: Vec<u8>,
        require_tower: bool,
        require_vote_history: bool,
        mldsa: SetIdentityMlDsaOptions,
    ) -> Result<()>;

    #[rpc(meta, name = "setStakedNodesOverrides")]
    fn set_staked_nodes_overrides(&self, meta: Self::Metadata, path: String) -> Result<()>;

    #[rpc(meta, name = "contactInfo")]
    fn contact_info(&self, meta: Self::Metadata) -> Result<AdminRpcContactInfo>;

    #[rpc(meta, name = "validatorAdmissionTicketStatus")]
    fn vat_status(&self, meta: Self::Metadata) -> Result<AdminRpcValidatorAdmissionTicketStatus>;

    #[rpc(meta, name = "selectActiveInterface")]
    fn select_active_interface(&self, meta: Self::Metadata, interface: IpAddr) -> Result<()>;

    #[rpc(meta, name = "repairShredFromPeer")]
    fn repair_shred_from_peer(
        &self,
        meta: Self::Metadata,
        pubkey: Pubkey,
        slot: u64,
        shred_index: u64,
    ) -> Result<()>;

    #[rpc(meta, name = "repairWhitelist")]
    fn repair_whitelist(&self, meta: Self::Metadata) -> Result<AdminRpcRepairWhitelist>;

    #[rpc(meta, name = "setRepairWhitelist")]
    fn set_repair_whitelist(&self, meta: Self::Metadata, whitelist: Vec<Pubkey>) -> Result<()>;

    #[rpc(meta, name = "setPublicTpuAddress")]
    fn set_public_tpu_address(
        &self,
        meta: Self::Metadata,
        public_tpu_addr: SocketAddr,
    ) -> Result<()>;

    #[rpc(meta, name = "setPublicTpuForwardsAddress")]
    fn set_public_tpu_forwards_address(
        &self,
        meta: Self::Metadata,
        public_tpu_forwards_addr: SocketAddr,
    ) -> Result<()>;

    #[rpc(meta, name = "setPublicTvuAddress")]
    fn set_public_tvu_address(
        &self,
        meta: Self::Metadata,
        public_tvu_addr: SocketAddr,
    ) -> Result<()>;

    #[rpc(meta, name = "manageBlockProduction")]
    fn manage_block_production(
        &self,
        meta: Self::Metadata,
        block_production_method: BlockProductionMethod,
        transaction_struct: TransactionStructure,
        num_workers: NonZeroUsize,
        scheduler_pacing: SchedulerPacing,
    ) -> Result<()>;

    #[rpc(meta, name = "isGeneratingSnapshots")]
    fn is_generating_snapshots(&self, meta: Self::Metadata) -> Result<bool>;

    #[rpc(meta, name = "blockstorePurge")]
    fn blockstore_purge(&self, meta: Self::Metadata, maximum_purge_slot: Slot) -> Result<()>;
}

pub struct AdminRpcImpl;
impl AdminRpc for AdminRpcImpl {
    type Metadata = AdminRpcRequestMetadata;

    fn exit(&self, meta: Self::Metadata) -> Result<()> {
        debug!("exit admin rpc request received");

        thread::Builder::new()
            .name("solProcessExit".into())
            .spawn(move || {
                let start_time = Instant::now();

                // Trigger a fastboot snapshot before exiting
                if let Some(snapshot_controller) = meta.snapshot_controller() {
                    let latest_snapshot_slot = snapshot_controller.latest_bank_snapshot_slot();

                    info!("Requesting fastboot snapshot before exit");
                    snapshot_controller.request_fastboot_snapshot();

                    // Wait up to 5s for a snapshot to finish. This should allow time for the
                    // fastboot snapshot to complete without stalling exit indefinitely.
                    // The timeout will be hit in the event new roots are not being created.
                    let timeout = Duration::from_secs(5);
                    while snapshot_controller.latest_bank_snapshot_slot() == latest_snapshot_slot {
                        if start_time.elapsed() > timeout {
                            warn!("Timeout waiting for snapshot to complete");
                            datapoint_warn!(
                                "admin-rpc-snapshot-timeout",
                                ("timeout_us", start_time.elapsed().as_micros(), i64)
                            );
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                    info!(
                        "Requesting fastboot snapshot before exit... Done in {:?}",
                        start_time.elapsed()
                    );
                }

                // Delay exit signal until this RPC request completes, otherwise the caller of `exit` might
                // receive a confusing error as the validator shuts down before a response is sent back.
                // If elapsed time has already taken 100ms, there is no need for further delay
                if start_time.elapsed().as_millis() < 100 {
                    thread::sleep(Duration::from_millis(100));
                }

                info!("Validator exit requested");
                meta.validator_exit.write().unwrap().exit();

                // `post_init` holds references to state that is referenced by
                // other validator threads. To enable graceful shutdown,
                // `drop()` those additional references now.
                let post_init = meta.post_init.write().unwrap().take();
                // But `BankForks` must be handled specially. `BankForks` holds
                // banks which hold an `Arc<Accounts>`. Depending on factors
                // such as cluster state, AccountsDb may take a while to
                // `drop()`. So, grab and hold a `BankForks` reference in this
                // thread to ensure other validator threads do not hold the
                // final reference and thus get stuck performing the `drop()`.
                let _bank_forks = post_init
                    .as_ref()
                    .map(|post_init| post_init.bank_forks.clone());
                drop(post_init);

                if !meta.validator_exit_backpressure.is_empty() {
                    let service_names = meta.validator_exit_backpressure.keys();
                    info!("Wait for these services to complete: {service_names:?}");
                    loop {
                        // The initial sleep is a grace period to allow the services to raise their
                        // backpressure flags.
                        // Subsequent sleeps are to throttle how often we check and log.
                        thread::sleep(Duration::from_secs(1));

                        let mut any_flags_raised = false;
                        for (name, flag) in meta.validator_exit_backpressure.iter() {
                            let is_flag_raised = flag.load(Ordering::Relaxed);
                            if is_flag_raised {
                                info!("{name}'s exit backpressure flag is raised");
                                any_flags_raised = true;
                            }
                        }
                        if !any_flags_raised {
                            break;
                        }
                    }
                    info!("All services have completed");
                }

                // The main thread should exit before `sleep()` elapses, and the
                // main thread exiting causes termination of the entire process.
                //
                // Exit after the `sleep()` just incase the process is still
                // alive
                const DEFAULT_EXIT_TIMEOUT_SECS: u64 = 5;
                thread::sleep(Duration::from_secs(
                    env::var("SOLANA_VALIDATOR_EXIT_TIMEOUT")
                        .ok()
                        .and_then(|x| x.parse().ok())
                        .unwrap_or(DEFAULT_EXIT_TIMEOUT_SECS),
                ));
                error!("Validator exit timed out");
                std::process::exit(0);
            })
            .unwrap();

        Ok(())
    }

    fn pid(&self, _meta: Self::Metadata) -> Result<u32> {
        Ok(std::process::id())
    }

    fn reload_plugin(
        &self,
        meta: Self::Metadata,
        name: String,
        config_file: String,
    ) -> BoxFuture<Result<()>> {
        Box::pin(async move {
            // Construct channel for plugin to respond to this particular rpc request instance
            let (response_sender, response_receiver) = oneshot_channel();

            // Send request to plugin manager if there is a geyser service
            if let Some(ref rpc_to_manager_sender) = meta.rpc_to_plugin_manager_sender {
                rpc_to_manager_sender
                    .send(GeyserPluginManagerRequest::ReloadPlugin {
                        name,
                        config_file,
                        response_sender,
                    })
                    .expect("GeyerPluginService should never drop request receiver");
            } else {
                return Err(jsonrpc_core::Error {
                    code: ErrorCode::InvalidRequest,
                    message: "No geyser plugin service".to_string(),
                    data: None,
                });
            }

            // Await response from plugin manager
            response_receiver
                .await
                .expect("GeyerPluginService's oneshot sender shouldn't drop early")
        })
    }

    fn load_plugin(&self, meta: Self::Metadata, config_file: String) -> BoxFuture<Result<String>> {
        Box::pin(async move {
            // Construct channel for plugin to respond to this particular rpc request instance
            let (response_sender, response_receiver) = oneshot_channel();

            // Send request to plugin manager if there is a geyser service
            if let Some(ref rpc_to_manager_sender) = meta.rpc_to_plugin_manager_sender {
                rpc_to_manager_sender
                    .send(GeyserPluginManagerRequest::LoadPlugin {
                        config_file,
                        response_sender,
                    })
                    .expect("GeyerPluginService should never drop request receiver");
            } else {
                return Err(jsonrpc_core::Error {
                    code: ErrorCode::InvalidRequest,
                    message: "No geyser plugin service".to_string(),
                    data: None,
                });
            }

            // Await response from plugin manager
            response_receiver
                .await
                .expect("GeyerPluginService's oneshot sender shouldn't drop early")
        })
    }

    fn unload_plugin(&self, meta: Self::Metadata, name: String) -> BoxFuture<Result<()>> {
        Box::pin(async move {
            // Construct channel for plugin to respond to this particular rpc request instance
            let (response_sender, response_receiver) = oneshot_channel();

            // Send request to plugin manager if there is a geyser service
            if let Some(ref rpc_to_manager_sender) = meta.rpc_to_plugin_manager_sender {
                rpc_to_manager_sender
                    .send(GeyserPluginManagerRequest::UnloadPlugin {
                        name,
                        response_sender,
                    })
                    .expect("GeyerPluginService should never drop request receiver");
            } else {
                return Err(jsonrpc_core::Error {
                    code: ErrorCode::InvalidRequest,
                    message: "No geyser plugin service".to_string(),
                    data: None,
                });
            }

            // Await response from plugin manager
            response_receiver
                .await
                .expect("GeyerPluginService's oneshot sender shouldn't drop early")
        })
    }

    fn list_plugins(&self, meta: Self::Metadata) -> BoxFuture<Result<Vec<String>>> {
        Box::pin(async move {
            // Construct channel for plugin to respond to this particular rpc request instance
            let (response_sender, response_receiver) = oneshot_channel();

            // Send request to plugin manager
            if let Some(ref rpc_to_manager_sender) = meta.rpc_to_plugin_manager_sender {
                rpc_to_manager_sender
                    .send(GeyserPluginManagerRequest::ListPlugins { response_sender })
                    .expect("GeyerPluginService should never drop request receiver");
            } else {
                return Err(jsonrpc_core::Error {
                    code: ErrorCode::InvalidRequest,
                    message: "No geyser plugin service".to_string(),
                    data: None,
                });
            }

            // Await response from plugin manager
            response_receiver
                .await
                .expect("GeyerPluginService's oneshot sender shouldn't drop early")
        })
    }

    fn rpc_addr(&self, meta: Self::Metadata) -> Result<Option<SocketAddr>> {
        debug!("rpc_addr admin rpc request received");
        Ok(meta.rpc_addr)
    }

    fn set_log_filter(&self, filter: String) -> Result<()> {
        debug!("set_log_filter admin rpc request received");
        agave_logger::setup_with(&filter);
        Ok(())
    }

    fn set_event_filter(&self, meta: Self::Metadata, filter: String) -> Result<()> {
        let stream_policy = filter
            .parse::<StreamPolicy>()
            .map_err(|err| jsonrpc_core::Error::invalid_params(err.to_string()))?;
        meta.with_post_init(|post_init| {
            post_init.event_system.set_stream_policy(stream_policy);
            Ok(())
        })
    }

    fn start_time(&self, meta: Self::Metadata) -> Result<SystemTime> {
        debug!("start_time admin rpc request received");
        Ok(meta.start_time)
    }

    fn start_progress(&self, meta: Self::Metadata) -> Result<ValidatorStartProgress> {
        debug!("start_progress admin rpc request received");
        Ok(*meta.start_progress.read().unwrap())
    }

    fn add_authorized_voter(&self, meta: Self::Metadata, keypair_file: String) -> Result<()> {
        debug!("add_authorized_voter request received");

        let authorized_voter = read_keypair_file(keypair_file)
            .map_err(|err| jsonrpc_core::error::Error::invalid_params(format!("{err}")))?;

        AdminRpcImpl::add_authorized_voter_keypair(meta, authorized_voter)
    }

    fn add_authorized_voter_from_bytes(
        &self,
        meta: Self::Metadata,
        keypair: Vec<u8>,
    ) -> Result<()> {
        debug!("add_authorized_voter_from_bytes request received");

        let authorized_voter = Keypair::try_from(keypair.as_ref()).map_err(|err| {
            jsonrpc_core::error::Error::invalid_params(format!(
                "Failed to read authorized voter keypair from provided byte array: {err}"
            ))
        })?;

        AdminRpcImpl::add_authorized_voter_keypair(meta, authorized_voter)
    }

    fn remove_all_authorized_voters(&self, meta: Self::Metadata) -> Result<()> {
        debug!("remove_all_authorized_voters received");
        meta.authorized_voter_keypairs.write().unwrap().clear();
        Ok(())
    }

    fn add_authorized_voter_bls(&self, meta: Self::Metadata, keypair_file: String) -> Result<()> {
        debug!("add_authorized_voter_bls request received");
        let keypair = solana_bls_signatures::keypair::Keypair::read_json_file(&keypair_file)
            .map_err(|err| {
                jsonrpc_core::error::Error::invalid_params(format!("BLS keypair: {err}"))
            })?;
        let mut keypairs = meta.authorized_voter_bls_keypairs.write().unwrap();
        if keypairs.iter().any(|k| k.public == keypair.public) {
            return Err(jsonrpc_core::error::Error::invalid_params(
                "BLS keypair already present",
            ));
        }
        info!("added a BLS voting keypair from {keypair_file}");
        keypairs.push(Arc::new(keypair));
        Ok(())
    }

    fn set_mldsa_identity(
        &self,
        meta: Self::Metadata,
        key_file: String,
        next_key_file: Option<String>,
    ) -> Result<()> {
        debug!("set_mldsa_identity request received");
        let load = |path: &str| {
            solana_core::mldsa_identity_service::load_identity_key(std::path::Path::new(path))
                .map_err(jsonrpc_core::error::Error::invalid_params)
        };
        let keys = std::iter::once(load(&key_file))
            .chain(next_key_file.as_deref().map(load))
            .collect::<Result<Vec<_>>>()?;
        meta.with_post_init(|post_init| {
            let bank = post_init.bank_forks.read().unwrap().working_bank();
            // Artifact T8: the anchors of the identity's slots (the
            // identity-keyed one, each staked vote account's), else the
            // record of the vote account this node is configured with. The
            // key that opens the earliest of them comes first (Review 16 nit
            // 14).
            let keys = check_keys_against_pinned_anchor(
                &bank,
                &post_init.cluster_info.id(),
                &post_init.vote_account,
                &keys,
            )
            .map_err(jsonrpc_core::error::Error::invalid_params)?;
            post_init.cluster_info.set_mldsa_slot_signer(Some(
                solana_gossip::cluster_info::MlDsaSlotSigner {
                    keys: keys.clone(),
                    vote_account: post_init.vote_account,
                },
            ));
            info!("ML-DSA identity key(s) replaced ({})", keys.len());
            Ok(())
        })
    }

    fn set_identity(
        &self,
        meta: Self::Metadata,
        keypair_file: String,
        require_tower: bool,
        require_vote_history: bool,
    ) -> Result<()> {
        self.set_identity_with_mldsa_options(
            meta,
            keypair_file,
            require_tower,
            require_vote_history,
            SetIdentityMlDsaOptions::default(),
        )
    }

    fn set_identity_from_bytes(
        &self,
        meta: Self::Metadata,
        identity_keypair: Vec<u8>,
        require_tower: bool,
        require_vote_history: bool,
    ) -> Result<()> {
        self.set_identity_from_bytes_with_mldsa_options(
            meta,
            identity_keypair,
            require_tower,
            require_vote_history,
            SetIdentityMlDsaOptions::default(),
        )
    }

    fn set_identity_with_mldsa_options(
        &self,
        meta: Self::Metadata,
        keypair_file: String,
        _require_tower: bool,
        require_vote_history: bool,
        mldsa: SetIdentityMlDsaOptions,
    ) -> Result<()> {
        debug!("set_identity request received");

        let identity_keypair = read_keypair_file(&keypair_file).map_err(|err| {
            jsonrpc_core::error::Error::invalid_params(format!(
                "Failed to read identity keypair from {keypair_file}: {err}"
            ))
        })?;

        AdminRpcImpl::set_identity_keypair(meta, identity_keypair, require_vote_history, mldsa)
    }

    fn set_identity_from_bytes_with_mldsa_options(
        &self,
        meta: Self::Metadata,
        identity_keypair: Vec<u8>,
        _require_tower: bool,
        require_vote_history: bool,
        mldsa: SetIdentityMlDsaOptions,
    ) -> Result<()> {
        debug!("set_identity_from_bytes request received");

        let identity_keypair = Keypair::try_from(identity_keypair.as_ref()).map_err(|err| {
            jsonrpc_core::error::Error::invalid_params(format!(
                "Failed to read identity keypair from provided byte array: {err}"
            ))
        })?;

        AdminRpcImpl::set_identity_keypair(meta, identity_keypair, require_vote_history, mldsa)
    }

    fn set_staked_nodes_overrides(&self, meta: Self::Metadata, path: String) -> Result<()> {
        let loaded_config = load_staked_nodes_overrides(&path)
            .map_err(|err| {
                error!("Failed to load staked nodes overrides from {path}: {err}");
                jsonrpc_core::error::Error::internal_error()
            })?
            .staked_map_id;
        let mut write_staked_nodes = meta.staked_nodes_overrides.write().unwrap();
        write_staked_nodes.clear();
        write_staked_nodes.extend(loaded_config);
        info!("Staked nodes overrides loaded from {path}");
        debug!("overrides map: {write_staked_nodes:?}");
        Ok(())
    }

    fn contact_info(&self, meta: Self::Metadata) -> Result<AdminRpcContactInfo> {
        meta.with_post_init(|post_init| Ok(post_init.cluster_info.my_contact_info().into()))
    }

    fn vat_status(&self, meta: Self::Metadata) -> Result<AdminRpcValidatorAdmissionTicketStatus> {
        debug!("vat_status request received");
        meta.with_post_init(|post_init| {
            let bank = post_init.bank_forks.read().unwrap().root_bank();
            let current_epoch = bank.epoch();
            let epoch_vote_accounts = bank
                .epoch_vote_accounts(current_epoch)
                .ok_or_else(jsonrpc_core::Error::internal_error)?;
            let current_epoch_vote_account_stake = epoch_vote_accounts
                .get(&post_init.vote_account)
                .map(|(stake, _vote_account)| *stake)
                .unwrap_or_default();
            let in_current_epoch_vote_accounts =
                epoch_vote_accounts.contains_key(&post_init.vote_account);

            let next_epoch_vat_failure_reason = bank
                .get_vat_health_for_next_epoch(&post_init.vote_account)
                .err();

            let voting_enabled = !meta.authorized_voter_keypairs.read().unwrap().is_empty();
            Ok(AdminRpcValidatorAdmissionTicketStatus {
                vote_account: post_init.vote_account,
                voting_enabled,
                current_epoch,
                in_current_epoch_vat: in_current_epoch_vote_accounts,
                current_epoch_vote_account_stake,
                current_epoch_vote_accounts: epoch_vote_accounts.len(),
                next_epoch_vat_failure_reason,
            })
        })
    }

    fn select_active_interface(&self, meta: Self::Metadata, interface: IpAddr) -> Result<()> {
        debug!("select_active_interface received: {interface}");
        meta.with_post_init(|post_init| {
            let node = post_init.node.as_ref().ok_or_else(|| {
                jsonrpc_core::Error::invalid_params("`Node` not initialized in post_init")
            })?;

            node.switch_active_interface(interface, &post_init.cluster_info)
                .map_err(|e| {
                    jsonrpc_core::Error::invalid_params(format!(
                        "Switching failed due to error {e}"
                    ))
                })?;
            info!("Switched primary interface to {interface}");
            Ok(())
        })
    }

    fn repair_shred_from_peer(
        &self,
        meta: Self::Metadata,
        pubkey: Pubkey,
        slot: u64,
        shred_index: u64,
    ) -> Result<()> {
        debug!("repair_shred_from_peer request received");

        meta.with_post_init(|post_init| {
            let sent = repair_service::RepairService::request_repair_for_shred_from_peer(
                post_init.cluster_info.clone(),
                pubkey,
                slot,
                shred_index,
                &post_init.repair_socket,
                post_init.outstanding_repair_requests.clone(),
                post_init.mldsa_repair_sessions.as_deref(),
            );
            if sent {
                Ok(())
            } else {
                Err(jsonrpc_core::error::Error::invalid_params(format!(
                    "No valid repair socket found for {pubkey}"
                )))
            }
        })
    }

    fn repair_whitelist(&self, meta: Self::Metadata) -> Result<AdminRpcRepairWhitelist> {
        debug!("repair_whitelist request received");

        meta.with_post_init(|post_init| {
            let whitelist: Vec<_> = post_init
                .repair_whitelist
                .read()
                .unwrap()
                .iter()
                .copied()
                .collect();
            Ok(AdminRpcRepairWhitelist { whitelist })
        })
    }

    fn set_repair_whitelist(&self, meta: Self::Metadata, whitelist: Vec<Pubkey>) -> Result<()> {
        debug!("set_repair_whitelist request received");

        let whitelist: HashSet<Pubkey> = whitelist.into_iter().collect();
        meta.with_post_init(|post_init| {
            *post_init.repair_whitelist.write().unwrap() = whitelist;
            warn!(
                "Repair whitelist set to {:?}",
                post_init.repair_whitelist.read().unwrap()
            );
            Ok(())
        })
    }

    fn set_public_tpu_address(
        &self,
        meta: Self::Metadata,
        public_tpu_addr: SocketAddr,
    ) -> Result<()> {
        debug!("set_public_tpu_address rpc request received: {public_tpu_addr}");

        meta.with_post_init(|post_init| {
            post_init
                .cluster_info
                .my_contact_info()
                .tpu(Protocol::QUIC)
                .ok_or_else(|| {
                    error!(
                        "The public TPU QUIC address isn't being published. The node is likely in \
                         repair mode. See help for --restricted-repair-only-mode for more \
                         information."
                    );
                    jsonrpc_core::error::Error::internal_error()
                })?;
            post_init
                .cluster_info
                .set_tpu_quic(public_tpu_addr)
                .map_err(|err| {
                    error!("Failed to set public TPU QUIC address to {public_tpu_addr}: {err}");
                    jsonrpc_core::error::Error::internal_error()
                })?;
            let my_contact_info = post_init.cluster_info.my_contact_info();
            warn!(
                "Public TPU addresses set to {:?} (quic)",
                my_contact_info.tpu(Protocol::QUIC),
            );
            Ok(())
        })
    }

    fn set_public_tpu_forwards_address(
        &self,
        meta: Self::Metadata,
        public_tpu_forwards_addr: SocketAddr,
    ) -> Result<()> {
        debug!("set_public_tpu_forwards_address rpc request received: {public_tpu_forwards_addr}");

        meta.with_post_init(|post_init| {
            post_init
                .cluster_info
                .my_contact_info()
                .tpu_forwards(Protocol::QUIC)
                .ok_or_else(|| {
                    error!(
                        "The public TPU Forwards address isn't being published. The node is \
                         likely in repair mode. See help for --restricted-repair-only-mode for \
                         more information."
                    );
                    jsonrpc_core::error::Error::internal_error()
                })?;
            post_init
                .cluster_info
                .set_tpu_forwards_quic(public_tpu_forwards_addr)
                .map_err(|err| {
                    error!(
                        "Failed to set public TPU QUIC address to {public_tpu_forwards_addr}: \
                         {err}"
                    );
                    jsonrpc_core::error::Error::internal_error()
                })?;
            let my_contact_info = post_init.cluster_info.my_contact_info();
            warn!(
                "Public TPU Forwards address set to {:?} (quic)",
                my_contact_info.tpu_forwards(Protocol::QUIC),
            );
            Ok(())
        })
    }

    fn set_public_tvu_address(
        &self,
        meta: Self::Metadata,
        public_tvu_addr: SocketAddr,
    ) -> Result<()> {
        debug!("set_public_tvu_address rpc request received: {public_tvu_addr}");

        meta.with_post_init(|post_init| {
            post_init
                .cluster_info
                .my_contact_info()
                .tvu(Protocol::UDP)
                .ok_or_else(|| {
                    error!(
                        "The public TVU address isn't being published. The node is likely in \
                         repair mode. See help for --restricted-repair-only-mode for more \
                         information."
                    );
                    jsonrpc_core::error::Error::internal_error()
                })?;
            post_init
                .cluster_info
                .set_tvu_socket(public_tvu_addr)
                .map_err(|err| {
                    error!("Failed to set public TVU address to {public_tvu_addr}: {err}");
                    jsonrpc_core::error::Error::internal_error()
                })?;
            let my_contact_info = post_init.cluster_info.my_contact_info();
            warn!(
                "Public TVU addresses set to {:?}",
                my_contact_info.tvu(Protocol::UDP),
            );
            Ok(())
        })
    }

    fn manage_block_production(
        &self,
        meta: Self::Metadata,
        block_production_method: BlockProductionMethod,
        transaction_struct: TransactionStructure,
        num_workers: NonZeroUsize,
        scheduler_pacing: SchedulerPacing,
    ) -> Result<()> {
        debug!("manage_block_production rpc request received");

        if num_workers > BankingStage::max_num_workers() {
            return Err(jsonrpc_core::error::Error::invalid_params(format!(
                "Number of workers ({}) exceeds maximum allowed ({})",
                num_workers,
                BankingStage::max_num_workers()
            )));
        }

        if transaction_struct != TransactionStructure::View {
            warn!("TransactionStructure::Sdk has no effect on block production");
        }

        meta.with_post_init(|post_init| {
            if post_init
                .banking_control_sender
                .try_send(BankingControlMsg::Internal {
                    block_production_method,
                    num_workers,
                    config: SchedulerConfig { scheduler_pacing },
                })
                .is_err()
            {
                error!("Banking stage already switching schedulers");

                return Err(jsonrpc_core::error::Error::internal_error());
            }

            Ok(())
        })
    }

    fn is_generating_snapshots(&self, meta: Self::Metadata) -> Result<bool> {
        if let Some(snapshot_controller) = meta.snapshot_controller() {
            Ok(snapshot_controller.is_generating_snapshots())
        } else {
            Err(jsonrpc_core::error::Error::invalid_params(
                "snapshot_controller unavailable",
            ))
        }
    }

    fn blockstore_purge(&self, meta: Self::Metadata, maximum_purge_slot: Slot) -> Result<()> {
        meta.with_post_init(|post_init| {
            post_init
                .blockstore
                .send_manual_purge_request(maximum_purge_slot)
                .map_err(|err| jsonrpc_core::Error {
                    code: ErrorCode::InvalidRequest,
                    message: format!("{err}"),
                    data: None,
                })
        })
    }
}

impl AdminRpcImpl {
    fn add_authorized_voter_keypair(
        meta: AdminRpcRequestMetadata,
        authorized_voter: Keypair,
    ) -> Result<()> {
        let mut authorized_voter_keypairs = meta.authorized_voter_keypairs.write().unwrap();

        if authorized_voter_keypairs
            .iter()
            .any(|x| x.pubkey() == authorized_voter.pubkey())
        {
            Err(jsonrpc_core::error::Error::invalid_params(
                "Authorized voter already present",
            ))
        } else {
            authorized_voter_keypairs.push(Arc::new(authorized_voter));
            Ok(())
        }
    }

    fn set_identity_keypair(
        meta: AdminRpcRequestMetadata,
        identity_keypair: Keypair,
        require_vote_history: bool,
        mldsa: SetIdentityMlDsaOptions,
    ) -> Result<()> {
        // X1 (artifact T8): ML-DSA identity keys given with the switch.
        let given_mldsa_keys = mldsa
            .mldsa_identity
            .as_deref()
            .map(|key_file| {
                std::iter::once(key_file)
                    .chain(mldsa.mldsa_identity_next.as_deref())
                    .map(|path| {
                        solana_core::mldsa_identity_service::load_identity_key(Path::new(path))
                            .map_err(jsonrpc_core::error::Error::invalid_params)
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        if given_mldsa_keys.is_none() && mldsa.mldsa_identity_next.is_some() {
            return Err(jsonrpc_core::error::Error::invalid_params(
                "a next ML-DSA identity key needs the current one",
            ));
        }
        meta.with_post_init(|post_init| {
            let old_identity = post_init.cluster_info.id();
            let new_identity = identity_keypair.pubkey();
            if old_identity != new_identity {
                let root_bank = post_init.bank_forks.read().unwrap().root_bank();
                let epoch = root_bank.epoch();
                let staked_nodes = root_bank.epoch_staked_nodes(epoch).ok_or_else(|| {
                    error!("Missing epoch stakes for root bank epoch {epoch}");
                    jsonrpc_core::Error::internal_error()
                })?;
                let is_staked =
                    |identity| staked_nodes.get(identity).is_some_and(|stake| *stake > 0);
                if is_staked(&old_identity) && is_staked(&new_identity) {
                    return Err(jsonrpc_core::error::Error::invalid_params(format!(
                        "Changing identity from staked node {old_identity} to staked node \
                         {new_identity} is not supported"
                    )));
                }
            }
            // X1 (artifact T8): every check runs before anything changes; the
            // ML-DSA one after the staked-to-staked refusal (review N4).
            let mldsa_keys = {
                let bank = post_init.bank_forks.read().unwrap().working_bank();
                let given = given_mldsa_keys
                    .as_ref()
                    .map(|keys| {
                        check_keys_against_pinned_anchor(
                            &bank,
                            &new_identity,
                            &post_init.vote_account,
                            keys,
                        )
                    })
                    .transpose()
                    .map_err(jsonrpc_core::error::Error::invalid_params)?;
                if old_identity != new_identity {
                    let configured = match &given {
                        Some(keys) => keys.clone(),
                        None => post_init
                            .cluster_info
                            .mldsa_slot_signer()
                            .read()
                            .unwrap()
                            .as_ref()
                            .map(|signer| signer.keys.clone())
                            .unwrap_or_default(),
                    };
                    match check_mldsa_identity_switch(
                        &bank,
                        &new_identity,
                        &post_init.vote_account,
                        &configured,
                    ) {
                        Ok(()) => (),
                        Err(err) if mldsa.skip_mldsa_identity_check => {
                            warn!("{err}; switching anyway ({SKIP_MLDSA_IDENTITY_CHECK_FLAG})")
                        }
                        Err(err) => {
                            return Err(jsonrpc_core::error::Error::invalid_params(err));
                        }
                    }
                }
                given
            };

            if require_vote_history {
                let should_require_vote_history = {
                    let bank_forks = post_init.bank_forks.read().unwrap();
                    should_require_vote_history_file(
                        &bank_forks.working_bank(),
                        &post_init.vote_account,
                        &identity_keypair.pubkey(),
                    )
                };
                if should_require_vote_history {
                    let _ = VoteHistory::restore(
                        meta.vote_history_storage.as_ref(),
                        &identity_keypair.pubkey(),
                    )
                    .map_err(|err| {
                        jsonrpc_core::error::Error::invalid_params(format!(
                            "Unable to load vote history file for identity {}: {}. The vote \
                             account {} has prior Alpenglow votes. Ensure the vote history file \
                             is present or (dangerous) use --do-not-require-vote-history if you \
                             know what you're doing",
                            identity_keypair.pubkey(),
                            err,
                            post_init.vote_account
                        ))
                    })?;
                }
            }

            // Updaters block until the new key is in effect, so take a copy of the
            // list instead of running them under the lock.
            let notifiers = {
                let notifies = post_init.notifies.read().unwrap();
                notifies
                    .into_iter()
                    .map(|(key, notifier)| (key.clone(), Arc::clone(notifier)))
                    .collect::<Vec<_>>()
            };
            // Bail out rather than switch identity on top of a network layer that
            // may still be running under the old one. Updaters already run at this
            // point keep the new key, so the operator must retry to converge.
            for (key, notifier) in notifiers {
                notifier.update_key(&identity_keypair).map_err(|err| {
                    error!("Error updating network layer keypair: {err} on {key:?}");
                    jsonrpc_core::error::Error {
                        code: ErrorCode::InternalError,
                        message: format!("Failed to apply new identity to {key:?}: {err}"),
                        data: None,
                    }
                })?;
            }

            solana_metrics::set_host_id(new_identity.to_string());
            // Emit the datapoint after updating metrics to emit the new pubkey
            datapoint_info!(
                "validator-set_identity",
                ("old_id", old_identity.to_string(), String),
                ("new_id", new_identity.to_string(), String),
                ("version", solana_version::version!(), String),
            );
            // NF1: the identity and its ML-DSA keys in one step, so the
            // identity service never states the new identity's attestation
            // state with the old keys.
            let mldsa_slot_signer = mldsa_keys.map(|keys| {
                info!(
                    "ML-DSA identity key(s) replaced with the identity ({})",
                    keys.len()
                );
                solana_gossip::cluster_info::MlDsaSlotSigner {
                    keys,
                    vote_account: post_init.vote_account,
                }
            });
            post_init
                .cluster_info
                .set_keypair_and_mldsa_slot_signer(Arc::new(identity_keypair), mldsa_slot_signer);
            post_init
                .votor_event_sender
                .send(VotorEvent::SetIdentity)
                .map_err(|err| jsonrpc_core::error::Error {
                    code: ErrorCode::InternalError,
                    message: format!("Failed to send SetIdentity event: {err}").to_string(),
                    data: None,
                })?;

            warn!("Identity set to {new_identity}");
            Ok(())
        })
    }
}

// Start the Admin RPC interface
pub fn run(ledger_path: &Path, metadata: AdminRpcRequestMetadata) {
    let admin_rpc_path = admin_rpc_path(ledger_path);

    let event_loop = tokio::runtime::Builder::new_multi_thread()
        .thread_name("solAdminRpcEl")
        .worker_threads(3) // Three still seems like a lot, and better than the default of available core count
        .enable_all()
        .build()
        .unwrap();

    Builder::new()
        .name("solAdminRpc".to_string())
        .spawn(move || {
            let mut io = MetaIoHandler::default();
            io.extend_with(AdminRpcImpl.to_delegate());

            let validator_exit = metadata.validator_exit.clone();
            let server = ServerBuilder::with_meta_extractor(io, move |_req: &RequestContext| {
                metadata.clone()
            })
            .event_loop_executor(event_loop.handle().clone())
            .start(&format!("{}", admin_rpc_path.display()));

            match server {
                Err(err) => {
                    warn!("Unable to start admin rpc service: {err:?}");
                }
                Ok(server) => {
                    info!("started admin rpc service!");
                    let close_handle = server.close_handle();
                    validator_exit
                        .write()
                        .unwrap()
                        .register_exit(Box::new(move || {
                            close_handle.close();
                        }));

                    server.wait();
                }
            }
        })
        .unwrap();
}

/// X1 (artifact T8): the ML-DSA options of `setIdentityWithMlDsaOptions`
/// and `setIdentityFromBytesWithMlDsaOptions` (`setIdentity` and
/// `setIdentityFromBytes` run the check with the defaults); omitted fields
/// take their defaults.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SetIdentityMlDsaOptions {
    /// ML-DSA identity key file to switch to together with the identity,
    /// checked like `setMldsaIdentity` against the new identity's anchor.
    /// Without it the keys already configured are kept.
    pub mldsa_identity: Option<String>,
    /// The next ML-DSA identity key file (rotation); needs `mldsa_identity`.
    pub mldsa_identity_next: Option<String>,
    /// Switch even though the configured ML-DSA identity keys do not open
    /// every anchor of the new identity (the node then loses the slots of
    /// that vote account until the anchored key is loaded).
    pub skip_mldsa_identity_check: bool,
}

/// X1 (artifact T8): the `set-identity` flag that overrides
/// [`check_mldsa_identity_switch`].
pub const SKIP_MLDSA_IDENTITY_CHECK_FLAG: &str = "--skip-mldsa-identity-check";

/// X1 (artifact T8): whether `require_mldsa_identity_anchor` is active on
/// `bank`, i.e. whether a retired record made for an identity still anchors
/// it (`blockstore_processor::pinned_anchor_record`).
fn x1_with_retired_anchors(bank: &solana_runtime::bank::Bank) -> bool {
    bank.feature_set
        .is_active(&agave_feature_set::require_mldsa_identity_anchor::id())
}

/// X1 (artifact T8): the record of vote account `vote_account` in `bank`
/// that speaks for `identity`, read as replay reads it
/// (`blockstore_processor::pinned_anchor_record`: active, or the retired
/// record made for it under `require_mldsa_identity_anchor`).
fn x1_vote_account_anchor(
    bank: &solana_runtime::bank::Bank,
    identity: &Pubkey,
    vote_account: &Pubkey,
) -> Option<x1_mldsa_identity::cache::AnchoredKey> {
    use solana_account::ReadableAccount;
    let account = bank.get_account(vote_account)?;
    solana_ledger::blockstore_processor::pinned_anchor_record(
        account.data(),
        identity,
        x1_with_retired_anchors(bank),
    )
    .map(|record| x1_mldsa_identity::cache::AnchoredKey {
        vote_account: *vote_account,
        level: record.level,
        commitment: record.commitment,
    })
}

/// X1 (artifact T8, T1/T2): `identity`'s identity-keyed ML-DSA anchor on
/// `bank`, by the rule the identity service uses for its gossip-side cache
/// (`mldsa_identity_service::onchain_anchors`): the record of the vote
/// account with the most stake for `identity` in the stake snapshots of
/// `bank`'s epoch, the next and the previous; active, or under
/// `require_mldsa_identity_anchor` the retired record made for `identity`.
/// `None` if that account has no record, or no account is staked for
/// `identity` in those epochs. This is the key the committee holds the
/// identity to (FEC signatures, QUIC attestation, repair sessions).
fn pinned_identity_anchor(
    bank: &solana_runtime::bank::Bank,
    identity: &Pubkey,
) -> Option<x1_mldsa_identity::cache::AnchoredKey> {
    let epoch = bank.epoch();
    solana_core::mldsa_identity_service::onchain_anchors(
        &bank.vote_accounts(),
        [Some(epoch), epoch.checked_add(1), epoch.checked_sub(1)]
            .map(|epoch| epoch.and_then(|epoch| bank.epoch_vote_accounts(epoch))),
        x1_with_retired_anchors(bank),
    )
    .remove(identity)
    .and_then(|anchors| anchors.into_iter().next())
}

/// X1 (artifact T8, T1/T2): the ML-DSA anchors that speak for `identity`'s
/// slots on `bank`, without duplicates, in this order:
/// * the identity-keyed anchor ([`pinned_identity_anchor`]);
/// * the record ([`x1_vote_account_anchor`]) of every vote account the stake
///   snapshot of `bank`'s epoch or the next one keys `identity`'s slots by
///   (staked for `identity` in that snapshot), by address: replay checks each
///   slot against the record of the vote account the leader schedule keyed
///   it by (`blockstore_processor::leader_identity_anchors`), so each such
///   account's slots need its own key.
fn x1_staked_identity_anchors(
    bank: &solana_runtime::bank::Bank,
    identity: &Pubkey,
) -> Vec<x1_mldsa_identity::cache::AnchoredKey> {
    let epoch = bank.epoch();
    let mut accounts: Vec<Pubkey> = [Some(epoch), epoch.checked_add(1)]
        .into_iter()
        .flatten()
        .filter_map(|epoch| bank.epoch_vote_accounts(epoch))
        .flat_map(|vote_accounts| {
            vote_accounts
                .iter()
                .filter(|(_, (stake, account))| *stake > 0 && account.node_pubkey() == identity)
                .map(|(address, _)| *address)
        })
        .collect();
    accounts.sort_unstable();
    accounts.dedup();
    let mut anchors: Vec<_> = pinned_identity_anchor(bank, identity).into_iter().collect();
    for account in accounts {
        x1_push_vote_account_anchor(bank, identity, &account, &mut anchors);
    }
    anchors
}

/// X1 (artifact T8): append `vote_account`'s record for `identity`
/// ([`x1_vote_account_anchor`]) to `anchors` unless that account is in it.
fn x1_push_vote_account_anchor(
    bank: &solana_runtime::bank::Bank,
    identity: &Pubkey,
    vote_account: &Pubkey,
    anchors: &mut Vec<x1_mldsa_identity::cache::AnchoredKey>,
) {
    if anchors
        .iter()
        .all(|anchor| anchor.vote_account != *vote_account)
    {
        anchors.extend(x1_vote_account_anchor(bank, identity, vote_account));
    }
}

/// X1 (artifact T8, T1/T2): every ML-DSA anchor a node running as
/// `identity` with vote account `vote_account` must be able to open, on
/// `bank`: [`x1_staked_identity_anchors`], plus the record of
/// `vote_account`, the account the node is configured with, even while it
/// has no epoch stake yet.
fn x1_identity_anchors(
    bank: &solana_runtime::bank::Bank,
    identity: &Pubkey,
    vote_account: &Pubkey,
) -> Vec<x1_mldsa_identity::cache::AnchoredKey> {
    let mut anchors = x1_staked_identity_anchors(bank, identity);
    x1_push_vote_account_anchor(bank, identity, vote_account, &mut anchors);
    anchors
}

/// X1 SIGAUDIT NC6 (`setMldsaIdentity`, and keys given with `setIdentity`):
/// one current and at most one next key. The candidate anchors are those
/// that speak for `identity`'s slots ([`x1_staked_identity_anchors`]: the
/// identity-keyed one, then each vote account staked for it in this or the
/// next epoch's snapshot); only if there is none, the record of
/// `vote_account`, the vote account the node is configured with
/// ([`x1_vote_account_anchor`]; it may have no epoch stake yet). With no
/// candidate any key is accepted. Otherwise one of the keys must open one
/// of the candidates, and the key for the earliest candidate it opens comes
/// first (Review 16 nit 14). Returns the keys in that order.
///
/// Any candidate is enough, so a validator can load the key of its own
/// staked account while another account (more staked, anchored by someone
/// else) holds the identity-keyed anchor. Limit: this does not require a
/// key for every candidate: two keys cannot cover a rotation on one of
/// several accounts anchored with different keys. The broadcast stage logs
/// a slot whose scheduled account's key is not configured; set-identity
/// checks every account ([`check_mldsa_identity_switch`]).
fn check_keys_against_pinned_anchor(
    bank: &solana_runtime::bank::Bank,
    identity: &Pubkey,
    vote_account: &Pubkey,
    keys: &[Arc<x1_mldsa_identity::MlDsaIdentityKeypair>],
) -> std::result::Result<Vec<Arc<x1_mldsa_identity::MlDsaIdentityKeypair>>, String> {
    if keys.is_empty() || keys.len() > 2 {
        return Err(String::from(
            "one current and at most one next ML-DSA identity key",
        ));
    }
    let mut candidates = x1_staked_identity_anchors(bank, identity);
    if candidates.is_empty() {
        candidates.extend(x1_vote_account_anchor(bank, identity, vote_account));
    }
    if candidates.is_empty() {
        return Ok(keys.to_vec());
    }
    // The records found above (active or retired) are matched directly,
    // never looked up again (review S2).
    let Some(position) = candidates.iter().find_map(|anchor| {
        keys.iter()
            .position(|key| anchor.matches(identity, key.level(), key.public_key()))
    }) else {
        return Err(format!(
            "none of the keys opens an ML-DSA identity anchor of {identity} (vote account(s) {})",
            candidates
                .iter()
                .map(|anchor| anchor.vote_account.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    };
    let mut keys = keys.to_vec();
    keys.swap(0, position);
    Ok(keys)
}

/// X1 (artifact T8): whether this node, configured with vote account
/// `vote_account`, may switch to `identity` with the ML-DSA identity keys
/// `keys` configured. Once `enable_mldsa_slot_signatures` and
/// `enable_mldsa_identity_anchor` are active on `bank`, every anchor of
/// `identity` ([`x1_identity_anchors`]: the identity-keyed one, the record of
/// each vote account staked for it in this epoch's or the next epoch's
/// snapshot, and the configured account's record; active, or retired under
/// `require_mldsa_identity_anchor`) needs a configured key that opens it:
/// replay rejects every slot keyed by an anchored account without a
/// signature by that account's anchored key, so a leader without it would
/// build blocks the cluster rejects. Gates off, or no anchor: always
/// allowed. The error names [`SKIP_MLDSA_IDENTITY_CHECK_FLAG`].
fn check_mldsa_identity_switch(
    bank: &solana_runtime::bank::Bank,
    identity: &Pubkey,
    vote_account: &Pubkey,
    keys: &[Arc<x1_mldsa_identity::MlDsaIdentityKeypair>],
) -> std::result::Result<(), String> {
    if !solana_ledger::blockstore_processor::mldsa_slot_signatures_active(bank)
        || !bank
            .feature_set
            .is_active(&agave_feature_set::enable_mldsa_identity_anchor::id())
    {
        return Ok(());
    }
    let unopened: Vec<String> = x1_identity_anchors(bank, identity, vote_account)
        .into_iter()
        .filter(|anchor| {
            !keys
                .iter()
                .any(|key| anchor.matches(identity, key.level(), key.public_key()))
        })
        .map(|anchor| anchor.vote_account.to_string())
        .collect();
    if unopened.is_empty() {
        return Ok(());
    }
    Err(format!(
        "identity {identity} has an ML-DSA identity anchor that none of the configured ML-DSA \
         identity keys opens (vote account(s) {}): the cluster would reject every slot it leads \
         for such a vote account. Give the anchored key with --mldsa-identity, load it first with \
         `authorized-voter set-mldsa-identity`, or use {SKIP_MLDSA_IDENTITY_CHECK_FLAG} to switch \
         anyway",
        unopened.join(", ")
    ))
}

fn admin_rpc_path(ledger_path: &Path) -> PathBuf {
    #[cfg(target_family = "windows")]
    {
        // More information about the wackiness of pipe names over at
        // https://docs.microsoft.com/en-us/windows/win32/ipc/pipe-names
        if let Some(ledger_filename) = ledger_path.file_name() {
            PathBuf::from(format!(
                "\\\\.\\pipe\\{}-admin.rpc",
                ledger_filename.to_string_lossy()
            ))
        } else {
            PathBuf::from("\\\\.\\pipe\\admin.rpc")
        }
    }
    #[cfg(not(target_family = "windows"))]
    {
        ledger_path.join("admin.rpc")
    }
}

// Connect to the Admin RPC interface
pub async fn connect(ledger_path: &Path) -> std::result::Result<gen_client::Client, RpcError> {
    let admin_rpc_path = admin_rpc_path(ledger_path);
    if !admin_rpc_path.exists() {
        Err(RpcError::Client(format!(
            "{} does not exist",
            admin_rpc_path.display()
        )))
    } else {
        ipc::connect::<_, gen_client::Client>(&format!("{}", admin_rpc_path.display())).await
    }
}

// Create a runtime for use by client side admin RPC interface calls
pub fn runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .thread_name("solAdminRpcRt")
        .enable_all()
        // The agave-validator subcommands make few admin RPC calls and block
        // on the results so two workers is plenty
        .worker_threads(2)
        .build()
        .expect("new tokio runtime")
}

#[derive(Default, Deserialize, Clone)]
pub struct StakedNodesOverrides {
    #[serde(deserialize_with = "deserialize_pubkey_map")]
    pub staked_map_id: HashMap<Pubkey, u64>,
}

pub fn deserialize_pubkey_map<'de, D>(des: D) -> std::result::Result<HashMap<Pubkey, u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let container: HashMap<String, u64> = serde::Deserialize::deserialize(des)?;
    let mut container_typed: HashMap<Pubkey, u64> = HashMap::new();
    for (key, value) in container.iter() {
        let typed_key = Pubkey::try_from(key.as_str())
            .map_err(|_| serde::de::Error::invalid_type(serde::de::Unexpected::Map, &"PubKey"))?;
        container_typed.insert(typed_key, *value);
    }
    Ok(container_typed)
}

pub fn load_staked_nodes_overrides(
    path: &String,
) -> std::result::Result<StakedNodesOverrides, Box<dyn error::Error>> {
    debug!("Loading staked nodes overrides configuration from {path}");
    if Path::new(&path).exists() {
        let file = std::fs::File::open(path)?;
        Ok(serde_yaml::from_reader(file)?)
    } else {
        Err(format!("Staked nodes overrides provided '{path}' a non-existing file path.").into())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_snapshots::snapshot_config::SnapshotConfig,
        agave_votor::event::VotorEventSender,
        assert_matches::assert_matches,
        crossbeam_channel::bounded,
        serde_json::Value,
        solana_accounts_db::{
            accounts_db::{ACCOUNTS_DB_CONFIG_FOR_TESTING, AccountsDbConfig},
            accounts_index::AccountSecondaryIndexes,
        },
        solana_core::{
            admin_rpc_post_init::{KeyUpdaterType, KeyUpdaters},
            consensus::tower_storage::NullTowerStorage,
            validator::{Validator, ValidatorConfig, ValidatorTpuConfig},
        },
        solana_gossip::{cluster_info::ClusterInfo, node::Node},
        solana_ledger::{
            blockstore::Blockstore,
            create_new_tmp_ledger,
            genesis_utils::{
                GenesisConfigInfo, create_genesis_config, create_genesis_config_with_leader,
            },
            get_tmp_ledger_path_auto_delete,
        },
        solana_net_utils::{SocketAddrSpace, sockets::bind_to_localhost_unique},
        solana_rpc::rpc::create_validator_exit,
        solana_runtime::{
            bank::{Bank, BankTestConfig},
            bank_forks::BankForks,
            genesis_utils::{ValidatorVoteKeypairs, create_genesis_config_with_vote_accounts},
        },
        std::{collections::HashSet, fs::remove_dir_all, sync::atomic::AtomicBool},
        tokio::sync::mpsc,
    };

    #[derive(Default)]
    struct TestConfig {
        account_indexes: AccountSecondaryIndexes,
        votor_event_sender: Option<VotorEventSender>,
    }

    struct RpcHandler {
        io: MetaIoHandler<AdminRpcRequestMetadata>,
        meta: AdminRpcRequestMetadata,
    }

    impl RpcHandler {
        fn _start() -> Self {
            Self::start_with_config(TestConfig::default())
        }

        fn start_with_config(config: TestConfig) -> Self {
            let keypair = Arc::new(Keypair::new());
            let cluster_info = Arc::new(ClusterInfo::new(
                ContactInfo::new(
                    keypair.pubkey(),
                    solana_time_utils::timestamp(), // wallclock
                    0u16,                           // shred_version
                ),
                keypair,
                SocketAddrSpace::Unspecified,
            ));
            let exit = Arc::new(AtomicBool::new(false));
            let validator_exit = create_validator_exit(exit);
            let (bank_forks, vote_keypair) = new_bank_forks_with_config(BankTestConfig {
                accounts_db_config: AccountsDbConfig {
                    account_indexes: Some(config.account_indexes),
                    ..ACCOUNTS_DB_CONFIG_FOR_TESTING
                },
            });

            let (snapshot_request_sender, _) = bounded(1024);
            let snapshot_controller = Arc::new(SnapshotController::new(
                snapshot_request_sender.clone(),
                SnapshotConfig::default(),
                bank_forks.read().unwrap().root(),
            ));

            let ledger_path = get_tmp_ledger_path_auto_delete!();
            let blockstore = Arc::new(Blockstore::open(ledger_path.path()).unwrap());

            let vote_account = vote_keypair.pubkey();
            let start_progress = Arc::new(RwLock::new(ValidatorStartProgress::default()));
            let repair_whitelist = Arc::new(RwLock::new(HashSet::new()));
            let votor_event_sender = config.votor_event_sender.unwrap_or_else(|| {
                let (votor_event_sender, _) = bounded(1024);
                votor_event_sender
            });
            let meta = AdminRpcRequestMetadata {
                rpc_addr: None,
                start_time: SystemTime::now(),
                start_progress,
                validator_exit,
                validator_exit_backpressure: HashMap::default(),
                authorized_voter_keypairs: Arc::new(RwLock::new(vec![vote_keypair])),
                authorized_voter_bls_keypairs: Arc::default(),
                tower_storage: Arc::new(NullTowerStorage {}),
                vote_history_storage: Arc::new(
                    agave_votor::vote_history_storage::NullVoteHistoryStorage::default(),
                ),
                post_init: Arc::new(RwLock::new(Some(AdminRpcRequestMetadataPostInit {
                    event_system: agave_event_system::EventSystem::stub(),
                    cluster_info,
                    bank_forks,
                    vote_account,
                    repair_whitelist,
                    notifies: Arc::new(RwLock::new(KeyUpdaters::default())),
                    repair_socket: Arc::new(bind_to_localhost_unique().expect("should bind")),
                    outstanding_repair_requests: Arc::<
                        RwLock<repair_service::OutstandingShredRepairs>,
                    >::default(),
                    node: None,
                    banking_control_sender: mpsc::channel(1).0,
                    snapshot_controller,
                    blockstore,
                    votor_event_sender,
                    mldsa_repair_sessions: None,
                }))),
                staked_nodes_overrides: Arc::new(RwLock::new(HashMap::new())),
                rpc_to_plugin_manager_sender: None,
            };
            let mut io = MetaIoHandler::default();
            io.extend_with(AdminRpcImpl.to_delegate());

            Self { io, meta }
        }
    }

    fn new_bank_forks_with_config(
        config: BankTestConfig,
    ) -> (Arc<RwLock<BankForks>>, Arc<Keypair>) {
        let GenesisConfigInfo {
            genesis_config,
            voting_keypair,
            ..
        } = create_genesis_config(1_000_000_000);

        let bank = Bank::new_with_paths_for_tests(&genesis_config, Some(config), vec![], None);
        (BankForks::new_rw_arc(bank), Arc::new(voting_keypair))
    }

    /// X1 SIGAUDIT NC6 / GD8: a BLS keypair file and an ML-DSA identity key
    /// loaded at run time.
    #[test]
    fn test_x1_add_bls_keypair_and_set_mldsa_identity() {
        let RpcHandler { io, meta, .. } = RpcHandler::start_with_config(TestConfig::default());
        let dir = tempfile::tempdir().unwrap();
        let call = |method: &str, params: String| -> Value {
            let request =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
            serde_json::from_str(&io.handle_request_sync(&request, meta.clone()).unwrap()).unwrap()
        };

        let bls_path = dir.path().join("bls.json");
        let bls = solana_bls_signatures::keypair::Keypair::new();
        bls.write_json_file_secret(&bls_path).unwrap();
        let params = format!(r#"["{}"]"#, bls_path.display());
        assert_eq!(
            call("addAuthorizedVoterBls", params.clone())["result"],
            Value::Null
        );
        assert_eq!(meta.authorized_voter_bls_keypairs.read().unwrap().len(), 1);
        assert_eq!(
            meta.authorized_voter_bls_keypairs.read().unwrap()[0].public,
            bls.public
        );
        // A duplicate is refused.
        assert!(call("addAuthorizedVoterBls", params)["error"].is_object());

        let key_path = dir.path().join("mldsa.json");
        let key = x1_mldsa_identity::MlDsaIdentityKeypair::from_seed(
            x1_mldsa_identity::Level::MlDsa44,
            &[3; 32],
        )
        .unwrap();
        key.write_key_file(&key_path, false).unwrap();
        let params = format!(r#"["{}", null]"#, key_path.display());
        assert_eq!(call("setMldsaIdentity", params)["result"], Value::Null);
        let post_init = meta.post_init.read().unwrap();
        let signer = post_init.as_ref().unwrap().cluster_info.mldsa_slot_signer();
        let signer = signer.read().unwrap();
        let signer = signer.as_ref().unwrap();
        assert_eq!(signer.keys.len(), 1);
        assert_eq!(signer.keys[0].public_key(), key.public_key());
        drop(post_init);
        // A missing file is refused.
        let params = format!(r#"["{}", null]"#, dir.path().join("none").display());
        assert!(call("setMldsaIdentity", params)["error"].is_object());
    }

    /// X1 (artifact T8): a level 44 ML-DSA identity key from `seed`.
    fn x1_test_key(seed: u8) -> Arc<x1_mldsa_identity::MlDsaIdentityKeypair> {
        Arc::new(
            x1_mldsa_identity::MlDsaIdentityKeypair::from_seed(
                x1_mldsa_identity::Level::MlDsa44,
                &[seed; 32],
            )
            .unwrap(),
        )
    }

    /// X1 (artifact T8): an identity `node` named by two vote accounts, both
    /// with an ML-DSA identity anchor: `pinned` (staked, and the smaller
    /// address, so it is pinned under either rule: first anchored, or most
    /// staked) anchors `pinned_key`, `other` (unstaked) anchors `other_key`.
    /// The handler's node runs as some other, unstaked identity.
    struct X1AnchoredIdentity {
        rpc: RpcHandler,
        _votor_event_receiver: crossbeam_channel::Receiver<VotorEvent>,
        node: Keypair,
        other: Pubkey,
        pinned_key: Arc<x1_mldsa_identity::MlDsaIdentityKeypair>,
        other_key: Arc<x1_mldsa_identity::MlDsaIdentityKeypair>,
        pinned_key_file: String,
        other_key_file: String,
        dir: tempfile::TempDir,
    }

    impl X1AnchoredIdentity {
        /// The fixture of the type documentation, with the features in
        /// `deactivated` removed from genesis.
        fn new(deactivated: &[Pubkey]) -> Self {
            use solana_runtime::genesis_utils::{anchor_genesis_vote_account, deactivate_features};
            let node = Keypair::new();
            let (mut pinned, mut other) = (Keypair::new(), Keypair::new());
            if other.pubkey() < pinned.pubkey() {
                std::mem::swap(&mut pinned, &mut other);
            }
            let validators = [
                ValidatorVoteKeypairs::new(node.insecure_clone(), pinned, Keypair::new()),
                ValidatorVoteKeypairs::new(node.insecure_clone(), other, Keypair::new()),
            ];
            let pinned = validators[0].vote_keypair.pubkey();
            let other = validators[1].vote_keypair.pubkey();
            let GenesisConfigInfo {
                mut genesis_config, ..
            } = create_genesis_config_with_vote_accounts(
                1_000_000_000,
                &validators,
                vec![1_000_000, 0],
            );
            // `other` gets the rent-exempt minimum, zero under the test
            // genesis's free rent: fund it so the account exists.
            genesis_config.accounts.get_mut(&other).unwrap().lamports = 1_000_000;
            let (pinned_key, other_key) = (x1_test_key(1), x1_test_key(2));
            for (vote, key) in [(&pinned, &pinned_key), (&other, &other_key)] {
                anchor_genesis_vote_account(
                    &mut genesis_config,
                    vote,
                    key.level().as_u8(),
                    key.public_key(),
                )
                .unwrap();
            }
            deactivate_features(&mut genesis_config, &deactivated.to_vec());
            let bank = Bank::new_for_tests(&genesis_config);
            for feature in deactivated {
                assert!(!bank.feature_set.is_active(feature));
            }
            // Under the rule replay uses, `pinned` is the identity's account.
            assert_eq!(
                pinned_identity_anchor(&bank, &node.pubkey())
                    .unwrap()
                    .vote_account,
                pinned
            );
            Self::with_bank(bank, node, other, pinned_key, other_key)
        }

        /// A handler on `bank`, running as some other, unstaked identity,
        /// with the two keys written to files.
        fn with_bank(
            bank: Bank,
            node: Keypair,
            other: Pubkey,
            pinned_key: Arc<x1_mldsa_identity::MlDsaIdentityKeypair>,
            other_key: Arc<x1_mldsa_identity::MlDsaIdentityKeypair>,
        ) -> Self {
            let (votor_event_sender, votor_event_receiver) = bounded(1024);
            let rpc = RpcHandler::start_with_config(TestConfig {
                account_indexes: AccountSecondaryIndexes::default(),
                votor_event_sender: Some(votor_event_sender),
            });
            rpc.meta
                .post_init
                .write()
                .unwrap()
                .as_mut()
                .unwrap()
                .bank_forks = BankForks::new_rw_arc(bank);
            let dir = tempfile::tempdir().unwrap();
            let write = |key: &x1_mldsa_identity::MlDsaIdentityKeypair, name: &str| {
                let path = dir.path().join(name);
                key.write_key_file(&path, false).unwrap();
                path.display().to_string()
            };
            let pinned_key_file = write(&pinned_key, "pinned.json");
            let other_key_file = write(&other_key, "other.json");
            Self {
                rpc,
                _votor_event_receiver: votor_event_receiver,
                node,
                other,
                pinned_key,
                other_key,
                pinned_key_file,
                other_key_file,
                dir,
            }
        }

        fn call(&self, method: &str, params: String) -> Value {
            let request =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
            serde_json::from_str(
                &self
                    .rpc
                    .io
                    .handle_request_sync(&request, self.rpc.meta.clone())
                    .unwrap(),
            )
            .unwrap()
        }

        /// A switch to `node`: `setIdentityFromBytes` (the old three
        /// parameters), or with `mldsa` (JSON options)
        /// `setIdentityFromBytesWithMlDsaOptions`.
        fn switch(&self, mldsa: Option<&str>) -> Value {
            let bytes = format!("{:?}", self.node.to_bytes());
            match mldsa {
                Some(mldsa) => self.call(
                    "setIdentityFromBytesWithMlDsaOptions",
                    format!("[{bytes}, false, false, {mldsa}]"),
                ),
                None => self.call("setIdentityFromBytes", format!("[{bytes}, false, false]")),
            }
        }

        fn post_init<R>(&self, f: impl FnOnce(&AdminRpcRequestMetadataPostInit) -> R) -> R {
            f(self.rpc.meta.post_init.read().unwrap().as_ref().unwrap())
        }

        fn identity(&self) -> Pubkey {
            self.post_init(|post_init| post_init.cluster_info.id())
        }

        fn signer_keys(&self) -> Vec<Vec<u8>> {
            self.post_init(|post_init| {
                post_init
                    .cluster_info
                    .mldsa_slot_signer()
                    .read()
                    .unwrap()
                    .as_ref()
                    .map(|signer| {
                        signer
                            .keys
                            .iter()
                            .map(|key| key.public_key().to_vec())
                            .collect()
                    })
                    .unwrap_or_default()
            })
        }

        fn configure_keys(&self, keys: Vec<Arc<x1_mldsa_identity::MlDsaIdentityKeypair>>) {
            self.post_init(|post_init| {
                post_init.cluster_info.set_mldsa_slot_signer(Some(
                    solana_gossip::cluster_info::MlDsaSlotSigner {
                        keys,
                        vote_account: post_init.vote_account,
                    },
                ))
            })
        }
    }

    /// X1 (artifact T8): with ML-DSA slot signatures active, switching to an
    /// anchored identity is refused unless a configured key opens its
    /// pinned anchor; the error names the override flag. A key that opens
    /// only another vote account's anchor does not count.
    #[test]
    fn test_x1_set_identity_refuses_without_the_anchored_mldsa_key() {
        let fixture = X1AnchoredIdentity::new(&[]);
        let old_identity = fixture.identity();
        // No ML-DSA key configured.
        let response = fixture.switch(None);
        let message = response["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(SKIP_MLDSA_IDENTITY_CHECK_FLAG),
            "{message}"
        );
        assert_eq!(fixture.identity(), old_identity);
        // The key anchored on the other (not pinned) vote account.
        fixture.configure_keys(vec![fixture.other_key.clone()]);
        assert!(fixture.switch(None)["error"].is_object());
        assert!(fixture.switch(Some("{}"))["error"].is_object());
        assert_eq!(fixture.identity(), old_identity);
        // Given with the switch, it is refused too (it does not open the
        // pinned anchor), even with the override, and nothing changes.
        let given = format!(r#"{{"mldsaIdentity": "{}"}}"#, fixture.other_key_file);
        assert!(fixture.switch(Some(&given))["error"].is_object());
        let given = format!(
            r#"{{"mldsaIdentity": "{}", "skipMldsaIdentityCheck": true}}"#,
            fixture.other_key_file
        );
        assert!(fixture.switch(Some(&given))["error"].is_object());
        assert_eq!(fixture.identity(), old_identity);
        assert_eq!(
            fixture.signer_keys(),
            vec![fixture.other_key.public_key().to_vec()]
        );
    }

    /// X1 (artifact T8): the switch succeeds with the anchored key, either
    /// configured already (also as the next key of a rotation) or given with
    /// the switch (then installed as the slot signer, anchored key first).
    #[test]
    fn test_x1_set_identity_with_the_anchored_mldsa_key() {
        let fixture = X1AnchoredIdentity::new(&[]);
        fixture.configure_keys(vec![fixture.other_key.clone(), fixture.pinned_key.clone()]);
        assert_eq!(fixture.switch(None)["result"], Value::Null);
        assert_eq!(fixture.identity(), fixture.node.pubkey());

        let fixture = X1AnchoredIdentity::new(&[]);
        let given = format!(
            r#"{{"mldsaIdentity": "{}", "mldsaIdentityNext": "{}"}}"#,
            fixture.other_key_file, fixture.pinned_key_file
        );
        assert_eq!(fixture.switch(Some(&given))["result"], Value::Null);
        assert_eq!(fixture.identity(), fixture.node.pubkey());
        assert_eq!(
            fixture.signer_keys(),
            vec![
                fixture.pinned_key.public_key().to_vec(),
                fixture.other_key.public_key().to_vec()
            ]
        );
        // A next key without the current one is refused.
        let fixture = X1AnchoredIdentity::new(&[]);
        let given = format!(r#"{{"mldsaIdentityNext": "{}"}}"#, fixture.pinned_key_file);
        assert!(fixture.switch(Some(&given))["error"].is_object());
    }

    /// X1 (artifact T8): `--skip-mldsa-identity-check` switches without the
    /// anchored key.
    #[test]
    fn test_x1_set_identity_skip_mldsa_identity_check() {
        let fixture = X1AnchoredIdentity::new(&[]);
        assert_eq!(
            fixture.switch(Some(r#"{"skipMldsaIdentityCheck": true}"#))["result"],
            Value::Null
        );
        assert_eq!(fixture.identity(), fixture.node.pubkey());
        assert!(fixture.signer_keys().is_empty());
    }

    /// X1 (artifact T8): with `enable_mldsa_slot_signatures` or
    /// `enable_mldsa_identity_anchor` off, the switch is not checked
    /// (unchanged behavior).
    #[test]
    fn test_x1_set_identity_unchecked_with_gates_off() {
        for gate in [
            agave_feature_set::enable_mldsa_slot_signatures::id(),
            agave_feature_set::enable_mldsa_identity_anchor::id(),
        ] {
            let fixture = X1AnchoredIdentity::new(&[gate]);
            assert_eq!(fixture.switch(None)["result"], Value::Null, "{gate}");
            assert_eq!(fixture.identity(), fixture.node.pubkey());
        }
    }

    /// X1 (artifact T8, review S1): `setIdentity` keeps its three
    /// parameters (a fourth is refused, as by the previous version) and runs
    /// the check with the default options; the options go to
    /// `setIdentityWithMlDsaOptions`.
    #[test]
    fn test_x1_set_identity_old_request_shape() {
        let fixture = X1AnchoredIdentity::new(&[]);
        let old_identity = fixture.identity();
        let file = fixture.dir.path().join("identity.json");
        solana_keypair::write_keypair_file(&fixture.node, &file).unwrap();
        let file = file.display();
        let response = fixture.call("setIdentity", format!(r#"["{file}", false, false]"#));
        let message = response["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(SKIP_MLDSA_IDENTITY_CHECK_FLAG),
            "{message}"
        );
        let skip = r#"{"skipMldsaIdentityCheck": true}"#;
        assert_eq!(
            fixture.call(
                "setIdentity",
                format!(r#"["{file}", false, false, {skip}]"#)
            )["error"]["code"],
            ErrorCode::InvalidParams.code()
        );
        assert_eq!(fixture.identity(), old_identity);
        assert_eq!(
            fixture.call(
                "setIdentityWithMlDsaOptions",
                format!(r#"["{file}", false, false, {skip}]"#)
            )["result"],
            Value::Null
        );
        assert_eq!(fixture.identity(), fixture.node.pubkey());
    }

    /// X1 (artifact T8, review S2): vote account `vote` moved its node
    /// identity away from `node`, which keeps a retired record for the key
    /// `node`'s already-scheduled slots need. Under
    /// `require_mldsa_identity_anchor` replay checks those slots against it,
    /// and so do set-identity and `setMldsaIdentity`; without the gate the
    /// identity has no anchor, as in replay. `vote` is staked for `node` in
    /// the epoch's stake snapshot (merged with T1/T2: only then does it
    /// count for `node`), and names another identity in the bank's state.
    #[test]
    fn test_x1_retired_anchor() {
        use {solana_account::WritableAccount, x1_mldsa_program::identity_anchor::AnchorRecord};
        let node = Keypair::new();
        let validators = [ValidatorVoteKeypairs::new(
            node.insecure_clone(),
            Keypair::new(),
            Keypair::new(),
        )];
        let vote = validators[0].vote_keypair.pubkey();
        let GenesisConfigInfo {
            mut genesis_config, ..
        } = create_genesis_config_with_vote_accounts(1_000_000_000, &validators, vec![1_000_000]);
        let (retired_key, wrong_key) = (x1_test_key(5), x1_test_key(6));
        AnchorRecord::genesis(
            retired_key.level().as_u8(),
            retired_key.public_key(),
            &node.pubkey(),
            &vote,
        )
        .unwrap()
        .retire()
        .write_to_vote_account_data(&mut genesis_config.accounts.get_mut(&vote).unwrap().data)
        .unwrap();
        // The bank after `vote`'s node identity moved away from `node` (the
        // identity is the V4 vote state's first field, after the tag).
        let move_away = |bank: Bank| {
            let mut account = bank.get_account(&vote).unwrap();
            account.data_as_mut_slice()[4..36].copy_from_slice(Pubkey::new_unique().as_ref());
            bank.store_account(&vote, &account);
            let identity = *bank.vote_accounts().get(&vote).unwrap().1.node_pubkey();
            assert_ne!(identity, node.pubkey());
            bank
        };
        // Gate off: no anchor.
        let bank = move_away(Bank::new_for_tests(&genesis_config));
        assert!(pinned_identity_anchor(&bank, &node.pubkey()).is_none());
        let fixture = X1AnchoredIdentity::with_bank(
            bank,
            node.insecure_clone(),
            vote,
            retired_key.clone(),
            wrong_key.clone(),
        );
        assert_eq!(fixture.switch(None)["result"], Value::Null);

        solana_runtime::genesis_utils::activate_feature(
            &mut genesis_config,
            agave_feature_set::require_mldsa_identity_anchor::id(),
        );
        let new_fixture = || {
            let bank = move_away(Bank::new_for_tests(&genesis_config));
            assert!(
                bank.feature_set
                    .is_active(&agave_feature_set::require_mldsa_identity_anchor::id())
            );
            assert_eq!(
                pinned_identity_anchor(&bank, &node.pubkey())
                    .unwrap()
                    .vote_account,
                vote
            );
            X1AnchoredIdentity::with_bank(
                bank,
                node.insecure_clone(),
                vote,
                retired_key.clone(),
                wrong_key.clone(),
            )
        };
        let fixture = new_fixture();
        let old_identity = fixture.identity();
        // No key: refused.
        let response = fixture.switch(None);
        let message = response["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(SKIP_MLDSA_IDENTITY_CHECK_FLAG),
            "{message}"
        );
        // A wrong key, configured or given: refused.
        fixture.configure_keys(vec![wrong_key.clone()]);
        assert!(fixture.switch(None)["error"].is_object());
        let given = format!(r#"{{"mldsaIdentity": "{}"}}"#, fixture.other_key_file);
        assert!(fixture.switch(Some(&given))["error"].is_object());
        assert_eq!(fixture.identity(), old_identity);
        // The retired record's key: switched.
        let given = format!(r#"{{"mldsaIdentity": "{}"}}"#, fixture.pinned_key_file);
        assert_eq!(fixture.switch(Some(&given))["result"], Value::Null);
        assert_eq!(fixture.identity(), node.pubkey());

        // setMldsaIdentity as `node`: the wrong key is refused, the retired
        // record's key accepted.
        let fixture = new_fixture();
        fixture.post_init(|post_init| {
            post_init
                .cluster_info
                .set_keypair(Arc::new(node.insecure_clone()))
        });
        let params = format!(r#"["{}", null]"#, fixture.other_key_file);
        assert!(fixture.call("setMldsaIdentity", params)["error"].is_object());
        assert!(fixture.signer_keys().is_empty());
        let params = format!(r#"["{}", null]"#, fixture.pinned_key_file);
        assert_eq!(
            fixture.call("setMldsaIdentity", params)["result"],
            Value::Null
        );
        assert_eq!(
            fixture.signer_keys(),
            vec![retired_key.public_key().to_vec()]
        );
    }

    /// X1 (artifact T8): `setMldsaIdentity` checks the key against the
    /// anchor of the identity's pinned vote account, not of the vote account
    /// the node is configured with.
    #[test]
    fn test_x1_set_mldsa_identity_checks_the_pinned_anchor() {
        let fixture = X1AnchoredIdentity::new(&[]);
        {
            let mut post_init = fixture.rpc.meta.post_init.write().unwrap();
            let post_init = post_init.as_mut().unwrap();
            post_init
                .cluster_info
                .set_keypair(Arc::new(fixture.node.insecure_clone()));
            // Configured with the other (not pinned) account naming the
            // identity, whose anchor `other_key` opens.
            post_init.vote_account = fixture.other;
        }
        let params = format!(r#"["{}", null]"#, fixture.other_key_file);
        assert!(fixture.call("setMldsaIdentity", params)["error"].is_object());
        assert!(fixture.signer_keys().is_empty());
        let params = format!(r#"["{}", null]"#, fixture.pinned_key_file);
        assert_eq!(
            fixture.call("setMldsaIdentity", params)["result"],
            Value::Null
        );
        assert_eq!(
            fixture.signer_keys(),
            vec![fixture.pinned_key.public_key().to_vec()]
        );
    }

    /// X1 (artifact T8, merged with T1/T2): a bank where identity `node` is
    /// named by one vote account per entry of `accounts` (stake, and the
    /// ML-DSA key it is anchored with, if any), plus one staked validator of
    /// another identity. Returns the bank and the vote accounts, in order.
    fn x1_bank_with_vote_accounts(
        node: &Keypair,
        accounts: &[(u64, Option<&Arc<x1_mldsa_identity::MlDsaIdentityKeypair>>)],
    ) -> (Bank, Vec<Pubkey>) {
        let mut validators = vec![ValidatorVoteKeypairs::new_rand()];
        validators.extend(accounts.iter().map(|_| {
            ValidatorVoteKeypairs::new(node.insecure_clone(), Keypair::new(), Keypair::new())
        }));
        let votes: Vec<Pubkey> = validators[1..]
            .iter()
            .map(|validator| validator.vote_keypair.pubkey())
            .collect();
        let GenesisConfigInfo {
            mut genesis_config, ..
        } = create_genesis_config_with_vote_accounts(
            1_000_000_000,
            &validators,
            std::iter::once(1_000_000)
                .chain(accounts.iter().map(|(stake, _)| *stake))
                .collect(),
        );
        for (vote, (stake, key)) in votes.iter().zip(accounts) {
            // An unstaked genesis vote account gets the rent-exempt minimum,
            // which is zero under the test genesis's free rent: fund it so
            // the account exists.
            let account = genesis_config.accounts.get_mut(vote).unwrap();
            if *stake == 0 && account.lamports == 0 {
                account.lamports = 1_000_000;
            }
            if let Some(key) = key {
                solana_runtime::genesis_utils::anchor_genesis_vote_account(
                    &mut genesis_config,
                    vote,
                    key.level().as_u8(),
                    key.public_key(),
                )
                .unwrap();
            }
        }
        (Bank::new_for_tests(&genesis_config), votes)
    }

    /// X1 (artifact T8, merged with T1/T2, C review r2 S2 part 3): replay
    /// checks each slot against the record of the vote account the leader
    /// schedule keyed it by, so set-identity needs a key for every anchored
    /// vote account staked for the identity, not only for the identity-keyed
    /// (most staked) one.
    #[test]
    fn test_x1_set_identity_checks_every_staked_vote_account() {
        let (key_a, key_b) = (x1_test_key(7), x1_test_key(8));
        // The most staked account is unanchored, a smaller staked one is
        // anchored: the identity has no identity-keyed anchor, but the
        // smaller account's slots need `key_a`.
        let node = Keypair::new();
        let (bank, votes) =
            x1_bank_with_vote_accounts(&node, &[(2_000_000, None), (1_000_000, Some(&key_a))]);
        assert!(pinned_identity_anchor(&bank, &node.pubkey()).is_none());
        let fixture = X1AnchoredIdentity::with_bank(
            bank,
            node.insecure_clone(),
            votes[1],
            key_a.clone(),
            key_b.clone(),
        );
        let old_identity = fixture.identity();
        let response = fixture.switch(None);
        let message = response["error"]["message"].as_str().unwrap();
        assert!(message.contains(&votes[1].to_string()), "{message}");
        assert!(!message.contains(&votes[0].to_string()), "{message}");
        fixture.configure_keys(vec![key_b.clone()]);
        assert!(fixture.switch(None)["error"].is_object());
        assert_eq!(fixture.identity(), old_identity);
        fixture.configure_keys(vec![key_a.clone()]);
        assert_eq!(fixture.switch(None)["result"], Value::Null);
        assert_eq!(fixture.identity(), node.pubkey());

        // Two staked accounts anchored with different keys: one key alone
        // does not do, configured or given; both do.
        let node = Keypair::new();
        let (bank, votes) = x1_bank_with_vote_accounts(
            &node,
            &[(1_000_000, Some(&key_a)), (1_000_000, Some(&key_b))],
        );
        let pinned = pinned_identity_anchor(&bank, &node.pubkey())
            .unwrap()
            .vote_account;
        assert!(votes.contains(&pinned));
        let fixture = X1AnchoredIdentity::with_bank(
            bank,
            node.insecure_clone(),
            votes[1],
            key_a.clone(),
            key_b.clone(),
        );
        let old_identity = fixture.identity();
        for key in [&key_a, &key_b] {
            fixture.configure_keys(vec![key.clone()]);
            assert!(fixture.switch(None)["error"].is_object());
        }
        for file in [&fixture.pinned_key_file, &fixture.other_key_file] {
            let given = format!(r#"{{"mldsaIdentity": "{file}"}}"#);
            assert!(fixture.switch(Some(&given))["error"].is_object());
        }
        assert_eq!(fixture.identity(), old_identity);
        let given = format!(
            r#"{{"mldsaIdentity": "{}", "mldsaIdentityNext": "{}"}}"#,
            fixture.pinned_key_file, fixture.other_key_file
        );
        assert_eq!(fixture.switch(Some(&given))["result"], Value::Null);
        assert_eq!(fixture.identity(), node.pubkey());
        // The identity-keyed account's key comes first.
        let pinned_key = if pinned == votes[0] { &key_a } else { &key_b };
        assert_eq!(fixture.signer_keys()[0], pinned_key.public_key().to_vec());
    }

    /// X1 (artifact T8, combined review S1): a fixture on `bank` running as
    /// `node` with vote account `vote_account` configured, and `key` written
    /// to a third key file, whose path is returned.
    fn x1_running_as(
        bank: Bank,
        node: &Keypair,
        vote_account: Pubkey,
        keys: [&Arc<x1_mldsa_identity::MlDsaIdentityKeypair>; 3],
        run_as_node: bool,
    ) -> (X1AnchoredIdentity, String) {
        let fixture = X1AnchoredIdentity::with_bank(
            bank,
            node.insecure_clone(),
            vote_account,
            keys[0].clone(),
            keys[1].clone(),
        );
        {
            let mut post_init = fixture.rpc.meta.post_init.write().unwrap();
            let post_init = post_init.as_mut().unwrap();
            if run_as_node {
                post_init
                    .cluster_info
                    .set_keypair(Arc::new(node.insecure_clone()));
            }
            post_init.vote_account = vote_account;
        }
        let path = fixture.dir.path().join("third.json");
        keys[2].write_key_file(&path, false).unwrap();
        let path = path.display().to_string();
        (fixture, path)
    }

    /// X1 (artifact T8, combined review S1, case 1): another account `x`,
    /// more staked for the identity and anchored with someone else's key,
    /// holds the identity-keyed anchor. The validator can still load the key
    /// of its own staked account `v` (replay needs it for `v`'s slots), also
    /// with a next key, and switch to the identity with it given and the
    /// override; without the override the switch names `x`.
    #[test]
    fn test_x1_set_mldsa_identity_accepts_a_staked_accounts_key() {
        let (key_v, key_x, key_next) = (x1_test_key(11), x1_test_key(12), x1_test_key(13));
        let node = Keypair::new();
        let new_bank = || {
            x1_bank_with_vote_accounts(
                &node,
                &[(2_000_000, Some(&key_x)), (1_000_000, Some(&key_v))],
            )
        };
        let (bank, votes) = new_bank();
        let (x, v) = (votes[0], votes[1]);
        assert_eq!(
            pinned_identity_anchor(&bank, &node.pubkey())
                .unwrap()
                .vote_account,
            x
        );
        let (fixture, next_file) = x1_running_as(bank, &node, v, [&key_v, &key_x, &key_next], true);
        // A key that opens no anchor of the identity: refused.
        let params = format!(r#"["{next_file}", null]"#);
        assert!(fixture.call("setMldsaIdentity", params)["error"].is_object());
        assert!(fixture.signer_keys().is_empty());
        // `v`'s key, alone or with a next key given first: accepted, `v`'s
        // key first.
        let params = format!(r#"["{}", null]"#, fixture.pinned_key_file);
        assert_eq!(
            fixture.call("setMldsaIdentity", params)["result"],
            Value::Null
        );
        assert_eq!(fixture.signer_keys(), vec![key_v.public_key().to_vec()]);
        let params = format!(r#"["{next_file}", "{}"]"#, fixture.pinned_key_file);
        assert_eq!(
            fixture.call("setMldsaIdentity", params)["result"],
            Value::Null
        );
        assert_eq!(
            fixture.signer_keys(),
            vec![key_v.public_key().to_vec(), key_next.public_key().to_vec()]
        );

        // set-identity with `v`'s key given: refused for `x`, switched with
        // the override.
        // (A new bank has new vote accounts.)
        let (bank, votes) = new_bank();
        let (x, v) = (votes[0], votes[1]);
        let (fixture, _) = x1_running_as(bank, &node, v, [&key_v, &key_x, &key_next], false);
        let old_identity = fixture.identity();
        let given = format!(r#"{{"mldsaIdentity": "{}"}}"#, fixture.pinned_key_file);
        let response = fixture.switch(Some(&given));
        let message = response["error"]["message"].as_str().unwrap();
        assert!(message.contains(&x.to_string()), "{message}");
        assert!(!message.contains(&v.to_string()), "{message}");
        assert_eq!(fixture.identity(), old_identity);
        let given = format!(
            r#"{{"mldsaIdentity": "{}", "skipMldsaIdentityCheck": true}}"#,
            fixture.pinned_key_file
        );
        assert_eq!(fixture.switch(Some(&given))["result"], Value::Null);
        assert_eq!(fixture.identity(), node.pubkey());
        assert_eq!(fixture.signer_keys(), vec![key_v.public_key().to_vec()]);
    }

    /// X1 (artifact T8, combined review S1, case 2): the most staked account
    /// `a` is unanchored and the node is configured with it; a smaller staked
    /// account `b` is anchored. `setMldsaIdentity` checks `b`'s record: a
    /// wrong key is refused, `b`'s key accepted.
    #[test]
    fn test_x1_set_mldsa_identity_checks_a_smaller_staked_account() {
        let (key_b, key_wrong, key_unused) = (x1_test_key(14), x1_test_key(15), x1_test_key(16));
        let node = Keypair::new();
        let (bank, votes) =
            x1_bank_with_vote_accounts(&node, &[(2_000_000, None), (1_000_000, Some(&key_b))]);
        assert!(pinned_identity_anchor(&bank, &node.pubkey()).is_none());
        let (fixture, _) = x1_running_as(
            bank,
            &node,
            votes[0],
            [&key_b, &key_wrong, &key_unused],
            true,
        );
        let params = format!(r#"["{}", null]"#, fixture.other_key_file);
        let response = fixture.call("setMldsaIdentity", params);
        let message = response["error"]["message"].as_str().unwrap();
        assert!(message.contains(&votes[1].to_string()), "{message}");
        assert!(fixture.signer_keys().is_empty());
        let params = format!(r#"["{}", null]"#, fixture.pinned_key_file);
        assert_eq!(
            fixture.call("setMldsaIdentity", params)["result"],
            Value::Null
        );
        assert_eq!(fixture.signer_keys(), vec![key_b.public_key().to_vec()]);
    }

    /// X1 (artifact T8, merged with T1/T2, C review r2 S2 part 3): an
    /// anchored vote account with no epoch stake yet gives its identity no
    /// identity-keyed anchor; when the node is configured with it,
    /// `setMldsaIdentity` and set-identity check its record instead.
    #[test]
    fn test_x1_set_mldsa_identity_falls_back_to_the_configured_vote_account() {
        let (key_a, key_b) = (x1_test_key(9), x1_test_key(10));
        let node = Keypair::new();
        let (bank, votes) = x1_bank_with_vote_accounts(&node, &[(0, Some(&key_a))]);
        assert!(pinned_identity_anchor(&bank, &node.pubkey()).is_none());
        assert_eq!(
            x1_identity_anchors(&bank, &node.pubkey(), &votes[0])
                .iter()
                .map(|anchor| anchor.vote_account)
                .collect::<Vec<_>>(),
            votes
        );
        let fixture = X1AnchoredIdentity::with_bank(
            bank,
            node.insecure_clone(),
            votes[0],
            key_a.clone(),
            key_b.clone(),
        );
        let configure_vote_account = |vote_account| {
            fixture
                .rpc
                .meta
                .post_init
                .write()
                .unwrap()
                .as_mut()
                .unwrap()
                .vote_account = vote_account
        };
        // set-identity, configured with that account: its key is needed.
        configure_vote_account(votes[0]);
        let old_identity = fixture.identity();
        assert!(fixture.switch(None)["error"].is_object());
        fixture.configure_keys(vec![key_b.clone()]);
        assert!(fixture.switch(None)["error"].is_object());
        assert_eq!(fixture.identity(), old_identity);
        fixture.configure_keys(vec![key_a.clone()]);
        assert_eq!(fixture.switch(None)["result"], Value::Null);
        assert_eq!(fixture.identity(), node.pubkey());

        // setMldsaIdentity as `node`: the wrong key is refused, the
        // account's key accepted.
        fixture.configure_keys(Vec::new());
        let params = format!(r#"["{}", null]"#, fixture.other_key_file);
        assert!(fixture.call("setMldsaIdentity", params)["error"].is_object());
        assert!(fixture.signer_keys().is_empty());
        let params = format!(r#"["{}", null]"#, fixture.pinned_key_file);
        assert_eq!(
            fixture.call("setMldsaIdentity", params)["result"],
            Value::Null
        );
        assert_eq!(fixture.signer_keys(), vec![key_a.public_key().to_vec()]);
        // Configured with a vote account that holds no record for `node`
        // (and none staked for it is anchored), any key is accepted.
        configure_vote_account(Pubkey::new_unique());
        let params = format!(r#"["{}", null]"#, fixture.other_key_file);
        assert_eq!(
            fixture.call("setMldsaIdentity", params)["result"],
            Value::Null
        );
    }

    // This test checks that the rpc call to `set_identity` works a expected with
    // Bank but without validator.
    #[test]
    fn test_set_identity() {
        let (votor_event_sender, votor_event_receiver) = bounded(1024);
        let rpc = RpcHandler::start_with_config(TestConfig {
            account_indexes: AccountSecondaryIndexes::default(),
            votor_event_sender: Some(votor_event_sender),
        });

        let RpcHandler { io, meta, .. } = rpc;

        let expected_validator_id = Keypair::new();
        let validator_id_bytes = format!("{:?}", expected_validator_id.to_bytes());

        let set_id_request = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"setIdentityFromBytes","params":[{validator_id_bytes}, false, false]}}"#,
        );
        let response = io.handle_request_sync(&set_id_request, meta.clone());
        let actual_parsed_response: Value =
            serde_json::from_str(&response.expect("actual response"))
                .expect("actual response deserialization");

        let expected_parsed_response: Value = serde_json::from_str(
            r#"{
                "id": 1,
                "jsonrpc": "2.0",
                "result": null
            }"#,
        )
        .expect("Failed to parse expected response");
        assert_eq!(actual_parsed_response, expected_parsed_response);

        let contact_info_request =
            r#"{"jsonrpc":"2.0","id":1,"method":"contactInfo","params":[]}"#.to_string();
        let response = io.handle_request_sync(&contact_info_request, meta.clone());
        let parsed_response: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");
        let actual_validator_id = parsed_response["result"]["id"]
            .as_str()
            .expect("Expected a string");
        assert_eq!(
            actual_validator_id,
            expected_validator_id.pubkey().to_string()
        );
        let event = votor_event_receiver
            .recv()
            .expect("Failed to receive SetIdentity event");
        assert_matches!(event, VotorEvent::SetIdentity);
    }

    #[test]
    fn test_set_identity_rejects_staked_to_staked_transition() {
        let rpc = RpcHandler::_start();
        let validators = [
            ValidatorVoteKeypairs::new_rand(),
            ValidatorVoteKeypairs::new_rand(),
        ];
        let old_identity = validators[0].node_keypair.pubkey();
        let GenesisConfigInfo { genesis_config, .. } =
            create_genesis_config_with_vote_accounts(1_000_000_000, &validators, vec![1, 1]);
        let bank = Bank::new_for_tests(&genesis_config);
        {
            let mut post_init = rpc.meta.post_init.write().unwrap();
            let post_init = post_init.as_mut().unwrap();
            post_init
                .cluster_info
                .set_keypair(Arc::new(validators[0].node_keypair.insecure_clone()));
            post_init.bank_forks = BankForks::new_rw_arc(bank);
        }

        assert_matches!(
            AdminRpcImpl::set_identity_keypair(
                rpc.meta.clone(),
                validators[1].node_keypair.insecure_clone(),
                false,
                SetIdentityMlDsaOptions::default(),
            ),
            Err(jsonrpc_core::Error {
                code: ErrorCode::InvalidParams,
                ..
            })
        );
        assert_eq!(
            rpc.meta
                .post_init
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
                .cluster_info
                .id(),
            old_identity
        );
    }

    #[test]
    fn test_vat_status() {
        let rpc = RpcHandler::_start();
        let RpcHandler { io, meta, .. } = rpc;
        let post_init = meta.post_init.read().unwrap().clone().unwrap();
        let bank = post_init.bank_forks.read().unwrap().root_bank();
        let current_epoch = bank.epoch();
        let epoch_vote_accounts = bank.epoch_vote_accounts(current_epoch).unwrap();
        let expected_in_vat = epoch_vote_accounts.contains_key(&post_init.vote_account);
        let expected_stake = epoch_vote_accounts
            .get(&post_init.vote_account)
            .map(|(stake, _vote_account)| *stake)
            .unwrap_or_default();

        let request =
            r#"{"jsonrpc":"2.0","id":1,"method":"validatorAdmissionTicketStatus","params":[]}"#;
        let response = io.handle_request_sync(request, meta.clone());
        let result: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");
        let status: AdminRpcValidatorAdmissionTicketStatus =
            serde_json::from_value(result["result"].clone()).unwrap();

        assert_eq!(status.vote_account, post_init.vote_account);
        assert!(status.voting_enabled);
        assert_eq!(status.current_epoch, current_epoch);
        assert_eq!(status.in_current_epoch_vat, expected_in_vat);
        assert_eq!(status.current_epoch_vote_account_stake, expected_stake);
        assert_eq!(
            status.current_epoch_vote_accounts,
            epoch_vote_accounts.len()
        );
    }

    struct TestValidatorWithAdminRpc {
        meta: AdminRpcRequestMetadata,
        io: MetaIoHandler<AdminRpcRequestMetadata>,
        validator_ledger_path: PathBuf,
        /// Kept alive for the lifetime of the test: `set_identity` reaches into
        /// live network services, which are gone once the validator is dropped.
        /// `Option` only so `Drop` can call the consuming `close()`.
        validator: Option<Validator>,
    }

    impl TestValidatorWithAdminRpc {
        fn new() -> Self {
            let leader_keypair = Keypair::new();
            let leader_node = Node::new_localhost_with_pubkey(&leader_keypair.pubkey());

            let validator_keypair = Keypair::new();
            let validator_node = Node::new_localhost_with_pubkey(&validator_keypair.pubkey());
            let genesis_config =
                create_genesis_config_with_leader(10_000, &leader_keypair.pubkey(), 1000)
                    .genesis_config;
            let (validator_ledger_path, _blockhash) = create_new_tmp_ledger!(&genesis_config);

            let voting_keypair = Arc::new(Keypair::new());
            let voting_pubkey = voting_keypair.pubkey();
            let authorized_voter_keypairs = Arc::new(RwLock::new(vec![voting_keypair]));
            let validator_config = ValidatorConfig {
                rpc_addrs: Some((
                    validator_node.info.rpc().unwrap(),
                    validator_node.info.rpc_pubsub().unwrap(),
                )),
                ..ValidatorConfig::default_for_test()
            };
            let start_progress = Arc::new(RwLock::new(ValidatorStartProgress::default()));

            let post_init = Arc::new(RwLock::new(None));
            let meta = AdminRpcRequestMetadata {
                rpc_addr: validator_config.rpc_addrs.map(|(rpc_addr, _)| rpc_addr),
                start_time: SystemTime::now(),
                start_progress: start_progress.clone(),
                validator_exit: validator_config.validator_exit.clone(),
                validator_exit_backpressure: HashMap::default(),
                authorized_voter_keypairs: authorized_voter_keypairs.clone(),
                authorized_voter_bls_keypairs: Arc::default(),
                tower_storage: Arc::new(NullTowerStorage {}),
                vote_history_storage: Arc::new(
                    agave_votor::vote_history_storage::NullVoteHistoryStorage::default(),
                ),
                post_init: post_init.clone(),
                staked_nodes_overrides: Arc::new(RwLock::new(HashMap::new())),
                rpc_to_plugin_manager_sender: None,
            };

            let validator = Validator::new(
                validator_node,
                Arc::new(validator_keypair),
                &validator_ledger_path,
                &voting_pubkey,
                authorized_voter_keypairs,
                vec![leader_node.info],
                &validator_config,
                None, // rpc_to_plugin_manager_receiver
                start_progress.clone(),
                SocketAddrSpace::Unspecified,
                ValidatorTpuConfig::new_for_tests(),
                post_init.clone(),
                None,
            )
            .expect("assume successful validator start");
            assert_eq!(
                *start_progress.read().unwrap(),
                ValidatorStartProgress::Running
            );
            let post_init = post_init.read().unwrap();

            assert!(post_init.is_some());
            let post_init = post_init.as_ref().unwrap();
            let notifies = post_init.notifies.read().unwrap();
            let updater_keys: HashSet<KeyUpdaterType> =
                notifies.into_iter().map(|(key, _)| key.clone()).collect();
            assert_eq!(
                updater_keys,
                HashSet::from_iter(vec![
                    KeyUpdaterType::Tpu,
                    KeyUpdaterType::TpuForwards,
                    KeyUpdaterType::TpuVote,
                    KeyUpdaterType::Forward,
                    KeyUpdaterType::RpcService,
                    KeyUpdaterType::Votor,
                    KeyUpdaterType::VotorPeerListService,
                ])
            );
            let mut io = MetaIoHandler::default();
            io.extend_with(AdminRpcImpl.to_delegate());
            Self {
                meta,
                io,
                validator_ledger_path,
                validator: Some(validator),
            }
        }

        fn handle_request(&self, request: &str) -> Option<String> {
            self.io.handle_request_sync(request, self.meta.clone())
        }
    }

    impl Drop for TestValidatorWithAdminRpc {
        fn drop(&mut self) {
            self.validator
                .take()
                .expect("validator is only taken here")
                .close();
            remove_dir_all(self.validator_ledger_path.clone()).unwrap();
        }
    }

    #[test]
    fn test_no_post_init_no_snapshot_controller() {
        let validator_exit = create_validator_exit(Arc::new(AtomicBool::new(false)));
        let voting_keypair = Arc::new(Keypair::new());
        let authorized_voter_keypairs = Arc::new(RwLock::new(vec![voting_keypair]));
        let start_progress = Arc::new(RwLock::new(ValidatorStartProgress::default()));

        let post_init = Arc::new(RwLock::new(None));
        let meta = AdminRpcRequestMetadata {
            rpc_addr: None,
            start_time: SystemTime::now(),
            start_progress: start_progress.clone(),
            validator_exit,
            validator_exit_backpressure: HashMap::default(),
            authorized_voter_keypairs: authorized_voter_keypairs.clone(),
            authorized_voter_bls_keypairs: Arc::default(),
            tower_storage: Arc::new(NullTowerStorage {}),
            vote_history_storage: Arc::new(
                agave_votor::vote_history_storage::NullVoteHistoryStorage::default(),
            ),
            post_init: post_init.clone(),
            staked_nodes_overrides: Arc::new(RwLock::new(HashMap::new())),
            rpc_to_plugin_manager_sender: None,
        };

        let snapshot_controller = meta.snapshot_controller();
        assert!(snapshot_controller.is_none());
    }

    // This test checks that `set_identity` call works with working validator and client.
    #[test]
    fn test_set_identity_with_validator() {
        let test_validator = TestValidatorWithAdminRpc::new();
        let expected_validator_id = Keypair::new();
        let validator_id_bytes = format!("{:?}", expected_validator_id.to_bytes());

        let set_id_request = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"setIdentityFromBytes","params":[{validator_id_bytes}, false, false]}}"#,
        );
        let response = test_validator.handle_request(&set_id_request);
        let actual_parsed_response: Value =
            serde_json::from_str(&response.expect("actual response"))
                .expect("actual response deserialization");

        let expected_parsed_response: Value = serde_json::from_str(
            r#"{
                "id": 1,
                "jsonrpc": "2.0",
                "result": null
            }"#,
        )
        .expect("Failed to parse expected response");
        assert_eq!(actual_parsed_response, expected_parsed_response);

        let contact_info_request =
            r#"{"jsonrpc":"2.0","id":1,"method":"contactInfo","params":[]}"#.to_string();
        let response = test_validator.handle_request(&contact_info_request);
        let parsed_response: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");
        let actual_validator_id = parsed_response["result"]["id"]
            .as_str()
            .expect("Expected a string");
        assert_eq!(
            actual_validator_id,
            expected_validator_id.pubkey().to_string()
        );

        let contact_info_request =
            r#"{"jsonrpc":"2.0","id":1,"method":"exit","params":[]}"#.to_string();
        let exit_response = test_validator.handle_request(&contact_info_request);
        let actual_parsed_response: Value =
            serde_json::from_str(&exit_response.expect("actual response"))
                .expect("actual response deserialization");
        assert_eq!(actual_parsed_response, expected_parsed_response);
    }

    #[test]
    fn test_is_generating_snapshots() {
        // Test with snapshots enabled
        let rpc = RpcHandler::start_with_config(TestConfig::default());
        let RpcHandler { io, meta, .. } = rpc;

        let request = r#"{"jsonrpc":"2.0","id":1,"method":"isGeneratingSnapshots","params":[]}"#;
        let response = io.handle_request_sync(request, meta.clone());
        let result: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");

        // Should return a boolean result indicating if snapshots are being generated
        assert!(result["result"].is_boolean());
        // Verify that snapshots are being generated since the test setup includes a snapshot controller
        assert!(result["result"].as_bool().unwrap());
    }

    #[test]
    fn test_is_generating_snapshots_no_controller() {
        // Test with snapshots enabled
        let rpc = RpcHandler::start_with_config(TestConfig::default());
        let RpcHandler { io, .. } = rpc;

        // Test with no post_init (snapshot_controller unavailable)
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"isGeneratingSnapshots","params":[]}"#;
        let validator_exit = create_validator_exit(Arc::new(AtomicBool::new(false)));
        let authorized_voter_keypairs = Arc::new(RwLock::new(vec![Arc::new(Keypair::new())]));
        let start_progress = Arc::new(RwLock::new(ValidatorStartProgress::default()));

        let meta_no_post_init = AdminRpcRequestMetadata {
            rpc_addr: None,
            start_time: SystemTime::now(),
            start_progress,
            validator_exit,
            validator_exit_backpressure: HashMap::default(),
            authorized_voter_keypairs,
            authorized_voter_bls_keypairs: Arc::default(),
            tower_storage: Arc::new(NullTowerStorage {}),
            vote_history_storage: Arc::new(
                agave_votor::vote_history_storage::NullVoteHistoryStorage::default(),
            ),
            post_init: Arc::new(RwLock::new(None)),
            staked_nodes_overrides: Arc::new(RwLock::new(HashMap::new())),
            rpc_to_plugin_manager_sender: None,
        };

        let response = io.handle_request_sync(request, meta_no_post_init);
        let result: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");

        // Should return an error when snapshot_controller is unavailable
        assert!(result["error"].is_object());
        assert_eq!(
            result["error"]["message"].as_str().unwrap(),
            "snapshot_controller unavailable"
        );
    }
}
