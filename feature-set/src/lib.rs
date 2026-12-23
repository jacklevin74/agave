#![cfg(feature = "agave-unstable-api")]

use {
    ahash::{AHashMap, AHashSet},
    solana_epoch_schedule::EpochSchedule,
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    solana_sha256_hasher::Hasher,
    solana_svm_feature_set::SVMFeatureSet,
    std::sync::LazyLock,
};

/// A snapshot of features for faster access without a hash lookup.
/// It should contain only features that have not been activated on
/// all clusters.
/// The order of fields should match the declaration order in
/// [`FEATURE_NAMES`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct FeatureSnapshot {
    pub blake3_syscall_enabled: bool,
    pub disable_fees_sysvar: bool,
    pub stake_raise_minimum_delegation_to_1_sol: bool,
    pub disable_deploy_of_alloc_free_syscall: bool,
    pub enable_bpf_loader_set_authority_checked_ix: bool,
    pub enable_alt_bn128_syscall: bool,
    pub simplify_alt_bn128_syscall_error_codes: bool,
    pub enable_big_mod_exp_syscall: bool,
    pub remove_bpf_loader_incorrect_program_id: bool,
    pub virtual_address_space_adjustments: bool,
    pub account_data_direct_mapping: bool,
    pub last_restart_slot_sysvar: bool,
    pub enable_poseidon_syscall: bool,
    pub remaining_compute_units_syscall_enabled: bool,
    pub enable_alt_bn128_compression_syscall: bool,
    pub get_sysvar_syscall_enabled: bool,
    pub enable_get_epoch_stake_syscall: bool,
    pub move_stake_and_move_lamports_ixs: bool,
    pub move_precompile_verification_to_svm: bool,
    pub deprecate_legacy_vote_ixs: bool,
    pub disable_sbpf_v0_execution: bool,
    pub reenable_sbpf_v0_execution: bool,
    pub disable_sbpf_v0_v1_v2_deployment: bool,
    pub deplete_cu_meter_on_vm_failure: bool,
    pub fix_alt_bn128_multiplication_input_length: bool,
    pub formalize_loaded_transaction_data_size: bool,
    pub alpenglow: bool,
    pub alpenglow_fast_leader_handover: bool,
    pub disable_zk_elgamal_proof_program: bool,
    pub reenable_zk_elgamal_proof_program: bool,
    pub raise_block_limits_to_100m: bool,
    pub raise_cpi_nesting_limit_to_8: bool,
    pub provide_instruction_data_offset_in_vm_r2: bool,
    pub create_account_allow_prefund: bool,
    pub increase_cpi_account_info_limit: bool,
    pub poseidon_enforce_padding: bool,
    pub fix_alt_bn128_pairing_length_check: bool,
    pub alt_bn128_little_endian: bool,
    pub bls_pubkey_management_in_vote_account: bool,
    pub relax_programdata_account_check_migration: bool,
    pub enable_alt_bn128_g2_syscalls: bool,
    pub custom_commission_collector: bool,
    pub set_lamports_per_byte_to_6333: bool,
    pub set_lamports_per_byte_to_5080: bool,
    pub set_lamports_per_byte_to_2575: bool,
    pub set_lamports_per_byte_to_1322: bool,
    pub block_revenue_sharing: bool,
    pub vote_account_initialize_v2: bool,
    pub direct_account_pointers_in_program_input: bool,
    pub enable_sha512_syscall: bool,
    pub relax_post_exec_min_balance_check: bool,
    pub relax_fee_payer_constraint: bool,
    pub remove_inactive_stakes: bool,
    pub loader_v3_set_program_data_to_elf_length: bool,
    pub early_instruction_trace_overflow_detection: bool,
    pub unbound_loader_v3_instruction_data: bool,
    pub pass_input_metadata_in_vm_r3_r5: bool,
    pub secp256r1_syscall_enabled: bool,
    pub single_program_runtime_environment: bool,
    pub loader_v3_allow_prefunded_programdata: bool,
    pub core_bpf_hash_validation: bool,
    pub loader_v3_remove_extend_program: bool,
    pub remove_runtime_float_ops: bool,
    pub replace_ata_with_p_ata: bool,
    pub increase_tx_v1_account_lock_limit: bool,
    pub invoke_signed_v2: bool,
    pub loaderv3_programdata_size_floor: bool,
    // X1
    pub enable_tx_v1: bool,
    pub enable_tx_v2: bool,
    pub enable_tx_v1_8k: bool,
    pub enable_tx_v1_12k: bool,
    pub enable_x1_tx_v1_fees: bool,
    pub enable_mldsa_verify_syscall: bool,
    pub enable_mldsa_87: bool,
    pub enable_mldsa_identity_anchor: bool,
    pub enable_mldsa_anchor_authority: bool,
    pub require_mldsa_identity_anchor: bool,
    pub disable_classical_signature_verifiers: bool,
    pub require_mldsa_stake_authority: bool,
    pub require_mldsa_rekey_signature: bool,
    pub require_mldsa_transaction_signers: bool,
    pub disable_classical_zk_elgamal_proof: bool,
    pub disable_classical_curve_syscalls: bool,
}

impl FeatureSnapshot {
    /// X1: whether v1 (SIMD-0385) transactions are accepted at all: only with
    /// both `enable_tx_v1` and `enable_x1_tx_v1_fees` active. Without the X1
    /// v1 fee rules a v1 message would be priced from its compute-budget
    /// instructions while it executes with its `TransactionConfig` limit
    /// (underpriced), so the fee-gate ordering is enforced here rather than
    /// only in the activation docs. Every v1 acceptance check (bank
    /// `verify_transaction`, `check_transactions`, sigverify, RPC) uses this;
    /// the v1 block byte budget follows `enable_tx_v1` alone.
    pub fn accepts_tx_v1(&self) -> bool {
        self.enable_tx_v1 && self.enable_x1_tx_v1_fees
    }

    /// X1: v2 transactions (SIMD-0759, typed signatures) are accepted only with
    /// both `enable_tx_v2` and `enable_x1_tx_v1_fees` active, so v2 cannot be
    /// admitted without v1/v2 fee pricing.
    pub fn accepts_tx_v2(&self) -> bool {
        self.enable_tx_v2 && self.enable_x1_tx_v1_fees
    }

    /// X1: the serialized size cap of a transaction of the given kind under
    /// these gates ([`max_transaction_size`]).
    pub fn max_transaction_size(&self, is_v1_or_v2: bool) -> usize {
        max_transaction_size(is_v1_or_v2, self.enable_tx_v1_8k, self.enable_tx_v1_12k)
    }
}

impl From<&AHashMap<Pubkey, u64>> for FeatureSnapshot {
    fn from(active: &AHashMap<Pubkey, u64>) -> Self {
        let is_active = |feature_id: &Pubkey| active.contains_key(feature_id);
        Self {
            blake3_syscall_enabled: is_active(&blake3_syscall_enabled::ID),
            disable_fees_sysvar: is_active(&disable_fees_sysvar::ID),
            stake_raise_minimum_delegation_to_1_sol: is_active(
                &stake_raise_minimum_delegation_to_1_sol::ID,
            ),
            disable_deploy_of_alloc_free_syscall: is_active(
                &disable_deploy_of_alloc_free_syscall::ID,
            ),
            enable_bpf_loader_set_authority_checked_ix: is_active(
                &enable_bpf_loader_set_authority_checked_ix::ID,
            ),
            enable_alt_bn128_syscall: is_active(&enable_alt_bn128_syscall::ID),
            simplify_alt_bn128_syscall_error_codes: is_active(
                &simplify_alt_bn128_syscall_error_codes::ID,
            ),
            enable_big_mod_exp_syscall: is_active(&enable_big_mod_exp_syscall::ID),
            remove_bpf_loader_incorrect_program_id: is_active(
                &remove_bpf_loader_incorrect_program_id::ID,
            ),
            virtual_address_space_adjustments: is_active(&virtual_address_space_adjustments::ID),
            account_data_direct_mapping: is_active(&account_data_direct_mapping::ID),
            last_restart_slot_sysvar: is_active(&last_restart_slot_sysvar::ID),
            enable_poseidon_syscall: is_active(&enable_poseidon_syscall::ID),
            remaining_compute_units_syscall_enabled: is_active(
                &remaining_compute_units_syscall_enabled::ID,
            ),
            enable_alt_bn128_compression_syscall: is_active(
                &enable_alt_bn128_compression_syscall::ID,
            ),
            get_sysvar_syscall_enabled: is_active(&get_sysvar_syscall_enabled::ID),
            enable_get_epoch_stake_syscall: is_active(&enable_get_epoch_stake_syscall::ID),
            move_stake_and_move_lamports_ixs: is_active(&move_stake_and_move_lamports_ixs::ID),
            move_precompile_verification_to_svm: is_active(
                &move_precompile_verification_to_svm::ID,
            ),
            deprecate_legacy_vote_ixs: is_active(&deprecate_legacy_vote_ixs::ID),
            disable_sbpf_v0_execution: is_active(&disable_sbpf_v0_execution::ID),
            reenable_sbpf_v0_execution: is_active(&reenable_sbpf_v0_execution::ID),
            disable_sbpf_v0_v1_v2_deployment: is_active(&disable_sbpf_v0_v1_v2_deployment::ID),
            deplete_cu_meter_on_vm_failure: is_active(&deplete_cu_meter_on_vm_failure::ID),
            fix_alt_bn128_multiplication_input_length: is_active(
                &fix_alt_bn128_multiplication_input_length::ID,
            ),
            formalize_loaded_transaction_data_size: is_active(
                &formalize_loaded_transaction_data_size::ID,
            ),
            alpenglow: is_active(&alpenglow::ID),
            alpenglow_fast_leader_handover: is_active(&alpenglow_fast_leader_handover::ID),
            disable_zk_elgamal_proof_program: is_active(&disable_zk_elgamal_proof_program::ID),
            reenable_zk_elgamal_proof_program: is_active(&reenable_zk_elgamal_proof_program::ID),
            raise_block_limits_to_100m: is_active(&raise_block_limits_to_100m::ID),
            raise_cpi_nesting_limit_to_8: is_active(&raise_cpi_nesting_limit_to_8::ID),
            provide_instruction_data_offset_in_vm_r2: is_active(
                &provide_instruction_data_offset_in_vm_r2::ID,
            ),
            create_account_allow_prefund: is_active(&create_account_allow_prefund::ID),
            increase_cpi_account_info_limit: is_active(&increase_cpi_account_info_limit::ID),
            poseidon_enforce_padding: is_active(&poseidon_enforce_padding::ID),
            fix_alt_bn128_pairing_length_check: is_active(&fix_alt_bn128_pairing_length_check::ID),
            alt_bn128_little_endian: is_active(&alt_bn128_little_endian::ID),
            bls_pubkey_management_in_vote_account: is_active(
                &bls_pubkey_management_in_vote_account::ID,
            ),
            relax_programdata_account_check_migration: is_active(
                &relax_programdata_account_check_migration::ID,
            ),
            enable_alt_bn128_g2_syscalls: is_active(&enable_alt_bn128_g2_syscalls::ID),
            custom_commission_collector: is_active(&custom_commission_collector::ID),
            set_lamports_per_byte_to_6333: is_active(&set_lamports_per_byte_to_6333::ID),
            set_lamports_per_byte_to_5080: is_active(&set_lamports_per_byte_to_5080::ID),
            set_lamports_per_byte_to_2575: is_active(&set_lamports_per_byte_to_2575::ID),
            set_lamports_per_byte_to_1322: is_active(&set_lamports_per_byte_to_1322::ID),
            block_revenue_sharing: is_active(&block_revenue_sharing::ID),
            vote_account_initialize_v2: is_active(&vote_account_initialize_v2::ID),
            direct_account_pointers_in_program_input: is_active(
                &direct_account_pointers_in_program_input::ID,
            ),
            enable_sha512_syscall: is_active(&enable_sha512_syscall::ID),
            relax_post_exec_min_balance_check: is_active(&relax_post_exec_min_balance_check::ID),
            relax_fee_payer_constraint: is_active(&relax_fee_payer_constraint::ID),
            remove_inactive_stakes: is_active(&remove_inactive_stakes::ID),
            loader_v3_set_program_data_to_elf_length: is_active(
                &loader_v3_set_program_data_to_elf_length::ID,
            ),
            early_instruction_trace_overflow_detection: is_active(
                &early_instruction_trace_overflow_detection::ID,
            ),
            unbound_loader_v3_instruction_data: is_active(&unbound_loader_v3_instruction_data::ID),
            pass_input_metadata_in_vm_r3_r5: is_active(&pass_input_metadata_in_vm_r3_r5::ID),
            secp256r1_syscall_enabled: is_active(&secp256r1_syscall_enabled::ID),
            single_program_runtime_environment: is_active(&single_program_runtime_environment::ID),
            loader_v3_allow_prefunded_programdata: is_active(
                &loader_v3_allow_prefunded_programdata::ID,
            ),
            core_bpf_hash_validation: is_active(&core_bpf_hash_validation::ID),
            loader_v3_remove_extend_program: is_active(&loader_v3_remove_extend_program::ID),
            remove_runtime_float_ops: is_active(&remove_runtime_float_ops::ID),
            replace_ata_with_p_ata: is_active(&replace_ata_with_p_ata::ID),
            increase_tx_v1_account_lock_limit: is_active(&increase_tx_v1_account_lock_limit::ID),
            invoke_signed_v2: is_active(&invoke_signed_v2::ID),
            loaderv3_programdata_size_floor: is_active(&loaderv3_programdata_size_floor::ID),
            enable_tx_v1: is_active(&enable_tx_v1::ID),
            enable_tx_v2: is_active(&enable_tx_v2::ID),
            enable_tx_v1_8k: is_active(&enable_tx_v1_8k::ID),
            enable_tx_v1_12k: is_active(&enable_tx_v1_12k::ID),
            enable_x1_tx_v1_fees: is_active(&enable_x1_tx_v1_fees::ID),
            enable_mldsa_verify_syscall: is_active(&enable_mldsa_verify_syscall::ID),
            enable_mldsa_87: is_active(&enable_mldsa_87::ID),
            enable_mldsa_identity_anchor: is_active(&enable_mldsa_identity_anchor::ID),
            enable_mldsa_anchor_authority: is_active(&enable_mldsa_anchor_authority::ID),
            require_mldsa_identity_anchor: is_active(&require_mldsa_identity_anchor::ID),
            disable_classical_signature_verifiers: is_active(
                &disable_classical_signature_verifiers::ID,
            ),
            require_mldsa_stake_authority: is_active(&require_mldsa_stake_authority::ID),
            require_mldsa_rekey_signature: is_active(&require_mldsa_rekey_signature::ID),
            require_mldsa_transaction_signers: is_active(&require_mldsa_transaction_signers::ID),
            disable_classical_zk_elgamal_proof: is_active(&disable_classical_zk_elgamal_proof::ID),
            disable_classical_curve_syscalls: is_active(&disable_classical_curve_syscalls::ID),
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct FeatureSet {
    active: AHashMap<Pubkey, u64>,
    inactive: AHashSet<Pubkey>,
    snapshot: FeatureSnapshot,
}

/// X1: gates that turn off a classical (Ed25519-only) path for everyone, so a
/// cluster can only activate them once its validators have migrated (see
/// `docs/x1-pq/README.md`, activation plan). `FeatureSet::all_enabled` and
/// dev genesis (`solana_runtime::genesis_utils::activate_all_features`) leave
/// them inactive; X1 genesis activates them explicitly
/// (`genesis_utils::activate_x1_pq_features`).
pub const X1_OPT_IN_FEATURES: &[Pubkey] = &[
    require_mldsa_identity_anchor::ID,
    disable_classical_signature_verifiers::ID,
    enforce_mldsa_identity_binding::ID,
    require_mldsa_stake_authority::ID,
    enable_mldsa_finality_checkpoints::ID,
    enable_mldsa_account_rekey::ID,
    require_mldsa_rekey_signature::ID,
    enable_mldsa_shred_equivocation_proofs::ID,
    enable_mldsa_crds_attestation::ID,
    enable_mldsa_peer_attestation::ID,
    enable_mldsa_repair_sessions::ID,
    enable_mldsa_fec_signatures::ID,
    enable_mlkem_hybrid_kex::ID,
    enable_mldsa_server_attestation::ID,
    enable_mldsa_repair_ping::ID,
    // SIGAUDIT NC1, GD1, GD2 step 2: new gates, ids derived from the
    // ML-DSA governance address (`x1_feature_governance`).
    require_mldsa_feature_governance::ID,
    enable_mldsa_checkpoint_consensus::ID,
    require_mldsa_transaction_signers::ID,
    require_standalone_bls_vote_key::ID,
    disable_classical_zk_elgamal_proof::ID,
    disable_classical_curve_syscalls::ID,
    require_mldsa_repair_pong::ID,
    require_mldsa_fec_signatures::ID,
    require_mldsa_tpu_identity::ID,
    require_mldsa_wfsm_attestation::ID,
    x1_reissued::require_mldsa_identity_anchor::ID,
    x1_reissued::disable_classical_signature_verifiers::ID,
    x1_reissued::enforce_mldsa_identity_binding::ID,
    x1_reissued::require_mldsa_stake_authority::ID,
    x1_reissued::enable_mldsa_finality_checkpoints::ID,
    x1_reissued::enable_mldsa_account_rekey::ID,
    x1_reissued::require_mldsa_rekey_signature::ID,
    x1_reissued::enable_mldsa_shred_equivocation_proofs::ID,
    x1_reissued::enable_mldsa_crds_attestation::ID,
    x1_reissued::enable_mldsa_peer_attestation::ID,
    x1_reissued::enable_mldsa_repair_sessions::ID,
    x1_reissued::enable_mldsa_fec_signatures::ID,
    x1_reissued::enable_mlkem_hybrid_kex::ID,
    x1_reissued::enable_mldsa_server_attestation::ID,
    x1_reissued::enable_mldsa_repair_ping::ID,
];

/// X1 phase 16 (SIGAUDIT NC4-NC9, GD6-GD10): opt-in gates activated on a
/// live cluster once its operators are ready (each gate's docs say for
/// what); `--activate-x1-pq-features` (genesis) leaves them off.
pub const X1_PHASE16_FEATURES: &[Pubkey] = &[
    require_standalone_bls_vote_key::ID,
    disable_classical_zk_elgamal_proof::ID,
    disable_classical_curve_syscalls::ID,
    require_mldsa_repair_pong::ID,
    require_mldsa_fec_signatures::ID,
    require_mldsa_tpu_identity::ID,
    require_mldsa_wfsm_attestation::ID,
];

/// X1 SIGAUDIT NC1: whether `id` is in [`X1_GOVERNANCE_FEATURES`], the only
/// ids `require_mldsa_feature_governance` lets activate without an approval
/// (artifact T12: being off-curve is not enough). Used by the runtime
/// (`solana_runtime::x1_feature_governance::approved`) and `mldsa-cli`.
pub fn is_x1_governance_feature(id: &Pubkey) -> bool {
    X1_GOVERNANCE_FEATURES
        .iter()
        .any(|(_, governance_id)| governance_id == id)
}

/// X1 SIGAUDIT NC1: the gates whose ids are derived from the governance
/// address (name, id): the gates added for the signature audit and later
/// phases, and the reissued ids. The id of `name` is the first off-curve
/// `create_with_seed(GOVERNANCE, "<name, 28 chars>/<n>", feature program)`
/// (`solana_runtime::x1_feature_governance::derive_feature_id`,
/// `mldsa-cli governance ids`).
pub const X1_GOVERNANCE_FEATURES: &[(&str, Pubkey)] = &[
    (
        "require_mldsa_feature_governance",
        require_mldsa_feature_governance::ID,
    ),
    (
        "enable_mldsa_checkpoint_consensus",
        enable_mldsa_checkpoint_consensus::ID,
    ),
    (
        "require_mldsa_transaction_signers",
        require_mldsa_transaction_signers::ID,
    ),
    (
        "require_mldsa_identity_anchor",
        x1_reissued::require_mldsa_identity_anchor::ID,
    ),
    (
        "disable_classical_signature_verifiers",
        x1_reissued::disable_classical_signature_verifiers::ID,
    ),
    (
        "enforce_mldsa_identity_binding",
        x1_reissued::enforce_mldsa_identity_binding::ID,
    ),
    (
        "require_mldsa_stake_authority",
        x1_reissued::require_mldsa_stake_authority::ID,
    ),
    (
        "enable_mldsa_finality_checkpoints",
        x1_reissued::enable_mldsa_finality_checkpoints::ID,
    ),
    (
        "enable_mldsa_account_rekey",
        x1_reissued::enable_mldsa_account_rekey::ID,
    ),
    (
        "require_mldsa_rekey_signature",
        x1_reissued::require_mldsa_rekey_signature::ID,
    ),
    (
        "enable_mldsa_shred_equivocation_proofs",
        x1_reissued::enable_mldsa_shred_equivocation_proofs::ID,
    ),
    (
        "enable_mldsa_crds_attestation",
        x1_reissued::enable_mldsa_crds_attestation::ID,
    ),
    (
        "enable_mldsa_peer_attestation",
        x1_reissued::enable_mldsa_peer_attestation::ID,
    ),
    (
        "enable_mldsa_repair_sessions",
        x1_reissued::enable_mldsa_repair_sessions::ID,
    ),
    (
        "enable_mldsa_fec_signatures",
        x1_reissued::enable_mldsa_fec_signatures::ID,
    ),
    (
        "enable_mlkem_hybrid_kex",
        x1_reissued::enable_mlkem_hybrid_kex::ID,
    ),
    (
        "enable_mldsa_server_attestation",
        x1_reissued::enable_mldsa_server_attestation::ID,
    ),
    (
        "enable_mldsa_repair_ping",
        x1_reissued::enable_mldsa_repair_ping::ID,
    ),
    (
        "require_standalone_bls_vote_key",
        require_standalone_bls_vote_key::ID,
    ),
    (
        "disable_classical_zk_elgamal_proof",
        disable_classical_zk_elgamal_proof::ID,
    ),
    (
        "disable_classical_curve_syscalls",
        disable_classical_curve_syscalls::ID,
    ),
    ("require_mldsa_repair_pong", require_mldsa_repair_pong::ID),
    (
        "require_mldsa_fec_signatures",
        require_mldsa_fec_signatures::ID,
    ),
    ("require_mldsa_tpu_identity", require_mldsa_tpu_identity::ID),
    (
        "require_mldsa_wfsm_attestation",
        require_mldsa_wfsm_attestation::ID,
    ),
];

/// X1 SIGAUDIT NC1: every X1 opt-in gate also has a reissued id
/// ([`x1_reissued`]) that only the ML-DSA governance key can create
/// (`x1_feature_governance`); a gate is active once either id is active
/// (the runtime activates the original id with the reissued one). Pairs of
/// (original id, reissued id).
pub const X1_REISSUED_FEATURES: &[(Pubkey, Pubkey)] = &[
    (
        require_mldsa_identity_anchor::ID,
        x1_reissued::require_mldsa_identity_anchor::ID,
    ),
    (
        disable_classical_signature_verifiers::ID,
        x1_reissued::disable_classical_signature_verifiers::ID,
    ),
    (
        enforce_mldsa_identity_binding::ID,
        x1_reissued::enforce_mldsa_identity_binding::ID,
    ),
    (
        require_mldsa_stake_authority::ID,
        x1_reissued::require_mldsa_stake_authority::ID,
    ),
    (
        enable_mldsa_finality_checkpoints::ID,
        x1_reissued::enable_mldsa_finality_checkpoints::ID,
    ),
    (
        enable_mldsa_account_rekey::ID,
        x1_reissued::enable_mldsa_account_rekey::ID,
    ),
    (
        require_mldsa_rekey_signature::ID,
        x1_reissued::require_mldsa_rekey_signature::ID,
    ),
    (
        enable_mldsa_shred_equivocation_proofs::ID,
        x1_reissued::enable_mldsa_shred_equivocation_proofs::ID,
    ),
    (
        enable_mldsa_crds_attestation::ID,
        x1_reissued::enable_mldsa_crds_attestation::ID,
    ),
    (
        enable_mldsa_peer_attestation::ID,
        x1_reissued::enable_mldsa_peer_attestation::ID,
    ),
    (
        enable_mldsa_repair_sessions::ID,
        x1_reissued::enable_mldsa_repair_sessions::ID,
    ),
    (
        enable_mldsa_fec_signatures::ID,
        x1_reissued::enable_mldsa_fec_signatures::ID,
    ),
    (
        enable_mlkem_hybrid_kex::ID,
        x1_reissued::enable_mlkem_hybrid_kex::ID,
    ),
    (
        enable_mldsa_server_attestation::ID,
        x1_reissued::enable_mldsa_server_attestation::ID,
    ),
    (
        enable_mldsa_repair_ping::ID,
        x1_reissued::enable_mldsa_repair_ping::ID,
    ),
];

/// X1 (external audit R2-LM1, L3): the gates an X1 gate needs active to work
/// as documented. `solana-genesis --activate-x1-pq-features` refuses a
/// genesis that breaks one.
pub const X1_GATE_PREREQUISITES: &[(Pubkey, &[Pubkey])] = &[
    (enable_x1_tx_v1_fees::ID, &[enable_tx_v1::ID]),
    (enable_tx_v2::ID, &[enable_x1_tx_v1_fees::ID]),
    (enable_tx_v1_12k::ID, &[enable_tx_v1_8k::ID]),
    (
        enable_mldsa_accounts::ID,
        &[
            enable_mldsa_precompile::ID,
            enable_tx_v1::ID,
            enable_x1_tx_v1_fees::ID,
        ],
    ),
    (
        enable_mldsa_anchor_authority::ID,
        &[enable_mldsa_identity_anchor::ID],
    ),
    (
        require_mldsa_identity_anchor::ID,
        &[enable_mldsa_identity_anchor::ID],
    ),
    (enable_mldsa_account_rekey::ID, &[enable_mldsa_accounts::ID]),
    (
        require_mldsa_rekey_signature::ID,
        &[enable_mldsa_account_rekey::ID],
    ),
    (
        require_mldsa_transaction_signers::ID,
        &[require_mldsa_rekey_signature::ID],
    ),
    (
        require_mldsa_stake_authority::ID,
        &[enable_mldsa_accounts::ID],
    ),
    (
        enable_mldsa_shred_equivocation_proofs::ID,
        &[
            enable_mldsa_slot_signatures::ID,
            require_mldsa_identity_anchor::ID,
        ],
    ),
    (
        enforce_mldsa_identity_binding::ID,
        &[
            enable_mldsa_slot_signatures::ID,
            enable_mldsa_identity_binding::ID,
        ],
    ),
    (
        enable_mldsa_finality_checkpoints::ID,
        &[enable_mldsa_identity_anchor::ID],
    ),
    (
        enable_mldsa_checkpoint_consensus::ID,
        &[enable_mldsa_finality_checkpoints::ID],
    ),
    // Review 15 nit 9: the governance key signs through ML-DSA accounts.
    // Phase 16: a governance transaction (ML-DSA-44 auth entry plus a
    // `create_account_with_seed`) is about 4.1 KB, over the 4096-byte v1
    // limit.
    (
        require_mldsa_feature_governance::ID,
        &[enable_mldsa_accounts::ID, enable_tx_v1_8k::ID],
    ),
    (
        enable_mldsa_crds_attestation::ID,
        &[
            enable_mldsa_identity_binding::ID,
            enable_mldsa_identity_anchor::ID,
        ],
    ),
    (
        enable_mldsa_peer_attestation::ID,
        &[
            enable_mldsa_identity_binding::ID,
            enable_mldsa_identity_anchor::ID,
        ],
    ),
    (
        enable_mldsa_repair_sessions::ID,
        &[
            enable_mldsa_identity_binding::ID,
            enable_mldsa_identity_anchor::ID,
        ],
    ),
    (
        enable_mldsa_server_attestation::ID,
        &[
            enable_mldsa_identity_binding::ID,
            enable_mldsa_identity_anchor::ID,
        ],
    ),
    (
        enable_mldsa_repair_ping::ID,
        &[enable_mldsa_repair_sessions::ID],
    ),
    (
        enable_mldsa_fec_signatures::ID,
        &[enable_mldsa_identity_anchor::ID],
    ),
    (
        require_standalone_bls_vote_key::ID,
        &[bls_pubkey_management_in_vote_account::ID],
    ),
    (
        disable_classical_zk_elgamal_proof::ID,
        &[disable_classical_signature_verifiers::ID],
    ),
    (
        disable_classical_curve_syscalls::ID,
        &[disable_classical_signature_verifiers::ID],
    ),
    (
        require_mldsa_repair_pong::ID,
        &[
            enable_mldsa_repair_ping::ID,
            enable_mldsa_repair_sessions::ID,
        ],
    ),
    (
        require_mldsa_fec_signatures::ID,
        &[
            enable_mldsa_fec_signatures::ID,
            enable_mldsa_shred_equivocation_proofs::ID,
        ],
    ),
    (
        require_mldsa_tpu_identity::ID,
        // Review 16 S13/S14: the pins are built only with the peer
        // attestation committee, and a forged ContactInfo could unpin an
        // address without CRDS attestation.
        &[
            enable_mldsa_server_attestation::ID,
            enable_mlkem_hybrid_kex::ID,
            enable_mldsa_peer_attestation::ID,
            enable_mldsa_crds_attestation::ID,
        ],
    ),
    (
        require_mldsa_wfsm_attestation::ID,
        // Review 16 S16: below about 80 % anchored and attested stake a
        // wait-for-supermajority start waits forever; the anchor gate's
        // activation guard needs 95 % anchored.
        &[
            enable_mldsa_crds_attestation::ID,
            require_mldsa_identity_anchor::ID,
        ],
    ),
];

/// X1 (external audit L3): the prerequisites (`X1_GATE_PREREQUISITES`) the
/// runtime holds an X1 opt-in gate to when its feature account activates
/// mid-chain: it stays pending until every one of them was active before
/// the epoch boundary (`Bank::compute_active_feature_set`), so a gate never
/// activates without them or in the same epoch as them (e.g. the re-key
/// sunset with or before `enable_mldsa_account_rekey`). Only the opt-in
/// gates (`X1_OPT_IN_FEATURES`, never active on an existing cluster):
/// gates shared with X1 v4.1 keep the upstream rule, so replaying their
/// history is unchanged. A reissued id takes its original's
/// prerequisites. Empty for any other id.
pub fn x1_runtime_prerequisites(feature_id: &Pubkey) -> &'static [Pubkey] {
    if !X1_OPT_IN_FEATURES.contains(feature_id) {
        return &[];
    }
    let original = X1_REISSUED_FEATURES
        .iter()
        .find(|(_, reissued)| reissued == feature_id)
        .map_or(*feature_id, |(original, _)| *original);
    X1_GATE_PREREQUISITES
        .iter()
        .find(|(gate, _)| *gate == original)
        .map_or(&[], |(_, prerequisites)| prerequisites)
}

/// X1 (external audit R2-M1): gates of X1 v4.1 (608203cef9) that this
/// version does not implement. A node of this version on a chain where one of
/// them has a feature account (pending or active) would ignore it and
/// diverge, so the validator refuses to start there
/// (`Bank::x1_unimplemented_v41_features`). Name and v4.1 id.
pub const X1_V41_ONLY_FEATURES: &[(&str, Pubkey)] = &[
    (
        "stake_minimum_delegation_for_rewards",
        Pubkey::from_str_const("Ee1LkFn6TgUXQ7Qem6D2peS8BFa2t8sHauuTi6LbjPk8"),
    ),
    (
        "increase_tx_account_lock_limit",
        Pubkey::from_str_const("A3Waa59UgY6mW9pVhtQmv8o5k1jqTwC8rB4ARL5BaZXD"),
    ),
    (
        "enable_transaction_loading_failure_fees",
        Pubkey::from_str_const("3Jj3ERJr5E5AwymStVQxwMRk18a9Csnugvf9CGq3VMCN"),
    ),
    (
        "enable_turbine_extended_fanout_experiments",
        Pubkey::from_str_const("DaDfuqRRqwYpeX1NfAGp84ExR6nUbDiRq8PTyC2h3891"),
    ),
    (
        "create_slashing_program",
        Pubkey::from_str_const("ABohhqKJdsdDKN1MoZCGinvAjHmaHVM8msDD8fnPYDYx"),
    ),
    (
        "enshrine_slashing_program",
        Pubkey::from_str_const("BoCtjTc2wXQtDXXDPLjEzqkecRgeXuYCv7Z9EMb1CZbY"),
    ),
    (
        "enable_native_mint_wrap_account",
        Pubkey::from_str_const("BeCY6VL4CKQR2QUwe9w3iRtNMN91FMW1sXbRzwfc3WYc"),
    ),
    (
        "vote_min_stake_1_xnt",
        Pubkey::from_str_const("9wZEoMSYpBs2BHrfTMbVV6cspAee2CGgNcMV9qQFHFSh"),
    ),
    (
        "vote_min_stake_10_xnt",
        Pubkey::from_str_const("AcWov9SoNFKTKDWKTXzqc9tVe38fUCZZuchUii8Ygcuy"),
    ),
    (
        "vote_min_stake_100_xnt",
        Pubkey::from_str_const("5uSM1tstLq7aeW9xctZPPhuUADtYhWDfbvVnPxr6ayF3"),
    ),
    (
        "committed_update",
        Pubkey::from_str_const("8fffkYTTU6Xiim2GwzAUcca7cp1E5Dzdyy7L3nuJqpum"),
    ),
    (
        "committed_update::reveal",
        Pubkey::from_str_const("mJMyHF1UK5vwi2oXq5Ag8VMDMnJgoFDP4KcYvURpHMy"),
    ),
];

impl Default for FeatureSet {
    fn default() -> Self {
        // All features disabled
        let active = AHashMap::new();
        let snapshot = FeatureSnapshot::from(&active);
        Self {
            active,
            inactive: AHashSet::from_iter((*FEATURE_NAMES).keys().cloned()),
            snapshot,
        }
    }
}

impl FeatureSet {
    pub fn new(active: AHashMap<Pubkey, u64>, inactive: AHashSet<Pubkey>) -> Self {
        let feature_snapshot = FeatureSnapshot::from(&active);
        Self {
            active,
            inactive,
            snapshot: feature_snapshot,
        }
    }

    pub fn active(&self) -> &AHashMap<Pubkey, u64> {
        &self.active
    }

    pub fn inactive(&self) -> &AHashSet<Pubkey> {
        &self.inactive
    }

    pub fn is_active(&self, feature_id: &Pubkey) -> bool {
        self.active.contains_key(feature_id)
    }

    pub fn activated_slot(&self, feature_id: &Pubkey) -> Option<u64> {
        self.active.get(feature_id).copied()
    }

    /// Activate a feature
    pub fn activate(&mut self, feature_id: &Pubkey, slot: u64) {
        self.inactive.remove(feature_id);
        self.active.insert(*feature_id, slot);
        self.snapshot = FeatureSnapshot::from(&self.active);
    }

    /// Deactivate a feature
    pub fn deactivate(&mut self, feature_id: &Pubkey) {
        self.active.remove(feature_id);
        self.inactive.insert(*feature_id);
        self.snapshot = FeatureSnapshot::from(&self.active);
    }

    /// List of enabled features that trigger full inflation
    pub fn full_inflation_features_enabled(&self) -> AHashSet<Pubkey> {
        let mut hash_set = FULL_INFLATION_FEATURE_PAIRS
            .iter()
            .filter_map(|pair| {
                if self.is_active(&pair.vote_id) && self.is_active(&pair.enable_id) {
                    Some(pair.enable_id)
                } else {
                    None
                }
            })
            .collect::<AHashSet<_>>();

        if self.is_active(&full_inflation::devnet_and_testnet::id()) {
            hash_set.insert(full_inflation::devnet_and_testnet::id());
        }
        hash_set
    }

    /// All features enabled, useful for testing. X1: except the opt-in gates
    /// of [`X1_OPT_IN_FEATURES`], which stay inactive (a test or a cluster
    /// that wants them activates them explicitly).
    pub fn all_enabled() -> Self {
        let active = AHashMap::from_iter(
            (*FEATURE_NAMES)
                .keys()
                .filter(|key| !X1_OPT_IN_FEATURES.contains(key))
                .cloned()
                .map(|key| (key, 0)),
        );
        let feature_snapshot = FeatureSnapshot::from(&active);
        Self {
            active,
            inactive: AHashSet::from_iter(X1_OPT_IN_FEATURES.iter().cloned()),
            snapshot: feature_snapshot,
        }
    }

    pub fn new_warmup_cooldown_rate_epoch(&self, epoch_schedule: &EpochSchedule) -> Option<u64> {
        self.activated_slot(&reduce_stake_warmup_cooldown::id())
            .map(|slot| epoch_schedule.get_epoch(slot))
    }

    pub fn snapshot(&self) -> &FeatureSnapshot {
        &self.snapshot
    }

    pub fn runtime_features(&self) -> SVMFeatureSet {
        let snapshot = &self.snapshot;
        SVMFeatureSet {
            move_precompile_verification_to_svm: snapshot.move_precompile_verification_to_svm,
            virtual_address_space_adjustments: snapshot.virtual_address_space_adjustments,
            account_data_direct_mapping: snapshot.account_data_direct_mapping,
            enable_bpf_loader_set_authority_checked_ix: snapshot
                .enable_bpf_loader_set_authority_checked_ix,
            deplete_cu_meter_on_vm_failure: snapshot.deplete_cu_meter_on_vm_failure,
            blake3_syscall_enabled: snapshot.blake3_syscall_enabled,
            disable_fees_sysvar: snapshot.disable_fees_sysvar,
            enable_alt_bn128_compression_syscall: snapshot.enable_alt_bn128_compression_syscall,
            enable_alt_bn128_syscall: snapshot.enable_alt_bn128_syscall,
            enable_big_mod_exp_syscall: snapshot.enable_big_mod_exp_syscall,
            enable_get_epoch_stake_syscall: snapshot.enable_get_epoch_stake_syscall,
            enable_poseidon_syscall: snapshot.enable_poseidon_syscall,
            disable_sbpf_v0_execution: snapshot.disable_sbpf_v0_execution,
            reenable_sbpf_v0_execution: snapshot.reenable_sbpf_v0_execution,
            disable_sbpf_v0_v1_v2_deployment: snapshot.disable_sbpf_v0_v1_v2_deployment,
            get_sysvar_syscall_enabled: snapshot.get_sysvar_syscall_enabled,
            last_restart_slot_sysvar: snapshot.last_restart_slot_sysvar,
            remaining_compute_units_syscall_enabled: snapshot
                .remaining_compute_units_syscall_enabled,
            remove_bpf_loader_incorrect_program_id: snapshot.remove_bpf_loader_incorrect_program_id,
            move_stake_and_move_lamports_ixs: snapshot.move_stake_and_move_lamports_ixs,
            deprecate_legacy_vote_ixs: snapshot.deprecate_legacy_vote_ixs,
            simplify_alt_bn128_syscall_error_codes: snapshot.simplify_alt_bn128_syscall_error_codes,
            fix_alt_bn128_multiplication_input_length: snapshot
                .fix_alt_bn128_multiplication_input_length,
            formalize_loaded_transaction_data_size: snapshot.formalize_loaded_transaction_data_size,
            disable_zk_elgamal_proof_program: snapshot.disable_zk_elgamal_proof_program,
            reenable_zk_elgamal_proof_program: snapshot.reenable_zk_elgamal_proof_program,
            raise_cpi_nesting_limit_to_8: snapshot.raise_cpi_nesting_limit_to_8,
            increase_cpi_account_info_limit: snapshot.increase_cpi_account_info_limit,
            poseidon_enforce_padding: snapshot.poseidon_enforce_padding,
            fix_alt_bn128_pairing_length_check: snapshot.fix_alt_bn128_pairing_length_check,
            alt_bn128_little_endian: snapshot.alt_bn128_little_endian,
            create_account_allow_prefund: snapshot.create_account_allow_prefund,
            bls_pubkey_management_in_vote_account: snapshot.bls_pubkey_management_in_vote_account,
            enable_alt_bn128_g2_syscalls: snapshot.enable_alt_bn128_g2_syscalls,
            custom_commission_collector: snapshot.custom_commission_collector,
            block_revenue_sharing: snapshot.block_revenue_sharing,
            vote_account_initialize_v2: snapshot.vote_account_initialize_v2,
            direct_account_pointers_in_program_input: snapshot
                .direct_account_pointers_in_program_input,
            enable_sha512_syscall: snapshot.enable_sha512_syscall,
            relax_post_exec_min_balance_check: snapshot.relax_post_exec_min_balance_check,
            relax_fee_payer_constraint: snapshot.relax_fee_payer_constraint,
            loader_v3_set_program_data_to_elf_length: snapshot
                .loader_v3_set_program_data_to_elf_length,
            early_instruction_trace_overflow_detection: snapshot
                .early_instruction_trace_overflow_detection,
            unbound_loader_v3_instruction_data: snapshot.unbound_loader_v3_instruction_data,
            pass_input_metadata_in_vm_r3_r5: snapshot.pass_input_metadata_in_vm_r3_r5,
            secp256r1_syscall_enabled: snapshot.secp256r1_syscall_enabled,
            loader_v3_allow_prefunded_programdata: snapshot.loader_v3_allow_prefunded_programdata,
            loader_v3_remove_extend_program: snapshot.loader_v3_remove_extend_program,
            invoke_signed_v2: snapshot.invoke_signed_v2,
            loaderv3_programdata_size_floor: snapshot.loaderv3_programdata_size_floor,
            enable_mldsa_verify_syscall: snapshot.enable_mldsa_verify_syscall,
            enable_mldsa_87: snapshot.enable_mldsa_87,
            enable_mldsa_identity_anchor: snapshot.enable_mldsa_identity_anchor,
            enable_mldsa_anchor_authority: snapshot.enable_mldsa_anchor_authority,
            require_mldsa_identity_anchor: snapshot.require_mldsa_identity_anchor,
            disable_classical_signature_verifiers: snapshot.disable_classical_signature_verifiers,
            require_mldsa_stake_authority: snapshot.require_mldsa_stake_authority,
            require_mldsa_rekey_signature: snapshot.require_mldsa_rekey_signature,
            disable_classical_zk_elgamal_proof: snapshot.disable_classical_zk_elgamal_proof,
            disable_classical_curve_syscalls: snapshot.disable_classical_curve_syscalls,
        }
    }
}

pub mod deprecate_rewards_sysvar {
    solana_pubkey::declare_id!("GaBtBJvmS4Arjj5W1NmFcyvPjsHN38UGYDq2MDwbs9Qu");
}

pub mod pico_inflation {
    solana_pubkey::declare_id!("4RWNif6C2WCNiKVW7otP4G7dkmkHGyKQWRpuZ1pxKU5m");
}

pub mod full_inflation {
    pub mod devnet_and_testnet {
        solana_pubkey::declare_id!("3qTfebr3GDnsBwiifmVsU6uPqfinCzwYqgCtN3FFjgJd");
    }

    pub mod mainnet {
        pub mod certusone {
            pub mod vote {
                solana_pubkey::declare_id!("BzBBveUDymEYoYzcMWNQCx3cd4jQs7puaVFHLtsbB6fm");
            }
            pub mod enable {
                solana_pubkey::declare_id!("7XRJcS5Ud5vxGB54JbK9N2vBZVwnwdBNeJW1ibRgD9gx");
            }
        }
    }
}

pub mod secp256k1_program_enabled {
    solana_pubkey::declare_id!("E3PHP7w8kB7np3CTQ1qQ2tW3KCtjRSXBQgW9vM2mWv2Y");
}

pub mod spl_token_v2_multisig_fix {
    solana_pubkey::declare_id!("E5JiFDQCwyC6QfT9REFyMpfK2mHcmv1GUDySU1Ue7TYv");
}

pub mod no_overflow_rent_distribution {
    solana_pubkey::declare_id!("4kpdyrcj5jS47CZb2oJGfVxjYbsMm2Kx97gFyZrxxwXz");
}

pub mod filter_stake_delegation_accounts {
    solana_pubkey::declare_id!("GE7fRxmW46K6EmCD9AMZSbnaJ2e3LfqCZzdHi9hmYAgi");
}

pub mod require_custodian_for_locked_stake_authorize {
    solana_pubkey::declare_id!("D4jsDcXaqdW8tDAWn8H4R25Cdns2YwLneujSL1zvjW6R");
}

pub mod spl_token_v2_self_transfer_fix {
    solana_pubkey::declare_id!("BL99GYhdjjcv6ys22C9wPgn2aTVERDbPHHo4NbS3hgp7");
}

pub mod warp_timestamp_again {
    solana_pubkey::declare_id!("GvDsGDkH5gyzwpDhxNixx8vtx1kwYHH13RiNAPw27zXb");
}

pub mod check_init_vote_data {
    solana_pubkey::declare_id!("3ccR6QpxGYsAbWyfevEtBNGfWV4xBffxRj2tD6A9i39F");
}

pub mod secp256k1_recover_syscall_enabled {
    solana_pubkey::declare_id!("6RvdSWHh8oh72Dp7wMTS2DBkf3fRPtChfNrAo3cZZoXJ");
}

pub mod system_transfer_zero_check {
    solana_pubkey::declare_id!("BrTR9hzw4WBGFP65AJMbpAo64DcA3U6jdPSga9fMV5cS");
}

pub mod blake3_syscall_enabled {
    solana_pubkey::declare_id!("5VAACbCZispumFXMb9frTAFJwzLcFC39pKcWrpDdpu99");
}

pub mod dedupe_config_program_signers {
    solana_pubkey::declare_id!("8kEuAshXLsgkUEdcFVLqrjCGGHVWFW99ZZpxvAzzMtBp");
}

pub mod verify_tx_signatures_len {
    solana_pubkey::declare_id!("EVW9B5xD9FFK7vw1SBARwMA4s5eRo5eKJdKpsBikzKBz");
}

pub mod vote_stake_checked_instructions {
    solana_pubkey::declare_id!("BcWknVcgvonN8sL4HE4XFuEVgfcee5MwxWPAgP6ZV89X");
}

pub mod rent_for_sysvars {
    solana_pubkey::declare_id!("BKCPBQQBZqggVnFso5nQ8rQ4RwwogYwjuUt9biBjxwNF");
}

pub mod libsecp256k1_0_5_upgrade_enabled {
    solana_pubkey::declare_id!("DhsYfRjxfnh2g7HKJYSzT79r74Afa1wbHkAgHndrA1oy");
}

pub mod tx_wide_compute_cap {
    solana_pubkey::declare_id!("5ekBxc8itEnPv4NzGJtr8BVVQLNMQuLMNQQj7pHoLNZ9");
}

pub mod spl_token_v2_set_authority_fix {
    solana_pubkey::declare_id!("FToKNBYyiF4ky9s8WsmLBXHCht17Ek7RXaLZGHzzQhJ1");
}

pub mod merge_nonce_error_into_system_error {
    solana_pubkey::declare_id!("21AWDosvp3pBamFW91KB35pNoaoZVTM7ess8nr2nt53B");
}

pub mod disable_fees_sysvar {
    solana_pubkey::declare_id!("JAN1trEUEtZjgXYzNBYHU9DYd7GnThhXfFP7SzPXkPsG");
}

pub mod stake_merge_with_unmatched_credits_observed {
    solana_pubkey::declare_id!("meRgp4ArRPhD3KtCY9c5yAf2med7mBLsjKTPeVUHqBL");
}

pub mod zk_token_sdk_enabled {
    solana_pubkey::declare_id!("43XuaFmpSgY6mejuttRGhXc8FsuUQxFZdBMG95bhv17M");
}

pub mod curve25519_syscall_enabled {
    solana_pubkey::declare_id!("7rcw5UtqgDTBBv2EcynNfYckgdAaH1MAsCjKgXMkN7Ri");
}

pub mod curve25519_restrict_msm_length {
    solana_pubkey::declare_id!("eca6zf6JJRjQsYYPkBHF3N32MTzur4n2WL4QiiacPCL");
}

pub mod versioned_tx_message_enabled {
    solana_pubkey::declare_id!("3KZZ6Ks1885aGBQ45fwRcPXVBCtzUvxhUTkwKMR41Tca");
}

pub mod libsecp256k1_fail_on_bad_count {
    solana_pubkey::declare_id!("6ugpUDwk4mm3oyhJPgzEerwNyeGqXT2c28xt1jpTD9JH");
}

pub mod libsecp256k1_fail_on_bad_count2 {
    solana_pubkey::declare_id!("54KAoNiUERNoWWUhTWWwXgym94gzoXFVnHyQwPA18V9A");
}

pub mod instructions_sysvar_owned_by_sysvar {
    solana_pubkey::declare_id!("H3kBSaKdeiUsyHmeHqjJYNc27jesXZ6zWj3zWkowQbkV");
}

pub mod stake_program_advance_activating_credits_observed {
    solana_pubkey::declare_id!("SAdVFw3RZvzbo6DvySbSdBnHN4gkzSTH9dSxesyKKPj");
}

pub mod credits_auto_rewind {
    solana_pubkey::declare_id!("BUS12ciZ5gCoFafUHWW8qaFMMtwFQGVxjsDheWLdqBE2");
}

pub mod demote_program_write_locks {
    solana_pubkey::declare_id!("3E3jV7v9VcdJL8iYZUMax9DiDno8j7EWUVbhm9RtShj2");
}

pub mod ed25519_program_enabled {
    solana_pubkey::declare_id!("6ppMXNYLhVd7GcsZ5uV11wQEW7spppiMVfqQv5SXhDpX");
}

pub mod return_data_syscall_enabled {
    solana_pubkey::declare_id!("DwScAzPUjuv65TMbDnFY7AgwmotzWy3xpEJMXM3hZFaB");
}

pub mod reduce_required_deploy_balance {
    solana_pubkey::declare_id!("EBeznQDjcPG8491sFsKZYBi5S5jTVXMpAKNDJMQPS2kq");
}

pub mod sol_log_data_syscall_enabled {
    solana_pubkey::declare_id!("6uaHcKPGUy4J7emLBgUTeufhJdiwhngW6a1R9B7c2ob9");
}

pub mod stakes_remove_delegation_if_inactive {
    solana_pubkey::declare_id!("DPxADooexTiz7mJYdTjrXqB6qdVh6iFy7V1ZRUoptAte");
}

pub mod do_support_realloc {
    solana_pubkey::declare_id!("75m6ysz33AfLA5DDEzWM1obBrnPQRSsdVQ2nRmc8Vuu1");
}

pub mod prevent_calling_precompiles_as_programs {
    solana_pubkey::declare_id!("4ApgRX3ud6p7LNMJmsuaAcZY5HWctGPr5obAsjB3A54d");
}

pub mod optimize_epoch_boundary_updates {
    solana_pubkey::declare_id!("265hPS8k8xJ37ot82KEgjRunsUp5w4n4Q4VwwiN9i9ps");
}

pub mod remove_native_loader {
    solana_pubkey::declare_id!("HTTgmruMYRZEntyL3EdCDdnS6e4D5wRq1FA7kQsb66qq");
}

pub mod send_to_tpu_vote_port {
    solana_pubkey::declare_id!("C5fh68nJ7uyKAuYZg2x9sEQ5YrVf3dkW6oojNBSc3Jvo");
}

pub mod requestable_heap_size {
    solana_pubkey::declare_id!("CCu4boMmfLuqcmfTLPHQiUo22ZdUsXjgzPAURYaWt1Bw");
}

pub mod disable_fee_calculator {
    solana_pubkey::declare_id!("2jXx2yDmGysmBKfKYNgLj2DQyAQv6mMk2BPh4eSbyB4H");
}

pub mod add_compute_budget_program {
    solana_pubkey::declare_id!("4d5AKtxoh93Dwm1vHXUU3iRATuMndx1c431KgT2td52r");
}

pub mod nonce_must_be_writable {
    solana_pubkey::declare_id!("BiCU7M5w8ZCMykVSyhZ7Q3m2SWoR2qrEQ86ERcDX77ME");
}

pub mod spl_token_v3_3_0_release {
    solana_pubkey::declare_id!("Ftok2jhqAqxUWEiCVRrfRs9DPppWP8cgTB7NQNKL88mS");
}

pub mod leave_nonce_on_success {
    solana_pubkey::declare_id!("E8MkiWZNNPGU6n55jkGzyj8ghUmjCHRmDFdYYFYHxWhQ");
}

pub mod reject_empty_instruction_without_program {
    solana_pubkey::declare_id!("9kdtFSrXHQg3hKkbXkQ6trJ3Ja1xpJ22CTFSNAciEwmL");
}

pub mod fixed_memcpy_nonoverlapping_check {
    solana_pubkey::declare_id!("36PRUK2Dz6HWYdG9SpjeAsF5F3KxnFCakA2BZMbtMhSb");
}

pub mod reject_non_rent_exempt_vote_withdraws {
    solana_pubkey::declare_id!("7txXZZD6Um59YoLMF7XUNimbMjsqsWhc7g2EniiTrmp1");
}

pub mod evict_invalid_stakes_cache_entries {
    solana_pubkey::declare_id!("EMX9Q7TVFAmQ9V1CggAkhMzhXSg8ECp7fHrWQX2G1chf");
}

pub mod allow_votes_to_directly_update_vote_state {
    solana_pubkey::declare_id!("Ff8b1fBeB86q8cjq47ZhsQLgv5EkHu3G1C99zjUfAzrq");
}

pub mod max_tx_account_locks {
    solana_pubkey::declare_id!("CBkDroRDqm8HwHe6ak9cguPjUomrASEkfmxEaZ5CNNxz");
}

pub mod require_rent_exempt_accounts {
    solana_pubkey::declare_id!("BkFDxiJQWZXGTZaJQxH7wVEHkAmwCgSEVkrvswFfRJPD");
}

pub mod filter_votes_outside_slot_hashes {
    solana_pubkey::declare_id!("3gtZPqvPpsbXZVCx6hceMfWxtsmrjMzmg8C7PLKSxS2d");
}

pub mod update_syscall_base_costs {
    solana_pubkey::declare_id!("2h63t332mGCCsWK2nqqqHhN4U9ayyqhLVFvczznHDoTZ");
}

pub mod stake_deactivate_delinquent_instruction {
    solana_pubkey::declare_id!("437r62HoAdUb63amq3D7ENnBLDhHT2xY8eFkLJYVKK4x");
}

pub mod vote_withdraw_authority_may_change_authorized_voter {
    solana_pubkey::declare_id!("AVZS3ZsN4gi6Rkx2QUibYuSJG3S6QHib7xCYhG6vGJxU");
}

pub mod spl_associated_token_account_v1_0_4 {
    solana_pubkey::declare_id!("FaTa4SpiaSNH44PGC4z8bnGVTkSRYaWvrBs3KTu8XQQq");
}

pub mod reject_vote_account_close_unless_zero_credit_epoch {
    solana_pubkey::declare_id!("ALBk3EWdeAg2WAGf6GPDUf1nynyNqCdEVmgouG7rpuCj");
}

pub mod add_get_processed_sibling_instruction_syscall {
    solana_pubkey::declare_id!("CFK1hRCNy8JJuAAY8Pb2GjLFNdCThS2qwZNe3izzBMgn");
}

pub mod bank_transaction_count_fix {
    solana_pubkey::declare_id!("Vo5siZ442SaZBKPXNocthiXysNviW4UYPwRFggmbgAp");
}

pub mod disable_bpf_deprecated_load_instructions {
    solana_pubkey::declare_id!("3XgNukcZWf9o3HdA3fpJbm94XFc4qpvTXc8h1wxYwiPi");
}

pub mod disable_bpf_unresolved_symbols_at_runtime {
    solana_pubkey::declare_id!("4yuaYAj2jGMGTh1sSmi4G2eFscsDq8qjugJXZoBN6YEa");
}

pub mod record_instruction_in_transaction_context_push {
    solana_pubkey::declare_id!("3aJdcZqxoLpSBxgeYGjPwaYS1zzcByxUDqJkbzWAH1Zb");
}

pub mod syscall_saturated_math {
    solana_pubkey::declare_id!("HyrbKftCdJ5CrUfEti6x26Cj7rZLNe32weugk7tLcWb8");
}

pub mod check_physical_overlapping {
    solana_pubkey::declare_id!("nWBqjr3gpETbiaVj3CBJ3HFC5TMdnJDGt21hnvSTvVZ");
}

pub mod limit_secp256k1_recovery_id {
    solana_pubkey::declare_id!("7g9EUwj4j7CS21Yx1wvgWLjSZeh5aPq8x9kpoPwXM8n8");
}

pub mod disable_deprecated_loader {
    solana_pubkey::declare_id!("GTUMCZ8LTNxVfxdrw7ZsDFTxXb7TutYkzJnFwinpE6dg");
}

pub mod check_slice_translation_size {
    solana_pubkey::declare_id!("GmC19j9qLn2RFk5NduX6QXaDhVpGncVVBzyM8e9WMz2F");
}

pub mod stake_split_uses_rent_sysvar {
    solana_pubkey::declare_id!("FQnc7U4koHqWgRvFaBJjZnV8VPg6L6wWK33yJeDp4yvV");
}

pub mod add_get_minimum_delegation_instruction_to_stake_program {
    solana_pubkey::declare_id!("St8k9dVXP97xT6faW24YmRSYConLbhsMJA4TJTBLmMT");
}

pub mod error_on_syscall_bpf_function_hash_collisions {
    solana_pubkey::declare_id!("8199Q2gMD2kwgfopK5qqVWuDbegLgpuFUFHCcUJQDN8b");
}

pub mod reject_callx_r10 {
    solana_pubkey::declare_id!("3NKRSwpySNwD3TvP5pHnRmkAQRsdkXWRr1WaQh8p4PWX");
}

pub mod drop_redundant_turbine_path {
    solana_pubkey::declare_id!("4Di3y24QFLt5QEUPZtbnjyfQKfm6ZMTfa6Dw1psfoMKU");
}

pub mod executables_incur_cpi_data_cost {
    solana_pubkey::declare_id!("7GUcYgq4tVtaqNCKT3dho9r4665Qp5TxCZ27Qgjx3829");
}

pub mod fix_recent_blockhashes {
    solana_pubkey::declare_id!("6iyggb5MTcsvdcugX7bEKbHV8c6jdLbpHwkncrgLMhfo");
}

pub mod update_rewards_from_cached_accounts {
    solana_pubkey::declare_id!("28s7i3htzhahXQKqmS2ExzbEoUypg9krwvtK2M9UWXh9");
}

pub mod partitioned_epoch_rewards_superfeature {
    solana_pubkey::declare_id!("6RV2Lg6pWaRoXXfmJuA13VYYs62Vh6aEm85TrAJha36i");
}

pub mod spl_token_v3_4_0 {
    solana_pubkey::declare_id!("Ftok4njE8b7tDffYkC5bAbCaQv5sL6jispYrprzatUwN");
}

pub mod spl_associated_token_account_v1_1_0 {
    solana_pubkey::declare_id!("FaTa17gVKoqbh38HcfiQonPsAaQViyDCCSg71AubYZw8");
}

pub mod default_units_per_instruction {
    solana_pubkey::declare_id!("J2QdYx8crLbTVK8nur1jeLsmc3krDbfjoxoea2V1Uy5Q");
}

pub mod stake_allow_zero_undelegated_amount {
    solana_pubkey::declare_id!("sTKz343FM8mqtyGvYWvbLpTThw3ixRM4Xk8QvZ985mw");
}

pub mod require_static_program_ids_in_transaction {
    solana_pubkey::declare_id!("8FdwgyHFEjhAdjWfV2vfqk7wA1g9X3fQpKH7SBpEv3kC");
}

pub mod stake_raise_minimum_delegation_to_1_sol {
    // This is a feature-proposal *feature id*.  The feature keypair address is `GQXzC7YiSNkje6FFUk6sc2p53XRvKoaZ9VMktYzUMnpL`.
    solana_pubkey::declare_id!("C1xe15McRHEXgrPgwvXwFRjexp5Z6eCw5y4P91PddTa7");
}

pub mod add_set_compute_unit_price_ix {
    solana_pubkey::declare_id!("98std1NSHqXi9WYvFShfVepRdCoq1qvsp8fsR2XZtG8g");
}

pub mod disable_deploy_of_alloc_free_syscall {
    solana_pubkey::declare_id!("79HWsX9rpnnJBPcdNURVqygpMAfxdrAirzAGAVmf92im");
}

pub mod include_account_index_in_rent_error {
    solana_pubkey::declare_id!("2R72wpcQ7qV7aTJWUumdn8u5wmmTyXbK7qzEy7YSAgyY");
}

pub mod add_shred_type_to_shred_seed {
    solana_pubkey::declare_id!("Ds87KVeqhbv7Jw8W6avsS1mqz3Mw5J3pRTpPoDQ2QdiJ");
}

pub mod warp_timestamp_with_a_vengeance {
    solana_pubkey::declare_id!("3BX6SBeEBibHaVQXywdkcgyUk6evfYZkHdztXiDtEpFS");
}

pub mod separate_nonce_from_blockhash {
    solana_pubkey::declare_id!("Gea3ZkK2N4pHuVZVxWcnAtS6UEDdyumdYt4pFcKjA3ar");
}

pub mod enable_durable_nonce {
    solana_pubkey::declare_id!("4EJQtF2pkRyawwcTVfQutzq4Sa5hRhibF6QAK1QXhtEX");
}

pub mod vote_state_update_credit_per_dequeue {
    solana_pubkey::declare_id!("CveezY6FDLVBToHDcvJRmtMouqzsmj4UXYh5ths5G5Uv");
}

pub mod quick_bail_on_panic {
    solana_pubkey::declare_id!("DpJREPyuMZ5nDfU6H3WTqSqUFSXAfw8u7xqmWtEwJDcP");
}

pub mod nonce_must_be_authorized {
    solana_pubkey::declare_id!("HxrEu1gXuH7iD3Puua1ohd5n4iUKJyFNtNxk9DVJkvgr");
}

pub mod nonce_must_be_advanceable {
    solana_pubkey::declare_id!("3u3Er5Vc2jVcwz4xr2GJeSAXT3fAj6ADHZ4BJMZiScFd");
}

pub mod vote_authorize_with_seed {
    solana_pubkey::declare_id!("6tRxEYKuy2L5nnv5bgn7iT28MxUbYxp5h7F3Ncf1exrT");
}

pub mod preserve_rent_epoch_for_rent_exempt_accounts {
    solana_pubkey::declare_id!("HH3MUYReL2BvqqA3oEcAa7txju5GY6G4nxJ51zvsEjEZ");
}

pub mod enable_bpf_loader_extend_program_ix {
    solana_pubkey::declare_id!("8Zs9W7D9MpSEtUWSQdGniZk2cNmV22y6FLJwCx53asme");
}

pub mod enable_early_verification_of_account_modifications {
    solana_pubkey::declare_id!("7Vced912WrRnfjaiKRiNBcbuFw7RrnLv3E3z95Y4GTNc");
}

pub mod skip_rent_rewrites {
    solana_pubkey::declare_id!("CGB2jM8pwZkeeiXQ66kBMyBR6Np61mggL7XUsmLjVcrw");
}

pub mod prevent_crediting_accounts_that_end_rent_paying {
    solana_pubkey::declare_id!("812kqX67odAp5NFwM8D2N24cku7WTm9CHUTFUXaDkWPn");
}

pub mod cap_bpf_program_instruction_accounts {
    solana_pubkey::declare_id!("9k5ijzTbYPtjzu8wj2ErH9v45xecHzQ1x4PMYMMxFgdM");
}

pub mod loosen_cpi_size_restriction {
    solana_pubkey::declare_id!("E58Zgc3dt388eJHxCbsUn5fqt1gxxJHwfxbMiVxgZZzo");
}

pub mod use_default_units_in_fee_calculation {
    solana_pubkey::declare_id!("8sKQrMQoUHtQSUP83SPG4ta2JDjSAiWs7t5aJ9uEd6To");
}

pub mod compact_vote_state_updates {
    solana_pubkey::declare_id!("86HpNqzutEZwLcPxS6EHDcMNYWk6ikhteg9un7Y2PBKE");
}

pub mod incremental_snapshot_only_incremental_hash_calculation {
    solana_pubkey::declare_id!("25vqsfjk7Nv1prsQJmA4Xu1bN61s8LXCBGUPp8Rfy1UF");
}

pub mod disable_cpi_setting_executable_and_rent_epoch {
    solana_pubkey::declare_id!("B9cdB55u4jQsDNsdTK525yE9dmSc5Ga7YBaBrDFvEhM9");
}

pub mod on_load_preserve_rent_epoch_for_rent_exempt_accounts {
    solana_pubkey::declare_id!("CpkdQmspsaZZ8FVAouQTtTWZkc8eeQ7V3uj7dWz543rZ");
}

pub mod account_hash_ignore_slot {
    solana_pubkey::declare_id!("SVn36yVApPLYsa8koK3qUcy14zXDnqkNYWyUh1f4oK1");
}

pub mod set_exempt_rent_epoch_max {
    solana_pubkey::declare_id!("5wAGiy15X1Jb2hkHnPDCM8oB9V42VNA9ftNVFK84dEgv");
}

pub mod relax_authority_signer_check_for_lookup_table_creation {
    solana_pubkey::declare_id!("FKAcEvNgSY79RpqsPNUV5gDyumopH4cEHqUxyfm8b8Ap");
}

pub mod stop_sibling_instruction_search_at_parent {
    solana_pubkey::declare_id!("EYVpEP7uzH1CoXzbD6PubGhYmnxRXPeq3PPsm1ba3gpo");
}

pub mod vote_state_update_root_fix {
    solana_pubkey::declare_id!("G74BkWBzmsByZ1kxHy44H3wjwp5hp7JbrGRuDpco22tY");
}

pub mod cap_accounts_data_allocations_per_transaction {
    solana_pubkey::declare_id!("9gxu85LYRAcZL38We8MYJ4A9AwgBBPtVBAqebMcT1241");
}

pub mod epoch_accounts_hash {
    solana_pubkey::declare_id!("5GpmAKxaGsWWbPp4bNXFLJxZVvG92ctxf7jQnzTQjF3n");
}

pub mod remove_deprecated_request_unit_ix {
    solana_pubkey::declare_id!("EfhYd3SafzGT472tYQDUc4dPd2xdEfKs5fwkowUgVt4W");
}

pub mod disable_rehash_for_rent_epoch {
    solana_pubkey::declare_id!("DTVTkmw3JSofd8CJVJte8PXEbxNQ2yZijvVr3pe2APPj");
}

pub mod limit_max_instruction_trace_length {
    solana_pubkey::declare_id!("GQALDaC48fEhZGWRj9iL5Q889emJKcj3aCvHF7VCbbF4");
}

pub mod check_syscall_outputs_do_not_overlap {
    solana_pubkey::declare_id!("3uRVPBpyEJRo1emLCrq38eLRFGcu6uKSpUXqGvU8T7SZ");
}

pub mod enable_bpf_loader_set_authority_checked_ix {
    solana_pubkey::declare_id!("5x3825XS7M2A3Ekbn5VGGkvFoAg5qrRWkTrY4bARP1GL");
}

pub mod enable_alt_bn128_syscall {
    solana_pubkey::declare_id!("A16q37opZdQMCbe5qJ6xpBB9usykfv8jZaMkxvZQi4GJ");
}

pub mod simplify_alt_bn128_syscall_error_codes {
    solana_pubkey::declare_id!("JDn5q3GBeqzvUa7z67BbmVHVdE3EbUAjvFep3weR3jxX");
}

pub mod enable_alt_bn128_compression_syscall {
    solana_pubkey::declare_id!("EJJewYSddEEtSZHiqugnvhQHiWyZKjkFDQASd7oKSagn");
}

pub mod fix_alt_bn128_multiplication_input_length {
    solana_pubkey::declare_id!("AW1FXHU9bdoh17JkeGVFrEXJahk6sUXDNL82A38wh9Ch");
}

pub mod enable_program_redeployment_cooldown {
    solana_pubkey::declare_id!("J4HFT8usBxpcF63y46t1upYobJgChmKyZPm5uTBRg25Z");
}

pub mod commission_updates_only_allowed_in_first_half_of_epoch {
    solana_pubkey::declare_id!("noRuG2kzACwgaY7TVmLRnUNPLKNVQE1fb7X55YWBehp");
}

pub mod enable_turbine_fanout_experiments {
    solana_pubkey::declare_id!("D31EFnLgdiysi84Woo3of4JMu7VmasUS3Z7j9HYXCeLY");
}

pub mod disable_turbine_fanout_experiments {
    solana_pubkey::declare_id!("Gs72Tfm4r2AHCTx5jZyYH1fb9W9uEskQFotUxkZgKbF");
}

pub mod move_serialized_len_ptr_in_cpi {
    solana_pubkey::declare_id!("74CoWuBmt3rUVUrCb2JiSTvh6nXyBWUsK4SaMj3CtE3T");
}

pub mod update_hashes_per_tick {
    solana_pubkey::declare_id!("3uFHb9oKdGfgZGJK9EHaAXN4USvnQtAFC13Fh5gGFS5B");
}

pub mod enable_big_mod_exp_syscall {
    solana_pubkey::declare_id!("AfhVLYsJaGJmkhoex1xJa3Me8hX8QUvoXBfecTqnc7rr");
}

pub mod disable_builtin_loader_ownership_chains {
    solana_pubkey::declare_id!("4UDcAfQ6EcA6bdcadkeHpkarkhZGJ7Bpq7wTAiRMjkoi");
}

pub mod cap_transaction_accounts_data_size {
    solana_pubkey::declare_id!("DdLwVYuvDz26JohmgSbA7mjpJFgX5zP2dkp8qsF2C33V");
}

pub mod remove_congestion_multiplier_from_fee_calculation {
    solana_pubkey::declare_id!("A8xyMHZovGXFkorFqEmVH2PKGLiBip5JD7jt4zsUWo4H");
}

pub mod enable_request_heap_frame_ix {
    solana_pubkey::declare_id!("Hr1nUA9b7NJ6eChS26o7Vi8gYYDDwWD3YeBfzJkTbU86");
}

pub mod prevent_rent_paying_rent_recipients {
    solana_pubkey::declare_id!("Fab5oP3DmsLYCiQZXdjyqT3ukFFPrsmqhXU4WU1AWVVF");
}

pub mod delay_visibility_of_program_deployment {
    solana_pubkey::declare_id!("GmuBvtFb2aHfSfMXpuFeWZGHyDeCLPS79s48fmCWCfM5");
}

pub mod apply_cost_tracker_during_replay {
    solana_pubkey::declare_id!("ASCW2GdNG2NL6yY6FxzA8qwMXck4F6sH27pbuWDVaF5R");
}

pub mod syscall_parameter_address_restrictions {
    solana_pubkey::declare_id!("5Tx7ZWg1NXYMNZyXtvh7xZa5b82Z85SZ5vTFv9SuyN25");
}

pub mod virtual_address_space_adjustments {
    solana_pubkey::declare_id!("Dww8cW11AnspwCYK75deMyRFAcHMpY3SAFLAdooiSDB");
}

pub mod account_data_direct_mapping {
    solana_pubkey::declare_id!("6xynfKaVRYRaVAC8MpDGdZcBX2iE7RDrFateMxAPFDLk");
}

pub mod add_set_tx_loaded_accounts_data_size_instruction {
    solana_pubkey::declare_id!("G6vbf1UBok8MWb8m25ex86aoQHeKTzDKzuZADHkShqm6");
}

pub mod switch_to_new_elf_parser {
    solana_pubkey::declare_id!("Cdkc8PPTeTNUPoZEfCY5AyetUrEdkZtNPMgz58nqyaHD");
}

pub mod round_up_heap_size {
    solana_pubkey::declare_id!("CE2et8pqgyQMP2mQRg3CgvX8nJBKUArMu3wfiQiQKY1y");
}

pub mod remove_bpf_loader_incorrect_program_id {
    solana_pubkey::declare_id!("2HmTkCj9tXuPE4ueHzdD7jPeMf9JGCoZh5AsyoATiWEe");
}

pub mod include_loaded_accounts_data_size_in_fee_calculation {
    solana_pubkey::declare_id!("B13W9CVw5Y8aJz8hVeufEvkDnhsEN7vj3N4Hxutmec19");
}

pub mod native_programs_consume_cu {
    solana_pubkey::declare_id!("8pgXCMNXC8qyEFypuwpXyRxLXZdpM4Qo72gJ6k87A6wL");
}

pub mod simplify_writable_program_account_check {
    solana_pubkey::declare_id!("5ZCcFAzJ1zsFKe1KSZa9K92jhx7gkcKj97ci2DBo1vwj");
}

pub mod stop_truncating_strings_in_syscalls {
    solana_pubkey::declare_id!("16FMCmgLzCNNz6eTwGanbyN2ZxvTBSLuQ6DZhgeMshg");
}

pub mod clean_up_delegation_errors {
    solana_pubkey::declare_id!("Bj2jmUsM2iRhfdLLDSTkhM5UQRQvQHm57HSmPibPtEyu");
}

pub mod vote_state_add_vote_latency {
    solana_pubkey::declare_id!("7axKe5BTYBDD87ftzWbk5DfzWMGyRvqmWTduuo22Yaqy");
}

pub mod checked_arithmetic_in_fee_validation {
    solana_pubkey::declare_id!("5Pecy6ie6XGm22pc9d4P9W5c31BugcFBuy6hsP2zkETv");
}

pub mod last_restart_slot_sysvar {
    solana_pubkey::declare_id!("HooKD5NC9QNxk25QuzCssB8ecrEzGt6eXEPBUxWp1LaR");
}

pub mod reduce_stake_warmup_cooldown {
    solana_pubkey::declare_id!("GwtDQBghCTBgmX2cpEGNPxTEBUTQRaDMGTr5qychdGMj");
}

pub mod revise_turbine_epoch_stakes {
    solana_pubkey::declare_id!("BTWmtJC8U5ZLMbBUUA1k6As62sYjPEjAiNAT55xYGdJU");
}

pub mod enable_poseidon_syscall {
    solana_pubkey::declare_id!("FL9RsQA6TVUoh5xJQ9d936RHSebA1NLQqe3Zv9sXZRpr");
}

pub mod timely_vote_credits {
    solana_pubkey::declare_id!("9KJNDPGuTnfn5s1GouSTacWLhPykiwWSKu4rM6VbRWJi");
}

pub mod remaining_compute_units_syscall_enabled {
    solana_pubkey::declare_id!("2nYzqcvNZL3ZSs1Pi1n6KV2J7FAsxkd8B3xxWX7Ef8Br");
}

pub mod enable_loader_v4 {
    solana_pubkey::declare_id!("HZro5bep1Dq8QAGXC7qdT6vxXSnzaE7BuGspyepJPHUG");
}

pub mod require_rent_exempt_split_destination {
    solana_pubkey::declare_id!("D2aip4BBr8NPWtU9vLrwrBvbuaQ8w1zV38zFLxx4pfBV");
}

pub mod better_error_codes_for_tx_lamport_check {
    solana_pubkey::declare_id!("Ffswd3egL3tccB6Rv3XY6oqfdzn913vUcjCSnpvCKpfx");
}

pub mod update_hashes_per_tick2 {
    solana_pubkey::declare_id!("EWme9uFqfy1ikK1jhJs8fM5hxWnK336QJpbscNtizkTU");
}

pub mod update_hashes_per_tick3 {
    solana_pubkey::declare_id!("8C8MCtsab5SsfammbzvYz65HHauuUYdbY2DZ4sznH6h5");
}

pub mod update_hashes_per_tick4 {
    solana_pubkey::declare_id!("8We4E7DPwF2WfAN8tRTtWQNhi98B99Qpuj7JoZ3Aikgg");
}

pub mod update_hashes_per_tick5 {
    solana_pubkey::declare_id!("BsKLKAn1WM4HVhPRDsjosmqSg2J8Tq5xP2s2daDS6Ni4");
}

pub mod update_hashes_per_tick6 {
    solana_pubkey::declare_id!("FKu1qYwLQSiehz644H6Si65U5ZQ2cp9GxsyFUfYcuADv");
}

pub mod validate_fee_collector_account {
    solana_pubkey::declare_id!("prpFrMtgNmzaNzkPJg9o753fVvbHKqNrNTm76foJ2wm");
}

pub mod disable_rent_fees_collection {
    solana_pubkey::declare_id!("7AGXomaRfTPdvQf2u8UcuYA2FvtjkHuA89JmwUEaDmkR");
}

pub mod enable_zk_transfer_with_fee {
    solana_pubkey::declare_id!("CHmwMhpP6xzvDYmNhw4gnqRqXVh85WwP9BCDPCyVWPTE");
}

pub mod drop_legacy_shreds {
    solana_pubkey::declare_id!("GV49KKQdBNaiv2pgqhS2Dy3GWYJGXMTVYbYkdk91orRy");
}

pub mod allow_commission_decrease_at_any_time {
    solana_pubkey::declare_id!("4UfcHnpkGmXywhfc64GpcdMX9vvKqWRbCkhm5xa3s1kh");
}

pub mod add_new_reserved_account_keys {
    solana_pubkey::declare_id!("BXX4YtTzSytrSVtQS9Z4QkzqigBbvCiCi2qxcrrNqigC");
}

pub mod consume_blockstore_duplicate_proofs {
    solana_pubkey::declare_id!("6YsBCejwK96GZCkJ6mkZ4b68oP63z2PLoQmWjC7ggTqZ");
}

pub mod index_erasure_conflict_duplicate_proofs {
    solana_pubkey::declare_id!("dupPajaLy2SSn8ko42aZz4mHANDNrLe8Nw8VQgFecLa");
}

pub mod merkle_conflict_duplicate_proofs {
    solana_pubkey::declare_id!("mrkPjRg79B2oK2ZLgd7S3AfEJaX9B6gAF3H9aEykRUS");
}

pub mod disable_bpf_loader_instructions {
    solana_pubkey::declare_id!("7WeS1vfPRgeeoXArLh7879YcB9mgE9ktjPDtajXeWfXn");
}

pub mod enable_zk_proof_from_account {
    solana_pubkey::declare_id!("3N5XWwvVqYQoaaHe1GNjjKUkw7GJNp7vGbSQmeGNxAPk");
}

pub mod cost_model_requested_write_lock_cost {
    solana_pubkey::declare_id!("DntdotNCp9vpUHuLnfaxmByBgXYTQqYnXLiUs72dWFTR");
}

pub mod enable_gossip_duplicate_proof_ingestion {
    solana_pubkey::declare_id!("FNKCMBzYUdjhHyPdsKG2LSmdzH8TCHXn3ytj8RNBS4nG");
}

pub mod chained_merkle_conflict_duplicate_proofs {
    solana_pubkey::declare_id!("2CbuwkZK29P7xG3d2gSnAeXSQjXAqgGZYDTxAab1VWxc");
}

pub mod enable_chained_merkle_shreds {
    solana_pubkey::declare_id!("8jZbyCfqexBiQAbAZGbzaJpMsjtquyBJfh9bs88m847b");
}

pub mod remove_rounding_in_fee_calculation {
    solana_pubkey::declare_id!("CqdEoqodBTXnMyiu7FsBb9E9RWNWgDoFjHeLGb9V647i");
}

pub mod enable_tower_sync_ix {
    solana_pubkey::declare_id!("HUEndw3RHoHH4S53PbsRuxMGenyB1V2Wn9xA3tWqKjBK");
}

pub mod deprecate_unused_legacy_vote_plumbing {
    solana_pubkey::declare_id!("6Uf8S75PVh91MYgPQSHnjRAPQq6an5BDv9vomrCwDqLe");
}

pub mod reward_full_priority_fee {
    solana_pubkey::declare_id!("2XpLmpsc1hzebVpeLXRdeFV3dwSgDju19kPns7JMzU61");
}

pub mod get_sysvar_syscall_enabled {
    solana_pubkey::declare_id!("FEgZJQb5dVHjrz54XTtT3qdjz7S75jJQcZ6LHHCmFhFi");
}

pub mod abort_on_invalid_curve {
    solana_pubkey::declare_id!("6YnJWqMgY6VD9PL4uw5QsweoSDuTYmoHLsSHuFn7t7TH");
}

pub mod migrate_feature_gate_program_to_core_bpf {
    solana_pubkey::declare_id!("7TuSw9fK36GFDd1XCZTvYSztFY3B6hoA1RxcdNCxph64");
}

pub mod vote_only_full_fec_sets {
    solana_pubkey::declare_id!("tVBwmaFrFsLU6TVMbUSxsbRGkbspH7EeBPqkpAL2iy9");
}

pub mod migrate_config_program_to_core_bpf {
    solana_pubkey::declare_id!("HJQ15RuGc2jpdDhLGWQp3dJ4Tn4bKLAW1UdX3g38dfZe");
}

pub mod enable_get_epoch_stake_syscall {
    solana_pubkey::declare_id!("BfHftpufmhttQSbmaH98ArbsWwJoqY67MhH84yBALXdL");
}

pub mod migrate_address_lookup_table_program_to_core_bpf {
    solana_pubkey::declare_id!("8fqszxYA2HscUsVHtGGrb1Kx6KxRbLbT3oo76BZ97kay");
}

pub mod zk_elgamal_proof_program_enabled {
    solana_pubkey::declare_id!("GQoUMg4TcmEcMP5GEpPZ6KAj5ZNJamCNi8S3XrdgNSSs");
}

pub mod verify_retransmitter_signature {
    solana_pubkey::declare_id!("5YR5DAcXTLuEaRXKij5xgqKrNYg9v7BMNKZJX7icZYPQ");
}

pub mod move_stake_and_move_lamports_ixs {
    solana_pubkey::declare_id!("FEyzUKsMzdQfZVFqkZsQPrKoa4Czry6UMLJNxBvnU2aN");
}

pub mod ed25519_precompile_verify_strict {
    solana_pubkey::declare_id!("548TrfeYwJMbmWq6QnUQEzsc3TvRQjQFBwyW9kSW2PjT");
}

pub mod vote_only_retransmitter_signed_fec_sets {
    solana_pubkey::declare_id!("EtBvWkoRp8PeYXLEzaJ1FTHhRtUhydeAgesvD6HFktL6");
}

pub mod move_precompile_verification_to_svm {
    solana_pubkey::declare_id!("DDpaE8hh47otx64Pn5win3XVj1jiQqqhYcBjK3sEf7XB");
}

pub mod relax_transaction_loading_constraints {
    solana_pubkey::declare_id!("PaymEPK2oqwT9TXAVfadjztH2H6KfLEB9Hhd5Q5frvP");
}

pub mod deprecate_legacy_vote_ixs {
    solana_pubkey::declare_id!("29Zvc7JoHZeCMHMCHmNXde496UhgohU3gnFTxy6DMoQ2");
}

pub mod disable_sbpf_v0_execution {
    solana_pubkey::declare_id!("TestFeature11111111111111111111111111111111");
}

pub mod reenable_sbpf_v0_execution {
    solana_pubkey::declare_id!("TestFeature21111111111111111111111111111111");
}

pub mod enable_sbpf_v1_deployment_and_execution {
    solana_pubkey::declare_id!("ErsgdwB83u5fke7DrDtq8BHdpxNbUrrzEbbB9ML3Xf6e");
}

pub mod enable_sbpf_v2_deployment_and_execution {
    solana_pubkey::declare_id!("F6UVKh1ujTEFK3en2SyAL3cdVnqko1FVEXWhmdLRu6WP");
}

pub mod enable_sbpf_v3_deployment_and_execution {
    solana_pubkey::declare_id!("HvS4VVbUxk74CeXnq57vWPh6W7UauJy1KSCHgXiGzHYX");
}

pub mod disable_sbpf_v0_v1_v2_deployment {
    solana_pubkey::declare_id!("H5tHG6Gm5C43MTxoqic4n4DCZsrn6XVCgPJmxgiPgmAF");
}

pub mod remove_accounts_executable_flag_checks {
    solana_pubkey::declare_id!("2k9v3itqEGYLuazyzLu9bueUfbgTpBGTHijLG7R7mGCB");
}

pub mod disable_account_loader_special_case {
    solana_pubkey::declare_id!("7QkayNydJtEKXghHvc4EqedXWsadK3crvFs732jruVXM");
}

pub mod enable_secp256r1_precompile {
    solana_pubkey::declare_id!("37yU7yEZ8Xevha57jw4vBWg5ibeMarMFtuRsn57VBADs");
}

pub mod accounts_lt_hash {
    solana_pubkey::declare_id!("4bpWWYTgJ2au6cxEZX9i4sCWV63ntMKttQpLohDHTEGN");
}

pub mod snapshots_lt_hash {
    solana_pubkey::declare_id!("DGuntUN9xUXxCVYjmqZjLV11RvGtdwgD1sAZ6QveCsff");
}

pub mod remove_accounts_delta_hash {
    solana_pubkey::declare_id!("KYYUhEVUkBhw6d3pZmh3FEP7tuDhkT2aL9wqHg2bnxa");
}

pub mod migrate_stake_program_to_core_bpf {
    solana_pubkey::declare_id!("8v4oWsx9gG9rXREnejzNYyjpYF5oTP1igE7pqLDt9bKe");
}

pub mod deplete_cu_meter_on_vm_failure {
    solana_pubkey::declare_id!("AzyiPiimVY1t36eTKGW25nV6e6mHiJLraaab8myHc967");
}

pub mod reserve_minimal_cus_for_builtin_instructions {
    solana_pubkey::declare_id!("6mdWCzYcD9yrUoTXhBZo5Pq8Ngx3Yv7QR4vuzpakC4ny");
}

pub mod raise_block_limits_to_50m {
    solana_pubkey::declare_id!("vvVa3d4zrkcncsUdSNmSnHuDAq3GGkLLi6FwLS8fF4g");
}

pub mod drop_unchained_merkle_shreds {
    solana_pubkey::declare_id!("9N93hx5aB1XwqrHfdhDaQRm3masEToJRoqUX9Pavjbia");
}

pub mod relax_intrabatch_account_locks {
    solana_pubkey::declare_id!("FEXUN9pvrihWND26rtFbigKhipakxPegNtkSPDWBCo8k");
}

pub mod disable_partitioned_rent_collection {
    solana_pubkey::declare_id!("8sfsbvSaKerJgQWrA7631wH39XndqLfmGNXVw8wvefmk");
}

pub mod enable_vote_address_leader_schedule {
    solana_pubkey::declare_id!("5xSmCtbqUE1b7SDNYrf9kBw5xwdEnTPnEhHPdGp5Kufg");
}

pub mod require_static_nonce_account {
    solana_pubkey::declare_id!("6xZkFd5hiuFNQzV5YBCW2WWV9CWfwRNTbcYeZ7oc1skw");
}

pub mod raise_block_limits_to_60m {
    solana_pubkey::declare_id!("CvX8LpFnAZcPEFrfR7jsMWMNhf8wYgD9keLhL6xnYL7q");
}

pub mod mask_out_rent_epoch_in_vm_serialization {
    solana_pubkey::declare_id!("PQ2UuqjikpyASB7hUQ14BJLmLpbiTpe7tMF5QgbihLp");
}

pub mod enable_extend_program_checked {
    solana_pubkey::declare_id!("5NtyxaarjuKSfFCs6Kxm4pVHKSHsW1hATDyFdu53TiW8");
}

pub mod formalize_loaded_transaction_data_size {
    solana_pubkey::declare_id!("HPLZs7RXVL7QW8wJmvzspEsvQi8FF5wNdv5ek9vBdENZ");
}

pub mod alpenglow {
    solana_pubkey::declare_id!("Akbg7s7jHkWBesstQvmYKgaErVo5115aL6etUxb33UJU");
}

pub mod disable_zk_elgamal_proof_program {
    solana_pubkey::declare_id!("6nFDWCp647F9i76eFfZeEDGfotA4BarvM8KhxHGTkeB3");
}

pub mod reenable_zk_elgamal_proof_program {
    solana_pubkey::declare_id!("Dr89rckLS2qXmN8H68BTB4MGKHx3524yuLGAt8DRqgcP");
}

pub mod raise_block_limits_to_100m {
    solana_pubkey::declare_id!("6bEZLncrDVunEc6z9LY4KxPLwvfLnKaEL3JUWa9vwFDe");
}

pub mod raise_account_cu_limit {
    solana_pubkey::declare_id!("F7isprqVVtvatDXRivFxCvMUemXzxrWdPJk2nxZhM1VZ");
}

pub mod delay_commission_updates {
    solana_pubkey::declare_id!("4BZd1L3xdx4yqhoB5x64xM4MFEN96A2MLpFjjkyKosUF");
}

pub mod raise_cpi_nesting_limit_to_8 {
    solana_pubkey::declare_id!("BdiNewmjsR3a2whzb5zPSgyHbGQVToEGPd8XY6NuCphf");
}

pub mod enforce_fixed_fec_set {
    solana_pubkey::declare_id!("6NXRkicnLYLaegj5iSHb2mXg7K6Jk1xgXvDDVYm73BvL");
}

pub mod enforce_correct_proof_size {
    solana_pubkey::declare_id!("turbzzBJLGMJJikLvgCCJu9e1hTmfxwarrbLndYAsK5");
}

pub mod stricter_shred_validation {
    solana_pubkey::declare_id!("eQawdFmPYtusoXybbD8yMAh2rK7ZtaFseYYTfeEvzK5");
}

pub mod provide_instruction_data_offset_in_vm_r2 {
    solana_pubkey::declare_id!("CfQXtkcbvDfW2rdKUrnWjEdDiWmt6at3NUutqndeBGSn");
}

pub mod create_account_allow_prefund {
    solana_pubkey::declare_id!("CEcWg4qpTS3fzAXaZM2Si4XeKSpzEhX5ra6tjuwU26DB");
}

pub mod static_instruction_limit {
    solana_pubkey::declare_id!("H1xfzk8BQr7B2msaMFPYKpMnDgBatWHKMYM9NnEDiuLG");
}

pub mod discard_unexpected_data_complete_shreds {
    solana_pubkey::declare_id!("HCAVQ23dmngwuBbVhR3tuKH3ePmtCXH3eKaNxs577UBS");
}

pub mod vote_state_v4 {
    solana_pubkey::declare_id!("3FiVTM8kwsQ8gqdpBuhKoQUGRZPfKMVsKC6YbrcfjB4i");

    pub mod stake_program_buffer {
        solana_pubkey::declare_id!("3mxN2qXYsGMMQbpW13Gq2pZGEFvAwVwa84kNeVtug8B3");
    }
}

pub mod switch_to_chacha8_turbine {
    solana_pubkey::declare_id!("4ir27Ux1hhcnFGPZK4MKoEmMsyYfrbGCPznP9LSHaBXi");
}

pub mod increase_cpi_account_info_limit {
    solana_pubkey::declare_id!("8KyJ4c8skAFPcq8BKwxWPAuM6btEp8HYpr9qYDrKAGTw");
}

pub mod deprecate_rent_exemption_threshold {
    solana_pubkey::declare_id!("CUVnURvdxMeFo3pZ22C5WpYGNXaAdgCZpfGyFuPBreEp");
}

pub mod poseidon_enforce_padding {
    solana_pubkey::declare_id!("6vdzYte1QFtLR8aLW6mo1zGDn1kW8etkPNAuanF43mVB");
}

pub mod fix_alt_bn128_pairing_length_check {
    solana_pubkey::declare_id!("C8iqU2B7o42rHReUQvKxDDyqajpgCPWmMdwxnp1rqYDS");
}

pub mod replace_spl_token_with_p_token {
    use super::Pubkey;

    solana_pubkey::declare_id!("AHK6QUkHPbom1bFpJi45qzKVGh3E12dVqEh5NSE7c1Up");

    pub const SPL_TOKEN_PROGRAM_ID: Pubkey =
        Pubkey::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");

    pub const PTOKEN_PROGRAM_BUFFER: Pubkey =
        Pubkey::from_str_const("ptok6rngomXrDbWf5v5Mkmu5CEbB51hzSCPDoj9DrvF");
}

pub mod alt_bn128_little_endian {
    solana_pubkey::declare_id!("27nGQNFnLrrYnq7UjqLdaCrSvHKB9e1sssx35ouP7sN5");
}

pub mod bls_pubkey_management_in_vote_account {
    solana_pubkey::declare_id!("9WhdYX1mYoXR5KFdrp8qaMrmTokMS8ikUCdMH6cuf6Mi");
}

pub mod relax_programdata_account_check_migration {
    solana_pubkey::declare_id!("Cb2uYmcksVhd9G7ksTh7cksXfeDdPoKSe4bdukD72cRc");
}

pub mod enable_alt_bn128_g2_syscalls {
    solana_pubkey::declare_id!("C14PtjP5LwUVtRsDrnQ8rHwigKe7uPsFHxZqtaihHrCs");
}

pub mod commission_rate_in_basis_points {
    solana_pubkey::declare_id!("61bEFTdhEVGJCzoXtqjDEhVijHBswRPfdJNGZnGCMa5X");
}

pub mod custom_commission_collector {
    solana_pubkey::declare_id!("CustomCommissionCo11ector111111111111111111");
}

pub mod enable_bls12_381_syscall {
    solana_pubkey::declare_id!("6omPdxUbzYBosMxYKa9dNUjLxdRkCi3MvHto3NhVcacW");
}

// SIMD-0437 feature gates
pub mod set_lamports_per_byte_to_6333 {
    solana_pubkey::declare_id!("HmcciRCmsB9v3tjXAL4mb7GDnrkbC7tc5JDjPBPuPCtZ");

    pub const LAMPORTS_PER_BYTE: u64 = 6333;
}

pub mod set_lamports_per_byte_to_5080 {
    solana_pubkey::declare_id!("EXKux9PTQjqtY3cxKkEc8j5GfEDC8YndDa951hZ3qejE");

    pub const LAMPORTS_PER_BYTE: u64 = 5080;
}

pub mod set_lamports_per_byte_to_2575 {
    solana_pubkey::declare_id!("DJbhLx8CKmpx38xKgdg8NWJZLUHR92msKm4VvHeDKcsB");

    pub const LAMPORTS_PER_BYTE: u64 = 2575;
}

pub mod set_lamports_per_byte_to_1322 {
    solana_pubkey::declare_id!("FPvxo5zfFk5wc2G6Hea5ci77rDT7EuPMj5BXjRd4t8C8");

    pub const LAMPORTS_PER_BYTE: u64 = 1322;
}

pub mod set_lamports_per_byte_to_696 {
    solana_pubkey::declare_id!("E5i4Tuuz9V9yEEVtfwB48w5a1fiC8YbKHfXD6a2vk2Ct");

    pub const LAMPORTS_PER_BYTE: u64 = 696;
}

pub mod remove_simple_vote_from_cost_model {
    solana_pubkey::declare_id!("946a3XE1npFDfcsHFBEN4PN9peh3hDxt6EXeBfS4uhzj");
}

pub mod limit_instruction_accounts {
    solana_pubkey::declare_id!("DmcKp66WAU54yDkek3UqV9oM15trqx4mFkgJRzY7YN75");
}

pub mod block_revenue_sharing {
    solana_pubkey::declare_id!("B1ockRevenueSharing111111111111111111111111");
}

pub mod vote_account_initialize_v2 {
    solana_pubkey::declare_id!("VoteAccount1nitia1izeV211111111111111111111");
}

pub mod validate_chained_block_id {
    solana_pubkey::declare_id!("5rtouXrdfZ3tbcAWXf7bzuRuakYNULHmsSBR8DEkSjne");
}

pub mod validate_chained_block_id_2 {
    solana_pubkey::declare_id!("7gzRhLKVH7AgZkPrzBFXEt6MA1EPiWbw8bdZgYWSeLfa");
}

pub mod validator_admission_ticket {
    solana_pubkey::declare_id!("EcDswJzDkgDXD1TYKyWdXBheeGjjzqocNVzx2gRiWhth");
}

pub mod direct_account_pointers_in_program_input {
    solana_pubkey::declare_id!("GQvVfaUfRVL1eRQh6tsNxBTvqPt2SMyP2ga8cYBQPjBG");
}

pub mod loader_v3_minimum_extend_program_size {
    solana_pubkey::declare_id!("8V2wkLxjq8fNRwi16ZXokpCyBTqD88fQNSqmG93bY52p");
}

pub mod upgrade_bpf_stake_program_to_v5 {
    solana_pubkey::declare_id!("EuvKrWuxk9Dtu448etY554V1iU7CXXnT3gS6drqQwByc");
}

pub mod enable_sha512_syscall {
    solana_pubkey::declare_id!("HTkY1GTvpcZVGnTVkT9JqL6vgtHgARHkXus2JGN5PAMy");
}

pub mod relax_post_exec_min_balance_check {
    solana_pubkey::declare_id!("Fcm2NFLGq8Z4iXPhcAPeWRAfUBSDx4eeXw9oemmCLyve");
}

/// SIMD-0385 transaction v1. Upstream Agave removed every check of this gate
/// (agave#15270, v1 is always accepted there). X1 keeps checking it: v1
/// transactions are accepted only while `enable_x1_tx_v1_fees` is active as
/// well ([`FeatureSnapshot::accepts_tx_v1`]), and this gate also turns on the v1
/// block byte budget (`MAX_BLOCK_TX_BYTES`, see
/// `solana_cost_model::block_cost_limits`).
pub mod enable_tx_v1 {
    solana_pubkey::declare_id!("4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv");
}

// ---- X1 gates (not in upstream Agave) ----

/// X1 dynamic fees (`solana_fee`): validate the instructions of a fee-exempt
/// vote transaction.
pub mod validate_fee_vote_transaction_instructions {
    solana_pubkey::declare_id!("4Kp81AABcBifmGpHrSPxRHDo6uDRMEdXxmkUiofzHofG");
}

/// X1 dynamic fees (`solana_fee::MINIMUM_BASE_FEE`).
pub mod enforce_minimum_transaction_fee {
    solana_pubkey::declare_id!("6GpyYbXUcGNXcGh9R9S7XQmh5ppPcz6zqiKJhPKySnj9");
}

/// X1 dynamic fees: the vote fee exemption needs a genuine vote submission.
pub mod require_vote_submission_for_fee_exemption {
    solana_pubkey::declare_id!("HhtwM53u6wMoeLM5gAFNjY9Epx16mx2YVPzDZeUzq2a3");
}

pub mod enable_tx_v2 {
    //! SIMD-0759: v2 transaction format with typed signatures (Ed25519 0x00,
    //! ML-DSA-44 0x01, and X1 ML-DSA-87 0x80 when `enable_mldsa_87` is active).
    //!
    //! Accepted only when `enable_x1_tx_v1_fees` is also active
    //! ([`FeatureSnapshot::accepts_tx_v2`]). Size cap follows
    //! [`super::max_transaction_size`] (4096 B default, 8192 B with
    //! `enable_tx_v1_8k`, 12288 B with `enable_tx_v1_12k`).
    solana_pubkey::declare_id!("5E5aQuFrE6RbbZhdyxVHnGpw4QeteEmeKhs5JGajk677");
}

/// X1: raise the maximum serialized size of a v1 (SIMD-0385) transaction from
/// `solana_message::v1::MAX_TRANSACTION_SIZE` (4096 bytes) to
/// [`enable_tx_v1_8k::MAX_TRANSACTION_SIZE`] (8192 bytes). Legacy and v0
/// transactions keep `PACKET_DATA_SIZE` (1232 bytes). Only meaningful while
/// `enable_tx_v1` is active as well. The cap applies to SIMD-0759 v2
/// transactions too.
///
/// Feature key held by the X1 dev team (keypair kept off-repo). This is dev
/// code: the team may rotate the key before a public release.
pub mod enable_tx_v1_8k {
    solana_pubkey::declare_id!("AXdmPqqvmpXcrnNkeXChQR25v27ntCdPqb8Cr8HuHSXf");

    /// Maximum serialized size of a v1 transaction once this feature is active
    /// and `enable_tx_v1_12k` is not.
    pub const MAX_TRANSACTION_SIZE: usize = 8 * 1024;
}

/// X1: raise the v1 and v2 transaction size cap to
/// [`enable_tx_v1_12k::MAX_TRANSACTION_SIZE`] (12288 bytes). Its prerequisite is
/// `enable_tx_v1_8k` (`X1_GATE_PREREQUISITES`, checked by the genesis and
/// activation tools, not by the runtime): activate it after that gate. If it is
/// active on its own, the cap is still 12288 bytes and the size surcharge still
/// applies.
///
/// A gate of its own, so that the cap changes only when this gate activates and
/// never because a node was upgraded (`docs/mldsa/rollout.md`, "New ids in
/// this revision").
///
/// Feature key held by the X1 dev team (keypair kept off-repo). This is dev
/// code: the team may rotate the key before a public release.
pub mod enable_tx_v1_12k {
    solana_pubkey::declare_id!("H1pGZU7CKRx4aBFUB1a9WKUNXtZf8YHRQNFgeBhb5RGG");

    /// Maximum serialized size of a v1 or v2 transaction once this feature is
    /// active.
    ///
    /// This is also the size every network-facing buffer on the transaction
    /// path (TPU QUIC streams, RPC decode) is sized for unconditionally, since
    /// those layers cannot see the feature set; acceptance of anything above
    /// `solana_message::v1::MAX_TRANSACTION_SIZE` is gated in sigverify,
    /// banking, the bank and RPC (see [`super::max_transaction_size`]).
    pub const MAX_TRANSACTION_SIZE: usize = 12 * 1024;
}

/// Maximum serialized size of a transaction of the given kind.
///
/// * legacy / v0: `PACKET_DATA_SIZE` (1232 bytes)
/// * v1 / v2 with `enable_tx_v1_12k` active:
///   [`enable_tx_v1_12k::MAX_TRANSACTION_SIZE`] (12288 bytes)
/// * else with `enable_tx_v1_8k` active:
///   [`enable_tx_v1_8k::MAX_TRANSACTION_SIZE`] (8192 bytes)
/// * else: 4096 bytes (`solana_message::v1::MAX_TRANSACTION_SIZE`)
///
/// Whether v1 / v2 is accepted at all ([`FeatureSnapshot::accepts_tx_v1`],
/// [`FeatureSnapshot::accepts_tx_v2`]) is checked separately by the callers;
/// this only answers the size question.
pub const fn max_transaction_size(
    is_v1: bool,
    enable_tx_v1_8k: bool,
    enable_tx_v1_12k: bool,
) -> usize {
    if !is_v1 {
        LEGACY_MAX_TRANSACTION_SIZE
    } else if enable_tx_v1_12k {
        enable_tx_v1_12k::MAX_TRANSACTION_SIZE
    } else if enable_tx_v1_8k {
        enable_tx_v1_8k::MAX_TRANSACTION_SIZE
    } else {
        V1_DEFAULT_MAX_TRANSACTION_SIZE
    }
}

/// `solana_packet::PACKET_DATA_SIZE`: the size cap of legacy and v0
/// transactions (checked against the SDK constant in the tests below).
pub const LEGACY_MAX_TRANSACTION_SIZE: usize = 1232;

/// `solana_message::v1::MAX_TRANSACTION_SIZE`: the v1 size cap while
/// neither large-transaction gate is active (checked against the SDK constant
/// in the tests below). v1 and v2 bytes above this size are subject to the size
/// fee surcharge in `solana_fee` once `enable_tx_v1_8k` or `enable_tx_v1_12k`
/// is active.
pub const V1_DEFAULT_MAX_TRANSACTION_SIZE: usize = 4096;

pub mod enable_x1_tx_v1_fees {
    //! X1: price v1 (SIMD-0385) messages under the X1 v1 fee rules
    //! (`solana_fee::FeeFeatures::v1_fee_rules`): the configured
    //! `TransactionConfig` compute-unit limit replaces the assumed 200,000 CU
    //! per non-builtin instruction, compute-budget instructions inside a v1
    //! message are ignored, and the minimum base fee applies. v1
    //! transactions are rejected (`UnsupportedVersion`) unless this gate is
    //! active together with `enable_tx_v1` (`FeatureSnapshot::accepts_tx_v1`),
    //! so the order of the two activations cannot leave v1 underpriced; see
    //! `docs/mldsa/rollout.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("8oRe69f7enbEmxG4ZsKE2gSPTAK88sH7QryPARjSQQLZ");
}

pub mod enable_mldsa_precompile {
    //! X1: enable the ML-DSA (FIPS 204) signature verification precompile
    //! (`MLDSASigVerify11111111111111111111111111111`, see `x1-mldsa-program`).
    //!
    //! The precompile is v1-only: a legacy or v0 transaction with an
    //! instruction to it is rejected (`UnsupportedVersion`, no fee). The cost
    //! model charges `MLDSA_VERIFY_COST` per ML-DSA signature (at most 8 per
    //! instruction) once this is active, v1 messages are priced under the v1
    //! fee rules (`solana_fee`, `FeeFeatures::v1_fee_rules`), and the
    //! precompile refuses the reserved `x1-mldsa-account-v1` context. See
    //! `docs/mldsa/rollout.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("5TBRDATkPMEhjpmD3RLsbnCwkKtFmg5Z4rFzktoZNXSP");
}

pub mod enable_mldsa_accounts {
    //! X1 (prototype): native ML-DSA accounts (ML-DSA-44; ML-DSA-87 with
    //! `enable_mldsa_87`). A v1 transaction signer may be an ML-DSA address
    //! (off the Ed25519 curve: first
    //! `sha256("x1-mldsa-account-v2" || level || pubkey || [bump])`, bump
    //! 255..0, that is not a curve point) authorized by an ML-DSA signature
    //! carried in an auth instruction (exactly one ML-DSA signer per
    //! transaction) to `MLDSAAccountAuth111111111111111111111111111` (see
    //! `x1-mldsa-account`). A processed transaction is also keyed on its
    //! signing payload in the status cache, so a re-signed copy is
    //! `AlreadyProcessed`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh");
}

pub mod enable_mldsa_fee_model {
    //! X1: price ML-DSA precompile transactions by what they consume. The
    //! ML-DSA precompile (once `enable_mldsa_precompile` is active) is charged
    //! as a builtin at `MLDSA_VERIFY_COST` CU per signature (at most 8 per
    //! instruction) instead of the 200,000-CU non-builtin default, every
    //! non-vote transaction pays at least the minimum base fee, and v1
    //! messages follow the v1 fee rules (which `enable_x1_tx_v1_fees` also
    //! switches on; see `solana_fee::FeeFeatures::v1_fee_rules`).
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("DPuiwamJ446r1iJWQ9nwnhwVWtRYnHLyLv5kuz8NBec8");
}

pub mod enable_mldsa_verify_syscall {
    //! X1: register the `sol_mldsa_verify` syscall, which lets an on-chain
    //! program verify an ML-DSA (FIPS 204) signature against a public key it
    //! reads from account data (see `x1-mldsa-program::syscall`). The
    //! reserved `x1-mldsa-account-v1` context is refused, and level 87 is
    //! refused before any length check while `enable_mldsa_87` is inactive.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("AHanGrTupWzUi8wgUgbWUQiwuBViBcRedgMqCsCMUiE9");
}

pub mod enable_mldsa_87 {
    //! X1: accept ML-DSA-87 (FIPS 204, NIST category 5) everywhere ML-DSA-44
    //! is accepted: the ML-DSA precompile (parameter set 87), the
    //! `sol_mldsa_verify` syscall (level 87) and native ML-DSA-87 accounts
    //! (`enable_mldsa_accounts`, scheme tag 3, address
    //! `sha256("x1-mldsa-account-v2" || 87 || pubkey || [bump])`). An
    //! ML-DSA-87 signature costs `x1_mldsa_program::MLDSA_87_VERIFY_COMPUTE_UNITS`
    //! (38,400 CU) in the fee and cost models instead of 14,400. Before
    //! activation every ML-DSA-87 object is rejected and priced as before.
    //! ML-DSA-87 transactions are larger than 4096 bytes, so they also need
    //! `enable_tx_v1_8k`. See `docs/mldsa/mldsa-87.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo). This is dev
    //! code: the team may rotate the key before a public release.
    solana_pubkey::declare_id!("GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB");
}

pub mod enable_mldsa_identity_binding {
    //! X1: validators publish and accept ML-DSA identity bindings in gossip.
    //! A validator started with `--mldsa-identity <KEYFILE>` pushes the
    //! binding of its ML-DSA identity key (ML-DSA-87 by default, -44 as an
    //! option) to its Ed25519 node identity as `MlDsaIdentityBindingChunk`
    //! gossip values (the binding signed by the ML-DSA key, every chunk
    //! signed by the node identity), and every node assembles, verifies
    //! (AWS-LC) and caches the bindings it receives (`x1-mldsa-identity`).
    //! Before activation nothing is produced, accepted or forwarded and
    //! gossip is byte-identical to a node without this code. Nothing in
    //! consensus depends on the bindings yet. See
    //! `docs/mldsa/IDENTITY-KEYS.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("D1MQRyXT4hVcR5JVRU5cuGQMrY4t9XQ1TNySEH8QJpdz");
}

pub mod enable_mldsa_identity_anchor {
    //! X1: the durable anchor of a validator's ML-DSA identity key in its
    //! vote account. A new vote-program instruction
    //! (`x1_mldsa_program::identity_anchor`) stores a commitment to the
    //! ML-DSA identity key (SHA-256 of a domain tag, the level, the public
    //! key, the node identity and the vote account) in the last 128 bytes of
    //! the vote account, which VoteStateV4 serialization never reaches. It
    //! needs the node identity as a transaction signer and an ML-DSA
    //! signature (an ML-DSA precompile instruction in the same transaction)
    //! by the new key (first set) or by the anchored key (rotation). Before
    //! activation the instruction fails exactly like an unknown vote
    //! instruction (`InvalidInstructionData`) and nothing reads or writes the
    //! record. See `docs/mldsa/IDENTITY-KEYS.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("HpAdT1iXhao5v6XRhDAbFbTcAETmNzw7Mx64552rFpZj");
}

pub mod enable_mldsa_slot_signatures {
    //! X1: per-slot ML-DSA signatures carried in a trailing signature FEC
    //! set. Once active, a leader started with `--mldsa-identity` ends every
    //! slot with one extra FEC set (after the FEC set holding the final tick)
    //! that carries its ML-DSA signature over the merkle root of the
    //! preceding FEC set, and replay marks a slot dead if the leader has an
    //! identity anchor (`enable_mldsa_identity_anchor`) and the slot lacks a
    //! valid signature by the anchored key, or if a signature is present and
    //! invalid. Before activation no such FEC set is produced and a slot
    //! carrying one is rejected as before (empty entry batch). See
    //! `docs/mldsa/IDENTITY-KEYS.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("36uSbzAU1zyGFgWkkUSeoKo1QcDsfLJfyDmgSZmCBm5u");
}

pub mod enable_mldsa_finality_checkpoints {
    //! X1 (gap 1 of `docs/x1-pq`, opt-in): post-quantum finality
    //! checkpoints. Every `CHECKPOINT_INTERVAL` slots each staked validator
    //! signs the finalized (slot, block id, bank hash) with its anchored ML-DSA
    //! identity key; a checkpoint certificate is the list of those signatures
    //! for at least 60 % of the epoch stake, keyed by the on-chain identity
    //! anchors (`x1_mldsa_pq::finality`). It sits next to the BLS certificates
    //! (a hybrid): BLS keeps finalizing every slot, and a node treats a BLS
    //! finalization as irreversible against a quantum attacker only once a
    //! checkpoint certificate covers it. Once active (read on the root bank):
    //! Votor signs the checkpoint of each interval when it roots it and sends
    //! the vote in fragments over its QUIC datagrams; the BLS sigverifier
    //! routes the fragments to the checkpoint service, which reassembles them
    //! per peer, verifies votes and certificates against the anchored
    //! committee and advances the PQ-finalized slot only for a certified
    //! checkpoint on its own rooted chain (`agave_votor::pq_checkpoint`).
    //! **Enforced** (phase 3, review 2 M2 option 1): while active and Votor
    //! roots, the `finalized` commitment (RPC, signature statuses,
    //! subscriptions) and the SnapshotHashes the node advertises are capped
    //! at the bank of the latest PQ-final checkpoint
    //! (`solana_runtime::x1_pq_finality`), and stop for good when a
    //! certified checkpoint contradicts the rooted chain (halt; recorded in
    //! the ledger directory, and the validator refuses to restart until the
    //! operator deletes the marker, review 3 S1). Rooting keeps following
    //! BLS (liveness). `finalized` then trails the root by up
    //! to an interval: account reads at it are served from the kept bank
    //! with accounts cleaning held at its slot (at most 2,700 slots; then, or
    //! after a halt, they are refused, never answered from later state),
    //! scans at it are refused, and blockhash and transaction methods called
    //! without a commitment use the root bank (review 3 M1). A node that
    //! missed an interval's votes asks its Votor peers for them
    //! (rate-limited catch-up). Inactive,
    //! nothing is signed or sent, fragments are dropped as malformed and
    //! `finalized` follows the root, as today. Opt-in
    //! (`X1_OPT_IN_FEATURES`). See `docs/x1-pq/01-votor-certificates.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("CtKiGvHW3wU8soDu7pduzQ8rdijwxpXZXuhR7VAjLqV5");
}

pub mod enable_mldsa_anchor_authority {
    //! X1 (gap 2 of `docs/x1-pq`): with `enable_mldsa_identity_anchor`, an
    //! anchored vote account (one with an active identity anchor record) also
    //! needs the anchored ML-DSA key for every change of its authorities and
    //! funds, next to the Ed25519 authority the vote program already checks:
    //! `Authorize*` (voter, withdrawer, voter with BLS key, all variants),
    //! `UpdateCommission`, `UpdateCommissionBps`, `UpdateCommissionCollector`
    //! and a partial `Withdraw` (a full withdraw already needs it). The anchored
    //! key signs (ML-DSA precompile instruction, context
    //! `x1-mldsa-identity-anchor-v1`, op `OP_AUTHORITY`) a message that commits
    //! to the exact vote instruction (data and account keys), the cluster and
    //! the record's position; the record's sequence then advances, so the
    //! signature cannot be replayed. Before activation, and for unanchored vote
    //! accounts, nothing changes. See `docs/x1-pq/02-vote-stake-authorities.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("HABndsr17XaTERxUZWorQYaMUevc8mRqdzW1yyj999NC");
}

pub mod require_mldsa_identity_anchor {
    //! X1 (gap 4 of `docs/x1-pq`): ML-DSA identity anchoring becomes mandatory.
    //! * Replay: a slot whose leader has no active identity anchor on the parent
    //!   bank is invalid (dead, `BlockError::UnanchoredMlDsaLeader`), so an
    //!   Ed25519 forger can no longer produce complete blocks for an unanchored
    //!   leader.
    //! * Vote program: `OP_SET` (the first anchor of a vote account) needs the
    //!   account's authorized withdrawer to be an ML-DSA account address
    //!   (off-curve, signing at transaction level, i.e. authenticated by the
    //!   ML-DSA account-auth precompile), so an Ed25519 forger cannot anchor
    //!   its own key first on an unanchored account.
    //!
    //! Activate only once every leader of the schedule is anchored (see the
    //! activation plan in `docs/x1-pq/README.md`): an unanchored leader's slots
    //! are dead afterwards. Left off by `FeatureSet::all_enabled` and dev
    //! genesis (`X1_OPT_IN_FEATURES`).
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("Hot6kgo7tgx7eKVo9XCpoddXvebBgb4mcJx99bQgRuai");
}

pub mod enable_mldsa_account_rekey {
    //! X1 (gap 5 of `docs/x1-pq`, opt-in): re-key commitments. Activating it
    //! adds the re-key builtin (`x1_mldsa_rekey_program`): the owner of an
    //! on-curve (Ed25519) address registers, with its Ed25519 signature and a
    //! proof of possession, a commitment to an ML-DSA key in a record account
    //! (a PDA of the program); the committed key alone can re-point it. ML-DSA
    //! signature verification then also accepts an auth entry for an Ed25519
    //! signer (both signatures verified). The record is enforced by the later
    //! sunset gate `require_mldsa_rekey_signature`. Needs
    //! `enable_mldsa_accounts`. See `docs/x1-pq/05-user-transactions.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("DUknCRDU52VjBJjT4dBhJbGcV7ciAyL3cVHME6ypEqC9");
}

pub mod enable_mldsa_shred_equivocation_proofs {
    //! X1 (gap 6 of `docs/x1-pq`, opt-in): for an anchored leader, an invalid
    //! or conflicting shred (which carries only an Ed25519 signature) no
    //! longer marks the slot dead at shred insertion (an Ed25519 forger could
    //! kill any slot with one shred); replay's ML-DSA slot signature check
    //! decides, and an ML-DSA equivocation proof (two slot signatures by the
    //! anchored key over different roots of the slot) restores the upstream
    //! rule for the slot. Read on the root bank by the window service
    //! (`solana_ledger::mldsa_shred_guard`). Needs
    //! `enable_mldsa_slot_signatures`; meant with
    //! `require_mldsa_identity_anchor`. See `docs/x1-pq/06-shreds.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("ECRxonyvyNpTEv2NeMp3Z3P3RqzE2T2hVWLBrwQiksD4");
}

pub mod enable_mldsa_crds_attestation {
    //! X1 (gap 7 of `docs/x1-pq`, opt-in): an anchored validator attests its
    //! ContactInfo and SnapshotHashes gossip values with its ML-DSA identity key
    //! (`x1_mldsa_pq::attestation::CrdsAttestation`, chunked gossip values of
    //! their own, `CrdsData::MlDsaCrdsAttestationChunk`); gossip accepts such a
    //! value of an anchored origin (binding known) only with a matching
    //! attestation. Read on the root bank by the ML-DSA identity service
    //! (needs `enable_mldsa_identity_binding`). Changes the gossip wire format
    //! (a new value type): activate once every node runs a binary that knows
    //! it. See `docs/x1-pq/07-gossip-crds.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("4ZfT6SrAYp8X4Cupvz4tRgdmNntr6qmshaJNMu7Mfojt");
}

pub mod enable_mldsa_peer_attestation {
    //! X1 (gap 8 of `docs/x1-pq`, opt-in): after the TLS 1.3 handshake the
    //! client of a QUIC connection (TPU, TPU-forward, TPU-vote, Votor transport)
    //! sends, on its first stream, an ML-DSA signature by its anchored identity
    //! key over the session's TLS exporter value
    //! (`x1_mldsa_pq::peer_attestation`); a server gives an anchored identity's
    //! connection its stake (TPU, TPU-forward) or admits it (TPU-vote, Votor
    //! transport) only with a valid one. Read on the root bank by the ML-DSA
    //! identity service (needs `enable_mldsa_identity_binding`). Activate once
    //! every validator runs a binary that sends it. See
    //! `docs/x1-pq/08-quic-tls.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("8te86DRJ54mHGnaHWNuxqHt53on1EBHf1soHvwu7K2dE");
}

pub mod enable_mldsa_repair_sessions {
    //! X1 (gap 9 of `docs/x1-pq`, opt-in): a repair requester with an anchored
    //! ML-DSA identity key signs one session grant per server (a hash-chain
    //! head, sent as fragments) and puts a 32-byte session token in front of
    //! each signed repair request (`x1_mldsa_pq::repair_session`); a repair
    //! server gives an anchored requester's request its stake and whitelisting
    //! only with a valid token (otherwise it is served as unstaked). Read on
    //! the root bank by the ML-DSA identity service (needs
    //! `enable_mldsa_identity_binding`). Changes the repair wire format (an
    //! envelope older servers cannot parse): activate once every node runs a
    //! binary that knows it. See `docs/x1-pq/09-repair.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("9XEMQuuMpLRxEJppPR6qWzR16147nBPxxnuuKy2j3Jfr");
}

pub mod disable_classical_signature_verifiers {
    //! X1 (gap 10 of `docs/x1-pq`): the classical signature verifiers available
    //! to programs are turned off: the ed25519, secp256k1 and secp256r1
    //! precompiles are no longer precompiles (an instruction to one fails) and
    //! `sol_secp256k1_recover` is no longer registered. The ML-DSA precompile,
    //! the ML-DSA account auth and `sol_mldsa_verify` remain. Breaking for
    //! programs that use them, by design: an opt-in gate
    //! (`X1_OPT_IN_FEATURES`), left off by `FeatureSet::all_enabled` and dev
    //! genesis. See `docs/x1-pq/10-classical-precompiles.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("D1dApkwM4FkcxB49h4M75f7XLnR9sXQwiGUXVA7snQnX");
}

pub mod enforce_mldsa_identity_binding {
    //! X1 (correction A of `docs/x1-pq`): with `enable_mldsa_slot_signatures`,
    //! replay checks the slot signature of a slot whose leader has no on-chain
    //! identity anchor against the ML-DSA key the leader bound in gossip
    //! (`MlDsaIdentityCache`, filled by `MlDsaIdentityService`): with a binding
    //! pinned, the slot must carry a record by the bound key, else this node
    //! withholds its notarize vote for the block. The bank is still frozen and
    //! followed if the cluster certifies it (nothing is marked dead), and a pin
    //! the cluster proves wrong by rooting such a block is dropped. The binding
    //! is local gossip state, so this is a local, transitional protection for
    //! unanchored leaders until `require_mldsa_identity_anchor`; an opt-in gate
    //! (`X1_OPT_IN_FEATURES`).
    //! See `docs/x1-pq/A-binding-in-consensus.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("FfQwGNwncEPGCZ3Pytv7y8U4T3WnmVeJboTh6AZD2HTJ");
}

pub mod require_mldsa_stake_authority {
    //! X1 (gap 2, stake; phase 2): the stake program (core BPF, out of tree)
    //! keeps its own signer checks; the runtime adds, on every invocation of the
    //! stake program (top-level or CPI), two rules (`solana_program_runtime::
    //! x1_stake_authority`):
    //!
    //! * an instruction account that signs and is the staker, withdrawer or
    //!   lockup custodian of a writable stake account in the instruction must be
    //!   off-curve (a native ML-DSA address or a PDA): an on-curve signer is an
    //!   Ed25519 key, so its signature is refused (`MissingRequiredSignature`);
    //! * the instruction may not leave a stake account with a *changed* on-curve
    //!   staker, withdrawer or custodian (`InvalidAccountData`).
    //!
    //! Stake accounts must therefore move their authorities to native ML-DSA
    //! addresses before activation. An opt-in gate (`X1_OPT_IN_FEATURES`). See
    //! `docs/x1-pq/02-vote-stake-authorities.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("HbcPN9a6xAhuzt88AfvjkwR16ycFfQBP8xQqEha28PFx");
}

pub mod require_mldsa_rekey_signature {
    //! X1 (gap 5 of `docs/x1-pq`, opt-in): the re-key sunset. With it active:
    //! a transaction whose on-curve (Ed25519) signer has a re-key record
    //! (`x1_mldsa_rekey_program`, registered under `enable_mldsa_account_rekey`)
    //! is processed only if it also carries an ML-DSA auth entry for that signer
    //! by the key the record commits to and references the record account;
    //! otherwise it fails `check_transactions` with `SignatureFailure` (not
    //! processed, no fee), fee payer included. New registrations are refused
    //! (an Ed25519 signature is no longer proof of ownership); a record can
    //! still be re-pointed by its committed ML-DSA key. Addresses without a
    //! record are unaffected. Opt-in (`X1_OPT_IN_FEATURES`). See
    //! `docs/x1-pq/05-user-transactions.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("BjWf6tnYETv5X6ohbpVLFuTtL51VnntniWTZkEiXVX7X");
}

pub mod enable_mldsa_fec_signatures {
    //! X1 (gap 6 step 2 of `docs/x1-pq`, opt-in): ML-DSA signatures on shred
    //! FEC sets, checked at ingest. Once active (read on the root bank), a
    //! leader that runs `--mldsa-identity` signs the merkle root of **every**
    //! data FEC set it broadcasts with its anchored ML-DSA identity key
    //! (`x1_mldsa_pq::fec_signature`, context `x1-mldsa-fec-root-v1`, bound to
    //! the cluster's genesis hash, the slot, the FEC set index and the
    //! leader) and sends it on the shred path, not Votor: 3 packets
    //! (ML-DSA-44) or 5 (ML-DSA-87) of at most 1,232 bytes per turbine tree,
    //! to the roots of the FEC set's data and coding shred trees (and the next
    //! leader), relayed node to node down those trees after each node has
    //! verified them. Byte 64 of a packet is no shred variant, so nodes without
    //! the change drop them. At shred sigverify, before retransmit and
    //! insertion, a node verifies each signature against the leader's
    //! anchored key (the committee the Votor checkpoint service publishes),
    //! records the root (`solana_ledger::mldsa_fec_roots`), drops every shred
    //! of that FEC set with another merkle root and every FEC set past the
    //! leader's verified last set, and holds a signing leader's turbine shreds
    //! of a set until it is decided, by its signature or by the next set's
    //! verified chained root (`solana_turbine::x1_fec_ingest`). Liveness: a
    //! held set is never released unchecked before the slot's expected end
    //! (projected from verified signatures of that slot or earlier ones, and
    //! the root); after it a set the leader reached goes on after 100 ms (3
    //! such in a slot end holding for it), any other after a second once its
    //! slot or a later one is signed, else after 10 s, and a leader with no
    //! verified signature in such a slot is no longer held to signing; over
    //! the hold caps shreds are dropped, never passed; a leader that signs
    //! two roots for one FEC set stops the filtering for that slot.
    //! Signatures are not refused because others for the same FEC set failed
    //! (only verified last); a full verification queue still refuses its
    //! lowest class. A node replaying behind the tip keeps verifying current
    //! signatures (the lead limit follows wall time from the root plus the
    //! root bank's age, not its lagging root, and comes back when signed
    //! slots show it ahead; a late signature of a missed slot can lower it
    //! at a node whose clock is slow); a signing leader's turbine shreds for
    //! a slot past that limit are dropped, and so are those for a slot not
    //! tracked (past 4,096 slots ahead of the root, or no room among 1,024)
    //! while the root moved in the last 512 slots.
    //! Nodes need the Votor checkpoint service and anchored identity cache,
    //! which publish the committees. A certified block always gets through:
    //! the filter stops for a slot (and releases what it holds) once block-id
    //! repair is asked for a certified block of it the node does not hold,
    //! and never applies to the shreds block-id repair fetches. The Votor
    //! vote budget is untouched. Inactive, nothing is signed, sent, held or
    //! dropped. See `docs/x1-pq/06-shreds.md`.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("GCdSzhd1UpJp1UXbv8bdGbxwN3gv12hSyo9RPPQTpKvt");
}

pub mod enable_mlkem_hybrid_kex {
    //! X1 (gap 8 of `docs/x1-pq`, phase 3, opt-in): the hybrid post-quantum
    //! TLS 1.3 key exchange X25519MLKEM768 on the validator's QUIC endpoints.
    //! Once active (read on the root bank by the ML-DSA identity service), a
    //! node's QUIC clients offer X25519MLKEM768 first, with the X25519 share
    //! as well, and its servers accept it (`solana_tls_utils::x1_hybrid_kex`,
    //! ML-KEM-768 from AWS-LC, X25519 from rustls' ring provider). A peer
    //! without it (gate off or an older binary) negotiates X25519 without a
    //! retry. While inactive, the TLS handshake is the upstream one (X25519
    //! only), byte for byte. No keys and no consensus state.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("81FBkZ99R3fULAPWFYEuejW2x8tLYkPRS32yMDfFUa23");
}

pub mod enable_mldsa_server_attestation {
    //! X1 (gap 8 of `docs/x1-pq`, phase 3, opt-in): ML-DSA attestation of
    //! QUIC *servers*. Once active (read on the root bank, with
    //! `enable_mldsa_identity_binding`), a QUIC server (TPU, TPU forward,
    //! TPU vote, Votor) whose ML-DSA identity key is anchored sends each
    //! staked client, on one stream it opens right after the handshake, its
    //! attestation of the session (`x1_mldsa_pq::attestation::PeerAttestation`,
    //! role `Server`, over the TLS exporter and the genesis hash). A client
    //! whose own key is anchored and that is staked (this epoch or the next),
    //! connecting to an anchored server, waits for it (at most 2 s) and
    //! verifies it against the server's anchored key before it sends
    //! anything; without a valid attestation it closes the connection
    //! (`tpu-client-next`, Votor). Clients start to require it in the epoch
    //! after the activation epoch (`SERVER_ATTESTATION_GRACE_EPOCHS`), so
    //! that servers whose roots lag by up to an epoch already send it. While
    //! inactive, nothing is sent or expected.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("8PndGL8YZFtv5m3gpfvqDLQkjeWnSvh49H9obXrDV5tR");
}

pub mod x1_feature_governance {
    //! X1 SIGAUDIT NC1: feature activation without Ed25519. A feature gate
    //! activates when an account owned by the feature program exists at its
    //! id; creating one at an on-curve id needs the id's Ed25519 signature,
    //! which a quantum attacker can forge. The X1 governance key is an
    //! ML-DSA-44 key whose native ML-DSA address ([`GOVERNANCE`], off-curve)
    //! only an ML-DSA signature can act for. The gates added for the
    //! signature audit, and a reissued id of every X1 opt-in gate
    //! ([`super::x1_reissued`]), are `create_with_seed(GOVERNANCE, seed,
    //! feature program)` addresses chosen off-curve, so only the governance
    //! key can create them (`system_instruction::create_account_with_seed`,
    //! base = [`GOVERNANCE`], in a v1 transaction it signs). See
    //! `docs/x1-pq/README.md` (feature activation) and
    //! `solana_runtime::x1_feature_governance`.
    //!
    //! **Key** (phase 16): the native ML-DSA-44 address of the X1 governance
    //! key generated for this branch. Only the address is in the repository;
    //! the key file is held on the build box. Whoever holds it can activate
    //! every governance-derived gate on any chain running this code,
    //! `require_mldsa_feature_governance` included; once that gate is active
    //! they also decide every other activation.
    //!
    //! **This address is a placeholder for test clusters and must be
    //! replaced before a real genesis** (owner decision D4,
    //! `docs/mldsa/rollout.md`): generate a fresh governance key offline,
    //! set its address here, re-derive every governance-derived id
    //! (`cargo test -p solana-runtime --lib print_governance_feature_ids --
    //! --ignored` with `X1_GOVERNANCE_ADDRESS` set, or `mldsa-cli governance
    //! ids --address <address>`) and set [`GOVERNANCE_IS_PLACEHOLDER`] to
    //! false. Every governance-derived id is derived from this address, so
    //! it can be replaced only before a chain uses it (for a PQ genesis:
    //! before genesis); moving the branch key to offline custody does not
    //! replace it.
    solana_pubkey::declare_id!("3yTF4TXXTbMnLngCAsdNq3dHCBk3vEVqgVRA7WFaUqLL");

    /// The governance key's native ML-DSA address.
    pub const GOVERNANCE: solana_pubkey::Pubkey = ID;

    /// Review 15 S1: whether [`GOVERNANCE`] is a placeholder. While true,
    /// `solana-genesis --activate-x1-pq-features` refuses to run unless
    /// `--x1-allow-placeholder-governance` is passed (test clusters only):
    /// such a genesis would activate `require_mldsa_feature_governance`
    /// against an address that is not the chain's governance key.
    /// PR4 e2e S1: true until the branch address is replaced with the
    /// address of a key generated offline for the chain (see the module
    /// doc); set it to false together with that replacement.
    pub const GOVERNANCE_IS_PLACEHOLDER: bool = true;

    #[cfg(test)]
    mod tests {
        /// Review 15 S1: a release build must not carry the placeholder
        /// (run before a release: `cargo test -p agave-feature-set
        /// governance_address_is_set -- --ignored`).
        #[test]
        #[ignore]
        #[allow(clippy::assertions_on_constants)]
        fn governance_address_is_set() {
            assert!(!super::GOVERNANCE_IS_PLACEHOLDER);
        }
    }
}

pub mod require_mldsa_feature_governance {
    //! X1 SIGAUDIT NC1 (opt-in): once active, a **pending** feature account
    //! at any id outside `X1_GOVERNANCE_FEATURES` (every upstream feature,
    //! on-curve or off-curve, and the original X1 ids) activates only if the
    //! governance key approved it: an account exists at the first off-curve
    //! `create_with_seed(GOVERNANCE, "x1-feature-approval/<n>", feature id)`
    //! (n = 0..=255), which only the governance key can create. Without
    //! approval it stays pending. The governance-derived ids need nothing
    //! more (artifact T12: being off-curve is not enough). Seed
    //! `require_mldsa_feature_govern/1`.
    solana_pubkey::declare_id!("GsJxUA3Qfmo74Gzun8HxxHneBfCheXfbmqnu1VKpXMqN");
}

pub mod enable_mldsa_checkpoint_consensus {
    //! X1 SIGAUDIT GD1 (opt-in, with `enable_mldsa_finality_checkpoints`):
    //! the ML-DSA finality checkpoint binds consensus. On a contradiction
    //! the node stops voting and rooting; it roots no more than
    //! `MAX_ROOT_INTERVALS_PAST_PQ_FINAL` checkpoint intervals past the last
    //! PQ-final checkpoint (once the checkpoint of its root's interval is
    //! certified, the lowest finalized block past that cap, so a finalization
    //! gap longer than the cap does not stall rooting); fork choice skips
    //! blocks that do not descend from it. See
    //! `docs/x1-pq/01-votor-certificates.md`. Seed
    //! `enable_mldsa_checkpoint_cons/0`.
    solana_pubkey::declare_id!("8CfJETakr3ujkNu68NjZhMnqvKYpA5w47MqJUb7i4nJx");
}

pub mod require_mldsa_transaction_signers {
    //! X1 SIGAUDIT GD2 step 2 (opt-in, final; needs
    //! `require_mldsa_rekey_signature`): every on-curve (Ed25519) transaction
    //! signer, fee payer included, must have a re-key record (and so, under
    //! the sunset, its committed ML-DSA auth entry). A plain Ed25519
    //! transaction fails `check_transactions` with `SignatureFailure` (not
    //! processed, no fee). See `docs/x1-pq/05-user-transactions.md`. Seed
    //! `require_mldsa_transaction_si/1`.
    solana_pubkey::declare_id!("Daw5YF3LTbdRwh4nm7Wqo78nzfDUSyRjJLwfrsZsnYXT");
}

pub mod require_standalone_bls_vote_key {
    //! X1 SIGAUDIT GD8 (opt-in, phase 16): a validator votes only with a BLS
    //! keypair loaded from a file (`--authorized-voter-bls-keypair`, or admin
    //! RPC `addAuthorizedVoterBls`), never with one derived from its Ed25519
    //! voter key (a forger of the Ed25519 key would also have the BLS key).
    //! Node-side rule (`votor::voting_utils::generate_vote_tx`): with the gate
    //! active a validator whose on-chain BLS key matches only a derived key does
    //! not vote. Activate only after every staked validator has registered a
    //! standalone key (`mldsa-cli bls keygen`, `mldsa-cli vote authorize-bls`).
    //! Seed `require_standalone_bls_vote_/0`.
    solana_pubkey::declare_id!("CJd75Z3H5kfxJRjR7suJ5UdkTSHFEwiSbGSY8naxJPEY");
}

pub mod disable_classical_zk_elgamal_proof {
    //! X1 SIGAUDIT NC8 (opt-in, phase 16): the `zk-elgamal-proof` builtin refuses
    //! every instruction (its proofs rest on the curve25519 discrete log, which a
    //! quantum attacker solves), whatever the upstream disable / re-enable gates
    //! say. A new gate rather than a change of
    //! `disable_classical_signature_verifiers`, whose meaning on clusters that
    //! activated it must not change. Breaks confidential token balances (Token-2022
    //! confidential transfers): see `docs/x1-pq/10-classical-precompiles.md`.
    //! Seed `disable_classical_zk_elgamal/3`.
    solana_pubkey::declare_id!("EYwHw9wN47n6wkzek1GfBZv5M2ygzgfs7XHc3uq2qeaG");
}

pub mod disable_classical_curve_syscalls {
    //! X1 SIGAUDIT GD9 (opt-in, phase 16; the second, later gate after
    //! `disable_classical_signature_verifiers`): the curve and pairing syscalls
    //! (`sol_curve_validate_point`, `sol_curve_group_op`,
    //! `sol_curve_multiscalar_mul`, `sol_curve_decompress`,
    //! `sol_curve_pairing_map`: curve25519, secp256r1, BLS12-381;
    //! `sol_alt_bn128_group_op`, `sol_alt_bn128_compression`: BN254; and
    //! `sol_big_mod_exp`: RSA) fail when called (`InvalidAttribute`). They stay
    //! registered, so a program that imports one still loads and only the call
    //! fails. Program inventory: `docs/x1-pq/10-classical-precompiles.md`.
    //! Seed `disable_classical_curve_sysc/0`.
    solana_pubkey::declare_id!("D1GLyLJUdiBDH6nPWycpiawDsf5e8oUpcyAH1At7dfAL");
}

pub mod require_mldsa_repair_pong {
    //! X1 SIGAUDIT GD10 (opt-in, phase 16): a repair server whose ML-DSA key is
    //! anchored, with `enable_mldsa_repair_ping` active, no longer accepts the
    //! upstream Ed25519 repair pong from an anchored requester. Such a requester
    //! proves its address with the ML-DSA ping/pong of gap 9 phase 3 only, and its
    //! requests pass the upstream ping check only with a valid session token from
    //! an address it ML-DSA-ponged from. Unanchored requesters keep the Ed25519
    //! pong. See `docs/x1-pq/09-repair.md`.
    //! Seed `require_mldsa_repair_pong/0`.
    solana_pubkey::declare_id!("AbkFZkvrPoUDwiaqbj6A5o5oHWCABGfrVjVZ8t7Yjs2A");
}

pub mod require_mldsa_fec_signatures {
    //! X1 SIGAUDIT GD6 (opt-in, phase 16; after `enable_mldsa_fec_signatures`):
    //! whether a leader signs is decided by its anchor, not by having seen one of
    //! its signatures. Every anchored leader (in the slot's Votor committee) must
    //! ML-DSA-sign its FEC set roots: its turbine **and repair** shreds are held
    //! until their set is verified, a set still unverified past its deadline is
    //! dropped (not released), the leader is never demoted, and a malformed
    //! parent marker of its slot no longer marks the slot dead without an ML-DSA
    //! equivocation proof. Slots released by block-id repair (the certified block)
    //! are not filtered, as before. See `docs/x1-pq/06-shreds.md`.
    //! Seed `require_mldsa_fec_signatures/2`.
    solana_pubkey::declare_id!("MsuuTsHHpu7vxGH5f65APahDGhbZfPbR31xvLqb37sE");
}

pub mod require_mldsa_tpu_identity {
    //! X1 SIGAUDIT GD7 (opt-in, phase 16). Two client-side rules.
    //! Pin: tpu-client-next closes a connection to the gossip TPU address
    //! (TPU, TPU forward, TPU vote, QUIC) of a staked anchored validator whose
    //! certificate names another identity, so an attacker at a leader's address
    //! cannot present its own, unanchored identity (for which no ML-DSA server
    //! attestation is required). Hybrid only: this node's QUIC clients refuse plain
    //! X25519 (`solana_tls_utils::x1_hybrid_kex::set_required`). Servers are
    //! unchanged. See `docs/x1-pq/08-quic-tls.md`.
    //! Seed `require_mldsa_tpu_identity/0`.
    solana_pubkey::declare_id!("76wT4e6mwxrCmjufDbwJo3eLBdcikuW7raDd4csTq3XT");
}

pub mod require_mldsa_wfsm_attestation {
    //! X1 SIGAUDIT NC4 (opt-in, phase 16): `--wait-for-supermajority` counts a
    //! staked validator as online only if its ContactInfo in gossip matches a
    //! recorded ML-DSA attestation (gap 7) signed within the attestation refresh
    //! interval plus a margin; this node counts itself. Without it any Ed25519
    //! ContactInfo with a fresh gossip wallclock counts, which a quantum attacker
    //! forges for offline validators. Unanchored stake no longer counts: activate
    //! only when well over 80% of the stake is anchored. See
    //! `docs/x1-pq/07-gossip-crds.md`.
    //! Seed `require_mldsa_wfsm_attestati/0`.
    solana_pubkey::declare_id!("4A1rtBtyhGMo1YzS9rC2u5xk1xAa8cFLcSFzitqjieoC");
}

pub mod x1_reissued {
    //! X1 SIGAUDIT NC1: reissued ids of the X1 opt-in gates, derived from the
    //! governance address (`super::x1_feature_governance`, seed in each
    //! module); see [`super::X1_REISSUED_FEATURES`].

    pub mod require_mldsa_identity_anchor {
        //! Reissued `require_mldsa_identity_anchor`; seed `require_mldsa_identity_ancho/1`.
        solana_pubkey::declare_id!("2roVMYoRABUuRop1z3zAav1VNipXGtCaaNWzi8ZNz7X8");
    }

    pub mod disable_classical_signature_verifiers {
        //! Reissued `disable_classical_signature_verifiers`; seed `disable_classical_signature_/2`.
        solana_pubkey::declare_id!("4dZw9SPJyAH2Vs2uhbayp1hw8WpCYm68QQnZtzho86vn");
    }

    pub mod enforce_mldsa_identity_binding {
        //! Reissued `enforce_mldsa_identity_binding`; seed `enforce_mldsa_identity_bindi/2`.
        solana_pubkey::declare_id!("C6xFYVbbHCferKjyYuhgcX8efUainfTLCG6ttUfngGye");
    }

    pub mod require_mldsa_stake_authority {
        //! Reissued `require_mldsa_stake_authority`; seed `require_mldsa_stake_authorit/0`.
        solana_pubkey::declare_id!("AkfqKvHG8jPMLDNg7yZpaciCtr3H9uJdWATqYjS1nfuH");
    }

    pub mod enable_mldsa_finality_checkpoints {
        //! Reissued `enable_mldsa_finality_checkpoints`; seed `enable_mldsa_finality_checkp/0`.
        solana_pubkey::declare_id!("5D21ooJtVQ9KTgJ445KD62MyLBtL7rUUexKWRp5det2t");
    }

    pub mod enable_mldsa_account_rekey {
        //! Reissued `enable_mldsa_account_rekey`; seed `enable_mldsa_account_rekey/5`.
        solana_pubkey::declare_id!("31cmUr5gZsEDFvSVXu4FwabYSjpp4PMiSrKeLuDqmax4");
    }

    pub mod require_mldsa_rekey_signature {
        //! Reissued `require_mldsa_rekey_signature`; seed `require_mldsa_rekey_signatur/0`.
        solana_pubkey::declare_id!("HoAvkJqgVU5v8M9w8AhEjgty2ELMRC3Y2EMCFfG62WKo");
    }

    pub mod enable_mldsa_shred_equivocation_proofs {
        //! Reissued `enable_mldsa_shred_equivocation_proofs`; seed `enable_mldsa_shred_equivocat/0`.
        solana_pubkey::declare_id!("Gn1xJEWkqd4t5RDopiNkaqygXDs8WhHw8v1yKHyJMG3F");
    }

    pub mod enable_mldsa_crds_attestation {
        //! Reissued `enable_mldsa_crds_attestation`; seed `enable_mldsa_crds_attestatio/1`.
        solana_pubkey::declare_id!("9MCa4UUpi7Cfy1LKJR2S8TmKRPELsAWq6agDsKQnrKFN");
    }

    pub mod enable_mldsa_peer_attestation {
        //! Reissued `enable_mldsa_peer_attestation`; seed `enable_mldsa_peer_attestatio/0`.
        solana_pubkey::declare_id!("4uDG76mWSpWWKBA7kJovWC5Tj75jpVpxN3cwbZ4RCfB7");
    }

    pub mod enable_mldsa_repair_sessions {
        //! Reissued `enable_mldsa_repair_sessions`; seed `enable_mldsa_repair_sessions/0`.
        solana_pubkey::declare_id!("5esMEecnfwKjYJieNdZ61NRoHYSXsoGoBdzKYSKiD4MZ");
    }

    pub mod enable_mldsa_fec_signatures {
        //! Reissued `enable_mldsa_fec_signatures`; seed `enable_mldsa_fec_signatures/0`.
        solana_pubkey::declare_id!("EM49zWktKrx7HvTkEbSRJm7h5vxrzW9kCzYFary3RMK7");
    }

    pub mod enable_mlkem_hybrid_kex {
        //! Reissued `enable_mlkem_hybrid_kex`; seed `enable_mlkem_hybrid_kex/0`.
        solana_pubkey::declare_id!("2KsKjdE4VuTmesgUBWGKTc9saxF3DYNGQjnZbeCv39M2");
    }

    pub mod enable_mldsa_server_attestation {
        //! Reissued `enable_mldsa_server_attestation`; seed `enable_mldsa_server_attestat/0`.
        solana_pubkey::declare_id!("DaHfRfUx67aNLS9E5LSovnEqkJESV2Rndr6LgcSMdeXP");
    }

    pub mod enable_mldsa_repair_ping {
        //! Reissued `enable_mldsa_repair_ping`; seed `enable_mldsa_repair_ping/1`.
        solana_pubkey::declare_id!("7Sst8VL8QF18iYw6rZNsZxi7BN228K3Vc2fHWbkh4jAw");
    }
}

pub mod enable_mldsa_repair_ping {
    //! X1 (gap 9 of `docs/x1-pq`, phase 3, opt-in; with
    //! `enable_mldsa_repair_sessions`): ping gating of repair session grants
    //! (review 2 S3). Once active (read on the root bank), a repair server
    //! verifies an ML-DSA session grant only if the grant's requester has
    //! answered a repair ping from the grant's source address: the upstream
    //! Ed25519 pong, or the ML-DSA ping/pong (`x1_mldsa_pq::repair_ping`,
    //! contexts `x1-mldsa-repair-ping-v1` / `x1-mldsa-repair-pong-v1`, bound
    //! to the genesis hash, the server, the requester and a fresh token).
    //! A grant from an address without one is refused unverified and, if the
    //! server's key is anchored, answered with an ML-DSA ping (3 packets of at
    //! most 1,232 bytes at ML-DSA-44); the requester answers with its pong and
    //! the grant. Pings are bounded by the grant verification budget. While
    //! inactive, grants are verified as before.
    //!
    //! Feature key held by the X1 dev team (keypair kept off-repo).
    solana_pubkey::declare_id!("25LZQmV8Lt9QzADA9rJkw1Y3VsQomUzAVXkDLaMcaJjQ");
}

pub mod define_ltds_fee_only_semantics {
    solana_pubkey::declare_id!("4SXsTS1DG3tLHjvNnXeyFBaHmczku6yHT1HD5R9Gc5r8");
}

pub mod set_lamports_per_byte_to_6960 {
    solana_pubkey::declare_id!("FKHykrPqQnrgc2NEmgRC3TTH62TAW7MkmHNmdcoL5CzM");

    pub const LAMPORTS_PER_BYTE: u64 = 6960;
}

pub mod reduce_slot_time_to_350ms {
    solana_pubkey::declare_id!("iBRL5RuWhw4yqaAZu96RUULHckHTZAoe2b77qaV38JZ");
}

pub mod reduce_slot_time_to_300ms {
    solana_pubkey::declare_id!("iBRLL3k18HST852F1Mf3Lv83waTNQmmqvKDxvYGwQFL");
}

pub mod reduce_slot_time_to_250ms {
    solana_pubkey::declare_id!("iBRLMc81UjRa8fn8A6eE8bJTnRbgQoPTynM51akENCV");
}

pub mod reduce_slot_time_to_200ms {
    solana_pubkey::declare_id!("iBRLjhJnkmDZgNoZRDMW11d8ZV7HvsL3vAyRjZB5npW");
}

pub mod upgrade_bpf_stake_program_to_v5_1 {
    solana_pubkey::declare_id!("s51VGwCAgebo2745DSUris72RavoLkXGUmVJosESCXr");
}

pub mod alpenglow_fast_leader_handover {
    solana_pubkey::declare_id!("FExvq8oXh3wk3n4vDzLQUFhYWzbyiyhrKSQDmNfucoBN");
}

pub mod relax_fee_payer_constraint {
    solana_pubkey::declare_id!("2nMPTaaS3Y2DJAyfMxzYskvn3r16zduat8gHuDfhbgRf");
}

pub mod double_disinflation_rate {
    solana_pubkey::declare_id!("3jcLEDNBGKmoMcr92WadR7ZWKHqX52im2V7vRrrStz7v");
    /// Taper (yearly disinflation rate) applied from activation onward.
    pub const TAPER: f64 = 0.30;
}

pub mod remove_inactive_stakes {
    solana_pubkey::declare_id!("RMsTKfD6hZnBhhNvgGBeKNrqCNkeoP3DYYxNtcuWtRg");
}

pub mod loader_v3_set_program_data_to_elf_length {
    solana_pubkey::declare_id!("EhisBfVtGvEA8bVCVN5VMaYEaX6iTfoUrmcDi8LY7Kxy");
}

pub mod early_instruction_trace_overflow_detection {
    solana_pubkey::declare_id!("4nQLW3YLbGYpB4q5FHsG7q7HWin2JBJWkPcFdny8woc6");
}

pub mod unbound_loader_v3_instruction_data {
    solana_pubkey::declare_id!("4HTm1B9tzg93rPyNdTBuaYXGE23zKuLQgaKKXbjYG3rf");
}

pub mod pass_input_metadata_in_vm_r3_r5 {
    solana_pubkey::declare_id!("3CUTmmop2yyFh4EEib8VPtefzjxmaytx1ZBgG8cNHyYw");
}

pub mod secp256r1_syscall_enabled {
    solana_pubkey::declare_id!("9zGxwrbGA4BUxBPYFiwHWqGLG1D5W48SrT9V5PRBqMtv");
}

pub mod single_program_runtime_environment {
    solana_pubkey::declare_id!("5wHPF2JdpG8rW9JLJmahXRDWs3sf1xu1ckotLMWnWEQ1");
}

pub mod loader_v3_allow_prefunded_programdata {
    solana_pubkey::declare_id!("Dv7YVfbXb3FLm5s4nK2KgU1V39D5tCPU8QGLVfn1L599");
}

pub mod core_bpf_hash_validation {
    solana_pubkey::declare_id!("D7AQ88Bo1vGMrnWubZUe66MGHPdfH6irbSSrcCDrxA8C");
}

pub mod loader_v3_remove_extend_program {
    solana_pubkey::declare_id!("646WmqJeuJ8HTPyt7dZ6nVsYPGm2ZtF7gC6K9WWdFtMY");
}

pub mod remove_runtime_float_ops {
    solana_pubkey::declare_id!("CJytyQPpbdLUwqyDHdDYxWK4p8opzVd1mXS1gP5NZgAX");
}

pub mod replace_ata_with_p_ata {
    use {solana_hash::Hash, solana_pubkey::Pubkey};

    solana_pubkey::declare_id!("7rRBtF8bufLcKdLQ4ZvGhtkSpxMXGs9EHSMavkkXAAqF");

    pub const SPL_ASSOCIATED_TOKEN_ACCOUNT_PROGRAM_ID: Pubkey =
        Pubkey::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

    pub const PROGRAM_BUFFER: Pubkey =
        Pubkey::from_str_const("pataAAkF439TTjwRqmxRkTTEfZemRdoriXusez4PQ6S");

    // Bytes of the SHA256 hash for the p-ata program data.
    //   - hash: 4e008052b0a7ac695482474946700abe70e9cfd03d178aa8887b02674e7f7d9e
    pub const BUILD_HASH: Hash = Hash::new_from_array([
        78, 0, 128, 82, 176, 167, 172, 105, 84, 130, 71, 73, 70, 112, 10, 190, 112, 233, 207, 208,
        61, 23, 138, 168, 136, 123, 2, 103, 78, 127, 125, 158,
    ]);
}

pub mod increase_tx_v1_account_lock_limit {
    solana_pubkey::declare_id!("28mfE1G1NQXsPZCEFSUe2YdX35v3ZVSKvqZBKQfq7HFp");
}

pub mod invoke_signed_v2 {
    solana_pubkey::declare_id!("GzNCNwQRTZdmHuhgfQ7PYFYX57Sd6Y2is1f5JeDDJTeZ");
}

pub mod loaderv3_programdata_size_floor {
    solana_pubkey::declare_id!("6EEGb3bMQeaTNn3G1v983dDh6NnBHZFkMWWFiQojxor4");
}

pub static FEATURE_NAMES: LazyLock<AHashMap<Pubkey, &'static str>> = LazyLock::new(|| {
    [
        (secp256k1_program_enabled::id(), "secp256k1 program"),
        (
            deprecate_rewards_sysvar::id(),
            "deprecate unused rewards sysvar",
        ),
        (pico_inflation::id(), "pico inflation"),
        (
            full_inflation::devnet_and_testnet::id(),
            "full inflation on devnet and testnet",
        ),
        (spl_token_v2_multisig_fix::id(), "spl-token multisig fix"),
        (
            no_overflow_rent_distribution::id(),
            "no overflow rent distribution",
        ),
        (
            filter_stake_delegation_accounts::id(),
            "filter stake_delegation_accounts #14062",
        ),
        (
            require_custodian_for_locked_stake_authorize::id(),
            "require custodian to authorize withdrawer change for locked stake",
        ),
        (
            spl_token_v2_self_transfer_fix::id(),
            "spl-token self-transfer fix",
        ),
        (
            full_inflation::mainnet::certusone::enable::id(),
            "full inflation enabled by Certus One",
        ),
        (
            full_inflation::mainnet::certusone::vote::id(),
            "community vote allowing Certus One to enable full inflation",
        ),
        (
            warp_timestamp_again::id(),
            "warp timestamp again, adjust bounding to 25% fast 80% slow #15204",
        ),
        (check_init_vote_data::id(), "check initialized Vote data"),
        (
            secp256k1_recover_syscall_enabled::id(),
            "secp256k1_recover syscall",
        ),
        (
            system_transfer_zero_check::id(),
            "perform all checks for transfers of 0 lamports",
        ),
        (blake3_syscall_enabled::id(), "blake3 syscall"),
        (
            dedupe_config_program_signers::id(),
            "dedupe config program signers",
        ),
        (
            verify_tx_signatures_len::id(),
            "prohibit extra transaction signatures",
        ),
        (
            vote_stake_checked_instructions::id(),
            "vote/state program checked instructions #18345",
        ),
        (
            rent_for_sysvars::id(),
            "collect rent from accounts owned by sysvars",
        ),
        (
            libsecp256k1_0_5_upgrade_enabled::id(),
            "upgrade libsecp256k1 to v0.5.0",
        ),
        (tx_wide_compute_cap::id(), "transaction wide compute cap"),
        (
            spl_token_v2_set_authority_fix::id(),
            "spl-token set_authority fix",
        ),
        (
            merge_nonce_error_into_system_error::id(),
            "merge NonceError into SystemError",
        ),
        (disable_fees_sysvar::id(), "disable fees sysvar"),
        (
            stake_merge_with_unmatched_credits_observed::id(),
            "allow merging active stakes with unmatched credits_observed #18985",
        ),
        (
            zk_token_sdk_enabled::id(),
            "enable Zk Token proof program and syscalls",
        ),
        (
            curve25519_syscall_enabled::id(),
            "enable curve25519 syscalls",
        ),
        (
            versioned_tx_message_enabled::id(),
            "enable versioned transaction message processing",
        ),
        (
            libsecp256k1_fail_on_bad_count::id(),
            "fail libsecp256k1_verify if count appears wrong",
        ),
        (
            libsecp256k1_fail_on_bad_count2::id(),
            "fail libsecp256k1_verify if count appears wrong",
        ),
        (
            instructions_sysvar_owned_by_sysvar::id(),
            "fix owner for instructions sysvar",
        ),
        (
            stake_program_advance_activating_credits_observed::id(),
            "Enable advancing credits observed for activation epoch #19309",
        ),
        (
            credits_auto_rewind::id(),
            "Auto rewind stake's credits_observed if (accidental) vote recreation is detected \
             #22546",
        ),
        (
            demote_program_write_locks::id(),
            "demote program write locks to readonly, except when upgradeable loader present \
             #19593 #20265",
        ),
        (
            ed25519_program_enabled::id(),
            "enable builtin ed25519 signature verify program",
        ),
        (
            return_data_syscall_enabled::id(),
            "enable sol_{set,get}_return_data syscall",
        ),
        (
            reduce_required_deploy_balance::id(),
            "reduce required payer balance for program deploys",
        ),
        (
            sol_log_data_syscall_enabled::id(),
            "enable sol_log_data syscall",
        ),
        (
            stakes_remove_delegation_if_inactive::id(),
            "remove delegations from stakes cache when inactive",
        ),
        (
            do_support_realloc::id(),
            "support account data reallocation",
        ),
        (
            prevent_calling_precompiles_as_programs::id(),
            "prevent calling precompiles as programs",
        ),
        (
            optimize_epoch_boundary_updates::id(),
            "optimize epoch boundary updates",
        ),
        (
            remove_native_loader::id(),
            "remove support for the native loader",
        ),
        (
            send_to_tpu_vote_port::id(),
            "send votes to the tpu vote port",
        ),
        (requestable_heap_size::id(), "Requestable heap frame size"),
        (disable_fee_calculator::id(), "deprecate fee calculator"),
        (
            add_compute_budget_program::id(),
            "Add compute_budget_program",
        ),
        (nonce_must_be_writable::id(), "nonce must be writable"),
        (spl_token_v3_3_0_release::id(), "spl-token v3.3.0 release"),
        (leave_nonce_on_success::id(), "leave nonce as is on success"),
        (
            reject_empty_instruction_without_program::id(),
            "fail instructions which have native_loader as program_id directly",
        ),
        (
            fixed_memcpy_nonoverlapping_check::id(),
            "use correct check for nonoverlapping regions in memcpy syscall",
        ),
        (
            reject_non_rent_exempt_vote_withdraws::id(),
            "fail vote withdraw instructions which leave the account non-rent-exempt",
        ),
        (
            evict_invalid_stakes_cache_entries::id(),
            "evict invalid stakes cache entries on epoch boundaries",
        ),
        (
            allow_votes_to_directly_update_vote_state::id(),
            "enable direct vote state update",
        ),
        (
            max_tx_account_locks::id(),
            "enforce max number of locked accounts per transaction",
        ),
        (
            require_rent_exempt_accounts::id(),
            "require all new transaction accounts with data to be rent-exempt",
        ),
        (
            filter_votes_outside_slot_hashes::id(),
            "filter vote slots older than the slot hashes history",
        ),
        (update_syscall_base_costs::id(), "update syscall base costs"),
        (
            stake_deactivate_delinquent_instruction::id(),
            "enable the deactivate delinquent stake instruction #23932",
        ),
        (
            vote_withdraw_authority_may_change_authorized_voter::id(),
            "vote account withdraw authority may change the authorized voter #22521",
        ),
        (
            spl_associated_token_account_v1_0_4::id(),
            "SPL Associated Token Account Program release version 1.0.4, tied to token 3.3.0 \
             #22648",
        ),
        (
            reject_vote_account_close_unless_zero_credit_epoch::id(),
            "fail vote account withdraw to 0 unless account earned 0 credits in last completed \
             epoch",
        ),
        (
            add_get_processed_sibling_instruction_syscall::id(),
            "add add_get_processed_sibling_instruction_syscall",
        ),
        (
            bank_transaction_count_fix::id(),
            "fixes Bank::transaction_count to include all committed transactions, not just \
             successful ones",
        ),
        (
            disable_bpf_deprecated_load_instructions::id(),
            "disable ldabs* and ldind* SBF instructions",
        ),
        (
            disable_bpf_unresolved_symbols_at_runtime::id(),
            "disable reporting of unresolved SBF symbols at runtime",
        ),
        (
            record_instruction_in_transaction_context_push::id(),
            "move the CPI stack overflow check to the end of push",
        ),
        (syscall_saturated_math::id(), "syscalls use saturated math"),
        (
            check_physical_overlapping::id(),
            "check physical overlapping regions",
        ),
        (
            limit_secp256k1_recovery_id::id(),
            "limit secp256k1 recovery id",
        ),
        (
            disable_deprecated_loader::id(),
            "disable the deprecated BPF loader",
        ),
        (
            check_slice_translation_size::id(),
            "check size when translating slices",
        ),
        (
            stake_split_uses_rent_sysvar::id(),
            "stake split instruction uses rent sysvar",
        ),
        (
            add_get_minimum_delegation_instruction_to_stake_program::id(),
            "add GetMinimumDelegation instruction to stake program",
        ),
        (
            error_on_syscall_bpf_function_hash_collisions::id(),
            "error on bpf function hash collisions",
        ),
        (reject_callx_r10::id(), "Reject bpf callx r10 instructions"),
        (
            drop_redundant_turbine_path::id(),
            "drop redundant turbine path",
        ),
        (
            executables_incur_cpi_data_cost::id(),
            "Executables incur CPI data costs",
        ),
        (
            fix_recent_blockhashes::id(),
            "stop adding hashes for skipped slots to recent blockhashes",
        ),
        (
            update_rewards_from_cached_accounts::id(),
            "update rewards from cached accounts",
        ),
        (
            spl_token_v3_4_0::id(),
            "SPL Token Program version 3.4.0 release #24740",
        ),
        (
            spl_associated_token_account_v1_1_0::id(),
            "SPL Associated Token Account Program version 1.1.0 release #24741",
        ),
        (
            default_units_per_instruction::id(),
            "Default max tx-wide compute units calculated per instruction",
        ),
        (
            stake_allow_zero_undelegated_amount::id(),
            "Allow zero-lamport undelegated amount for initialized stakes #24670",
        ),
        (
            require_static_program_ids_in_transaction::id(),
            "require static program ids in versioned transactions",
        ),
        (
            stake_raise_minimum_delegation_to_1_sol::id(),
            "Raise minimum stake delegation to 1.0 SOL #24357",
        ),
        (
            add_set_compute_unit_price_ix::id(),
            "add compute budget ix for setting a compute unit price",
        ),
        (
            disable_deploy_of_alloc_free_syscall::id(),
            "disable new deployments of deprecated sol_alloc_free_ syscall",
        ),
        (
            include_account_index_in_rent_error::id(),
            "include account index in rent tx error #25190",
        ),
        (
            add_shred_type_to_shred_seed::id(),
            "add shred-type to shred seed #25556",
        ),
        (
            warp_timestamp_with_a_vengeance::id(),
            "warp timestamp again, adjust bounding to 150% slow #25666",
        ),
        (
            separate_nonce_from_blockhash::id(),
            "separate durable nonce and blockhash domains #25744",
        ),
        (enable_durable_nonce::id(), "enable durable nonce #25744"),
        (
            vote_state_update_credit_per_dequeue::id(),
            "Calculate vote credits for VoteStateUpdate per vote dequeue to match credit awards \
             for Vote instruction",
        ),
        (quick_bail_on_panic::id(), "quick bail on panic"),
        (nonce_must_be_authorized::id(), "nonce must be authorized"),
        (
            nonce_must_be_advanceable::id(),
            "durable nonces must be advanceable",
        ),
        (
            vote_authorize_with_seed::id(),
            "An instruction you can use to change a vote accounts authority when the current \
             authority is a derived key #25860",
        ),
        (
            preserve_rent_epoch_for_rent_exempt_accounts::id(),
            "preserve rent epoch for rent exempt accounts #26479",
        ),
        (
            enable_bpf_loader_extend_program_ix::id(),
            "enable bpf upgradeable loader ExtendProgram instruction #25234",
        ),
        (skip_rent_rewrites::id(), "SIMD-0183: Skip rent rewrites"),
        (
            enable_early_verification_of_account_modifications::id(),
            "enable early verification of account modifications #25899",
        ),
        (
            disable_rehash_for_rent_epoch::id(),
            "on accounts hash calculation, do not try to rehash accounts #28934",
        ),
        (
            account_hash_ignore_slot::id(),
            "ignore slot when calculating an account hash #28420",
        ),
        (
            set_exempt_rent_epoch_max::id(),
            "set rent epoch to Epoch::MAX for rent-exempt accounts #28683",
        ),
        (
            on_load_preserve_rent_epoch_for_rent_exempt_accounts::id(),
            "on bank load account, do not try to fix up rent_epoch #28541",
        ),
        (
            prevent_crediting_accounts_that_end_rent_paying::id(),
            "prevent crediting rent paying accounts #26606",
        ),
        (
            cap_bpf_program_instruction_accounts::id(),
            "enforce max number of accounts per bpf program instruction #26628",
        ),
        (
            loosen_cpi_size_restriction::id(),
            "loosen cpi size restrictions #26641",
        ),
        (
            use_default_units_in_fee_calculation::id(),
            "use default units per instruction in fee calculation #26785",
        ),
        (
            compact_vote_state_updates::id(),
            "Compact vote state updates to lower block size",
        ),
        (
            incremental_snapshot_only_incremental_hash_calculation::id(),
            "only hash accounts in incremental snapshot during incremental snapshot creation \
             #26799",
        ),
        (
            disable_cpi_setting_executable_and_rent_epoch::id(),
            "disable setting is_executable and_rent_epoch in CPI #26987",
        ),
        (
            relax_authority_signer_check_for_lookup_table_creation::id(),
            "relax authority signer check for lookup table creation #27205",
        ),
        (
            stop_sibling_instruction_search_at_parent::id(),
            "stop the search in get_processed_sibling_instruction when the parent instruction is \
             reached #27289",
        ),
        (
            vote_state_update_root_fix::id(),
            "fix root in vote state updates #27361",
        ),
        (
            cap_accounts_data_allocations_per_transaction::id(),
            "cap accounts data allocations per transaction #27375",
        ),
        (
            epoch_accounts_hash::id(),
            "enable epoch accounts hash calculation #27539",
        ),
        (
            remove_deprecated_request_unit_ix::id(),
            "remove support for RequestUnitsDeprecated instruction #27500",
        ),
        (
            limit_max_instruction_trace_length::id(),
            "limit max instruction trace length #27939",
        ),
        (
            check_syscall_outputs_do_not_overlap::id(),
            "check syscall outputs do_not overlap #28600",
        ),
        (
            enable_bpf_loader_set_authority_checked_ix::id(),
            "enable bpf upgradeable loader SetAuthorityChecked instruction #28424",
        ),
        (
            enable_alt_bn128_syscall::id(),
            "add alt_bn128 syscalls #27961",
        ),
        (
            simplify_alt_bn128_syscall_error_codes::id(),
            "SIMD-0129: simplify alt_bn128 syscall error codes",
        ),
        (
            enable_program_redeployment_cooldown::id(),
            "enable program redeployment cooldown #29135",
        ),
        (
            commission_updates_only_allowed_in_first_half_of_epoch::id(),
            "validator commission updates are only allowed in the first half of an epoch #29362",
        ),
        (
            enable_turbine_fanout_experiments::id(),
            "enable turbine fanout experiments #29393",
        ),
        (
            disable_turbine_fanout_experiments::id(),
            "disable turbine fanout experiments #29393",
        ),
        (
            move_serialized_len_ptr_in_cpi::id(),
            "cpi ignore serialized_len_ptr #29592",
        ),
        (
            update_hashes_per_tick::id(),
            "Update desired hashes per tick on epoch boundary",
        ),
        (
            enable_big_mod_exp_syscall::id(),
            "SIMD-0529: big_integer mod_exp syscall",
        ),
        (
            disable_builtin_loader_ownership_chains::id(),
            "disable builtin loader ownership chains #29956",
        ),
        (
            cap_transaction_accounts_data_size::id(),
            "cap transaction accounts data size up to a limit #27839",
        ),
        (
            remove_congestion_multiplier_from_fee_calculation::id(),
            "Remove congestion multiplier from transaction fee calculation #29881",
        ),
        (
            enable_request_heap_frame_ix::id(),
            "Enable transaction to request heap frame using compute budget instruction #30076",
        ),
        (
            prevent_rent_paying_rent_recipients::id(),
            "prevent recipients of rent rewards from ending in rent-paying state #30151",
        ),
        (
            delay_visibility_of_program_deployment::id(),
            "delay visibility of program upgrades #30085",
        ),
        (
            apply_cost_tracker_during_replay::id(),
            "apply cost tracker to blocks during replay #29595",
        ),
        (
            add_set_tx_loaded_accounts_data_size_instruction::id(),
            "add compute budget instruction for setting account data size per transaction #30366",
        ),
        (
            switch_to_new_elf_parser::id(),
            "switch to new ELF parser #30497",
        ),
        (
            round_up_heap_size::id(),
            "round up heap size when calculating heap cost #30679",
        ),
        (
            remove_bpf_loader_incorrect_program_id::id(),
            "stop incorrectly throwing IncorrectProgramId in bpf_loader #30747",
        ),
        (
            include_loaded_accounts_data_size_in_fee_calculation::id(),
            "include transaction loaded accounts data size in base fee calculation #30657",
        ),
        (
            native_programs_consume_cu::id(),
            "Native program should consume compute units #30620",
        ),
        (
            simplify_writable_program_account_check::id(),
            "Simplify checks performed for writable upgradeable program accounts #30559",
        ),
        (
            stop_truncating_strings_in_syscalls::id(),
            "Stop truncating strings in syscalls #31029",
        ),
        (
            clean_up_delegation_errors::id(),
            "Return InsufficientDelegation instead of InsufficientFunds or InsufficientStake \
             where applicable #31206",
        ),
        (
            vote_state_add_vote_latency::id(),
            "replace Lockout with LandedVote (including vote latency) in vote state #31264",
        ),
        (
            checked_arithmetic_in_fee_validation::id(),
            "checked arithmetic in fee validation #31273",
        ),
        (
            syscall_parameter_address_restrictions::id(),
            "SIMD-0459: Syscall Parameter Address Restrictions",
        ),
        (
            virtual_address_space_adjustments::id(),
            "SIMD-0460: Virtual Address Space Adjustments",
        ),
        (
            account_data_direct_mapping::id(),
            "enable account data direct mapping",
        ),
        (
            last_restart_slot_sysvar::id(),
            "SIMD-0047: Enable new sysvar last_restart_slot",
        ),
        (
            reduce_stake_warmup_cooldown::id(),
            "reduce stake warmup cooldown from 25% to 9%",
        ),
        (
            revise_turbine_epoch_stakes::id(),
            "revise turbine epoch stakes",
        ),
        (enable_poseidon_syscall::id(), "Enable Poseidon syscall"),
        (
            timely_vote_credits::id(),
            "use timeliness of votes in determining credits to award",
        ),
        (
            remaining_compute_units_syscall_enabled::id(),
            "enable the remaining_compute_units syscall",
        ),
        (enable_loader_v4::id(), "SIMD-0167: Enable Loader-v4"),
        (
            require_rent_exempt_split_destination::id(),
            "Require stake split destination account to be rent exempt",
        ),
        (
            better_error_codes_for_tx_lamport_check::id(),
            "better error codes for tx lamport check #33353",
        ),
        (
            enable_alt_bn128_compression_syscall::id(),
            "add alt_bn128 compression syscalls",
        ),
        (
            update_hashes_per_tick2::id(),
            "Update desired hashes per tick to 2.8M",
        ),
        (
            update_hashes_per_tick3::id(),
            "Update desired hashes per tick to 4.4M",
        ),
        (
            update_hashes_per_tick4::id(),
            "Update desired hashes per tick to 7.6M",
        ),
        (
            update_hashes_per_tick5::id(),
            "Update desired hashes per tick to 9.2M",
        ),
        (
            update_hashes_per_tick6::id(),
            "Update desired hashes per tick to 10M",
        ),
        (
            validate_fee_collector_account::id(),
            "validate fee collector account #33888",
        ),
        (
            disable_rent_fees_collection::id(),
            "SIMD-0084: Disable rent fees collection",
        ),
        (
            enable_zk_transfer_with_fee::id(),
            "enable Zk Token proof program transfer with fee",
        ),
        (drop_legacy_shreds::id(), "drops legacy shreds #34328"),
        (
            allow_commission_decrease_at_any_time::id(),
            "Allow commission decrease at any time in epoch #33843",
        ),
        (
            consume_blockstore_duplicate_proofs::id(),
            "consume duplicate proofs from blockstore in consensus #34372",
        ),
        (
            add_new_reserved_account_keys::id(),
            "SIMD-0105: Maintain Dynamic Set of Reserved Account Keys",
        ),
        (
            index_erasure_conflict_duplicate_proofs::id(),
            "generate duplicate proofs for index and erasure conflicts #34360",
        ),
        (
            merkle_conflict_duplicate_proofs::id(),
            "generate duplicate proofs for merkle root conflicts #34270",
        ),
        (
            disable_bpf_loader_instructions::id(),
            "disable bpf loader management instructions #34194",
        ),
        (
            enable_zk_proof_from_account::id(),
            "Enable zk token proof program to read proof from accounts instead of instruction \
             data #34750",
        ),
        (
            curve25519_restrict_msm_length::id(),
            "restrict curve25519 multiscalar multiplication vector lengths #34763",
        ),
        (
            cost_model_requested_write_lock_cost::id(),
            "cost model uses number of requested write locks #34819",
        ),
        (
            enable_gossip_duplicate_proof_ingestion::id(),
            "enable gossip duplicate proof ingestion #32963",
        ),
        (
            enable_chained_merkle_shreds::id(),
            "Enable chained Merkle shreds #34916",
        ),
        (
            remove_rounding_in_fee_calculation::id(),
            "Removing unwanted rounding in fee calculation #34982",
        ),
        (
            deprecate_unused_legacy_vote_plumbing::id(),
            "Deprecate unused legacy vote tx plumbing",
        ),
        (
            enable_tower_sync_ix::id(),
            "Enable tower sync vote instruction",
        ),
        (
            chained_merkle_conflict_duplicate_proofs::id(),
            "generate duplicate proofs for chained merkle root conflicts",
        ),
        (
            reward_full_priority_fee::id(),
            "SIMD-0096: Reward full priority fee to validators",
        ),
        (
            abort_on_invalid_curve::id(),
            "SIMD-0137: Abort when elliptic curve syscalls invoked on invalid curve id",
        ),
        (
            get_sysvar_syscall_enabled::id(),
            "SIMD-0127: Enable syscall for fetching Sysvar bytes",
        ),
        (
            migrate_feature_gate_program_to_core_bpf::id(),
            "SIMD-0089: Migrate Feature Gate program to Core BPF (programify)",
        ),
        (vote_only_full_fec_sets::id(), "vote only full fec sets"),
        (
            migrate_config_program_to_core_bpf::id(),
            "SIMD-0140: Migrate Config program to Core BPF",
        ),
        (
            enable_get_epoch_stake_syscall::id(),
            "SIMD-0133: Enable syscall: sol_get_epoch_stake",
        ),
        (
            migrate_address_lookup_table_program_to_core_bpf::id(),
            "SIMD-0128: Migrate Address Lookup Table program to Core BPF",
        ),
        (
            zk_elgamal_proof_program_enabled::id(),
            "SIMD-0153: Enable ZkElGamalProof program",
        ),
        (
            verify_retransmitter_signature::id(),
            "Verify retransmitter signature #1840",
        ),
        (
            move_stake_and_move_lamports_ixs::id(),
            "Enable MoveStake and MoveLamports stake program instructions #1610",
        ),
        (
            ed25519_precompile_verify_strict::id(),
            "SIMD-0152: Use strict verification in ed25519 precompile",
        ),
        (
            vote_only_retransmitter_signed_fec_sets::id(),
            "vote only on retransmitter signed fec sets",
        ),
        (
            move_precompile_verification_to_svm::id(),
            "SIMD-0159: Move precompile verification into SVM",
        ),
        (
            relax_transaction_loading_constraints::id(),
            "SIMD-0191: Relax Transaction Loading Constraints",
        ),
        (
            deprecate_legacy_vote_ixs::id(),
            "Deprecate legacy vote instructions",
        ),
        (
            partitioned_epoch_rewards_superfeature::id(),
            "SIMD-0118: replaces enable_partitioned_epoch_reward to enable partitioned rewards at \
             epoch boundary",
        ),
        (
            disable_sbpf_v0_execution::id(),
            "SIMD-0161: Disables execution of SBPFv0 programs",
        ),
        (
            reenable_sbpf_v0_execution::id(),
            "Re-enables execution of SBPFv0 programs",
        ),
        (
            enable_sbpf_v1_deployment_and_execution::id(),
            "SIMD-0166: Enable deployment and execution of SBPFv1 programs",
        ),
        (
            enable_sbpf_v2_deployment_and_execution::id(),
            "SIMD-0173 and SIMD-0174: Enable deployment and execution of SBPFv2 programs",
        ),
        (
            enable_sbpf_v3_deployment_and_execution::id(),
            "SIMD-0178, SIMD-0189 and SIMD-0377: Enable deployment and execution of SBPFv3 \
             programs",
        ),
        (
            disable_sbpf_v0_v1_v2_deployment::id(),
            "SIMD-0500: Disable deployment of SBPF v0, v1 and v2 programs",
        ),
        (
            remove_accounts_executable_flag_checks::id(),
            "SIMD-0162: Remove checks of accounts is_executable flag",
        ),
        (
            disable_account_loader_special_case::id(),
            "Disable account loader special case #3513",
        ),
        (
            accounts_lt_hash::id(),
            "SIMD-0215: enables lattice-based accounts hash",
        ),
        (
            snapshots_lt_hash::id(),
            "SIMD-0220: snapshots use lattice-based accounts hash",
        ),
        (
            remove_accounts_delta_hash::id(),
            "SIMD-0223: removes accounts delta hash",
        ),
        (
            enable_secp256r1_precompile::id(),
            "SIMD-0075: Enable secp256r1 precompile",
        ),
        (
            migrate_stake_program_to_core_bpf::id(),
            "SIMD-0196: Migrate Stake program to Core BPF #3655",
        ),
        (
            deplete_cu_meter_on_vm_failure::id(),
            "SIMD-0182: Deplete compute meter for vm errors #3993",
        ),
        (
            reserve_minimal_cus_for_builtin_instructions::id(),
            "SIMD-0170: Reserve minimal CUs for builtin instructions #2562",
        ),
        (
            raise_block_limits_to_50m::id(),
            "SIMD-0207: Raise block limit to 50M",
        ),
        (
            fix_alt_bn128_multiplication_input_length::id(),
            "SIMD-0222: fix alt_bn128 multiplication input length #3686",
        ),
        (
            drop_unchained_merkle_shreds::id(),
            "drops unchained Merkle shreds #2149",
        ),
        (
            relax_intrabatch_account_locks::id(),
            "SIMD-0083: Allow batched transactions to read/write and write/write the same accounts",
        ),
        (
            disable_partitioned_rent_collection::id(),
            "SIMD-0175: Disable partitioned rent collection #4562",
        ),
        (
            enable_vote_address_leader_schedule::id(),
            "SIMD-0180: Enable vote address leader schedule #4573",
        ),
        (
            require_static_nonce_account::id(),
            "SIMD-0242: Static Nonce Account Only",
        ),
        (
            raise_block_limits_to_60m::id(),
            "SIMD-0256: Raise block limit to 60M",
        ),
        (
            mask_out_rent_epoch_in_vm_serialization::id(),
            "SIMD-0267: Sets rent_epoch to a constant in the VM",
        ),
        (
            enable_extend_program_checked::id(),
            "Enable ExtendProgramChecked instruction",
        ),
        (
            formalize_loaded_transaction_data_size::id(),
            "SIMD-0186: Loaded transaction data size specification",
        ),
        (
            alpenglow::id(),
            "SIMD-0326: Alpenglow: new consensus algorithm",
        ),
        (
            reduce_slot_time_to_350ms::id(),
            "SIMD-0525: Reduce slot time to 350ms",
        ),
        (
            reduce_slot_time_to_300ms::id(),
            "SIMD-0525: Reduce slot time to 300ms",
        ),
        (
            reduce_slot_time_to_250ms::id(),
            "SIMD-0525: Reduce slot time to 250ms",
        ),
        (
            reduce_slot_time_to_200ms::id(),
            "SIMD-0525: Reduce slot time to 200ms",
        ),
        (
            disable_zk_elgamal_proof_program::id(),
            "Disables zk-elgamal-proof program",
        ),
        (
            reenable_zk_elgamal_proof_program::id(),
            "Re-enables zk-elgamal-proof program",
        ),
        (
            raise_block_limits_to_100m::id(),
            "SIMD-0286: Raise block limit to 100M",
        ),
        (
            raise_account_cu_limit::id(),
            "SIMD-0306: Raise account CU limit to 40% max",
        ),
        (
            raise_cpi_nesting_limit_to_8::id(),
            "SIMD-0268: Raise CPI nesting limit from 4 to 8",
        ),
        (
            enforce_fixed_fec_set::id(),
            "SIMD-0317: Enforce 32 data + 32 coding shreds",
        ),
        (
            enforce_correct_proof_size::id(),
            "SIMD-0317: Enforce the Merkle proof size of a fixed 32:32 FEC set",
        ),
        (
            stricter_shred_validation::id(),
            "SIMD-0504: Stricter shred validation",
        ),
        (
            provide_instruction_data_offset_in_vm_r2::id(),
            "SIMD-0321: Provide instruction data offset in VM r2",
        ),
        (
            create_account_allow_prefund::id(),
            "SIMD-0312: Enable CreateAccountAllowPrefund system program instruction",
        ),
        (
            static_instruction_limit::id(),
            "SIMD-0160: static instruction limit",
        ),
        (
            discard_unexpected_data_complete_shreds::id(),
            "SIMD-0337: Markers for Alpenglow Fast Leader Handover, DATA_COMPLETE_SHRED placement \
             rules",
        ),
        (vote_state_v4::id(), "SIMD-0185: Vote State v4"),
        (
            switch_to_chacha8_turbine::id(),
            "SIMD-0332: Reduce ChaCha rounds for Turbine from 20 to 8",
        ),
        (
            delay_commission_updates::id(),
            "SIMD-0249: Delay Commission Updates",
        ),
        (
            increase_cpi_account_info_limit::id(),
            "SIMD-0339: Increase CPI Account Infos Limit",
        ),
        (
            deprecate_rent_exemption_threshold::id(),
            "SIMD-0194: Deprecate rent exemption threshold",
        ),
        (
            poseidon_enforce_padding::id(),
            "SIMD-0359: Enforce padding in Poseidon hash inputs",
        ),
        (
            fix_alt_bn128_pairing_length_check::id(),
            "SIMD-0334: Fix alt_bn128_pairing length check",
        ),
        (
            replace_spl_token_with_p_token::id(),
            "SIMD-0266: Efficient Token program",
        ),
        (
            alt_bn128_little_endian::id(),
            "SIMD-0284: Add little-endian compatibility for alt_bn128",
        ),
        (
            bls_pubkey_management_in_vote_account::id(),
            "SIMD-0387: BLS Pubkey Management in Vote Account",
        ),
        (
            relax_programdata_account_check_migration::id(),
            "SIMD-0444: Relax program data account check in migration",
        ),
        (
            enable_alt_bn128_g2_syscalls::id(),
            "SIMD-0302: Add alt_bn128 G2 syscalls",
        ),
        (
            commission_rate_in_basis_points::id(),
            "SIMD-0291: Commission Rate in Basis Points",
        ),
        (
            custom_commission_collector::id(),
            "SIMD-0232: Custom Commission Collector",
        ),
        (
            enable_bls12_381_syscall::id(),
            "SIMD-0388: BLS12-381 syscalls",
        ),
        (
            set_lamports_per_byte_to_6333::id(),
            "SIMD-0437-1: Set lamports per byte to 6333",
        ),
        (
            set_lamports_per_byte_to_5080::id(),
            "SIMD-0437-2: Set lamports per byte to 5080",
        ),
        (
            set_lamports_per_byte_to_2575::id(),
            "SIMD-0437-3: Set lamports per byte to 2575",
        ),
        (
            set_lamports_per_byte_to_1322::id(),
            "SIMD-0437-4: Set lamports per byte to 1322",
        ),
        (
            set_lamports_per_byte_to_696::id(),
            "SIMD-0437-5: Set lamports per byte to 696",
        ),
        (
            remove_simple_vote_from_cost_model::id(),
            "SIMD-0458: Stop using static SimpleVote transaction cost",
        ),
        (
            limit_instruction_accounts::id(),
            "SIMD-0406: Maximum instruction accounts",
        ),
        (
            block_revenue_sharing::id(),
            "SIMD-0123: Block Revenue Sharing",
        ),
        (
            vote_account_initialize_v2::id(),
            "SIMD-0464: Vote Account Initialize V2",
        ),
        (
            validate_chained_block_id::id(),
            "SIMD-0340: Validate chained block ID",
        ),
        (
            validator_admission_ticket::id(),
            "SIMD-0357: Alpenglow VAT implementation",
        ),
        (
            direct_account_pointers_in_program_input::id(),
            "SIMD-0449: Direct Account Pointers in Program Input",
        ),
        (
            upgrade_bpf_stake_program_to_v5::id(),
            "SIMD-0490: Upgrade BPF Stake Program to v5.0.0",
        ),
        (
            loader_v3_minimum_extend_program_size::id(),
            "SIMD-0431: Loader V3 minimum extend program size",
        ),
        (enable_sha512_syscall::id(), "SIMD-0512: SHA512 Syscall"),
        (
            relax_post_exec_min_balance_check::id(),
            "SIMD-0392: Relaxation of post-execution min_balance check",
        ),
        (enable_tx_v1::id(), "SIMD-0385: Transaction V1"),
        (
            enable_tx_v2::id(),
            "SIMD-0759: Transaction V2 (typed signatures)",
        ),
        (
            validate_fee_vote_transaction_instructions::id(),
            "X1: validate the instructions of fee-exempt vote transactions",
        ),
        (
            enforce_minimum_transaction_fee::id(),
            "X1: minimum base fee for non-vote transactions",
        ),
        (
            require_vote_submission_for_fee_exemption::id(),
            "X1: vote fee exemption requires a vote submission",
        ),
        (
            enable_tx_v1_8k::id(),
            "X1: raise the v1 and v2 transaction size cap to 8192 bytes",
        ),
        (
            enable_tx_v1_12k::id(),
            "X1: raise the v1 and v2 transaction size cap to 12288 bytes",
        ),
        (
            enable_x1_tx_v1_fees::id(),
            "X1: v1 fee rules (configured CU limit, compute-budget instructions ignored, minimum \
             fee)",
        ),
        (
            enable_mldsa_precompile::id(),
            "X1: ML-DSA (FIPS 204) signature verification precompile (v1 transactions only)",
        ),
        (
            enable_mldsa_accounts::id(),
            "X1: native ML-DSA accounts (ML-DSA signers and fee payers in v1 transactions)",
        ),
        (
            enable_mldsa_fee_model::id(),
            "X1: ML-DSA fee model (per-signature precompile cost, honor v1 CU limit)",
        ),
        (
            enable_mldsa_verify_syscall::id(),
            "X1: sol_mldsa_verify syscall (ML-DSA verify against account-held public key)",
        ),
        (
            enable_mldsa_87::id(),
            "X1: ML-DSA-87 (precompile, sol_mldsa_verify, native accounts) with per-level price",
        ),
        (
            enable_mldsa_identity_binding::id(),
            "X1: ML-DSA validator identity bindings in gossip",
        ),
        (
            enable_mldsa_identity_anchor::id(),
            "X1: ML-DSA identity key commitment in the vote account (identity anchor)",
        ),
        (
            enable_mldsa_slot_signatures::id(),
            "X1: per-slot ML-DSA leader signatures in a trailing FEC set, checked in replay",
        ),
        (
            enable_mldsa_finality_checkpoints::id(),
            "X1: ML-DSA finality checkpoint certificates next to the BLS certificates (PQ \
             finality)",
        ),
        (
            enable_mldsa_anchor_authority::id(),
            "X1: authority changes of an anchored vote account need the anchored ML-DSA key",
        ),
        (
            require_mldsa_identity_anchor::id(),
            "X1: every leader needs an ML-DSA identity anchor; an anchor can only be set by an \
             ML-DSA withdrawer",
        ),
        (
            enable_mldsa_account_rekey::id(),
            "X1: re-key commitments from Ed25519 addresses to ML-DSA keys (re-key builtin)",
        ),
        (
            enable_mldsa_shred_equivocation_proofs::id(),
            "X1: only ML-DSA equivocation proofs mark an anchored leader's slot dead",
        ),
        (
            enable_mldsa_crds_attestation::id(),
            "X1: ML-DSA attestations of ContactInfo and SnapshotHashes gossip values",
        ),
        (
            enable_mldsa_peer_attestation::id(),
            "X1: ML-DSA peer attestation over the TLS exporter of QUIC connections",
        ),
        (
            enable_mldsa_repair_sessions::id(),
            "X1: ML-DSA-granted hash-chain repair sessions",
        ),
        (
            disable_classical_signature_verifiers::id(),
            "X1: turn off the ed25519, secp256k1 and secp256r1 precompiles and \
             sol_secp256k1_recover",
        ),
        (
            enforce_mldsa_identity_binding::id(),
            "X1: replay checks unanchored leaders' slot signatures against their gossip ML-DSA \
             binding",
        ),
        (
            require_mldsa_stake_authority::id(),
            "X1: stake authorities must be ML-DSA (no Ed25519 stake authority signer)",
        ),
        (
            require_mldsa_rekey_signature::id(),
            "X1: re-keyed Ed25519 signers need their committed ML-DSA key (re-key sunset)",
        ),
        (
            enable_mldsa_fec_signatures::id(),
            "X1: ML-DSA per-FEC-set shred signatures checked at ingest (gap 6 step 2, opt-in)",
        ),
        (
            enable_mlkem_hybrid_kex::id(),
            "X1: hybrid X25519MLKEM768 TLS key exchange on QUIC (opt-in)",
        ),
        (
            enable_mldsa_server_attestation::id(),
            "X1: QUIC servers attest to anchored clients with ML-DSA (opt-in)",
        ),
        (
            enable_mldsa_repair_ping::id(),
            "X1: ML-DSA repair ping/pong and ping-gated session grants (opt-in)",
        ),
        (
            require_mldsa_feature_governance::id(),
            "X1: pending feature activations outside X1_GOVERNANCE_FEATURES need the ML-DSA \
             governance approval (opt-in)",
        ),
        (
            enable_mldsa_checkpoint_consensus::id(),
            "X1: ML-DSA finality checkpoints bind voting, rooting and fork choice (opt-in)",
        ),
        (
            require_mldsa_transaction_signers::id(),
            "X1: every Ed25519 transaction signer needs a re-key record (opt-in, final)",
        ),
        (
            require_mldsa_wfsm_attestation::id(),
            "X1: wait-for-supermajority counts only ML-DSA-attested stake (opt-in)",
        ),
        (
            require_mldsa_tpu_identity::id(),
            "X1: TPU clients pin the anchored leader's identity and refuse plain X25519 (opt-in)",
        ),
        (
            require_mldsa_fec_signatures::id(),
            "X1: anchored leaders must ML-DSA-sign every FEC set; their turbine and repair shreds \
             wait for it (opt-in)",
        ),
        (
            require_mldsa_repair_pong::id(),
            "X1: anchored repair requesters prove their address with an ML-DSA pong, not the \
             Ed25519 one (opt-in)",
        ),
        (
            disable_classical_curve_syscalls::id(),
            "X1: classical curve, pairing and big-mod-exp syscalls fail when called (opt-in)",
        ),
        (
            disable_classical_zk_elgamal_proof::id(),
            "X1: refuse the zk-elgamal-proof program (curve25519 proofs) (opt-in)",
        ),
        (
            require_standalone_bls_vote_key::id(),
            "X1: vote only with a standalone BLS key file, never an Ed25519-derived one (opt-in)",
        ),
        (
            x1_reissued::require_mldsa_identity_anchor::id(),
            "X1: reissued id of require_mldsa_identity_anchor (ML-DSA governance)",
        ),
        (
            x1_reissued::disable_classical_signature_verifiers::id(),
            "X1: reissued id of disable_classical_signature_verifiers (ML-DSA governance)",
        ),
        (
            x1_reissued::enforce_mldsa_identity_binding::id(),
            "X1: reissued id of enforce_mldsa_identity_binding (ML-DSA governance)",
        ),
        (
            x1_reissued::require_mldsa_stake_authority::id(),
            "X1: reissued id of require_mldsa_stake_authority (ML-DSA governance)",
        ),
        (
            x1_reissued::enable_mldsa_finality_checkpoints::id(),
            "X1: reissued id of enable_mldsa_finality_checkpoints (ML-DSA governance)",
        ),
        (
            x1_reissued::enable_mldsa_account_rekey::id(),
            "X1: reissued id of enable_mldsa_account_rekey (ML-DSA governance)",
        ),
        (
            x1_reissued::require_mldsa_rekey_signature::id(),
            "X1: reissued id of require_mldsa_rekey_signature (ML-DSA governance)",
        ),
        (
            x1_reissued::enable_mldsa_shred_equivocation_proofs::id(),
            "X1: reissued id of enable_mldsa_shred_equivocation_proofs (ML-DSA governance)",
        ),
        (
            x1_reissued::enable_mldsa_crds_attestation::id(),
            "X1: reissued id of enable_mldsa_crds_attestation (ML-DSA governance)",
        ),
        (
            x1_reissued::enable_mldsa_peer_attestation::id(),
            "X1: reissued id of enable_mldsa_peer_attestation (ML-DSA governance)",
        ),
        (
            x1_reissued::enable_mldsa_repair_sessions::id(),
            "X1: reissued id of enable_mldsa_repair_sessions (ML-DSA governance)",
        ),
        (
            x1_reissued::enable_mldsa_fec_signatures::id(),
            "X1: reissued id of enable_mldsa_fec_signatures (ML-DSA governance)",
        ),
        (
            x1_reissued::enable_mlkem_hybrid_kex::id(),
            "X1: reissued id of enable_mlkem_hybrid_kex (ML-DSA governance)",
        ),
        (
            x1_reissued::enable_mldsa_server_attestation::id(),
            "X1: reissued id of enable_mldsa_server_attestation (ML-DSA governance)",
        ),
        (
            x1_reissued::enable_mldsa_repair_ping::id(),
            "X1: reissued id of enable_mldsa_repair_ping (ML-DSA governance)",
        ),
        (
            define_ltds_fee_only_semantics::id(),
            "SIMD-0186 Amendment: Define fee-only semantics",
        ),
        (
            set_lamports_per_byte_to_6960::id(),
            "SIMD-0438: Reset lamports per byte to legacy value of 6960",
        ),
        (
            validate_chained_block_id_2::id(),
            "SIMD-0340: Encompassing check for validate chained block ID",
        ),
        (
            upgrade_bpf_stake_program_to_v5_1::id(),
            "SIMD-0391: Upgrade BPF Stake Program to v5.1.0 (fixed-point warmup/cooldown)",
        ),
        (
            alpenglow_fast_leader_handover::id(),
            "SIMD-0326: Alpenglow fast leader handover",
        ),
        (
            relax_fee_payer_constraint::id(),
            "SIMD-0290: Relax block constraint requiring valid fee-payer",
        ),
        (
            double_disinflation_rate::id(),
            "SIMD-0550: Double disinflation rate",
        ),
        (
            remove_inactive_stakes::id(),
            "SIMD-0599: Remove inactive stakes from stake delegations",
        ),
        (
            loader_v3_set_program_data_to_elf_length::id(),
            "SIMD-0433: Loader V3 Set Program Data to ELF Length",
        ),
        (
            early_instruction_trace_overflow_detection::id(),
            "SIMD-0582: Early detection of instruction trace overflow",
        ),
        (
            unbound_loader_v3_instruction_data::id(),
            "SIMD-0648: Unbound LoaderV3 Instruction Data",
        ),
        (
            pass_input_metadata_in_vm_r3_r5::id(),
            "SIMD-0683: Pass ABIv1 input metadata via registers r3-r5",
        ),
        (
            secp256r1_syscall_enabled::id(),
            "SIMD-0565: Enable secp256r1 syscalls",
        ),
        (
            single_program_runtime_environment::id(),
            "SIMD-0688: Single Program Runtime Environment",
        ),
        (
            loader_v3_allow_prefunded_programdata::id(),
            "SIMD-0684: Loader V3 Allow Prefunded ProgramData",
        ),
        (
            core_bpf_hash_validation::id(),
            "SIMD-0690: Hash validation in Core BPF program migrations and upgrades",
        ),
        (
            loader_v3_remove_extend_program::id(),
            "SIMD-0685: Loader V3 Remove ExtendProgram",
        ),
        (
            remove_runtime_float_ops::id(),
            "SIMD-0607: Remove floating point from runtime inflation",
        ),
        (
            replace_ata_with_p_ata::id(),
            "SIMD-0567: CU-optimized ATA program",
        ),
        (
            increase_tx_v1_account_lock_limit::id(),
            "SIMD-0596: Increase transaction v1 account lock limit to 96",
        ),
        (
            invoke_signed_v2::id(),
            "SIMD-0670: ABIv1 invoke signed v2 syscall",
        ),
        (
            loaderv3_programdata_size_floor::id(),
            "Apply a minimum loaded data size to loader-v3 ProgramData accounts",
        ),
        /*************** ADD NEW FEATURES HERE ***************/
        /***** ADD NEW FEATURE BOOL TO `FeatureSnapshot` *****/
    ]
    .iter()
    .cloned()
    .collect()
});

/// Unique identifier of the current software's feature set
pub static ID: LazyLock<Hash> = LazyLock::new(|| {
    let mut hasher = Hasher::default();
    let mut feature_ids = FEATURE_NAMES.keys().collect::<Vec<_>>();
    feature_ids.sort();
    for feature in feature_ids {
        hasher.hash(feature.as_ref());
    }
    hasher.result()
});

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FullInflationFeaturePair {
    pub vote_id: Pubkey, // Feature that grants the candidate the ability to enable full inflation
    pub enable_id: Pubkey, // Feature to enable full inflation by the candidate
}

/// Set of feature pairs that once enabled will trigger full inflation
pub static FULL_INFLATION_FEATURE_PAIRS: LazyLock<AHashSet<FullInflationFeaturePair>> =
    LazyLock::new(|| {
        [FullInflationFeaturePair {
            vote_id: full_inflation::mainnet::certusone::vote::id(),
            enable_id: full_inflation::mainnet::certusone::enable::id(),
        }]
        .iter()
        .cloned()
        .collect()
    });

#[cfg(test)]
mod test {
    use super::*;

    /// X1: v1 is accepted only with `enable_tx_v1` and `enable_x1_tx_v1_fees`.
    #[test]
    fn test_accepts_tx_v1() {
        for (tx_v1, x1_fees) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut feature_set = FeatureSet::default();
            if tx_v1 {
                feature_set.activate(&enable_tx_v1::id(), 0);
            }
            if x1_fees {
                feature_set.activate(&enable_x1_tx_v1_fees::id(), 0);
            }
            assert_eq!(feature_set.snapshot().enable_tx_v1, tx_v1);
            assert_eq!(feature_set.snapshot().enable_x1_tx_v1_fees, x1_fees);
            assert_eq!(feature_set.snapshot().accepts_tx_v1(), tx_v1 && x1_fees);
        }
    }

    #[test]
    fn test_max_transaction_size() {
        assert_eq!(LEGACY_MAX_TRANSACTION_SIZE, solana_packet::PACKET_DATA_SIZE);
        assert_eq!(
            V1_DEFAULT_MAX_TRANSACTION_SIZE,
            solana_message::v1::MAX_TRANSACTION_SIZE
        );
        assert_eq!(enable_tx_v1_8k::MAX_TRANSACTION_SIZE, 8_192);
        assert_eq!(enable_tx_v1_12k::MAX_TRANSACTION_SIZE, 12_288);
        // (8k, 12k, v1 / v2 cap): every gate combination
        for (large_8k, large_12k, cap) in [
            (false, false, 4096),
            (true, false, 8192),
            (false, true, 12_288),
            (true, true, 12_288),
        ] {
            // legacy / v0 are unaffected by the gates
            assert_eq!(max_transaction_size(false, large_8k, large_12k), 1232);
            assert_eq!(max_transaction_size(true, large_8k, large_12k), cap);

            let mut feature_set = FeatureSet::default();
            if large_8k {
                feature_set.activate(&enable_tx_v1_8k::id(), 0);
            }
            if large_12k {
                feature_set.activate(&enable_tx_v1_12k::id(), 0);
            }
            let snapshot = feature_set.snapshot();
            assert_eq!(snapshot.max_transaction_size(true), cap);
            assert_eq!(snapshot.max_transaction_size(false), 1232);
        }
    }

    #[test]
    fn test_enable_tx_v1_12k_gate() {
        assert_ne!(enable_tx_v1_12k::id(), enable_tx_v1_8k::id());
        assert!(FEATURE_NAMES.contains_key(&enable_tx_v1_12k::id()));
        assert!(!X1_OPT_IN_FEATURES.contains(&enable_tx_v1_12k::id()));
        assert_eq!(
            X1_GATE_PREREQUISITES
                .iter()
                .find(|(gate, _)| *gate == enable_tx_v1_12k::id())
                .map(|(_, needs)| *needs),
            Some(&[enable_tx_v1_8k::ID][..])
        );
    }

    #[test]
    fn test_enable_tx_v1_8k_snapshot() {
        let mut feature_set = FeatureSet::default();
        assert!(!feature_set.snapshot().enable_tx_v1_8k);
        feature_set.activate(&enable_tx_v1_8k::id(), 0);
        assert!(feature_set.snapshot().enable_tx_v1_8k);
        assert!(FEATURE_NAMES.contains_key(&enable_tx_v1_8k::id()));
    }

    #[test]
    fn test_full_inflation_features_enabled_devnet_and_testnet() {
        let mut feature_set = FeatureSet::default();
        assert!(feature_set.full_inflation_features_enabled().is_empty());
        feature_set
            .active
            .insert(full_inflation::devnet_and_testnet::id(), 42);
        assert_eq!(
            feature_set.full_inflation_features_enabled(),
            [full_inflation::devnet_and_testnet::id()]
                .iter()
                .cloned()
                .collect()
        );
    }

    #[test]
    fn test_full_inflation_features_enabled() {
        // Normal sequence: vote_id then enable_id
        let mut feature_set = FeatureSet::default();
        assert!(feature_set.full_inflation_features_enabled().is_empty());
        feature_set
            .active
            .insert(full_inflation::mainnet::certusone::vote::id(), 42);
        assert!(feature_set.full_inflation_features_enabled().is_empty());
        feature_set
            .active
            .insert(full_inflation::mainnet::certusone::enable::id(), 42);
        assert_eq!(
            feature_set.full_inflation_features_enabled(),
            [full_inflation::mainnet::certusone::enable::id()]
                .iter()
                .cloned()
                .collect()
        );

        // Backwards sequence: enable_id and then vote_id
        let mut feature_set = FeatureSet::default();
        assert!(feature_set.full_inflation_features_enabled().is_empty());
        feature_set
            .active
            .insert(full_inflation::mainnet::certusone::enable::id(), 42);
        assert!(feature_set.full_inflation_features_enabled().is_empty());
        feature_set
            .active
            .insert(full_inflation::mainnet::certusone::vote::id(), 42);
        assert_eq!(
            feature_set.full_inflation_features_enabled(),
            [full_inflation::mainnet::certusone::enable::id()]
                .iter()
                .cloned()
                .collect()
        );
    }
}
