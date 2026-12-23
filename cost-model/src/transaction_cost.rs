use {
    solana_runtime_transaction::transaction_meta::TransactionMeta,
    solana_svm_transaction::svm_message::SVMStaticMessage,
    solana_transaction::versioned::TransactionVersion,
    x1_mldsa_account::tx_v2::{
        ED25519_TYPED_SIGNATURE_LEN, ML_DSA_44_TYPED_SIGNATURE_LEN, ML_DSA_87_TYPED_SIGNATURE_LEN,
    },
};

/// Largest `TransactionConfig` value section of a v1 message: priority fee (8)
/// plus compute-unit limit, loaded-accounts-data limit and heap size (4 each).
const V1_MAX_CONFIG_VALUE_BYTES: u64 = 20;

/// Bytes taken by a compact-u16 ("short vec") length prefix for `len`.
fn short_vec_len(len: usize) -> u64 {
    match len {
        0..=0x7f => 1,
        0x80..=0x3fff => 2,
        _ => 3,
    }
}

/// Serialized (wire) size in bytes of the transaction carrying `message`,
/// signatures included, as used by the per-block byte budget
/// ([`crate::block_cost_limits::MAX_BLOCK_TX_BYTES`]), which applies with
/// `enable_tx_v1`, `enable_tx_v1_8k` or `enable_tx_v1_12k` active, or v2
/// transactions accepted.
///
/// Exact for legacy and v0 transactions. For v1 transactions the
/// `TransactionConfig` values are not exposed by [`SVMStaticMessage`], so the
/// largest possible config section (20 bytes) is counted instead: an upper
/// bound that over-counts by at most 20 bytes. The value depends only on the
/// message, so the leader and every replaying validator compute the same size.
pub fn transaction_wire_size(message: &impl SVMStaticMessage) -> u64 {
    const SIGNATURE: u64 = 64;
    const ADDRESS: u64 = 32;
    const HEADER: u64 = 3;
    const BLOCKHASH: u64 = 32;

    let num_signatures = message.num_transaction_signatures();
    let num_keys = message.static_account_keys().len();
    let signatures = SIGNATURE.saturating_mul(num_signatures);
    let keys = ADDRESS.saturating_mul(num_keys as u64);

    match message.version() {
        TransactionVersion::Legacy(_) | TransactionVersion::Number(0) => {
            let instructions = message
                .instructions_iter()
                .map(|ix| {
                    1u64 // program id index
                        .saturating_add(short_vec_len(ix.accounts.len()))
                        .saturating_add(ix.accounts.len() as u64)
                        .saturating_add(short_vec_len(ix.data.len()))
                        .saturating_add(ix.data.len() as u64)
                })
                .fold(0u64, u64::saturating_add);
            let mut size = short_vec_len(num_signatures as usize)
                .saturating_add(signatures)
                .saturating_add(HEADER)
                .saturating_add(short_vec_len(num_keys))
                .saturating_add(keys)
                .saturating_add(BLOCKHASH)
                .saturating_add(short_vec_len(message.num_instructions()))
                .saturating_add(instructions);
            if message.version() == TransactionVersion::Number(0) {
                let lookups = message
                    .message_address_table_lookups()
                    .map(|lookup| {
                        ADDRESS
                            .saturating_add(short_vec_len(lookup.writable_indexes.len()))
                            .saturating_add(lookup.writable_indexes.len() as u64)
                            .saturating_add(short_vec_len(lookup.readonly_indexes.len()))
                            .saturating_add(lookup.readonly_indexes.len() as u64)
                    })
                    .fold(0u64, u64::saturating_add);
                size = size
                    .saturating_add(1) // version prefix
                    .saturating_add(short_vec_len(message.num_lookup_tables()))
                    .saturating_add(lookups);
            }
            size
        }
        _ => {
            // SIMD-0385 v1: version byte, header, config mask, lifetime
            // specifier, u8 instruction and address counts, addresses, config
            // values, per-instruction headers (program index, u8 account count,
            // u16 data length), instruction payloads, then the signatures.
            const V1_FIXED: u64 = 1 + 3 + 4 + 32 + 1 + 1;
            const V1_INSTRUCTION_HEADER: u64 = 4;
            let instructions = message
                .instructions_iter()
                .map(|ix| {
                    V1_INSTRUCTION_HEADER
                        .saturating_add(ix.accounts.len() as u64)
                        .saturating_add(ix.data.len() as u64)
                })
                .fold(0u64, u64::saturating_add);
            V1_FIXED
                .saturating_add(keys)
                .saturating_add(V1_MAX_CONFIG_VALUE_BYTES)
                .saturating_add(instructions)
                .saturating_add(signatures)
        }
    }
}

// Costs are stored in compute units.
#[derive(Debug)]
pub struct TransactionCost {
    pub signature_cost: u64,
    pub write_lock_cost: u64,
    pub data_bytes_cost: u16,
    pub programs_execution_cost: u64,
    pub loaded_accounts_data_size_cost: u64,
    pub allocated_accounts_data_size: u64,
    /// Bytes this transaction counts toward the per-block byte budget
    /// (`MAX_BLOCK_TX_BYTES`, active with `enable_tx_v1`): its wire size
    /// ([`transaction_wire_size`]) if it is a v1 transaction, 0 for legacy
    /// and v0 transactions. Only v1 bytes count, so a block without v1
    /// transactions (every block that was valid before `enable_tx_v1`) can
    /// never exceed the budget.
    ///
    /// X1 4.5 port: v4.1 computed this from the transaction reference held
    /// by `TransactionCost`; 4.5's `TransactionCost` holds no transaction, so
    /// the cost model stores the value when it builds the cost.
    pub block_tx_bytes: u64,
}

impl TransactionCost {
    pub fn sum(&self) -> u64 {
        self.signature_cost
            .saturating_add(self.write_lock_cost)
            .saturating_add(u64::from(self.data_bytes_cost))
            .saturating_add(self.programs_execution_cost)
            .saturating_add(self.loaded_accounts_data_size_cost)
    }

    pub fn programs_execution_cost(&self) -> u64 {
        self.programs_execution_cost
    }

    pub fn data_bytes_cost(&self) -> u16 {
        self.data_bytes_cost
    }

    pub fn allocated_accounts_data_size(&self) -> u64 {
        self.allocated_accounts_data_size
    }

    pub fn loaded_accounts_data_size_cost(&self) -> u64 {
        self.loaded_accounts_data_size_cost
    }

    pub fn signature_cost(&self) -> u64 {
        self.signature_cost
    }

    pub fn write_lock_cost(&self) -> u64 {
        self.write_lock_cost
    }

    /// Bytes counted toward the per-block v1 byte budget, see
    /// [`Self::block_tx_bytes`].
    pub fn block_budget_bytes(&self) -> u64 {
        self.block_tx_bytes
    }

    /// Returns the part of the cost that [`CostTracker`] limits.
    ///
    /// The returned value sums all cost components into one compute-unit total and keeps the
    /// allocated account data size. It leaves out the individual components, which are not needed
    /// to check the block limits and each account's limit.
    ///
    /// [`CostTracker`]: crate::cost_tracker::CostTracker
    pub fn tracked_cost(&self) -> TrackedCost {
        TrackedCost {
            cost: self.sum(),
            allocated_accounts_data_size: self.allocated_accounts_data_size,
            block_tx_bytes: self.block_tx_bytes,
        }
    }
}

/// Total cost and allocated account data size, a subset of [`TransactionCost`] data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrackedCost {
    /// Sum of all cost components, in compute units.
    pub cost: u64,
    /// Allocated account data bytes.
    pub allocated_accounts_data_size: u64,
    /// Bytes counted toward the per-block v1 byte budget (0 for legacy and v0
    /// transactions), see [`TransactionCost::block_tx_bytes`].
    pub block_tx_bytes: u64,
}

/// Bytes a transaction counts toward the per-block v1 byte budget: its wire
/// size if it is a v1 or v2 transaction, 0 otherwise.
pub fn block_budget_bytes(transaction: &(impl TransactionMeta + SVMStaticMessage)) -> u64 {
    match transaction.version() {
        TransactionVersion::Number(1) => transaction_wire_size(transaction),
        TransactionVersion::Number(2) => v2_wire_size(transaction),
        _ => 0,
    }
}

/// [`transaction_wire_size`] with the typed signatures of a v2 transaction in
/// place of 64-byte ones.
fn v2_wire_size(transaction: &(impl TransactionMeta + SVMStaticMessage)) -> u64 {
    let num_signatures = transaction.num_transaction_signatures();
    let mldsa = transaction
        .num_mldsa_account_signatures()
        .min(num_signatures);
    let mldsa_87 = transaction.num_mldsa_87_account_signatures().min(mldsa);
    let bytes = |len: usize, count: u64| (len as u64).saturating_mul(count);
    transaction_wire_size(transaction)
        .saturating_sub(bytes(64, num_signatures))
        .saturating_add(bytes(
            ED25519_TYPED_SIGNATURE_LEN,
            num_signatures.saturating_sub(mldsa),
        ))
        .saturating_add(bytes(
            ML_DSA_44_TYPED_SIGNATURE_LEN,
            mldsa.saturating_sub(mldsa_87),
        ))
        .saturating_add(bytes(ML_DSA_87_TYPED_SIGNATURE_LEN, mldsa_87))
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{block_cost_limits, cost_model::CostModel},
        agave_feature_set::{FeatureSet, bls_pubkey_management_in_vote_account},
        agave_reserved_account_keys::ReservedAccountKeys,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_message::SimpleAddressLoader,
        solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
        solana_transaction::{sanitized::MessageHash, versioned::VersionedTransaction},
        solana_vote::vote_transaction,
        solana_vote_program::vote_state::TowerSync,
    };

    fn get_example_transaction() -> VersionedTransaction {
        let node_keypair = Keypair::new();
        let vote_keypair = Keypair::new();
        let auth_keypair = Keypair::new();
        let transaction = vote_transaction::new_tower_sync_transaction(
            TowerSync::default(),
            Hash::default(),
            &node_keypair,
            &vote_keypair,
            &auth_keypair,
            None,
        );

        VersionedTransaction::from(transaction)
    }

    #[test]
    fn test_vote_transaction_cost() {
        agave_logger::setup();

        use {
            crate::block_cost_limits::INSTRUCTION_DATA_BYTES_COST,
            solana_compute_budget::compute_budget_limits::{
                DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT, MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT,
                MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
            },
        };

        // Create a sanitized vote transaction.
        let vote_transaction = RuntimeTransaction::try_create(
            get_example_transaction(),
            MessageHash::Compute,
            Some(true),
            SimpleAddressLoader::Disabled,
            &ReservedAccountKeys::empty_key_set(),
        )
        .unwrap();

        for simd_0387_enabled in [false, true] {
            let mut feature_set = FeatureSet::all_enabled();
            if !simd_0387_enabled {
                feature_set.deactivate(&bls_pubkey_management_in_vote_account::id());
            }

            let signature_cost = 2 * block_cost_limits::SIGNATURE_COST;
            let write_lock_cost = 2 * block_cost_limits::WRITE_LOCK_UNITS;
            let data_bytes_cost =
                vote_transaction.instruction_data_len() / (INSTRUCTION_DATA_BYTES_COST as u16);
            // Estimated execution cost depends on whether the Vote program is
            // tracked in cost modeling as a builtin.
            let programs_execution_cost = if simd_0387_enabled {
                // SIMD-0387: Vote program removed from builtin cost modeling.
                DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT as u64
            } else {
                MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT as u64
            };
            // and it has default loaded_account_data_size
            let loaded_accounts_data_size_cost =
                CostModel::calculate_loaded_accounts_data_size_cost(
                    MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES.get(),
                    &feature_set,
                );
            let vote_program_cost = TransactionCost {
                signature_cost,
                write_lock_cost,
                data_bytes_cost,
                programs_execution_cost,
                loaded_accounts_data_size_cost,
                allocated_accounts_data_size: 0,
                block_tx_bytes: 0,
            };
            let expected_cost = vote_program_cost.sum();

            let vote_cost = CostModel::calculate_cost(&vote_transaction, &feature_set);
            assert_eq!(expected_cost, vote_cost.sum());
        }
    }

    #[test]
    fn test_non_vote_transaction_cost() {
        agave_logger::setup();

        // Create a sanitized non-vote transaction.
        let non_vote_transaction = RuntimeTransaction::try_create(
            get_example_transaction(),
            MessageHash::Compute,
            Some(false),
            SimpleAddressLoader::Disabled,
            &ReservedAccountKeys::empty_key_set(),
        )
        .unwrap();

        // Compute expected cost.
        let signature_cost = 1440;
        let write_lock_cost = 600;
        let data_bytes_cost = 19;
        let loaded_accounts_data_size_cost = 16384;

        let compute_expected_non_vote_cost = |programs_execution_cost: u64| {
            signature_cost
                + write_lock_cost
                + data_bytes_cost
                + programs_execution_cost
                + loaded_accounts_data_size_cost
        };

        // SIMD-0387 inactive.
        // Vote program uses builtin cost modeling (3,000 CUs).
        {
            let mut feature_set = FeatureSet::all_enabled();
            feature_set.deactivate(&bls_pubkey_management_in_vote_account::id());

            let expected_non_vote_cost = compute_expected_non_vote_cost(3_000);

            let non_vote_cost = CostModel::calculate_cost(&non_vote_transaction, &feature_set);
            assert_eq!(expected_non_vote_cost, non_vote_cost.sum());
        }

        // SIMD-0387 active.
        // Vote program removed from builtin cost modeling.
        // Uses the default non-builtin cost (200,000 CUs).
        {
            let feature_set = FeatureSet::all_enabled();

            let expected_non_vote_cost = compute_expected_non_vote_cost(200_000);

            let non_vote_cost = CostModel::calculate_cost(&non_vote_transaction, &feature_set);
            assert_eq!(expected_non_vote_cost, non_vote_cost.sum());
        }
    }
}
