use {
    super::{Bank, BankStatusCache},
    solana_account::ReadableAccount,
    solana_accounts_db::blockhash_queue::BlockhashQueue,
    solana_clock::Slot,
    solana_compute_budget::compute_budget::SVMTransactionExecutionBudget,
    solana_fee::calculate_fee_details_with_typed_signers,
    solana_nonce::{
        NONCED_TX_MARKER_IX_INDEX,
        state::{Data as NonceData, DurableNonce, State as NonceState},
    },
    solana_nonce_account as nonce_account,
    solana_program_runtime::execution_budget::SVMTransactionExecutionAndFeeBudgetLimits,
    solana_pubkey::Pubkey,
    solana_runtime_transaction::{
        transaction_meta::TransactionMeta,
        transaction_with_meta::{StaticMessageWithMeta, StaticTransactionWithMeta},
    },
    solana_signature::Signature,
    solana_svm::{
        account_loader::{CheckedTransactionDetails, TransactionCheckResult},
        transaction_error_metrics::TransactionErrorMetrics,
    },
    solana_svm_transaction::svm_message::SVMStaticMessage,
    solana_transaction::versioned::TransactionVersion,
    solana_transaction_error::{TransactionError, TransactionResult},
    x1_mldsa_account::{AccountFeatures, AuthSignatureCount},
};

/// The ML-DSA signers of `tx` for v2 fee pricing (the fee model ignores them
/// for other versions).
pub(super) fn typed_signers(tx: &impl TransactionMeta) -> AuthSignatureCount {
    AuthSignatureCount {
        total: tx.num_mldsa_account_signatures(),
        mldsa_87: tx.num_mldsa_87_account_signatures(),
    }
}

impl Bank {
    /// A single-transaction check function that validates nonces with strict size and
    /// authority, returning the validated nonce address, and does not check status cache.
    pub fn check_transaction_without_status_cache(
        &self,
        tx: &impl StaticTransactionWithMeta,
        max_age: usize,
        error_counters: &mut TransactionErrorMetrics,
    ) -> TransactionResult<Option<Pubkey>> {
        let hash_queue = self.blockhash_queue.read().unwrap();
        let next_durable_nonce = hash_queue.next_durable_nonce();
        let strict_nonce_checks = true;

        if self.check_blockhash_age(tx, max_age, &hash_queue) {
            return Ok(None);
        }

        if let Some(nonce_address) =
            self.check_nonce_semantics(tx, &next_durable_nonce, strict_nonce_checks)
            && self
                .check_nonce_account(tx, nonce_address, strict_nonce_checks)
                .is_some()
        {
            return Ok(Some(nonce_address));
        }

        error_counters.blockhash_not_found += 1;
        Err(TransactionError::BlockhashNotFound)
    }

    /// The consensus check function that runs before SVM in both block-production and replay.
    pub(super) fn check_transactions_before_execution<Tx: StaticTransactionWithMeta>(
        &self,
        txs: &[impl core::borrow::Borrow<Tx>],
        lock_results: &[TransactionResult<()>],
        max_age: usize,
        error_counters: &mut TransactionErrorMetrics,
    ) -> Vec<TransactionCheckResult> {
        self.check_transactions(txs, lock_results, max_age, false, false, error_counters)
            .0
    }

    /// External interface for our check function, hiding `strict_nonce_checks`,
    /// which is always true for non-consensus-related uses.
    pub fn check_transactions_external<Tx: StaticTransactionWithMeta>(
        &self,
        txs: &[impl core::borrow::Borrow<Tx>],
        lock_results: &[TransactionResult<()>],
        max_age: usize,
        collect_processed_slots: bool,
        error_counters: &mut TransactionErrorMetrics,
    ) -> (Vec<TransactionCheckResult>, Option<Vec<Option<Slot>>>) {
        self.check_transactions(
            txs,
            lock_results,
            max_age,
            collect_processed_slots,
            true,
            error_counters,
        )
    }

    /// Check a batch of messages against the status cache under one read lock.
    pub fn get_processed_slots_from_status_cache<'a, Msg: StaticMessageWithMeta + 'a>(
        &self,
        messages: impl ExactSizeIterator<Item = &'a Msg>,
    ) -> Vec<Option<Slot>> {
        // Allocate before acquiring the status-cache lock.
        let mut processed_slots = Vec::with_capacity(messages.len());
        let check_mldsa_payload_key = self.mldsa_account_features().enable_mldsa_accounts;
        let status_cache = self.status_cache.read().unwrap();
        for message in messages {
            processed_slots.push(self.get_processed_slot(
                message,
                &status_cache,
                check_mldsa_payload_key,
            ));
        }
        processed_slots
    }

    // The heart of runtime transaction checking. We perform these operations, in sequence:
    // * Parse and validate the compute budget and limits, producing the struct for SVM,
    //   or reject the transaction if the compute budget is malformed.
    // * Check the transaction lifetime specifier, in this order:
    //   - First, check if the lifetime specifier is one of the last 151 blockhashes.
    //     If so, the transaction is valid as a normal blockhash transaction.
    //   - If not, check whether the transaction is structurally valid as a nonce transaction.
    //     This depends on neither account state nor ALT resolution. The nonce must be requested
    //     writable; SVM itself checks the nonce is actually writable after write-lock demotion.
    //     Then, load the nonce account and provisionally validate the nonce can be advanced.
    //   - If neither condition holds, reject the transaction.
    // * Check if the transaction message hash is present in the StatusCache.
    //   Reject the transaction as AlreadyProcessed if present.
    //
    // X1: before the compute budget, the X1 transaction rules
    // (`check_x1_transaction_rules`): v1 acceptance (`accepts_tx_v1`), native
    // ML-DSA account signers and the v1-only ML-DSA precompile; with
    // `require_mldsa_rekey_signature`, re-keyed Ed25519 signers
    // (`check_rekeyed_signers`).
    //
    // The options collect_processed_slots and strict_nonce_checks are not part of consensus.
    // We include everything in one omnibus function to have one clear implementation.
    fn check_transactions<Tx: StaticTransactionWithMeta>(
        &self,
        txs: &[impl core::borrow::Borrow<Tx>],
        lock_results: &[TransactionResult<()>],
        max_age: usize,
        collect_processed_slots: bool,
        strict_nonce_checks: bool,
        error_counters: &mut TransactionErrorMetrics,
    ) -> (Vec<TransactionCheckResult>, Option<Vec<Option<Slot>>>) {
        // X1: the gates of the X1 transaction rules, read once per batch.
        let x1_rules = X1TransactionRules::new(self);
        let check_results: Vec<TransactionCheckResult> = {
            let hash_queue = self.blockhash_queue.read().unwrap();
            let next_durable_nonce = hash_queue.next_durable_nonce();

            txs.iter()
                .zip(lock_results)
                .map(|(tx, lock_result)| {
                    let tx = tx.borrow();
                    lock_result.clone()?;

                    x1_rules.check(tx)?;
                    if x1_rules.require_rekey_signature {
                        self.check_rekeyed_signers(
                            tx,
                            x1_rules.mldsa_account_features,
                            x1_rules.require_transaction_signers,
                        )?;
                    }

                    let compute_budget_and_limits =
                        self.check_compute_budget_and_limits(tx, error_counters)?;

                    if self.check_blockhash_age(tx, max_age, &hash_queue) {
                        return Ok(CheckedTransactionDetails::new(
                            None,
                            compute_budget_and_limits,
                        ));
                    }

                    if let Some(nonce_address) =
                        self.check_nonce_semantics(tx, &next_durable_nonce, strict_nonce_checks)
                        && self
                            .check_nonce_account(tx, nonce_address, strict_nonce_checks)
                            .is_some()
                    {
                        return Ok(CheckedTransactionDetails::new(
                            Some(nonce_address),
                            compute_budget_and_limits,
                        ));
                    }

                    error_counters.blockhash_not_found += 1;
                    Err(TransactionError::BlockhashNotFound)
                })
                .collect()
        };

        self.check_status_cache(txs, check_results, collect_processed_slots, error_counters)
    }

    fn check_compute_budget_and_limits(
        &self,
        tx: &impl StaticMessageWithMeta,
        error_counters: &mut TransactionErrorMetrics,
    ) -> TransactionResult<SVMTransactionExecutionAndFeeBudgetLimits> {
        let feature_set = &self.feature_set;
        let feature_snapshot = feature_set.snapshot();
        let fee_features = self.fee_features();
        let raise_cpi_limit = feature_snapshot.raise_cpi_nesting_limit_to_8;

        let compute_budget_and_limits = tx.transaction_configuration(feature_set).map(|config| {
            let fee_details = calculate_fee_details_with_typed_signers(
                tx,
                self.fee_structure.lamports_per_signature,
                config.priority_fee_lamports,
                Some(config.compute_unit_limit),
                typed_signers(tx),
                fee_features,
            );
            if let Some(compute_budget) = self.compute_budget {
                // This block of code is only necessary to retain legacy behavior of the code.
                // It should be removed along with the change to favor transaction's compute budget limits
                // over configured compute budget in Bank.
                compute_budget.get_compute_budget_and_limits(
                    config.loaded_accounts_data_size_limit,
                    fee_details,
                )
            } else {
                SVMTransactionExecutionAndFeeBudgetLimits {
                    budget: SVMTransactionExecutionBudget {
                        compute_unit_limit: u64::from(config.compute_unit_limit),
                        heap_size: config.updated_heap_bytes,
                        ..SVMTransactionExecutionBudget::new_with_defaults(raise_cpi_limit)
                    },
                    loaded_accounts_data_size_limit: config.loaded_accounts_data_size_limit,
                    fee_details,
                }
            }
        });

        if compute_budget_and_limits.is_err() {
            error_counters.invalid_compute_budget += 1;
        }

        compute_budget_and_limits
    }

    fn check_blockhash_age(
        &self,
        tx: &impl SVMStaticMessage,
        max_age: usize,
        hash_queue: &BlockhashQueue,
    ) -> bool {
        let recent_blockhash = tx.recent_blockhash();
        hash_queue
            .get_hash_info_if_valid(recent_blockhash, max_age)
            .is_some()
    }

    fn check_nonce_semantics(
        &self,
        tx: &impl SVMStaticMessage,
        next_durable_nonce: &DurableNonce,
        disallow_nonce_as_program_id: bool,
    ) -> Option<Pubkey> {
        let nonce_is_advanceable = tx.recent_blockhash() != next_durable_nonce.as_hash();
        if !nonce_is_advanceable {
            return None;
        }

        tx.get_durable_nonce(disallow_nonce_as_program_id).copied()
    }

    fn check_nonce_account(
        &self,
        tx: &impl SVMStaticMessage,
        nonce_address: Pubkey,
        strict_nonce_checks: bool,
    ) -> Option<NonceData> {
        let nonce_account = self.get_account(&nonce_address)?;

        if strict_nonce_checks && nonce_account.data().len() != NonceState::size() {
            return None;
        }

        let nonce_data =
            nonce_account::verify_nonce_account(&nonce_account, tx.recent_blockhash())?;

        if strict_nonce_checks
            && !tx
                .get_ix_signers(NONCED_TX_MARKER_IX_INDEX as usize)
                .any(|signer| signer == &nonce_data.authority)
        {
            return None;
        }

        Some(nonce_data)
    }

    fn check_status_cache<Msg: StaticMessageWithMeta>(
        &self,
        messages: &[impl core::borrow::Borrow<Msg>],
        mut lock_results: Vec<TransactionCheckResult>,
        collect_processed_slots: bool,
        error_counters: &mut TransactionErrorMetrics,
    ) -> (Vec<TransactionCheckResult>, Option<Vec<Option<Slot>>>) {
        // Do allocation before acquiring the lock on the status cache.
        let mut processed_slots = if collect_processed_slots {
            Some(Vec::with_capacity(messages.len()))
        } else {
            None
        };
        // X1: read the native ML-DSA account gate once per batch.
        let check_mldsa_payload_key = self.mldsa_account_features().enable_mldsa_accounts;
        let rcache = self.status_cache.read().unwrap();

        for (message_ref, lock_result) in messages.iter().zip(lock_results.iter_mut()) {
            let processed_slot = if lock_result.is_ok() {
                self.get_processed_slot(message_ref.borrow(), &rcache, check_mldsa_payload_key)
            } else {
                None
            };

            if processed_slot.is_some() {
                error_counters.already_processed += 1;
                *lock_result = Err(TransactionError::AlreadyProcessed);
            }

            if let Some(processed_slots) = processed_slots.as_mut() {
                processed_slots.push(processed_slot)
            }
        }

        (lock_results, processed_slots)
    }

    fn get_processed_slot(
        &self,
        message: &impl StaticMessageWithMeta,
        status_cache: &BankStatusCache,
        check_mldsa_payload_key: bool,
    ) -> Option<Slot> {
        let key = message.message_hash();
        let message_blockhash = message.recent_blockhash();
        status_cache
            .get_status(key, message_blockhash, &self.ancestors)
            .or_else(|| {
                // X1 native ML-DSA accounts: also look up the signing-payload
                // key, so a re-signed copy of a processed transaction (same
                // payload, new randomized ML-DSA signature, different message
                // hash) is AlreadyProcessed. See `update_transaction_statuses`.
                // `check_mldsa_payload_key` is `enable_mldsa_accounts`, read
                // once per batch by the caller.
                if !check_mldsa_payload_key {
                    return None;
                }
                let payload_hash = message.mldsa_signing_payload_hash()?;
                status_cache.get_status(payload_hash, message_blockhash, &self.ancestors)
            })
            .map(|status| status.0)
    }
}

/// X1 transaction rules checked before execution on every path (banking
/// stage, replay, simulation), with the bank's gates read once per batch.
///
/// X1 4.5 port: v4.1 applied these as three batch filters
/// (`filter_v1_transactions`, `filter_mldsa_account_transactions`,
/// `filter_legacy_mldsa_precompile_transactions`) ahead of the age and
/// compute-budget checks; 4.5 checks each transaction in one closure, so they
/// are per-transaction checks here, run in the same order and before the
/// same checks.
#[derive(Clone, Copy)]
pub(super) struct X1TransactionRules {
    accepts_tx_v1: bool,
    accepts_tx_v2: bool,
    mldsa_account_features: AccountFeatures,
    enable_mldsa_precompile: bool,
    /// `require_mldsa_rekey_signature` (gap 5): `Bank::check_rekeyed_signers`.
    require_rekey_signature: bool,
    /// SIGAUDIT GD2 step 2, `require_mldsa_transaction_signers` (with the
    /// sunset, its prerequisite): an Ed25519 signer without a re-key record
    /// is refused too.
    require_transaction_signers: bool,
}

/// X1 gap 5 (review 2 nit): which signers have a re-key record, cached for
/// the bank's lifetime: the signer's record address if it has one, `None` if
/// not. Each bank starts empty (a child does not inherit it).
///
/// Only *existence* is cached, and only while the bank has the sunset
/// (`require_mldsa_rekey_signature`): then registration is closed
/// (`RegistrationClosed`) and records are never closed, so no record can be
/// created or removed in that bank and the answer cannot change. The
/// record's *content* can (`replace` in the same block), so it is read again
/// every time, under the transaction's lock. Without the sunset nothing is
/// cached (registration could create a record in the bank).
#[derive(Debug, Default)]
pub(crate) struct X1RekeyRecordCache {
    records: dashmap::DashMap<Pubkey, Option<Pubkey>>,
}

impl X1RekeyRecordCache {
    /// Entries kept (a frozen bank serves simulations for long); past it,
    /// lookups are not cached.
    const MAX_ENTRIES: usize = 1 << 16;

    /// `signer`'s record address in `bank`, if it has a record.
    fn record_address(&self, bank: &Bank, signer: &Pubkey) -> Option<Pubkey> {
        if let Some(cached) = self.records.get(signer) {
            return *cached;
        }
        let (record_address, _) = x1_mldsa_rekey_program::record_address(signer);
        let found = bank
            .read_rekey_record(&record_address, signer)
            .map(|_| record_address);
        if self.records.len() < Self::MAX_ENTRIES {
            self.records.insert(*signer, found);
        }
        found
    }

    #[cfg(test)]
    pub(crate) fn get(&self, signer: &Pubkey) -> Option<Option<Pubkey>> {
        self.records.get(signer).map(|cached| *cached)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }
}

impl Bank {
    /// The re-key record of `signer` at `record_address`, if it is one.
    fn read_rekey_record(
        &self,
        record_address: &Pubkey,
        signer: &Pubkey,
    ) -> Option<x1_mldsa_rekey_program::RecordAccount> {
        self.get_account(record_address)
            .filter(|account| account.owner() == &x1_mldsa_rekey_program::id())
            .and_then(|account| x1_mldsa_rekey_program::RecordAccount::decode(account.data()))
            .filter(|record| record.record.address == *signer)
    }

    /// X1 gap 5, `require_mldsa_rekey_signature` (the re-key sunset): every
    /// Ed25519 signer of `tx` that has a re-key record
    /// (`x1_mldsa_rekey_program`) must also be authorized by the ML-DSA key
    /// the record commits to: the transaction carries an auth entry for that
    /// signer whose key opens the commitment (its signature was verified by
    /// signature verification, `AccountFeatures::enable_rekey_auth`), and
    /// references the record account among its static account keys
    /// (`x1_mldsa_rekey_program::prove` does that), so the record is read under the
    /// transaction's account lock (a `replace` in a parallel batch of the
    /// same block cannot race the read). Otherwise `SignatureFailure`: the
    /// transaction is not processed and the fee payer pays nothing.
    ///
    /// Whether a signer *has* a record needs no lock: records are created
    /// only before the sunset (registration is closed under it) and never
    /// closed, so the set of records is fixed while this check runs.
    /// Signers without a record are unaffected; native ML-DSA signers (marker
    /// slots) and v2 ML-DSA typed signers are off-curve, never have one and
    /// are not checked. A v2 Ed25519 signer is checked like any other, and
    /// cannot carry auth entries: one with a record is refused.
    ///
    /// Cost: one PDA derivation and one account lookup per Ed25519 signer
    /// the first time the bank sees it, then none for a signer without a
    /// record ([`X1RekeyRecordCache`]); one account read for a signer with
    /// one (only while the gate is active).
    ///
    /// SIGAUDIT GD2 step 2: with `require_signers`
    /// (`require_mldsa_transaction_signers`), an Ed25519 signer without a
    /// record is refused too, so every Ed25519 signer needs its committed
    /// ML-DSA key: no transaction is authorized by Ed25519 alone.
    pub(super) fn check_rekeyed_signers(
        &self,
        tx: &impl StaticTransactionWithMeta,
        features: AccountFeatures,
        require_signers: bool,
    ) -> TransactionResult<()> {
        debug_assert!(self.feature_set.snapshot().require_mldsa_rekey_signature);
        let account_keys = tx.static_account_keys();
        let mut auth_entries = None;
        for (index, (signature, signer)) in
            tx.signatures().iter().zip(account_keys.iter()).enumerate()
        {
            // A native ML-DSA account (marker slot), or a v2 signer with an
            // ML-DSA typed signature: post-quantum already.
            let typed_mldsa = tx.version() == TransactionVersion::Number(2)
                && 1u16
                    .checked_shl(index as u32)
                    .is_some_and(|bit| tx.typed_mldsa_signer_mask() & bit != 0);
            if typed_mldsa
                || tx.version() != TransactionVersion::Number(2)
                    && x1_mldsa_account::slot_scheme(signature).is_some()
            {
                continue;
            }
            // Existence from the cache (fixed under the sunset, the only
            // state this check runs in); content read now.
            let record_address = self.x1_rekey_records.record_address(self, signer);
            let Some((record_address, record)) = record_address.and_then(|record_address| {
                self.read_rekey_record(&record_address, signer)
                    .map(|record| (record_address, record))
            }) else {
                if require_signers {
                    return Err(TransactionError::SignatureFailure);
                }
                continue;
            };
            // External audit I3: auth entries count in v1 transactions only
            // (the only version whose entries sigverify and replay verify).
            let auth_entries = auth_entries.get_or_insert_with(|| {
                if tx.version() != TransactionVersion::Number(1) {
                    return Vec::new();
                }
                tx.program_instructions_iter()
                    .filter(|(program_id, _)| x1_mldsa_account::check_id(program_id))
                    .flat_map(|(_, ix)| x1_mldsa_account::auth_entry_keys(ix.data))
                    .collect::<Vec<_>>()
            });
            let authorized = features.enable_rekey_auth
                && account_keys.contains(&record_address)
                && auth_entries
                    .iter()
                    .any(|(signer_index, parameter_set, public_key)| {
                        usize::from(*signer_index) == index
                            && record.record.opens(*parameter_set, public_key)
                    });
            if !authorized {
                return Err(TransactionError::SignatureFailure);
            }
        }
        Ok(())
    }
}

impl X1TransactionRules {
    pub(super) fn new(bank: &Bank) -> Self {
        Self {
            accepts_tx_v1: bank.feature_set.snapshot().accepts_tx_v1(),
            accepts_tx_v2: bank.feature_set.snapshot().accepts_tx_v2(),
            mldsa_account_features: bank.mldsa_account_features(),
            enable_mldsa_precompile: bank
                .feature_set
                .is_active(&agave_feature_set::enable_mldsa_precompile::id()),
            require_rekey_signature: bank.feature_set.snapshot().require_mldsa_rekey_signature,
            require_transaction_signers: bank.feature_set.snapshot().require_mldsa_rekey_signature
                && bank
                    .feature_set
                    .snapshot()
                    .require_mldsa_transaction_signers,
        }
    }

    pub(super) fn check(&self, tx: &impl StaticTransactionWithMeta) -> TransactionResult<()> {
        self.check_version(tx)?;
        self.check_mldsa_account_transaction(tx)?;
        self.check_legacy_mldsa_precompile_transaction(tx)
    }

    /// Discard v1 and v2 transactions until the feature gates are activated
    /// (X1: `enable_tx_v1` resp. `enable_tx_v2`, and
    /// `enable_x1_tx_v1_fees`).
    fn check_version(&self, tx: &impl SVMStaticMessage) -> TransactionResult<()> {
        let accepted = match tx.version() {
            TransactionVersion::Number(1) => self.accepts_tx_v1,
            TransactionVersion::Number(2) => self.accepts_tx_v2,
            _ => true,
        };
        if accepted {
            Ok(())
        } else {
            Err(TransactionError::UnsupportedVersion)
        }
    }

    /// X1 native ML-DSA accounts (`enable_mldsa_accounts`), enforced per bank
    /// for every execution path (banking stage, replay, simulation):
    ///
    /// * gate off: a transaction with an ML-DSA signer slot is rejected (and
    ///   with `enable_mldsa_87` off, one with an ML-DSA-87 signer slot).
    ///   TPU sigverify reads the gate from the working bank at packet arrival;
    ///   a buffered transaction may later be executed on a fork where the gate
    ///   is not active, and replay would reject such a block.
    /// * gate on: a transaction that invokes `MLDSAAccountAuth` without any
    ///   ML-DSA signer slot is rejected. Signature verification only checks
    ///   auth entries for transactions with marker slots, and the precompile
    ///   itself only checks structure, so without this rule an Ed25519-only
    ///   transaction could carry a successful auth instruction whose ML-DSA
    ///   signature was never verified.
    ///
    ///   Exception: a transaction with an unsigned (all-zero) signature slot.
    ///   An all-zero slot is neither a marker nor a valid Ed25519 signature
    ///   (its `R` is a small-order point, which strict Ed25519 verification
    ///   rejects), so such a transaction can never pass
    ///   signature verification and never reaches this check on the banking
    ///   or replay path. It only gets here through simulation with
    ///   `sigVerify: false`, where wallets preview a native ML-DSA
    ///   transaction before it is signed; nothing is committed there.
    ///   The exception is decided by transaction content, so it also applies
    ///   on paths that skip signature verification entirely (replay with
    ///   verification disabled, test helpers): those trust their input for
    ///   Ed25519 signatures too. Its safety rests on strict Ed25519
    ///   verification on every verifying path (all of them end in
    ///   `Signature::verify`, i.e. `verify_strict`).
    ///
    ///   X1 gap 5: with `enable_mldsa_account_rekey` signature verification
    ///   also checks the auth entries of Ed25519-only transactions (an entry
    ///   for an Ed25519 signer, `AccountFeatures::enable_rekey_auth`), so the
    ///   rule is not needed and such transactions are accepted.
    ///
    /// Both are reported as `SignatureFailure`, like a failed sigverify: the
    /// transaction is not processed and pays no fee.
    fn check_mldsa_account_transaction(
        &self,
        tx: &impl StaticTransactionWithMeta,
    ) -> TransactionResult<()> {
        let features = self.mldsa_account_features;
        if tx.version() == TransactionVersion::Number(2) {
            // v2 signers are typed signatures, not marker slots, and auth
            // entries are never verified for v2: with the accounts gate on,
            // an auth instruction would succeed without any verification.
            let invalid = !features.enable_mldsa_87 && tx.num_mldsa_87_account_signatures() > 0
                || features.enable_mldsa_accounts
                    && tx
                        .program_instructions_iter()
                        .any(|(program_id, _)| x1_mldsa_account::check_id(program_id));
            return if invalid {
                Err(TransactionError::SignatureFailure)
            } else {
                Ok(())
            };
        }
        let has_mldsa_signer = x1_mldsa_account::has_mldsa_slots(tx.signatures());
        let invalid = if features.enable_mldsa_accounts {
            // `enable_mldsa_87` off: an ML-DSA-87 signer slot is
            // rejected like any signer slot with the accounts gate off.
            features.check_slots(tx.signatures()).is_err()
                || !has_mldsa_signer
                    && !features.enable_rekey_auth
                    && !tx.signatures().iter().any(|s| *s == Signature::default())
                    && tx
                        .program_instructions_iter()
                        .any(|(program_id, _)| x1_mldsa_account::check_id(program_id))
        } else {
            has_mldsa_signer
        };
        if invalid {
            Err(TransactionError::SignatureFailure)
        } else {
            Ok(())
        }
    }

    /// X1 `enable_mldsa_precompile`: the ML-DSA precompile is v1 / v2 only. A
    /// legacy or v0 transaction with an instruction to
    /// `MLDSASigVerify111…` is rejected with `UnsupportedVersion` (not
    /// processed, no fee) on every path (banking stage, replay, simulation).
    ///
    /// ML-DSA signatures and public keys do not fit in a 1232-byte packet
    /// anyway (except a malformed or data-referencing instruction), and
    /// legacy / v0 pricing does not know the precompile unless
    /// `enable_mldsa_fee_model` is active: without this rule such an
    /// instruction would be priced as an ordinary 200,000-CU non-builtin by
    /// the fee and as a precompile by the cost model, depending on two gates.
    /// With the rule there is one model: the precompile is priced per
    /// signature in v1 messages (the v1 fee rules) and never runs elsewhere,
    /// so `solana-builtins-default-costs` needs no entry for it.
    ///
    /// Before the gate is active the program id is an ordinary account
    /// without a program, and such instructions fail at execution as before.
    fn check_legacy_mldsa_precompile_transaction(
        &self,
        tx: &impl SVMStaticMessage,
    ) -> TransactionResult<()> {
        if self.enable_mldsa_precompile
            && !matches!(tx.version(), TransactionVersion::Number(1 | 2))
            && tx
                .program_instructions_iter()
                .any(|(program_id, _)| x1_mldsa_program::check_id(program_id))
        {
            Err(TransactionError::UnsupportedVersion)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::bank::{
            ReservedAccountKeys,
            tests::{
                get_nonce_blockhash, get_nonce_data_from_account, new_sanitized_message,
                setup_nonce_with_bank,
            },
        },
        solana_account::{AccountSharedData, ReadableAccount, state_traits::StateMutWincode as _},
        solana_hash::Hash,
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_message::{
            Message, MessageHeader, SanitizedMessage, SanitizedVersionedMessage,
            SimpleAddressLoader, VersionedMessage,
            compiled_instruction::CompiledInstruction,
            v0::{self, LoadedAddresses, MessageAddressTableLookup},
            v1,
        },
        solana_nonce::{state::State as NonceState, versions::Versions as NonceVersions},
        solana_runtime_transaction::{
            runtime_transaction::RuntimeTransaction, transaction_meta::TransactionMeta,
        },
        solana_sdk_ids::sysvar,
        solana_signer::Signer,
        solana_svm_transaction::svm_message::SVMStaticMessage,
        solana_system_interface::{
            instruction::{self as system_instruction, SystemInstruction},
            program as system_program,
        },
        solana_transaction::{
            sanitized::{MessageHash, SanitizedTransaction},
            versioned::{TransactionVersion, VersionedTransaction},
        },
        std::collections::HashSet,
    };

    #[test]
    fn test_check_nonce_transaction_validity_ok() {
        const STALE_LAMPORTS_PER_SIGNATURE: u64 = 42;
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let message = new_sanitized_message(Message::new_with_blockhash(
            &[
                system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
            ],
            Some(&custodian_pubkey),
            &nonce_hash,
        ));

        // set a spurious lamports_per_signature value
        let mut nonce_account = bank.get_account(&nonce_pubkey).unwrap();
        let nonce_data = get_nonce_data_from_account(&nonce_account).unwrap();
        nonce_account
            .set_state(&NonceVersions::new(NonceState::new_initialized(
                &nonce_data.authority,
                nonce_data.durable_nonce,
                STALE_LAMPORTS_PER_SIGNATURE,
            )))
            .unwrap();
        bank.store_account(&nonce_pubkey, &nonce_account);

        let nonce_address = bank
            .check_nonce_semantics(&message, &bank.next_durable_nonce(), false)
            .unwrap();
        assert_eq!(nonce_address, nonce_pubkey);

        let nonce_data = bank
            .check_nonce_account(&message, nonce_address, false)
            .unwrap();
        assert_eq!(
            nonce_data.get_lamports_per_signature(),
            STALE_LAMPORTS_PER_SIGNATURE
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_not_nonce_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let message = new_sanitized_message(Message::new_with_blockhash(
            &[
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
                system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
            ],
            Some(&custodian_pubkey),
            &nonce_hash,
        ));
        assert!(
            bank.check_nonce_semantics(&message, &bank.next_durable_nonce(), false)
                .is_none()
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_strict_nonce_checks_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let message = new_sanitized_message(Message::new_with_blockhash(
            &[
                system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
            ],
            Some(&custodian_pubkey),
            &nonce_hash,
        ));

        let nonce_account = bank.get_account(&nonce_pubkey).unwrap();
        let mut resized_data = nonce_account.data().to_vec();
        resized_data.resize(NonceState::size() + 1, 0);
        let resized_nonce_account = AccountSharedData::new_with_data(
            nonce_account.lamports(),
            resized_data,
            nonce_account.owner(),
        );
        bank.store_account(&nonce_pubkey, &resized_nonce_account);

        let nonce_address = bank
            .check_nonce_semantics(&message, &bank.next_durable_nonce(), true)
            .unwrap();
        assert!(
            bank.check_nonce_account(&message, nonce_address, true)
                .is_none()
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_missing_ix_pubkey_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let mut message = Message::new_with_blockhash(
            &[
                system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
            ],
            Some(&custodian_pubkey),
            &nonce_hash,
        );
        message.instructions[0].accounts.clear();
        assert!(
            bank.check_nonce_semantics(
                &new_sanitized_message(message),
                &bank.next_durable_nonce(),
                false
            )
            .is_none()
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_nonce_acc_does_not_exist_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();
        let missing_keypair = Keypair::new();
        let missing_pubkey = missing_keypair.pubkey();

        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let message = new_sanitized_message(Message::new_with_blockhash(
            &[
                system_instruction::advance_nonce_account(&missing_pubkey, &nonce_pubkey),
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
            ],
            Some(&custodian_pubkey),
            &nonce_hash,
        ));
        let nonce_address = bank
            .check_nonce_semantics(&message, &bank.next_durable_nonce(), false)
            .unwrap();
        assert_eq!(nonce_address, missing_pubkey);
        assert!(
            bank.check_nonce_account(&message, nonce_address, false)
                .is_none()
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_bad_tx_hash_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        let message = new_sanitized_message(Message::new_with_blockhash(
            &[
                system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
            ],
            Some(&custodian_pubkey),
            &Hash::default(),
        ));
        let nonce_address = bank
            .check_nonce_semantics(&message, &bank.next_durable_nonce(), false)
            .unwrap();
        assert!(
            bank.check_nonce_account(&message, nonce_address, false)
                .is_none()
        );
    }

    #[test]
    fn test_check_nonce_readonly_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        // an advance-nonce instruction whose nonce account is passed as read-only
        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        #[allow(deprecated)]
        let nonce_instruction = Instruction::new_with_wincode(
            system_program::id(),
            &SystemInstruction::AdvanceNonceAccount,
            vec![
                AccountMeta::new_readonly(nonce_pubkey, false),
                AccountMeta::new_readonly(sysvar::recent_blockhashes::id(), false),
                AccountMeta::new_readonly(nonce_pubkey, true),
            ],
        );
        let message = new_sanitized_message(Message::new_with_blockhash(
            &[nonce_instruction],
            Some(&custodian_pubkey),
            &nonce_hash,
        ));

        assert!(
            bank.check_nonce_semantics(&message, &bank.next_durable_nonce(), false)
                .is_none()
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_nonce_is_alt() {
        let nonce_authority = Pubkey::new_unique();
        let (bank, _mint_keypair, _custodian_keypair, nonce_keypair, _) = setup_nonce_with_bank(
            10_000_000,
            |_| {},
            5_000_000,
            250_000,
            Some(nonce_authority),
        )
        .unwrap();

        let nonce_pubkey = nonce_keypair.pubkey();
        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let loaded_addresses = LoadedAddresses {
            writable: vec![nonce_pubkey],
            readonly: vec![],
        };

        let message = SanitizedMessage::try_new(
            SanitizedVersionedMessage::try_new(VersionedMessage::V0(v0::Message {
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                account_keys: vec![nonce_authority, system_program::id()],
                recent_blockhash: nonce_hash,
                instructions: vec![CompiledInstruction::new(
                    1, // index of system program
                    &SystemInstruction::AdvanceNonceAccount,
                    vec![
                        2, // index of alt nonce account
                        0, // index of nonce_authority
                    ],
                )],
                address_table_lookups: vec![MessageAddressTableLookup {
                    account_key: Pubkey::new_unique(),
                    writable_indexes: (0..loaded_addresses.writable.len())
                        .map(|x| x as u8)
                        .collect(),
                    readonly_indexes: (0..loaded_addresses.readonly.len())
                        .map(|x| (loaded_addresses.writable.len() + x) as u8)
                        .collect(),
                }],
            }))
            .unwrap(),
            SimpleAddressLoader::Enabled(loaded_addresses),
            &HashSet::new(),
        )
        .unwrap();

        assert_eq!(
            bank.check_nonce_semantics(&message, &bank.next_durable_nonce(), false),
            None,
        );
    }

    fn make_test_tx(version: TransactionVersion) -> impl StaticTransactionWithMeta {
        make_test_tx_with_blockhash(version, Hash::new_unique())
    }

    fn make_test_tx_with_blockhash(
        version: TransactionVersion,
        recent_blockhash: Hash,
    ) -> RuntimeTransaction<SanitizedTransaction> {
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let ix = system_instruction::transfer(&payer.pubkey(), &recipient, 1);

        let message = match version {
            TransactionVersion::LEGACY => VersionedMessage::Legacy(Message::new_with_blockhash(
                &[ix],
                Some(&payer.pubkey()),
                &recent_blockhash,
            )),
            TransactionVersion::Number(0) => VersionedMessage::V0(
                v0::Message::try_compile(&payer.pubkey(), &[ix], &[], recent_blockhash).unwrap(),
            ),
            TransactionVersion::Number(1) => VersionedMessage::V1(
                v1::Message::try_compile_with_config(
                    &payer.pubkey(),
                    &[ix],
                    recent_blockhash,
                    v1::TransactionConfig::empty(),
                )
                .unwrap(),
            ),
            TransactionVersion::Number(other) => {
                panic!("unsupported test transaction version: {other}")
            }
        };

        let tx = VersionedTransaction::try_new(message, &[&payer]).unwrap();
        // Note: enabled loader is needed to create v0 runtime-transaction
        let address_loader =
            solana_message::SimpleAddressLoader::Enabled(solana_message::v0::LoadedAddresses {
                writable: vec![],
                readonly: vec![],
            });
        let rt = RuntimeTransaction::try_create(
            tx,
            MessageHash::Compute,
            None,
            address_loader,
            &ReservedAccountKeys::empty_key_set(),
        );
        rt.unwrap()
    }

    #[test]
    fn test_check_transaction_without_status_cache_allows_already_processed() {
        let (genesis_config, _mint_keypair) = solana_genesis_config::create_genesis_config(1);
        let bank = Bank::new_for_tests(&genesis_config);
        let tx = make_test_tx_with_blockhash(TransactionVersion::LEGACY, bank.last_blockhash());

        bank.status_cache.write().unwrap().insert(
            tx.recent_blockhash(),
            tx.message_hash(),
            bank.slot(),
            Ok(()),
        );

        let lock_results = [Ok(())];
        let mut error_counters = TransactionErrorMetrics::default();
        let (check_results, _) = bank.check_transactions(
            std::slice::from_ref(&tx),
            &lock_results,
            bank.max_processing_age(),
            true,
            true,
            &mut error_counters,
        );
        assert!(matches!(
            check_results.as_slice(),
            [Err(TransactionError::AlreadyProcessed)]
        ));

        let mut error_counters = TransactionErrorMetrics::default();
        let check_result = bank.check_transaction_without_status_cache(
            &tx,
            bank.max_processing_age(),
            &mut error_counters,
        );
        assert_eq!(check_result, Ok(None));
    }

    #[test]
    fn test_get_processed_slots_from_status_cache_batch() {
        let (genesis_config, _mint_keypair) = solana_genesis_config::create_genesis_config(1);
        let bank = Bank::new_for_tests(&genesis_config);
        let processed =
            make_test_tx_with_blockhash(TransactionVersion::LEGACY, bank.last_blockhash());
        let unprocessed =
            make_test_tx_with_blockhash(TransactionVersion::LEGACY, bank.last_blockhash());

        bank.status_cache.write().unwrap().insert(
            processed.recent_blockhash(),
            processed.message_hash(),
            bank.slot(),
            Ok(()),
        );

        let slots =
            bank.get_processed_slots_from_status_cache([&processed, &unprocessed].into_iter());
        assert_eq!(slots, vec![Some(bank.slot()), None]);
    }

    /// X1: v1 is accepted only with `enable_tx_v1` and `enable_x1_tx_v1_fees`
    /// (`FeatureSnapshot::accepts_tx_v1`); this genesis activates no features.
    fn v1_bank(genesis_config: &solana_genesis_config::GenesisConfig) -> Bank {
        let mut bank = Bank::new_for_tests(genesis_config);
        bank.activate_feature(&agave_feature_set::enable_tx_v1::id());
        bank.activate_feature(&agave_feature_set::enable_x1_tx_v1_fees::id());
        bank
    }

    /// X1: v1 needs `enable_x1_tx_v1_fees` as well as `enable_tx_v1`, so a
    /// misordered activation can never let v1 execute under the legacy
    /// (compute-budget-instruction) pricing.
    #[test_case::test_case(false, false; "both_off")]
    #[test_case::test_case(true, false; "enable_tx_v1_only")]
    #[test_case::test_case(false, true; "x1_tx_v1_fees_only")]
    fn test_check_transactions_v1_needs_both_v1_gates(tx_v1: bool, x1_fees: bool) {
        let (genesis_config, _mint_keypair) = solana_genesis_config::create_genesis_config(1);
        let mut bank = Bank::new_for_tests(&genesis_config);
        for (on, id) in [
            (tx_v1, agave_feature_set::enable_tx_v1::id()),
            (x1_fees, agave_feature_set::enable_x1_tx_v1_fees::id()),
        ] {
            if on {
                bank.activate_feature(&id);
            }
        }
        assert!(!bank.feature_set.snapshot().accepts_tx_v1());
        let blockhash = bank.last_blockhash();
        let txs = vec![
            make_test_tx_with_blockhash(TransactionVersion::Number(1), blockhash),
            make_test_tx_with_blockhash(TransactionVersion::LEGACY, blockhash),
            make_test_tx_with_blockhash(TransactionVersion::Number(1), blockhash),
        ];
        let lock_results = vec![Ok(()), Ok(()), Err(TransactionError::AccountInUse)];

        let filtered = check_transactions_for_tests(&bank, &txs, &lock_results);

        assert_eq!(
            filtered,
            [
                Err(TransactionError::UnsupportedVersion),
                Ok(()),
                // existing errors are kept
                Err(TransactionError::AccountInUse),
            ]
        );
    }

    fn runtime_tx(tx: VersionedTransaction) -> RuntimeTransaction<SanitizedTransaction> {
        RuntimeTransaction::try_create(
            tx,
            MessageHash::Compute,
            None,
            SimpleAddressLoader::Enabled(LoadedAddresses::default()),
            &ReservedAccountKeys::empty_key_set(),
        )
        .unwrap()
    }

    /// Native ML-DSA transfer (signature is not checked here).
    fn mldsa_account_tx() -> RuntimeTransaction<SanitizedTransaction> {
        use x1_mldsa_account::builder::{MlDsaAccountKeypair, transfer};
        let key = MlDsaAccountKeypair::from_seed_44(&[5u8; 32]);
        runtime_tx(transfer(&key, &Pubkey::new_unique(), 1, Hash::new_unique()).unwrap())
    }

    fn ed25519_v1_tx() -> RuntimeTransaction<SanitizedTransaction> {
        let payer = Keypair::new();
        let ix = system_instruction::transfer(&payer.pubkey(), &Pubkey::new_unique(), 1);
        let message = v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[ix],
            Hash::new_unique(),
            v1::TransactionConfig::default(),
        )
        .unwrap();
        runtime_tx(VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap())
    }

    /// Ed25519-only v1 transaction that carries an `MLDSAAccountAuth`
    /// instruction with an unverified (all-zero) ML-DSA signature.
    fn ed25519_tx_with_bogus_auth() -> RuntimeTransaction<SanitizedTransaction> {
        let payer = Keypair::new();
        let mut data = vec![1u8, x1_mldsa_account::AUTH_VERSION, 0, 1];
        data.resize(
            x1_mldsa_account::AUTH_HEADER_SIZE + x1_mldsa_account::AUTH_ENTRY_SIZE,
            0,
        );
        let ix = Instruction::new_with_bytes(x1_mldsa_account::id(), &data, vec![]);
        let message = v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[ix],
            Hash::new_unique(),
            x1_mldsa_account::builder::default_config(),
        )
        .unwrap();
        runtime_tx(VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap())
    }

    /// X1 4.5 port of v4.1's `filter_mldsa_account_transactions` tests: the
    /// rule is a per-transaction check (`X1TransactionRules`).
    fn mldsa_account_results(
        bank: &Bank,
        txs: &[&RuntimeTransaction<SanitizedTransaction>],
    ) -> Vec<TransactionResult<()>> {
        let rules = X1TransactionRules::new(bank);
        txs.iter()
            .map(|tx| rules.check_mldsa_account_transaction(*tx))
            .collect()
    }

    #[test]
    fn test_filter_mldsa_account_transactions_gate_off() {
        let bank = Bank::default_for_tests();
        assert!(
            !bank
                .feature_set
                .is_active(&agave_feature_set::enable_mldsa_accounts::id())
        );
        let mldsa = mldsa_account_tx();
        let ed25519 = ed25519_v1_tx();
        assert_eq!(
            mldsa_account_results(&bank, &[&mldsa, &ed25519]),
            vec![Err(TransactionError::SignatureFailure), Ok(())]
        );
    }

    #[test]
    fn test_filter_mldsa_account_transactions_gate_on() {
        let mut bank = Bank::default_for_tests();
        bank.activate_feature(&agave_feature_set::enable_mldsa_accounts::id());
        let mldsa = mldsa_account_tx();
        let ed25519 = ed25519_v1_tx();
        let bogus_auth = ed25519_tx_with_bogus_auth();
        assert_eq!(
            mldsa_account_results(&bank, &[&mldsa, &ed25519, &bogus_auth]),
            vec![Ok(()), Ok(()), Err(TransactionError::SignatureFailure)]
        );
    }

    #[test]
    fn test_filter_mldsa_account_transactions_unsigned_simulation() {
        // An unsigned native ML-DSA transaction (all-zero slot,
        // as sent to simulateTransaction with sigVerify=false) is not
        // rejected just for being unsigned.
        use x1_mldsa_account::builder::{MlDsaAccountKeypair, transfer};
        let key = MlDsaAccountKeypair::from_seed_44(&[6u8; 32]);
        let mut unsigned = transfer(&key, &Pubkey::new_unique(), 1, Hash::new_unique()).unwrap();
        unsigned.signatures[0] = Signature::default();
        let unsigned = runtime_tx(unsigned);
        for enabled in [true, false] {
            let mut bank = Bank::default_for_tests();
            if enabled {
                bank.activate_feature(&agave_feature_set::enable_mldsa_accounts::id());
            }
            assert_eq!(
                mldsa_account_results(&bank, &[&unsigned]),
                vec![Ok(())],
                "enabled={enabled}"
            );
        }
        // An all-zero signature never verifies as Ed25519, so this exception
        // cannot let a transaction through sigverify.
        assert!(!Signature::default().verify(key.address().as_ref(), b"any message"));
        let ed = Keypair::new();
        assert!(!Signature::default().verify(ed.pubkey().as_ref(), b"any message"));
    }

    /// X1 `enable_mldsa_precompile`: the ML-DSA precompile is v1-only.
    #[test]
    fn test_legacy_mldsa_precompile_rejected() {
        let payer = Keypair::new();
        let ix = Instruction::new_with_bytes(x1_mldsa_program::id(), &[0, 0], vec![]);
        let legacy = runtime_tx(VersionedTransaction::from(
            solana_transaction::Transaction::new_signed_with_payer(
                std::slice::from_ref(&ix),
                Some(&payer.pubkey()),
                &[&payer],
                Hash::new_unique(),
            ),
        ));
        let message = v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[ix],
            Hash::new_unique(),
            v1::TransactionConfig::default(),
        )
        .unwrap();
        let v1_tx = runtime_tx(
            VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap(),
        );
        for enabled in [false, true] {
            let mut bank = Bank::default_for_tests();
            if enabled {
                bank.activate_feature(&agave_feature_set::enable_mldsa_precompile::id());
            }
            let rules = X1TransactionRules::new(&bank);
            assert_eq!(
                rules.check_legacy_mldsa_precompile_transaction(&legacy),
                if enabled {
                    Err(TransactionError::UnsupportedVersion)
                } else {
                    Ok(())
                }
            );
            assert_eq!(
                rules.check_legacy_mldsa_precompile_transaction(&v1_tx),
                Ok(())
            );
        }
    }

    fn check_transactions_for_tests<Tx: StaticTransactionWithMeta>(
        bank: &Bank,
        txs: &[Tx],
        lock_results: &[TransactionResult<()>],
    ) -> Vec<TransactionResult<()>> {
        bank.check_transactions_before_execution(
            txs,
            lock_results,
            bank.max_processing_age(),
            &mut TransactionErrorMetrics::default(),
        )
        .into_iter()
        .map(|result| result.map(|_| ()))
        .collect()
    }

    #[test]
    fn test_check_transactions_keeps_existing_errors() {
        let (genesis_config, _mint_keypair) = solana_genesis_config::create_genesis_config(1);
        let bank = Bank::new_for_tests(&genesis_config);
        let txs = vec![
            make_test_tx(TransactionVersion::LEGACY),
            make_test_tx(TransactionVersion::Number(0)),
            make_test_tx(TransactionVersion::Number(1)),
        ];
        let lock_results = vec![
            Err(TransactionError::AccountInUse),
            Err(TransactionError::TooManyAccountLocks),
            Err(TransactionError::WouldExceedMaxBlockCostLimit),
        ];

        let filtered = check_transactions_for_tests(&bank, &txs, &lock_results);

        assert_eq!(filtered, lock_results);
    }

    #[test]
    fn test_check_transactions_keeps_v1() {
        let (genesis_config, _mint_keypair) = solana_genesis_config::create_genesis_config(1);
        let bank = v1_bank(&genesis_config);
        let txs = vec![make_test_tx_with_blockhash(
            TransactionVersion::Number(1),
            bank.last_blockhash(),
        )];
        let lock_results = vec![Ok(())];

        let filtered = check_transactions_for_tests(&bank, &txs, &lock_results);

        assert_eq!(filtered, [Ok(())]);
        assert_eq!(
            bank.check_transaction_without_status_cache(
                &txs[0],
                bank.max_processing_age(),
                &mut TransactionErrorMetrics::default(),
            ),
            Ok(None),
        );
    }

    #[test]
    fn test_check_transactions_keeps_legacy_and_v0_ok() {
        let (genesis_config, _mint_keypair) = solana_genesis_config::create_genesis_config(1);
        let bank = Bank::new_for_tests(&genesis_config);
        let blockhash = bank.last_blockhash();
        let txs = vec![
            make_test_tx_with_blockhash(TransactionVersion::LEGACY, blockhash),
            make_test_tx_with_blockhash(TransactionVersion::Number(0), blockhash),
        ];
        let lock_results = vec![Ok(()), Ok(())];

        let filtered = check_transactions_for_tests(&bank, &txs, &lock_results);

        assert_eq!(filtered, [Ok(()), Ok(())]);
    }

    #[test]
    fn test_check_transactions_mixed_results() {
        let (genesis_config, _mint_keypair) = solana_genesis_config::create_genesis_config(1);
        let bank = v1_bank(&genesis_config);
        let blockhash = bank.last_blockhash();
        let txs = vec![
            make_test_tx_with_blockhash(TransactionVersion::LEGACY, blockhash),
            make_test_tx_with_blockhash(TransactionVersion::Number(1), blockhash),
            make_test_tx_with_blockhash(TransactionVersion::Number(0), blockhash),
            make_test_tx_with_blockhash(TransactionVersion::Number(1), blockhash),
        ];
        let lock_results = vec![
            Ok(()),
            Ok(()),
            Err(TransactionError::AccountInUse),
            Err(TransactionError::TooManyAccountLocks),
        ];

        let filtered = check_transactions_for_tests(&bank, &txs, &lock_results);

        assert_eq!(
            filtered,
            [
                Ok(()),
                Ok(()),
                Err(TransactionError::AccountInUse),
                Err(TransactionError::TooManyAccountLocks),
            ]
        );
    }
}
