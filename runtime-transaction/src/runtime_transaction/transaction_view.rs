use {
    super::RuntimeTransaction,
    crate::{
        instruction_meta::InstructionMeta,
        transaction_meta::{
            CachedTransactionMeta, TransactionMeta, VersionedTransactionConfiguration,
            mldsa_signing_payload_hash,
        },
        transaction_with_meta::{StaticTransactionWithMeta, TransactionWithMeta},
    },
    agave_transaction_view::{
        resolved_transaction_view::ResolvedTransactionView,
        transaction_version::TransactionVersion, transaction_view::SanitizedTransactionView,
    },
    solana_message::{
        LegacyMessage, MessageHeader, SanitizedMessage, TransactionSignatureDetails,
        VersionedMessage,
        compiled_instruction::CompiledInstruction,
        v0::{LoadedAddresses, LoadedMessage, MessageAddressTableLookup},
        v1,
        v2::TypedSignatureTail,
    },
    solana_pubkey::Pubkey,
    solana_svm_transaction::svm_message::SVMMessage,
    solana_transaction::{
        sanitized::{MessageHash, SanitizedTransaction},
        simple_vote_transaction_checker::is_simple_vote_transaction_impl,
        versioned::VersionedTransaction,
    },
    solana_transaction_error::{TransactionError, TransactionResult as Result},
    std::{borrow::Cow, collections::HashSet},
    x1_mldsa_account::tx_v2::{SCHEME_ML_DSA_44, SCHEME_ML_DSA_87},
};

fn is_simple_vote_transaction<D: AsRef<[u8]>>(transaction: &SanitizedTransactionView<D>) -> bool {
    let signatures = transaction.signatures();
    let is_legacy_message = matches!(transaction.version(), TransactionVersion::Legacy);
    let instruction_programs = transaction
        .program_instructions_iter()
        .map(|(program_id, _ix)| program_id);

    is_simple_vote_transaction_impl(signatures, is_legacy_message, instruction_programs)
}

impl<D: AsRef<[u8]>> RuntimeTransaction<SanitizedTransactionView<D>> {
    pub fn try_new(
        transaction: SanitizedTransactionView<D>,
        message_hash: MessageHash,
        is_simple_vote_tx: Option<bool>,
    ) -> Result<Self> {
        from_sanitized_transaction_view(&transaction, message_hash, is_simple_vote_tx).map(|meta| {
            RuntimeTransaction {
                implicit_read_locks: Vec::new(),
                transaction,
                meta,
            }
        })
    }
}

impl<'a, D: AsRef<[u8]>> RuntimeTransaction<&'a SanitizedTransactionView<D>> {
    pub fn try_new(
        transaction: &'a SanitizedTransactionView<D>,
        message_hash: MessageHash,
        is_simple_vote_tx: Option<bool>,
    ) -> Result<Self> {
        from_sanitized_transaction_view(transaction, message_hash, is_simple_vote_tx).map(|meta| {
            RuntimeTransaction {
                implicit_read_locks: Vec::new(),
                transaction,
                meta,
            }
        })
    }
}

fn from_sanitized_transaction_view<D>(
    transaction: &SanitizedTransactionView<D>,
    message_hash: MessageHash,
    is_simple_vote_tx: Option<bool>,
) -> Result<CachedTransactionMeta>
where
    D: AsRef<[u8]>,
{
    crate::transaction_limits::validate_transaction_limits(
        transaction,
        transaction.data().len() as u64,
    )?;
    if let Some(config) = transaction.transaction_config() {
        crate::transaction_limits::validate_transaction_config_view(&config)?;
    }

    let message_hash = match message_hash {
        MessageHash::Precomputed(hash) => hash,
        MessageHash::Compute => VersionedMessage::hash_raw_message(transaction.message_data()),
    };
    let is_simple_vote_tx =
        is_simple_vote_tx.unwrap_or_else(|| is_simple_vote_transaction(transaction));

    let InstructionMeta {
        precompile_signature_details,
        instruction_data_len,
    } = InstructionMeta::try_new(transaction.program_instructions_iter())?;

    let signature_details = TransactionSignatureDetails::new(
        u64::from(transaction.num_required_signatures()),
        precompile_signature_details.num_secp256k1_instruction_signatures,
        precompile_signature_details.num_ed25519_instruction_signatures,
        precompile_signature_details.num_secp256r1_instruction_signatures,
    );
    let versioned_transaction_config = VersionedTransactionConfiguration::try_from_view_parts(
        transaction.transaction_config(),
        transaction.program_instructions_iter(),
    )?;

    // SIMD-0759 v2: ML-DSA signers are the typed signatures. Auth instruction
    // entries are verified in v1 only, so they are not counted for v2. The
    // signatures sit outside the message, so `message_hash` is already the
    // same for every re-signing and no signing payload key is needed.
    let is_v2 = matches!(transaction.version(), TransactionVersion::V2);
    let typed_signers = count_typed_mldsa_signatures(
        transaction
            .typed_signatures_iter()
            .map(|signature| signature.scheme()),
    );
    let (num_mldsa_account_signatures, num_mldsa_87_account_signatures) = if is_v2 {
        (typed_signers.total, typed_signers.mldsa_87)
    } else {
        (
            precompile_signature_details.num_mldsa_account_signatures,
            precompile_signature_details.num_mldsa_87_account_signatures,
        )
    };
    let mldsa_signing_payload_hash = if is_v2 {
        None
    } else {
        mldsa_signing_payload_hash(transaction.signatures(), transaction.message_data())
    };

    Ok(CachedTransactionMeta {
        message_hash,
        is_simple_vote_transaction: is_simple_vote_tx,
        signature_details,
        versioned_transaction_config,
        instruction_data_len,
        num_mldsa_instruction_signatures: precompile_signature_details
            .num_mldsa_instruction_signatures,
        num_mldsa_account_signatures,
        num_mldsa_87_instruction_signatures: precompile_signature_details
            .num_mldsa_87_instruction_signatures,
        num_mldsa_87_account_signatures,
        mldsa_signers_are_typed: is_v2,
        typed_mldsa_signer_mask: typed_signers.mask,
        mldsa_signing_payload_hash,
    })
}

/// The ML-DSA typed signatures of a transaction; all zero unless it is v2.
#[derive(Default)]
pub(super) struct TypedMlDsaSigners {
    pub(super) total: u64,
    pub(super) mldsa_87: u64,
    /// Bit `i` for required signer `i`.
    pub(super) mask: u16,
}

/// `schemes` are those of the typed signatures, in signer order. Shared by the
/// view and SDK transaction paths.
pub(super) fn count_typed_mldsa_signatures(schemes: impl Iterator<Item = u8>) -> TypedMlDsaSigners {
    let mut signers = TypedMlDsaSigners::default();
    for (index, scheme) in (0u32..).zip(schemes) {
        if scheme != SCHEME_ML_DSA_44 && scheme != SCHEME_ML_DSA_87 {
            continue;
        }
        signers.total = signers.total.saturating_add(1);
        if scheme == SCHEME_ML_DSA_87 {
            signers.mldsa_87 = signers.mldsa_87.saturating_add(1);
        }
        // Sanitization allows at most 12 signatures; a signer past the mask
        // would count as not post-quantum.
        signers.mask |= 1u16.checked_shl(index).unwrap_or(0);
    }
    signers
}

impl<D: AsRef<[u8]>> RuntimeTransaction<ResolvedTransactionView<D>> {
    /// Create a new `RuntimeTransaction<ResolvedTransactionView>` from a
    /// `RuntimeTransaction<SanitizedTransactionView>` that already has
    /// static metadata loaded.
    pub fn try_new(
        statically_loaded_runtime_tx: RuntimeTransaction<SanitizedTransactionView<D>>,
        loaded_addresses: Option<LoadedAddresses>,
        reserved_account_keys: &HashSet<Pubkey>,
    ) -> Result<Self> {
        let RuntimeTransaction {
            transaction,
            meta,
            implicit_read_locks,
        } = statically_loaded_runtime_tx;
        // transaction-view does not distinguish between different types of errors here.
        // return generic sanitize failure error here.
        // these transactions should be immediately dropped, and we generally
        // will not care about the specific error at this point.
        let transaction =
            ResolvedTransactionView::try_new(transaction, loaded_addresses, reserved_account_keys)
                .map_err(|_| TransactionError::SanitizeFailure)?;
        crate::transaction_limits::validate_unique_account_keys(transaction.account_keys())?;
        Ok(Self {
            implicit_read_locks,
            transaction,
            meta,
        })
    }
}

fn to_versioned_transaction<D: AsRef<[u8]>>(
    view: &SanitizedTransactionView<D>,
) -> VersionedTransaction {
    let header = MessageHeader {
        num_required_signatures: view.num_required_signatures(),
        num_readonly_signed_accounts: view.num_readonly_signed_static_accounts(),
        num_readonly_unsigned_accounts: view.num_readonly_unsigned_static_accounts(),
    };
    let static_account_keys = view.static_account_keys().to_vec();
    let recent_blockhash = *view.recent_blockhash();
    let instructions = view
        .instructions_iter()
        .map(|ix| CompiledInstruction {
            program_id_index: ix.program_id_index,
            accounts: ix.accounts.to_vec(),
            data: ix.data.to_vec(),
        })
        .collect();

    let message = match view.version() {
        TransactionVersion::Legacy => VersionedMessage::Legacy(solana_message::legacy::Message {
            header,
            account_keys: static_account_keys,
            recent_blockhash,
            instructions,
        }),
        TransactionVersion::V0 => VersionedMessage::V0(solana_message::v0::Message {
            header,
            account_keys: static_account_keys,
            recent_blockhash,
            instructions,
            address_table_lookups: view
                .address_table_lookup_iter()
                .map(|atl| MessageAddressTableLookup {
                    account_key: *atl.account_key,
                    writable_indexes: atl.writable_indexes.to_vec(),
                    readonly_indexes: atl.readonly_indexes.to_vec(),
                })
                .collect(),
        }),
        version @ (TransactionVersion::V1 | TransactionVersion::V2) => {
            let config_view = view
                .transaction_config()
                .expect("V1 and V2 must have config_view");
            let config = solana_message::v1::TransactionConfig {
                priority_fee: config_view.priority_fee_lamports(),
                compute_unit_limit: config_view.compute_unit_limit(),
                loaded_accounts_data_size_limit: config_view.loaded_accounts_data_size_limit(),
                heap_size: config_view.requested_heap_size(),
            };
            let message = solana_message::v1::Message {
                header,
                config,
                lifetime_specifier: recent_blockhash,
                account_keys: static_account_keys,
                instructions,
            };
            if matches!(version, TransactionVersion::V2) {
                // The sanitized view ends with exactly the typed signatures.
                let tail = view
                    .data()
                    .get(view.message_data().len()..)
                    .unwrap_or_default()
                    .to_vec();
                VersionedMessage::V2(message, TypedSignatureTail::from_encoded(tail))
            } else {
                VersionedMessage::V1(message)
            }
        }
    };

    VersionedTransaction {
        signatures: view.signatures().to_vec(),
        message,
    }
}

impl<D: AsRef<[u8]>> StaticTransactionWithMeta for RuntimeTransaction<SanitizedTransactionView<D>> {
    fn to_versioned_transaction(&self) -> VersionedTransaction {
        to_versioned_transaction(&self.transaction)
    }

    fn serialized_size(&self) -> usize {
        self.transaction.data().len()
    }
}

impl<D: AsRef<[u8]>> StaticTransactionWithMeta for RuntimeTransaction<ResolvedTransactionView<D>> {
    fn to_versioned_transaction(&self) -> VersionedTransaction {
        to_versioned_transaction(&self.transaction)
    }

    fn serialized_size(&self) -> usize {
        self.transaction.data().len()
    }
}

#[cfg(feature = "dev-context-only-utils")]
impl<D> From<solana_transaction::Transaction> for RuntimeTransaction<ResolvedTransactionView<D>>
where
    D: AsRef<[u8]> + From<Vec<u8>>,
{
    fn from(transaction: solana_transaction::Transaction) -> Self {
        Self::from(VersionedTransaction::from(transaction))
    }
}

/// X1: test transactions of any version (e.g. v1 native ML-DSA transfers).
#[cfg(feature = "dev-context-only-utils")]
impl<D> From<VersionedTransaction> for RuntimeTransaction<ResolvedTransactionView<D>>
where
    D: AsRef<[u8]> + From<Vec<u8>>,
{
    fn from(versioned_transaction: VersionedTransaction) -> Self {
        let data = D::from(wincode::serialize(&versioned_transaction).unwrap());
        let sanitized_view = SanitizedTransactionView::try_new_sanitized(data)
            .expect("failed to create SanitizedTransactionView from VersionedTransaction");
        let static_runtime_tx = RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
            sanitized_view,
            MessageHash::Compute,
            None,
        )
        .expect("failed to create RuntimeTransaction from Transaction");
        let mut tx = RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
            static_runtime_tx,
            None,
            &HashSet::new(),
        )
        .expect("failed to create RuntimeTransaction from Transaction");
        tx.load_implicit_read_locks();
        tx
    }
}

impl<D: AsRef<[u8]>> TransactionWithMeta for RuntimeTransaction<ResolvedTransactionView<D>> {
    fn as_sanitized_transaction(&self) -> Cow<'_, SanitizedTransaction> {
        let VersionedTransaction {
            signatures,
            message,
        } = self.to_versioned_transaction();

        let is_writable_account_cache = (0..self.transaction.total_num_accounts())
            .map(|index| self.is_writable(usize::from(index)))
            .collect();

        let message = match message {
            VersionedMessage::Legacy(message) => SanitizedMessage::Legacy(LegacyMessage {
                message: Cow::Owned(message),
                is_writable_account_cache,
            }),
            VersionedMessage::V0(message) => {
                // transaction-view does not expose its loaded-address source. Reconstruct the
                // legacy representation from the resolved account keys, whose layout is static,
                // writable loaded, then readonly loaded.
                let mut loaded_account_keys = self
                    .account_keys()
                    .iter()
                    .skip(self.static_account_keys().len())
                    .copied();
                let loaded_addresses = LoadedAddresses {
                    writable: loaded_account_keys
                        .by_ref()
                        .take(usize::from(self.total_writable_lookup_accounts()))
                        .collect(),
                    readonly: loaded_account_keys.collect(),
                };

                SanitizedMessage::V0(LoadedMessage {
                    message: Cow::Owned(message),
                    loaded_addresses: Cow::Owned(loaded_addresses),
                    is_writable_account_cache,
                })
            }
            VersionedMessage::V1(message) => SanitizedMessage::V1(v1::CachedMessage {
                message: Cow::Owned(message),
                is_writable_account_cache,
            }),
            VersionedMessage::V2(message, tail) => SanitizedMessage::V2(
                v1::CachedMessage {
                    message: Cow::Owned(message),
                    is_writable_account_cache,
                },
                tail,
            ),
        };

        // SAFETY:
        // - Simple conversion between different formats
        // - `ResolvedTransactionView` has undergone sanitization checks
        Cow::Owned(
            SanitizedTransaction::try_new_from_fields(
                message,
                *self.message_hash(),
                self.is_simple_vote_transaction(),
                signatures,
            )
            .expect("transaction view is sanitized"),
        )
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_reserved_account_keys::ReservedAccountKeys,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_message::{AddressLookupTableAccount, SimpleAddressLoader, v0},
        solana_signature::Signature,
        solana_system_interface::instruction as system_instruction,
        solana_system_transaction as system_transaction,
    };

    #[test]
    fn test_advancing_transaction_type() {
        // Create serialized simple transfer.
        let serialized_transaction = {
            let transaction = VersionedTransaction::from(system_transaction::transfer(
                &Keypair::new(),
                &Pubkey::new_unique(),
                1,
                Hash::new_unique(),
            ));
            wincode::serialize(&transaction).unwrap()
        };

        let hash = Hash::new_unique();
        let transaction =
            SanitizedTransactionView::try_new_sanitized(&serialized_transaction[..]).unwrap();
        let static_runtime_transaction =
            RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
                transaction,
                MessageHash::Precomputed(hash),
                None,
            )
            .unwrap();

        assert_eq!(hash, *static_runtime_transaction.message_hash());
        assert!(!static_runtime_transaction.is_simple_vote_transaction());

        let dynamic_runtime_transaction =
            RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
                static_runtime_transaction,
                None,
                &ReservedAccountKeys::empty_key_set(),
            )
            .unwrap();

        assert_eq!(hash, *dynamic_runtime_transaction.message_hash());
        assert!(!dynamic_runtime_transaction.is_simple_vote_transaction());
    }

    #[test]
    fn test_mldsa_signature_count() {
        use {
            crate::transaction_meta::TransactionMeta, solana_instruction::Instruction,
            solana_signer::Signer, solana_transaction::Transaction,
        };
        let payer = Keypair::new();
        let instructions = [
            Instruction::new_with_bytes(x1_mldsa_program::id(), &[3, 0], vec![]),
            Instruction::new_with_bytes(solana_sdk_ids::ed25519_program::id(), &[1, 0], vec![]),
            Instruction::new_with_bytes(x1_mldsa_program::id(), &[2, 0], vec![]),
        ];
        let transaction = VersionedTransaction::from(Transaction::new_signed_with_payer(
            &instructions,
            Some(&payer.pubkey()),
            &[&payer],
            Hash::new_unique(),
        ));
        let bytes = wincode::serialize(&transaction).unwrap();
        let transaction_view = SanitizedTransactionView::try_new_sanitized(&bytes[..]).unwrap();
        let static_runtime_transaction =
            RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
                transaction_view,
                MessageHash::Compute,
                None,
            )
            .unwrap();
        assert_eq!(
            static_runtime_transaction.num_mldsa_instruction_signatures(),
            5
        );
        let signature_details = static_runtime_transaction.signature_details();
        assert_eq!(signature_details.num_ed25519_instruction_signatures(), 1);
        assert_eq!(signature_details.num_secp256r1_instruction_signatures(), 0);

        let dynamic_runtime_transaction =
            RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
                static_runtime_transaction,
                None,
                &ReservedAccountKeys::empty_key_set(),
            )
            .unwrap();
        assert_eq!(
            dynamic_runtime_transaction.num_mldsa_instruction_signatures(),
            5
        );
    }

    /// The signing-payload status-cache key: identical from the banking
    /// (transaction view) and replay (SDK) representations, distinct from the
    /// message hash, and absent for an Ed25519 transaction (the bank test
    /// `test_mldsa_resigned_transaction_is_already_processed` covers
    /// re-signed copies).
    #[test]
    fn test_mldsa_signing_payload_hash() {
        use {
            crate::transaction_meta::{
                MLDSA_SIGNING_PAYLOAD_KEY_DOMAIN, TransactionMeta, mldsa_signing_payload_hash,
            },
            solana_instruction::{AccountMeta, Instruction},
            solana_message::v1::TransactionConfig,
            solana_signer::Signer,
            x1_mldsa_account::builder::{MlDsaAccountKeypair, build_v1_transaction, transfer},
        };
        let key87 = MlDsaAccountKeypair::from_seed_87(&[4u8; 32]);
        let key44 = MlDsaAccountKeypair::from_seed_44(&[5u8; 32]);
        let co_signer = Keypair::new();
        // A richer shape: every TransactionConfig field set, several
        // instructions with data and accounts, and an Ed25519 co-signer
        // (signed after the ML-DSA signature, outside the signing payload).
        let config = TransactionConfig::empty()
            .with_priority_fee(12_345)
            .with_compute_unit_limit(250_000)
            .with_loaded_accounts_data_size_limit(128 * 1024)
            .with_heap_size(64 * 1024);
        let program = Pubkey::new_unique();
        let instructions = [
            Instruction::new_with_bytes(
                program,
                &[1, 2, 3, 4, 5],
                vec![
                    AccountMeta::new(co_signer.pubkey(), true),
                    AccountMeta::new(Pubkey::new_unique(), false),
                    AccountMeta::new_readonly(Pubkey::new_unique(), false),
                ],
            ),
            Instruction::new_with_bytes(Pubkey::new_unique(), &[9u8; 300], vec![]),
        ];
        let rich = build_v1_transaction(
            &key44,
            &instructions,
            &[&co_signer as &dyn Signer],
            Hash::new_unique(),
            config,
        )
        .unwrap();
        assert_eq!(rich.signatures.len(), 2);
        for tx in [
            transfer(&key87, &Pubkey::new_unique(), 1, Hash::new_unique()).unwrap(),
            rich,
        ] {
            let bytes = wincode::serialize(&tx).unwrap();
            // 4.5: the external agave-transaction-view sanitizer takes no
            // v1 size / enable flag (the size is checked by the bank).
            let view = SanitizedTransactionView::try_new_sanitized(&bytes[..]).unwrap();
            let from_view = RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
                view,
                MessageHash::Compute,
                None,
            )
            .unwrap();
            let from_sdk = RuntimeTransaction::try_create(
                tx.clone(),
                MessageHash::Compute,
                None,
                SimpleAddressLoader::Disabled,
                &ReservedAccountKeys::empty_key_set(),
            )
            .unwrap();
            let expected = solana_sha256_hasher::hashv(&[
                MLDSA_SIGNING_PAYLOAD_KEY_DOMAIN,
                &x1_mldsa_account::signing_payload(&tx.message.serialize()).unwrap(),
            ]);
            assert_eq!(from_view.mldsa_signing_payload_hash(), Some(expected));
            assert_eq!(from_sdk.mldsa_signing_payload_hash(), Some(expected));
            assert_ne!(expected, *from_sdk.message_hash());
        }

        // Ed25519 transaction: no key.
        let legacy = VersionedTransaction::from(system_transaction::transfer(
            &Keypair::new(),
            &Pubkey::new_unique(),
            1,
            Hash::new_unique(),
        ));
        assert_eq!(
            mldsa_signing_payload_hash(&legacy.signatures, &legacy.message.serialize()),
            None
        );
    }

    #[test]
    fn test_to_versioned_transaction() {
        fn assert_translation(
            original_transaction: VersionedTransaction,
            loaded_addresses: Option<LoadedAddresses>,
            reserved_account_keys: &HashSet<Pubkey>,
        ) {
            let bytes = wincode::serialize(&original_transaction).unwrap();
            let transaction_view = SanitizedTransactionView::try_new_sanitized(&bytes[..]).unwrap();
            let runtime_transaction = RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
                transaction_view,
                MessageHash::Compute,
                None,
            )
            .unwrap();
            let runtime_transaction = RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
                runtime_transaction,
                loaded_addresses,
                reserved_account_keys,
            )
            .unwrap();

            let versioned_transaction = runtime_transaction.to_versioned_transaction();
            assert_eq!(original_transaction, versioned_transaction);
        }

        let reserved_key_set = ReservedAccountKeys::empty_key_set();

        // Simple transfer.
        let original_transaction = VersionedTransaction::from(system_transaction::transfer(
            &Keypair::new(),
            &Pubkey::new_unique(),
            1,
            Hash::new_unique(),
        ));
        assert_translation(original_transaction, None, &reserved_key_set);

        // Simple transfer with loaded addresses.
        let payer = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let original_transaction = VersionedTransaction {
            signatures: vec![Signature::default()], // 1 signature to be valid.
            message: VersionedMessage::V0(
                v0::Message::try_compile(
                    &payer,
                    &[system_instruction::transfer(&payer, &to, 1)],
                    &[AddressLookupTableAccount {
                        key: Pubkey::new_unique(),
                        addresses: vec![to],
                    }],
                    Hash::default(),
                )
                .unwrap(),
            ),
        };
        assert_translation(
            original_transaction,
            Some(LoadedAddresses {
                writable: vec![to],
                readonly: vec![],
            }),
            &reserved_key_set,
        );
    }

    #[test]
    fn test_as_sanitized_transaction() {
        fn assert_translation(
            original_transaction: SanitizedTransaction,
            loaded_addresses: Option<LoadedAddresses>,
            reserved_account_keys: &HashSet<Pubkey>,
        ) {
            let bytes =
                wincode::serialize(&original_transaction.to_versioned_transaction()).unwrap();
            let transaction_view = SanitizedTransactionView::try_new_sanitized(&bytes[..]).unwrap();
            let runtime_transaction = RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
                transaction_view,
                MessageHash::Compute,
                None,
            )
            .unwrap();
            let runtime_transaction = RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
                runtime_transaction,
                loaded_addresses,
                reserved_account_keys,
            )
            .unwrap();

            let sanitized_transaction = runtime_transaction.as_sanitized_transaction();
            assert_eq!(
                sanitized_transaction.message_hash(),
                original_transaction.message_hash()
            );
        }

        let reserved_key_set = ReservedAccountKeys::empty_key_set();

        // Simple transfer.
        let original_transaction = VersionedTransaction::from(system_transaction::transfer(
            &Keypair::new(),
            &Pubkey::new_unique(),
            1,
            Hash::new_unique(),
        ));
        let sanitized_transaction = SanitizedTransaction::try_create(
            original_transaction,
            MessageHash::Compute,
            None,
            SimpleAddressLoader::Disabled,
            &reserved_key_set,
        )
        .unwrap();
        assert_translation(sanitized_transaction, None, &reserved_key_set);

        // Simple transfer with loaded addresses.
        let payer = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let original_transaction = VersionedTransaction {
            signatures: vec![Signature::default()], // 1 signature to be valid.
            message: VersionedMessage::V0(
                v0::Message::try_compile(
                    &payer,
                    &[system_instruction::transfer(&payer, &to, 1)],
                    &[AddressLookupTableAccount {
                        key: Pubkey::new_unique(),
                        addresses: vec![to],
                    }],
                    Hash::default(),
                )
                .unwrap(),
            ),
        };
        let loaded_addresses = LoadedAddresses {
            writable: vec![to],
            readonly: vec![],
        };
        let sanitized_transaction = SanitizedTransaction::try_create(
            original_transaction,
            MessageHash::Compute,
            None,
            SimpleAddressLoader::Enabled(loaded_addresses.clone()),
            &reserved_key_set,
        )
        .unwrap();
        assert_translation(
            sanitized_transaction,
            Some(loaded_addresses),
            &reserved_key_set,
        );
    }

    #[test]
    fn test_serialized_size() {
        let serialized_transaction =
            wincode::serialize(&VersionedTransaction::from(system_transaction::transfer(
                &Keypair::new(),
                &Pubkey::new_unique(),
                1,
                Hash::new_unique(),
            )))
            .unwrap();
        let transaction_view =
            SanitizedTransactionView::try_new_sanitized(&serialized_transaction[..]).unwrap();
        let runtime_transaction = RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
            transaction_view,
            MessageHash::Compute,
            None,
        )
        .unwrap();
        let runtime_transaction = RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
            runtime_transaction,
            None,
            &ReservedAccountKeys::empty_key_set(),
        )
        .unwrap();

        assert_eq!(
            runtime_transaction.serialized_size(),
            serialized_transaction.len()
        );
    }
}
