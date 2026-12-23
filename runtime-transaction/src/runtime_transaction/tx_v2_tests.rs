//! SIMD-0759 v2 transactions: limits, configuration and signature metadata.

use {
    super::RuntimeTransaction,
    crate::{
        transaction_meta::TransactionMeta,
        transaction_with_meta::{StaticTransactionWithMeta, TransactionWithMeta},
    },
    agave_feature_set::FeatureSet,
    agave_reserved_account_keys::ReservedAccountKeys,
    agave_transaction_view::{
        resolved_transaction_view::ResolvedTransactionView,
        transaction_view::SanitizedTransactionView,
    },
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_keypair::Keypair,
    solana_message::{
        MessageHeader, SanitizedMessage, SimpleAddressLoader, VersionedMessage,
        compiled_instruction::CompiledInstruction, v0::LoadedAddresses, v1,
    },
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    solana_svm_transaction::svm_message::SVMStaticMessage,
    solana_transaction::{
        sanitized::{MessageHash, SanitizedTransaction},
        versioned::{
            TransactionVersion, VersionedTransaction, sanitized::SanitizedVersionedTransaction,
        },
    },
    solana_transaction_error::{TransactionError, TransactionResult},
    test_case::test_case,
    x1_mldsa_account::tx_v2::builder::{TypedMlDsaKeypair, TypedSigner, build_v2_transaction},
};

#[derive(Clone, Copy)]
enum Kind {
    Ed25519,
    MlDsa44,
    MlDsa87,
}

enum Key {
    Ed25519(Box<Keypair>),
    MlDsa(Box<TypedMlDsaKeypair>),
}

fn keys(kinds: &[Kind]) -> Vec<Key> {
    kinds
        .iter()
        .enumerate()
        .map(|(i, kind)| match kind {
            Kind::Ed25519 => Key::Ed25519(Box::new(Keypair::new())),
            Kind::MlDsa44 => Key::MlDsa(Box::new(TypedMlDsaKeypair::from_seed_44(&[i as u8; 32]))),
            Kind::MlDsa87 => Key::MlDsa(Box::new(TypedMlDsaKeypair::from_xi_87(&[i as u8; 32]))),
        })
        .collect()
}

/// Wire bytes of a v2 transaction signed by `kinds`, with `num_accounts`
/// non-signer accounts and `data_len` bytes of instruction data.
fn v2_bytes(kinds: &[Kind], num_accounts: usize, data_len: usize) -> Vec<u8> {
    let keys = keys(kinds);
    let signers: Vec<_> = keys
        .iter()
        .map(|key| match key {
            Key::Ed25519(keypair) => TypedSigner::Ed25519(keypair.as_ref()),
            Key::MlDsa(key) => TypedSigner::ml_dsa(key).unwrap(),
        })
        .collect();
    let mut account_keys: Vec<Pubkey> = signers.iter().map(|s| s.address().unwrap()).collect();
    account_keys.extend((0..num_accounts).map(|_| Pubkey::new_unique()));
    let message = v1::Message {
        header: MessageHeader {
            num_required_signatures: signers.len() as u8,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        config: v1::TransactionConfig::empty()
            .with_priority_fee(42)
            .with_compute_unit_limit(123_456)
            .with_loaded_accounts_data_size_limit(65_536)
            .with_heap_size(64 * 1024),
        lifetime_specifier: Hash::new_unique(),
        instructions: vec![CompiledInstruction {
            program_id_index: (account_keys.len() - 1) as u8,
            accounts: vec![0],
            data: vec![0; data_len],
        }],
        account_keys,
    };
    build_v2_transaction(&message, &signers)
        .unwrap()
        .serialize()
}

type StaticV2<'a> = RuntimeTransaction<SanitizedTransactionView<&'a [u8]>>;

fn load(bytes: &[u8]) -> TransactionResult<StaticV2<'_>> {
    let view = SanitizedTransactionView::try_new_sanitized(bytes)
        .map_err(|_| TransactionError::SanitizeFailure)?;
    RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(view, MessageHash::Compute, None)
}

#[test_case(&[Kind::Ed25519], 0, 0; "ed25519")]
#[test_case(&[Kind::MlDsa44], 1, 0; "one_mldsa_44")]
#[test_case(&[Kind::MlDsa44, Kind::MlDsa44], 2, 0; "two_mldsa_44")]
#[test_case(&[Kind::MlDsa87], 1, 1; "one_mldsa_87")]
#[test_case(&[Kind::Ed25519, Kind::MlDsa44], 1, 0; "hybrid")]
fn test_signature_counts(kinds: &[Kind], mldsa: u64, mldsa_87: u64) {
    let bytes = v2_bytes(kinds, 1, 8);
    let tx = load(&bytes).unwrap();
    assert_eq!(tx.version(), TransactionVersion::Number(2));
    assert_eq!(
        tx.signature_details().num_transaction_signatures(),
        kinds.len() as u64
    );
    assert!(tx.mldsa_signers_are_typed());
    assert_eq!(tx.num_mldsa_account_signatures(), mldsa);
    assert_eq!(tx.num_mldsa_87_account_signatures(), mldsa_87);
    assert_eq!(tx.num_mldsa_instruction_signatures(), 0);
    assert_eq!(tx.mldsa_signing_payload_hash(), None);
    assert!(!tx.is_simple_vote_transaction());
}

#[test]
fn test_config_message_hash_and_conversions() {
    let bytes = v2_bytes(&[Kind::Ed25519, Kind::MlDsa44], 1, 8);
    let tx = load(&bytes).unwrap();
    let view = SanitizedTransactionView::try_new_sanitized(&bytes[..]).unwrap();
    assert_eq!(
        *tx.message_hash(),
        VersionedMessage::hash_raw_message(view.message_data())
    );

    let feature_set = FeatureSet::all_enabled();
    let config = tx.transaction_configuration(&feature_set).unwrap();
    assert_eq!(config.priority_fee_lamports, 42);
    assert_eq!(config.compute_unit_limit, 123_456);
    assert_eq!(config.loaded_accounts_data_size_limit, 65_536);
    assert_eq!(config.updated_heap_bytes, 64 * 1024);

    let versioned: VersionedTransaction = tx.to_versioned_transaction();
    assert!(matches!(versioned.message, VersionedMessage::V2(..)));
    assert_eq!(versioned.message.serialize(), view.message_data());
    assert_eq!(versioned.signatures, view.signatures());
    assert_eq!(wincode::serialize(&versioned).unwrap(), bytes);
    assert_eq!(tx.serialized_size(), bytes.len());

    let resolved = RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
        tx,
        None,
        &ReservedAccountKeys::empty_key_set(),
    )
    .unwrap();
    let sanitized = resolved.as_sanitized_transaction();
    assert!(matches!(sanitized.message(), SanitizedMessage::V2(..)));
    // What geyser and transaction status receive still encodes.
    assert_eq!(
        wincode::serialize(&sanitized.to_versioned_transaction()).unwrap(),
        bytes
    );
    assert_eq!(
        crate::transaction_meta::TransactionConfiguration::try_from_sanitized_message(
            sanitized.message(),
            &feature_set
        )
        .unwrap(),
        config
    );
}

#[test]
fn test_limits() {
    // Two ML-DSA-44 signatures fit under the cap, well over 4096.
    let bytes = v2_bytes(&[Kind::MlDsa44, Kind::MlDsa44], 1, 8);
    assert!(bytes.len() > 4096);
    assert!(load(&bytes).is_ok());

    let base = v2_bytes(&[Kind::MlDsa44, Kind::MlDsa44], 1, 0).len();
    let max = agave_feature_set::enable_tx_v1_12k::MAX_TRANSACTION_SIZE;
    assert!(load(&v2_bytes(&[Kind::MlDsa44, Kind::MlDsa44], 1, max - base)).is_ok());
    assert!(
        load(&v2_bytes(
            &[Kind::MlDsa44, Kind::MlDsa44],
            1,
            max - base + 1
        ))
        .is_err()
    );

    // Three ML-DSA-44 signatures need more than 8192 bytes.
    let bytes = v2_bytes(&[Kind::MlDsa44; 3], 1, 8);
    assert!(bytes.len() > 8192 && bytes.len() <= max);
    assert!(load(&bytes).is_ok());

    assert!(load(&v2_bytes(&[Kind::Ed25519; 12], 1, 0)).is_ok());
    assert!(load(&v2_bytes(&[Kind::Ed25519; 13], 1, 0)).is_err());

    assert!(load(&v2_bytes(&[Kind::Ed25519], 95, 0)).is_ok());
    assert!(load(&v2_bytes(&[Kind::Ed25519], 96, 0)).is_err());
}

/// The SDK (`VersionedTransaction`) path and the view path derive the same
/// metadata.
fn assert_same_metadata(bytes: &[u8]) {
    let view_tx = load(bytes).unwrap();
    let versioned: VersionedTransaction = wincode::deserialize(bytes).unwrap();
    let sdk_tx = RuntimeTransaction::<SanitizedVersionedTransaction>::try_from(
        versioned,
        MessageHash::Compute,
        None,
    )
    .unwrap();

    macro_rules! assert_equal {
        ($other:expr, $($method:ident),*) => {
            $(assert_eq!(view_tx.$method(), $other.$method(), stringify!($method));)*
        };
    }
    macro_rules! assert_all_equal {
        ($other:expr) => {
            assert_equal!(
                $other,
                message_hash,
                is_simple_vote_transaction,
                instruction_data_len,
                num_mldsa_instruction_signatures,
                num_mldsa_account_signatures,
                num_mldsa_87_instruction_signatures,
                num_mldsa_87_account_signatures,
                mldsa_signers_are_typed,
                typed_mldsa_signer_mask,
                mldsa_signing_payload_hash
            );
            assert_eq!(
                format!("{:?}", view_tx.signature_details()),
                format!("{:?}", $other.signature_details())
            );
            let feature_set = FeatureSet::all_enabled();
            assert_eq!(
                view_tx.transaction_configuration(&feature_set).unwrap(),
                $other.transaction_configuration(&feature_set).unwrap()
            );
        };
    }
    assert_all_equal!(sdk_tx);
    // And through to the resolved `SanitizedTransaction`.
    let sanitized_tx = RuntimeTransaction::<SanitizedTransaction>::try_from(
        sdk_tx,
        // v0 needs an enabled loader, even with no lookup tables.
        SimpleAddressLoader::Enabled(LoadedAddresses::default()),
        &ReservedAccountKeys::empty_key_set(),
    )
    .unwrap();
    assert_all_equal!(sanitized_tx);
    assert_eq!(sanitized_tx.serialized_size(), bytes.len());
}

#[test_case(&[Kind::Ed25519]; "ed25519")]
#[test_case(&[Kind::MlDsa44, Kind::MlDsa44]; "two_mldsa_44")]
#[test_case(&[Kind::MlDsa87]; "one_mldsa_87")]
#[test_case(&[Kind::Ed25519, Kind::MlDsa44]; "hybrid")]
fn test_sdk_and_view_metadata_match_v2(kinds: &[Kind]) {
    assert_same_metadata(&v2_bytes(kinds, 1, 8));
}

#[test_case(0; "legacy")]
#[test_case(1; "v0")]
#[test_case(2; "v1")]
fn test_sdk_and_view_metadata_match_older_versions(version: u8) {
    let payer = Keypair::new();
    // An ML-DSA auth instruction, so that the instruction-derived counts are
    // not all zero.
    let instructions = [
        Instruction::new_with_bytes(x1_mldsa_program::id(), &[1, 0], vec![]),
        Instruction::new_with_bytes(x1_mldsa_program::id(), &[4, 0], vec![]),
    ];
    let message = match version {
        0 => VersionedMessage::Legacy(solana_message::Message::new(
            &instructions,
            Some(&payer.pubkey()),
        )),
        1 => VersionedMessage::V0(
            solana_message::v0::Message::try_compile(
                &payer.pubkey(),
                &instructions,
                &[],
                Hash::new_unique(),
            )
            .unwrap(),
        ),
        _ => VersionedMessage::V1(
            v1::Message::try_compile_with_config(
                &payer.pubkey(),
                &instructions,
                Hash::new_unique(),
                v1::TransactionConfig::empty(),
            )
            .unwrap(),
        ),
    };
    let tx = VersionedTransaction::try_new(message, &[&payer]).unwrap();
    assert_same_metadata(&wincode::serialize(&tx).unwrap());
}
