use {
    crate::{
        message_view::MessageView,
        result::TransactionViewError,
        transaction_version::TransactionVersion,
        transaction_view::{SanitizedTransactionView, UnsanitizedTransactionView},
    },
    solana_hash::Hash,
    solana_message::{
        MessageHeader, VersionedMessage, compiled_instruction::CompiledInstruction, v1,
    },
    solana_pubkey::Pubkey,
    solana_signature::Signature,
    solana_svm_transaction::{
        svm_message::SVMStaticMessage, svm_transaction::SVMStaticTransaction,
    },
    solana_transaction::{
        typed_signature::{
            ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN, ML_DSA_87_PUBLIC_KEY_LEN,
            ML_DSA_87_SIGNATURE_LEN, TypedSignature,
        },
        versioned::{VersionedTransaction, VersionedTransactionV2},
    },
};

fn ed25519() -> TypedSignature {
    TypedSignature::Ed25519(Signature::from([1; 64]))
}

fn ml_dsa_44(fill: u8) -> TypedSignature {
    TypedSignature::MlDsa44 {
        bump: fill,
        public_key: Box::new([fill.wrapping_add(1); ML_DSA_44_PUBLIC_KEY_LEN]),
        signature: Box::new([fill.wrapping_add(2); ML_DSA_44_SIGNATURE_LEN]),
    }
}

fn ml_dsa_87() -> TypedSignature {
    TypedSignature::MlDsa87 {
        bump: 254,
        public_key: Box::new([3; ML_DSA_87_PUBLIC_KEY_LEN]),
        signature: Box::new([4; ML_DSA_87_SIGNATURE_LEN]),
    }
}

fn transaction(signatures: Vec<TypedSignature>) -> VersionedTransactionV2 {
    let num_signers = signatures.len() as u8;
    let mut account_keys: Vec<Pubkey> = (0..num_signers).map(|_| Pubkey::new_unique()).collect();
    account_keys.push(Pubkey::new_unique());
    VersionedTransactionV2 {
        message: v1::Message {
            header: MessageHeader {
                num_required_signatures: num_signers,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            config: v1::TransactionConfig {
                compute_unit_limit: Some(1_000),
                ..v1::TransactionConfig::empty()
            },
            lifetime_specifier: Hash::new_from_array([7; 32]),
            account_keys,
            instructions: vec![CompiledInstruction {
                program_id_index: num_signers,
                accounts: vec![0],
                data: vec![1, 2, 3],
            }],
        },
        signatures,
    }
}

#[test]
fn test_v2_views() {
    for signatures in [
        vec![ed25519()],
        vec![ml_dsa_44(10)],
        vec![ml_dsa_44(10), ml_dsa_44(20)],
        vec![ed25519(), ml_dsa_44(10)],
        vec![ml_dsa_87()],
    ] {
        let tx = transaction(signatures);
        let bytes = tx.serialize().unwrap();
        let view = SanitizedTransactionView::try_new_sanitized(bytes.as_slice()).unwrap();

        assert!(matches!(view.version(), TransactionVersion::V2));
        assert_eq!(
            SVMStaticMessage::version(&view),
            solana_transaction::versioned::TransactionVersion::Number(2)
        );
        assert_eq!(view.message_data(), tx.message_data());
        assert_eq!(view.static_account_keys(), tx.message.account_keys);
        assert_eq!(
            view.transaction_config().unwrap().compute_unit_limit(),
            Some(1_000)
        );
        assert_eq!(usize::from(view.num_signatures()), tx.signatures.len());

        let ids: Vec<Signature> = tx.signatures.iter().map(TypedSignature::id).collect();
        assert_eq!(view.signatures(), ids);
        assert_eq!(SVMStaticTransaction::signature(&view), &ids[0]);

        assert_eq!(view.typed_signatures_iter().count(), tx.signatures.len());
        for (parsed, expected) in view.typed_signatures_iter().zip(&tx.signatures) {
            let expected = expected.as_typed_ref();
            assert_eq!(parsed.scheme(), expected.scheme as u8);
            assert_eq!(parsed.bump(), expected.bump);
            assert_eq!(parsed.public_key(), expected.public_key);
            assert_eq!(parsed.signature_bytes(), expected.signature);
        }
        assert!(
            view.raw_signature_bytes_iter()
                .eq(tx.signatures.iter().map(TypedSignature::signature_bytes))
        );
    }
}

#[test]
fn test_v2_unknown_scheme_rejected() {
    let tx = transaction(vec![ed25519()]);
    let mut bytes = tx.serialize().unwrap();
    let scheme_offset = tx.message_data().len();
    for scheme in [0x02, 0x03, 0x04, 0xff] {
        bytes[scheme_offset] = scheme;
        assert_eq!(
            UnsanitizedTransactionView::try_new_unsanitized(bytes.as_slice()).err(),
            Some(TransactionViewError::ParseError)
        );
    }
}

#[test]
fn test_v2_truncated_and_trailing_bytes_rejected() {
    let tx = transaction(vec![ed25519(), ml_dsa_44(10)]);
    let mut bytes = tx.serialize().unwrap();
    for len in 0..bytes.len() {
        assert!(SanitizedTransactionView::try_new_sanitized(&bytes[..len]).is_err());
    }
    let len = bytes.len();
    bytes.push(0);
    assert!(SanitizedTransactionView::try_new_sanitized(bytes.as_slice()).is_err());

    // A prefix parse stops where the last signature ends.
    let (view, consumed) =
        SanitizedTransactionView::try_new_sanitized_from_prefix(bytes.as_slice()).unwrap();
    assert_eq!(consumed, len);
    assert_eq!(view.data(), &bytes[..len]);
    assert_eq!(view.typed_signatures_iter().count(), 2);
}

#[test]
fn test_v2_bare_message() {
    let tx = transaction(vec![ml_dsa_44(10)]);
    let message_data = tx.message_data();
    let view = MessageView::try_new_unsanitized(message_data.as_slice())
        .unwrap()
        .sanitize()
        .unwrap();
    assert!(matches!(view.version(), TransactionVersion::V2));
}

#[test]
fn test_fixed_size_signatures_for_other_versions() {
    let v1 = transaction(vec![ed25519()]).message;
    let tx = VersionedTransaction {
        signatures: vec![Signature::from([9; 64])],
        message: VersionedMessage::V1(v1),
    };
    let bytes = wincode::serialize(&tx).unwrap();
    let view = SanitizedTransactionView::try_new_sanitized(bytes.as_slice()).unwrap();
    assert_eq!(view.signatures(), tx.signatures);
    assert_eq!(view.typed_signatures_iter().count(), 0);
    assert!(view.raw_signature_bytes_iter().eq([[9; 64].as_slice()]));
}
