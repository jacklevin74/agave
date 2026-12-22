//! SIMD-0759 v2 transactions.
//!
//! [`VersionedTransaction`](super::VersionedTransaction) holds 64-byte
//! signature identifiers, and carries a v2 transaction's typed signatures
//! alongside its message. This type is the typed form:
//!
//! ```text
//! 0x82 || message (as v1) || typed_signature x num_required_signatures
//! ```

#[cfg(feature = "wincode")]
use solana_message::v2::{self, V2_PREFIX};
use {
    super::VersionedTransaction,
    crate::typed_signature::{TypedSignature, TypedSignatureError},
    alloc::vec::Vec,
    solana_message::{v1, v2::TypedSignatureTail, VersionedMessage},
    solana_sanitize::SanitizeError,
};

/// An atomic transaction with typed signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionedTransactionV2 {
    /// One signature per required signer, in account key order.
    pub signatures: Vec<TypedSignature>,
    /// Message to sign.
    pub message: v1::Message,
}

impl From<VersionedTransactionV2> for VersionedTransaction {
    fn from(transaction: VersionedTransactionV2) -> Self {
        let mut tail = Vec::new();
        for signature in &transaction.signatures {
            signature.encode_into(&mut tail);
        }
        Self {
            signatures: transaction
                .signatures
                .iter()
                .map(TypedSignature::id)
                .collect(),
            message: VersionedMessage::V2(
                transaction.message,
                TypedSignatureTail::from_encoded(tail),
            ),
        }
    }
}

/// Fails unless `transaction` is v2 and retains its typed signatures.
impl TryFrom<&VersionedTransaction> for VersionedTransactionV2 {
    type Error = TypedSignatureError;

    fn try_from(transaction: &VersionedTransaction) -> Result<Self, Self::Error> {
        let signatures = transaction
            .typed_signature_refs()?
            .into_iter()
            .map(TypedSignature::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let VersionedMessage::V2(message, _) = &transaction.message else {
            return Err(TypedSignatureError::InvalidMessage);
        };
        Ok(Self {
            signatures,
            message: message.clone(),
        })
    }
}

impl VersionedTransactionV2 {
    pub fn sanitize(&self) -> Result<(), SanitizeError> {
        solana_sanitize::Sanitize::sanitize(&self.message)?;
        super::VersionedTransaction::sanitize_signatures_inner(
            usize::from(self.message.header.num_required_signatures),
            self.message.account_keys.len(),
            self.signatures.len(),
        )
    }

    /// The bytes every signer signs, starting with the v2 version byte.
    #[cfg(feature = "wincode")]
    pub fn message_data(&self) -> Vec<u8> {
        v2::serialize(&self.message)
    }

    /// Encode to the wire format.
    ///
    /// Size limits are feature dependent and are left to the caller.
    #[cfg(feature = "wincode")]
    pub fn serialize(&self) -> Result<Vec<u8>, TypedSignatureError> {
        if self.signatures.len() != usize::from(self.message.header.num_required_signatures) {
            return Err(TypedSignatureError::SignatureCountMismatch);
        }
        // The message length fields are narrower than the collections they count.
        self.message
            .validate()
            .map_err(|_| TypedSignatureError::InvalidMessage)?;
        let mut bytes = self.message_data();
        for signature in &self.signatures {
            signature.encode_into(&mut bytes);
        }
        Ok(bytes)
    }

    /// Decode from the wire format. The last signature must end at the end of
    /// `bytes`.
    ///
    /// This does not sanitize; see [`Self::sanitize`].
    #[cfg(feature = "wincode")]
    pub fn deserialize(bytes: &[u8]) -> Result<Self, TypedSignatureError> {
        let body = match bytes.split_first() {
            Some((&V2_PREFIX, body)) => body,
            _ => return Err(TypedSignatureError::InvalidMessage),
        };
        let message = v1::deserialize(body).map_err(|_| TypedSignatureError::InvalidMessage)?;
        // The message encoding is canonical, so its size is what was consumed.
        let mut tail = body
            .get(message.size()..)
            .ok_or(TypedSignatureError::Truncated)?;
        let signatures = (0..message.header.num_required_signatures)
            .map(|_| TypedSignature::decode(&mut tail))
            .collect::<Result<Vec<_>, _>>()?;
        if !tail.is_empty() {
            return Err(TypedSignatureError::TrailingBytes);
        }
        Ok(Self {
            signatures,
            message,
        })
    }
}

#[cfg(all(test, feature = "wincode"))]
mod tests {
    use {
        super::*,
        crate::{typed_signature::*, versioned::VersionedTransaction},
        alloc::{boxed::Box, vec},
        solana_address::Address,
        solana_hash::Hash,
        solana_message::{
            compiled_instruction::CompiledInstruction, MessageHeader, VersionedMessage,
        },
        solana_signature::Signature,
    };

    fn message(num_signers: u8) -> v1::Message {
        let mut account_keys: Vec<Address> =
            (0..num_signers).map(|_| Address::new_unique()).collect();
        account_keys.push(Address::new_unique());
        v1::Message {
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
        }
    }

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
        VersionedTransactionV2 {
            message: message(signatures.len() as u8),
            signatures,
        }
    }

    #[test]
    fn test_scheme_lengths() {
        assert_eq!(SignatureScheme::Ed25519.encoded_len(), 65);
        assert_eq!(SignatureScheme::MlDsa44.encoded_len(), 3734);
        assert_eq!(SignatureScheme::MlDsa87.encoded_len(), 7221);
        assert_eq!(
            SignatureScheme::try_from(0x80),
            Ok(SignatureScheme::MlDsa87)
        );
        for scheme in [0x02, 0x03, 0x04, 0x81, 0xff] {
            assert_eq!(
                SignatureScheme::try_from(scheme),
                Err(TypedSignatureError::UnknownScheme(scheme))
            );
        }
    }

    #[test]
    fn test_round_trip() {
        for signatures in [
            vec![ed25519()],
            vec![ml_dsa_44(10)],
            vec![ml_dsa_44(10), ml_dsa_44(20)],
            vec![ed25519(), ml_dsa_44(10)],
            vec![ml_dsa_87()],
        ] {
            let tx = transaction(signatures);
            assert_eq!(tx.sanitize(), Ok(()));
            let bytes = tx.serialize().unwrap();
            let message_data = tx.message_data();
            assert_eq!(bytes[0], 130);
            assert_eq!(bytes[..message_data.len()], message_data);
            let signatures_len: usize = tx
                .signatures
                .iter()
                .map(|signature| signature.scheme().encoded_len())
                .sum();
            assert_eq!(bytes.len(), message_data.len() + signatures_len);
            assert_eq!(VersionedTransactionV2::deserialize(&bytes), Ok(tx));
        }
    }

    #[test]
    fn test_field_order() {
        let tx = transaction(vec![ml_dsa_44(10)]);
        let bytes = tx.serialize().unwrap();
        let encoded = &bytes[tx.message_data().len()..];
        assert_eq!(encoded[0], SCHEME_ML_DSA_44);
        assert_eq!(encoded[1], 10);
        assert_eq!(encoded[2..1314], [11; 1312]);
        assert_eq!(encoded[1314..], [12; 2420]);
    }

    #[test]
    fn test_signature_ids() {
        assert_eq!(ed25519().id(), Signature::from([1; 64]));
        let id = ml_dsa_44(10).id();
        let id: &[u8] = id.as_ref();
        let raw = [12; ML_DSA_44_SIGNATURE_LEN];
        assert_eq!(id[..32], solana_sha256_hasher::hashv(&[&raw]).to_bytes());
        assert_eq!(
            id[32..],
            solana_sha256_hasher::hashv(&[&[1], &raw]).to_bytes()
        );
    }

    #[test]
    fn test_unknown_scheme_rejected() {
        let tx = transaction(vec![ed25519()]);
        let mut bytes = tx.serialize().unwrap();
        let scheme_offset = tx.message_data().len();
        for scheme in [0x02, 0x03, 0x04, 0xff] {
            bytes[scheme_offset] = scheme;
            assert_eq!(
                VersionedTransactionV2::deserialize(&bytes),
                Err(TypedSignatureError::UnknownScheme(scheme))
            );
        }
    }

    #[test]
    fn test_truncated_and_trailing_bytes_rejected() {
        let tx = transaction(vec![ed25519(), ml_dsa_44(10)]);
        let mut bytes = tx.serialize().unwrap();
        for len in 0..bytes.len() {
            assert!(VersionedTransactionV2::deserialize(&bytes[..len]).is_err());
        }
        bytes.push(0);
        assert_eq!(
            VersionedTransactionV2::deserialize(&bytes),
            Err(TypedSignatureError::TrailingBytes)
        );
    }

    #[test]
    fn test_signature_count_mismatch_rejected() {
        let mut tx = transaction(vec![ed25519(), ed25519()]);
        tx.signatures.pop();
        assert_eq!(
            tx.serialize(),
            Err(TypedSignatureError::SignatureCountMismatch)
        );
        assert!(tx.sanitize().is_err());
    }

    #[test]
    fn test_versioned_transaction_without_typed_signatures() {
        let tx = VersionedTransaction {
            signatures: vec![Signature::default()],
            message: VersionedMessage::V2(message(1), Default::default()),
        };
        assert_eq!(
            tx.version(),
            crate::versioned::TransactionVersion::Number(2)
        );
        assert_eq!(tx.sanitize(), Err(SanitizeError::InvalidValue));
        assert!(wincode::serialize(&tx).is_err());
        assert!(wincode::serialized_size(&tx).is_err());
        assert!(VersionedTransactionV2::try_from(&tx).is_err());
    }

    #[test]
    fn test_versioned_transaction_carries_v2() {
        for signatures in [
            vec![ed25519()],
            vec![ml_dsa_44(10)],
            vec![ml_dsa_44(10), ml_dsa_44(20)],
            vec![ed25519(), ml_dsa_87()],
        ] {
            let v2 = transaction(signatures);
            let bytes = v2.serialize().unwrap();
            let tx = VersionedTransaction::from(v2.clone());
            assert_eq!(tx.sanitize(), Ok(()));
            assert_eq!(
                tx.signatures,
                v2.signatures
                    .iter()
                    .map(TypedSignature::id)
                    .collect::<Vec<_>>()
            );
            assert_eq!(wincode::serialize(&tx).unwrap(), bytes);
            assert_eq!(wincode::serialized_size(&tx).unwrap(), bytes.len() as u64);
            let decoded: VersionedTransaction = wincode::deserialize(&bytes).unwrap();
            assert_eq!(decoded, tx);
            assert_eq!(VersionedTransactionV2::try_from(&decoded), Ok(v2));
            for len in 0..bytes.len() {
                assert!(wincode::deserialize::<VersionedTransaction>(&bytes[..len]).is_err());
            }

            // Two transactions back to back, as in an entry.
            let pair = vec![tx.clone(), tx.clone()];
            let pair_bytes = wincode::serialize(&pair).unwrap();
            assert_eq!(
                wincode::deserialize::<Vec<VersionedTransaction>>(&pair_bytes).unwrap(),
                pair
            );

            // Changed identifiers are not silently dropped.
            let mut changed = tx;
            changed.signatures[0] = Signature::default();
            assert!(wincode::serialize(&changed).is_err());
        }
    }

    #[test]
    fn test_sanitize_rejects_mismatched_identifiers() {
        let tx = VersionedTransaction::from(transaction(vec![ed25519(), ml_dsa_44(10)]));
        for index in 0..2 {
            let mut changed = tx.clone();
            changed.signatures[index] = Signature::from([9; 64]);
            assert_eq!(changed.sanitize(), Err(SanitizeError::InvalidValue));
            assert!(
                crate::versioned::sanitized::SanitizedVersionedTransaction::try_from(changed)
                    .is_err()
            );
        }
        let mut swapped = tx;
        swapped.signatures.swap(0, 1);
        assert_eq!(swapped.sanitize(), Err(SanitizeError::InvalidValue));
    }

    /// Even a valid Ed25519 typed signature is not verified this way.
    #[cfg(all(feature = "blake3", feature = "verify"))]
    #[test]
    fn test_sanitized_transaction_verify_rejects_v2() {
        use {
            crate::sanitized::{MessageHash, SanitizedTransaction},
            solana_keypair::Keypair,
            solana_message::SimpleAddressLoader,
            solana_signer::Signer,
            solana_transaction_error::TransactionError,
        };

        let keypair = Keypair::new();
        let mut message = message(1);
        message.account_keys[0] = keypair.pubkey();
        let signature = keypair.sign_message(&v2::serialize(&message));
        let tx = SanitizedTransaction::try_create(
            VersionedTransaction::from(VersionedTransactionV2 {
                signatures: vec![TypedSignature::Ed25519(signature)],
                message,
            }),
            MessageHash::Compute,
            Some(false),
            SimpleAddressLoader::Disabled,
            &Default::default(),
        )
        .unwrap();
        assert_eq!(tx.verify(), Err(TransactionError::SignatureFailure));
    }
}
