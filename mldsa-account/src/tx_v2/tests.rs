use {
    super::{builder::*, *},
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::{VersionedMessage, v1},
    solana_signer::Signer,
};

/// X1 transaction size cap with `enable_tx_v1_12k`.
const MAX_SIZE: usize = 12_288;

fn key44(n: u8) -> TypedMlDsaKeypair {
    TypedMlDsaKeypair::from_seed_44(&[n; 32])
}

fn key87(n: u8) -> TypedMlDsaKeypair {
    TypedMlDsaKeypair::from_xi_87(&[n; 32])
}

/// A message whose signers are exactly `signers`, the first paying.
fn message(signers: &[Pubkey]) -> v1::Message {
    let accounts = signers.iter().map(|k| AccountMeta::new(*k, true)).collect();
    let instruction = Instruction::new_with_bytes(Pubkey::new_from_array([7; 32]), &[1], accounts);
    v1::Message::try_compile_with_config(
        &signers[0],
        &[instruction],
        Hash::new_from_array([9; 32]),
        v1::TransactionConfig::empty().with_compute_unit_limit(1_000),
    )
    .unwrap()
}

fn build(signers: &[TypedSigner]) -> V2Transaction {
    let addresses: Vec<_> = signers.iter().map(|s| s.address().unwrap()).collect();
    build_v2_transaction(&message(&addresses), signers).unwrap()
}

fn verify_one(
    signature: &TypedSignature,
    message_bytes: &[u8],
    address: &Pubkey,
    enable_mldsa_87: bool,
) -> Result<(), TxV2Error> {
    verify_typed_signature(
        signature.scheme,
        signature.bump,
        signature.public_key.as_deref(),
        &signature.signature,
        message_bytes,
        address,
        enable_mldsa_87,
    )
}

fn verify_all(tx: &V2Transaction, signers: &[TypedSigner], enable_mldsa_87: bool) {
    assert_eq!(tx.signatures.len(), signers.len());
    for (signature, signer) in tx.signatures.iter().zip(signers) {
        let address = signer.address().unwrap();
        verify_one(signature, &tx.message_bytes, &address, enable_mldsa_87).unwrap();
    }
}

#[test]
fn layout_constants() {
    for (scheme, total) in [(0x00, 65), (0x01, 3734), (0x80, 7221)] {
        let l = scheme_layout(scheme).unwrap();
        assert_eq!(l.total_len, total);
        assert_eq!(1 + l.bump_len + l.public_key_len + l.signature_len, total);
    }
    assert_eq!(scheme_layout(0x02), None);
    assert_eq!(scheme_layout(0x03), None);
    // Custom v1 keeps its own scheme byte.
    assert_eq!(crate::SCHEME_MLDSA_87, 3);
    assert_eq!(V2_PREFIX, 0x82);
}

#[test]
fn address_matches_find_program_address() {
    for key in [key44(1), key44(2), key44(3), key87(1), key87(2)] {
        let scheme = key.scheme();
        let pk_hash = solana_sha256_hasher::hash(key.public_key()).to_bytes();
        let expected = Pubkey::find_program_address(
            &[b"typed-signer", &[scheme], &pk_hash],
            &solana_system_interface::program::id(),
        );
        assert_eq!(key.find_address().unwrap(), expected);
        assert_eq!(
            derive_typed_signer_address(scheme, key.public_key(), expected.1),
            Ok(expected.0)
        );
    }
}

#[test]
fn address_rejects_bad_input() {
    let pk = key44(1).public_key().to_vec();
    for scheme in [0x00, 0x02, 0x03, 0x04] {
        assert_eq!(
            find_typed_signer_address(scheme, &pk),
            Err(TxV2Error::UnsupportedScheme(scheme))
        );
    }
    assert_eq!(
        derive_typed_signer_address(SCHEME_ML_DSA_87, &pk, 255),
        Err(TxV2Error::InvalidPublicKeyLength)
    );
}

#[test]
fn on_curve_bumps_are_rejected() {
    let key = key44(1);
    let pk_hash = solana_sha256_hasher::hash(key.public_key()).to_bytes();
    let mut on_curve = 0;
    for bump in 0..=u8::MAX {
        let expected = Pubkey::create_program_address(
            &[b"typed-signer", &[SCHEME_ML_DSA_44], &pk_hash, &[bump]],
            &solana_system_interface::program::id(),
        );
        let actual = derive_typed_signer_address(SCHEME_ML_DSA_44, key.public_key(), bump);
        match expected {
            Ok(address) => assert_eq!(actual, Ok(address)),
            Err(_) => {
                on_curve += 1;
                assert_eq!(actual, Err(TxV2Error::AddressOnCurve));
            }
        }
    }
    assert!(on_curve > 0);
}

#[test]
fn xi_derivation() {
    let seed = [5; 32];
    let mut preimage = b"solana-ml-dsa-44-key-derive-v1".to_vec();
    preimage.extend_from_slice(&seed);
    let xi = derive_mldsa44_xi(&seed);
    assert_eq!(xi, solana_sha256_hasher::hash(&preimage).to_bytes());
    let expected = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&xi.into());
    assert_eq!(
        TypedMlDsaKeypair::from_seed_44(&seed).public_key(),
        &ml_dsa::KeyExport::to_bytes(expected.as_ref())[..]
    );
}

#[test]
fn representative_signatures() {
    let ed = [3; 64];
    assert_eq!(
        representative_signature(SCHEME_ED25519, &ed),
        Ok(Signature::from(ed))
    );
    for (scheme, len) in [(SCHEME_ML_DSA_44, 2420), (SCHEME_ML_DSA_87, 4627)] {
        let sig = vec![4; len];
        let id = representative_signature(scheme, &sig).unwrap();
        let mut prefixed = vec![1];
        prefixed.extend_from_slice(&sig);
        assert_eq!(
            id.as_ref()[..32],
            solana_sha256_hasher::hash(&sig).to_bytes()
        );
        assert_eq!(
            id.as_ref()[32..],
            solana_sha256_hasher::hash(&prefixed).to_bytes()
        );
        assert_eq!(
            representative_signature(scheme, &sig[1..]),
            Err(TxV2Error::InvalidSignatureLength)
        );
    }
    assert_eq!(
        representative_signature(0x02, &ed),
        Err(TxV2Error::UnsupportedScheme(0x02))
    );
}

#[test]
fn single_mldsa44_wire_bytes() {
    let key = key44(1);
    let signers = [TypedSigner::ml_dsa(&key).unwrap()];
    let address = signers[0].address().unwrap();
    let message = message(&[address]);
    let tx = build_v2_transaction(&message, &signers).unwrap();
    verify_all(&tx, &signers, false);

    let v1_bytes = VersionedMessage::V1(message).serialize();
    assert_eq!(tx.message_bytes[0], V2_PREFIX);
    assert_eq!(tx.message_bytes[1..], v1_bytes[1..]);

    let wire = tx.serialize();
    let n = tx.message_bytes.len();
    assert_eq!(wire.len(), n + ML_DSA_44_TYPED_SIGNATURE_LEN);
    assert_eq!(wire[..n], tx.message_bytes);
    assert_eq!(wire[n], SCHEME_ML_DSA_44);
    assert_eq!(wire[n + 1], key.find_address().unwrap().1);
    assert_eq!(wire[n + 2..n + 2 + 1312], *key.public_key());
    assert_eq!(wire[n + 2 + 1312..], tx.signatures[0].signature);
}

#[test]
fn two_mldsa44_signers_fit() {
    let (a, b) = (key44(1), key44(2));
    let signers = [
        TypedSigner::ml_dsa(&a).unwrap(),
        TypedSigner::ml_dsa(&b).unwrap(),
    ];
    let addresses: Vec<_> = signers.iter().map(|s| s.address().unwrap()).collect();
    let message = message(&addresses);
    // Signer order given to the builder does not matter.
    let tx = build_v2_transaction(&message, &[signers[1], signers[0]]).unwrap();
    verify_all(&tx, &signers, false);
    assert!(tx.serialize().len() <= MAX_SIZE);
}

#[test]
fn hybrid_ed25519_and_mldsa44() {
    let ed = Keypair::new();
    let pq = key44(1);
    let pq = TypedSigner::ml_dsa(&pq).unwrap();
    for signers in [
        [TypedSigner::Ed25519(&ed), pq],
        [pq, TypedSigner::Ed25519(&ed)],
    ] {
        let tx = build(&signers);
        verify_all(&tx, &signers, false);
        assert_eq!(
            tx.serialize().len(),
            tx.message_bytes.len() + ED25519_TYPED_SIGNATURE_LEN + ML_DSA_44_TYPED_SIGNATURE_LEN
        );
    }
}

#[test]
fn ed25519_rejections() {
    let ed = Keypair::new();
    let signers = [TypedSigner::Ed25519(&ed)];
    let tx = build(&signers);
    verify_all(&tx, &signers, false);
    let signature = &tx.signatures[0];
    assert_eq!(
        verify_one(signature, &tx.message_bytes, &Pubkey::new_unique(), false),
        Err(TxV2Error::VerificationFailed)
    );
    for (bump, public_key) in [(Some(0), None), (None, Some(vec![]))] {
        let bad = TypedSignature {
            bump,
            public_key,
            ..signature.clone()
        };
        assert_eq!(
            verify_one(&bad, &tx.message_bytes, &ed.pubkey(), false),
            Err(TxV2Error::UnexpectedField)
        );
    }
}

#[test]
fn mldsa87_is_gated() {
    let key = key87(1);
    let signers = [TypedSigner::ml_dsa(&key).unwrap()];
    let tx = build(&signers);
    let address = signers[0].address().unwrap();
    assert_eq!(
        verify_one(&tx.signatures[0], &tx.message_bytes, &address, false),
        Err(TxV2Error::MlDsa87Disabled)
    );
    verify_all(&tx, &signers, true);
    let len = tx.serialize().len();
    assert_eq!(len, tx.message_bytes.len() + ML_DSA_87_TYPED_SIGNATURE_LEN);
    assert!(len <= MAX_SIZE);
}

#[test]
fn non_canonical_bump_is_accepted() {
    let key = key44(1);
    let (canonical_address, canonical) = key.find_address().unwrap();
    let (bump, address) = (0..canonical)
        .rev()
        .find_map(|bump| {
            derive_typed_signer_address(SCHEME_ML_DSA_44, key.public_key(), bump)
                .ok()
                .map(|address| (bump, address))
        })
        .unwrap();
    assert_ne!(address, canonical_address);
    let signers = [TypedSigner::MlDsa {
        key: &key,
        bump,
        rnd: None,
    }];
    let tx = build(&signers);
    verify_all(&tx, &signers, false);
}

#[test]
fn wrong_address_context_and_fields_are_rejected() {
    let key = key44(1);
    let signers = [TypedSigner::ml_dsa(&key).unwrap()];
    let tx = build(&signers);
    let address = signers[0].address().unwrap();
    let good = &tx.signatures[0];
    let check = |signature: &TypedSignature, message: &[u8], address: &Pubkey| {
        verify_one(signature, message, address, true)
    };

    assert_eq!(
        check(good, &tx.message_bytes, &Pubkey::new_unique()),
        Err(TxV2Error::AddressMismatch)
    );

    let mut tampered = tx.message_bytes.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(
        check(good, &tampered, &address),
        Err(TxV2Error::VerificationFailed)
    );

    // Signature made under another context (empty) over the same bytes.
    let xi = derive_mldsa44_xi(&[1; 32]);
    let raw = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&xi.into());
    let wrong_context = TypedSignature {
        signature: raw
            .expanded_key()
            .sign_deterministic(&tx.message_bytes, b"")
            .unwrap()
            .encode()
            .to_vec(),
        ..good.clone()
    };
    assert_eq!(
        check(&wrong_context, &tx.message_bytes, &address),
        Err(TxV2Error::VerificationFailed)
    );

    let wrong_scheme = TypedSignature {
        scheme: 0x02,
        ..good.clone()
    };
    assert_eq!(
        check(&wrong_scheme, &tx.message_bytes, &address),
        Err(TxV2Error::UnsupportedScheme(0x02))
    );

    let no_bump = TypedSignature {
        bump: None,
        ..good.clone()
    };
    assert_eq!(
        check(&no_bump, &tx.message_bytes, &address),
        Err(TxV2Error::UnexpectedField)
    );

    let short = TypedSignature {
        signature: good.signature[1..].to_vec(),
        ..good.clone()
    };
    assert_eq!(
        check(&short, &tx.message_bytes, &address),
        Err(TxV2Error::InvalidSignatureLength)
    );
}

#[test]
fn builder_rejects_missing_and_unused_signers() {
    let (a, b) = (Keypair::new(), Keypair::new());
    let message = message(&[a.pubkey()]);
    assert_eq!(
        build_v2_transaction(&message, &[]),
        Err(BuildError::MissingSigner(0))
    );
    assert_eq!(
        build_v2_transaction(
            &message,
            &[TypedSigner::Ed25519(&a), TypedSigner::Ed25519(&b)]
        ),
        Err(BuildError::UnusedSigner)
    );
}

#[test]
fn hedged_resigning_keeps_message_hash() {
    let (a, b) = (key44(1), key44(2));
    let first = TypedSigner::ml_dsa(&a).unwrap();
    let second = TypedSigner::ml_dsa(&b).unwrap();
    let original = [first, second];
    let TypedSigner::MlDsa { key, bump, .. } = second else {
        unreachable!();
    };
    let hedged = [
        first,
        TypedSigner::MlDsa {
            key,
            bump,
            rnd: Some([42; 32]),
        },
    ];
    let tx = build(&original);
    let resigned = build(&hedged);
    verify_all(&tx, &original, false);
    verify_all(&resigned, &hedged, false);
    assert_eq!(tx.message_bytes, resigned.message_bytes);
    assert_eq!(
        VersionedMessage::hash_raw_message(&tx.message_bytes),
        VersionedMessage::hash_raw_message(&resigned.message_bytes)
    );
    assert_eq!(tx.signatures[0], resigned.signatures[0]);
    assert_ne!(tx.signatures[1].signature, resigned.signatures[1].signature);
}

/// The constants and identifier derivation duplicated in the patched
/// `solana-transaction` and `solana-message` crates agree with these.
#[test]
fn constants_match_patched_sdk_crates() {
    use solana_transaction::typed_signature as sdk;

    assert_eq!(V2_PREFIX, solana_message::v2::V2_PREFIX);
    assert_eq!(SCHEME_ED25519, sdk::SCHEME_ED25519);
    assert_eq!(SCHEME_ML_DSA_44, sdk::SCHEME_ML_DSA_44);
    assert_eq!(SCHEME_ML_DSA_87, sdk::SCHEME_ML_DSA_87);
    assert_eq!(ED25519_SIGNATURE_LEN, sdk::ED25519_SIGNATURE_LEN);
    assert_eq!(ML_DSA_44_PUBLIC_KEY_LEN, sdk::ML_DSA_44_PUBLIC_KEY_LEN);
    assert_eq!(ML_DSA_44_SIGNATURE_LEN, sdk::ML_DSA_44_SIGNATURE_LEN);
    assert_eq!(ML_DSA_87_PUBLIC_KEY_LEN, sdk::ML_DSA_87_PUBLIC_KEY_LEN);
    assert_eq!(ML_DSA_87_SIGNATURE_LEN, sdk::ML_DSA_87_SIGNATURE_LEN);

    for scheme in 0..=u8::MAX {
        let ours = scheme_layout(scheme);
        let theirs = sdk::SignatureScheme::try_from(scheme).ok();
        assert_eq!(ours.is_some(), theirs.is_some(), "{scheme}");
        let (Some(ours), Some(theirs)) = (ours, theirs) else {
            continue;
        };
        assert_eq!(ours.bump_len, theirs.bump_len());
        assert_eq!(ours.public_key_len, theirs.public_key_len());
        assert_eq!(ours.signature_len, theirs.signature_len());
        assert_eq!(ours.total_len, theirs.encoded_len());

        let signature: Vec<u8> = (0..ours.signature_len).map(|i| i as u8).collect();
        let public_key = vec![0; ours.public_key_len];
        let typed = sdk::TypedSignatureRef {
            scheme: theirs,
            bump: None,
            public_key: &public_key,
            signature: &signature,
        };
        assert_eq!(
            representative_signature(scheme, &signature).unwrap(),
            typed.id()
        );
    }
}

#[test]
fn verify_typed_signers_needs_one_signature_per_signer() {
    let payer = Keypair::new();
    let key = key44(1);
    let signers = [
        TypedSigner::Ed25519(&payer),
        TypedSigner::ml_dsa(&key).unwrap(),
    ];
    let tx = build(&signers);
    let addresses: Vec<_> = signers.iter().map(|s| s.address().unwrap()).collect();
    let verifies = |signatures: &[&TypedSignature], addresses: &[Pubkey]| {
        verify_typed_signers(
            signatures.iter().map(|signature| TypedSignatureFields {
                scheme: signature.scheme,
                bump: signature.bump,
                public_key: signature.public_key.as_deref(),
                signature: &signature.signature,
            }),
            &tx.message_bytes,
            addresses,
            false,
        )
    };
    let [first, second] = [&tx.signatures[0], &tx.signatures[1]];

    assert!(verifies(&[first, second], &addresses));
    assert!(!verifies(&[first], &addresses));
    assert!(!verifies(&[], &addresses));
    assert!(!verifies(&[first, second, second], &addresses));
    assert!(!verifies(&[first, second], &addresses[..1]));
    assert!(!verifies(&[], &[]));
}

/// An ML-DSA signer's address is off the curve: no Ed25519 signature, however
/// produced, authorizes it.
#[test]
fn ed25519_signature_cannot_authorize_ml_dsa_address() {
    let key = key44(1);
    let (address, _) = key.find_address().unwrap();
    assert!(!address.is_on_curve());

    let attacker = Keypair::new();
    let message = message(&[address]);
    let message_bytes = solana_message::v2::serialize(&message);
    let signature = attacker.sign_message(&message_bytes);
    // The public key itself as the "signature" key is no help either: the
    // scheme takes no public key, only the account address.
    for (bump, public_key) in [(None, None), (Some(0), Some(key.public_key()))] {
        assert!(
            verify_typed_signature(
                SCHEME_ED25519,
                bump,
                public_key,
                signature.as_ref(),
                &message_bytes,
                &address,
                true,
            )
            .is_err()
        );
    }
}
