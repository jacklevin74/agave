//! The `sigverify` module provides digital signature verification functions.
//! By default, signatures are verified in parallel using all available CPU
//! cores.
use {
    crate::packet::{BytesPacket, PacketBatch, PacketFlags},
    agave_transaction_view::{
        transaction_version::TransactionVersion, transaction_view::SanitizedTransactionView,
    },
    rayon::prelude::*,
};

// Empirically derived to constrain max verify latency to ~8ms at lower packet counts
pub const VERIFY_PACKET_CHUNK_SIZE: usize = 128;

/// X1: feature gates that change which packets verify. Read by the caller
/// from the working bank at packet arrival (the network buffers are sized for
/// the largest transaction any feature set accepts, so the limits that depend
/// on the feature set are enforced here).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigverifyFeatures {
    /// v1 transactions accepted: X1 `FeatureSnapshot::accepts_tx_v1`
    /// (`enable_tx_v1` and `enable_x1_tx_v1_fees`).
    pub enable_tx_v1: bool,
    /// X1 `enable_tx_v1_8k`: v1 transactions up to 8192 bytes (instead of
    /// 4096). Only meaningful while `enable_tx_v1` is active.
    pub enable_tx_v1_8k: bool,
    /// X1 `enable_tx_v1_12k`: v1 transactions up to 12288 bytes.
    pub enable_tx_v1_12k: bool,
    /// X1 `enable_mldsa_accounts`: native ML-DSA signers (CPU only).
    pub enable_mldsa_accounts: bool,
    /// X1 `enable_mldsa_87`: native ML-DSA-87 signers.
    pub enable_mldsa_87: bool,
    /// X1 `enable_mldsa_account_rekey` (gap 5): auth entries for Ed25519
    /// (re-keyed) signers are verified too.
    pub enable_mldsa_account_rekey: bool,
    /// SIMD-0759 v2 transactions accepted: X1 `FeatureSnapshot::accepts_tx_v2`
    /// (`enable_tx_v2` and `enable_x1_tx_v1_fees`).
    pub enable_tx_v2: bool,
}

/// `agave_feature_set::enable_tx_v1_8k::MAX_TRANSACTION_SIZE` (perf does not
/// depend on the feature-set crate; checked against it in core's tests).
pub const TX_V1_8K_MAX_TRANSACTION_SIZE: usize = 8 * 1024;
/// `agave_feature_set::enable_tx_v1_12k::MAX_TRANSACTION_SIZE`, likewise.
pub const TX_V1_12K_MAX_TRANSACTION_SIZE: usize = 12 * 1024;

impl SigverifyFeatures {
    /// The v1 / v2 size cap under the large-transaction gates: the same rule as
    /// `agave_feature_set::max_transaction_size`.
    fn max_large_transaction_size(&self) -> usize {
        if self.enable_tx_v1_12k {
            TX_V1_12K_MAX_TRANSACTION_SIZE
        } else if self.enable_tx_v1_8k {
            TX_V1_8K_MAX_TRANSACTION_SIZE
        } else {
            solana_message::v1::MAX_TRANSACTION_SIZE
        }
    }

    /// Largest v1 transaction sigverify accepts, or `None` while v1
    /// transactions are not accepted: 4096 bytes
    /// (`solana_message::v1::MAX_TRANSACTION_SIZE`), 8192 bytes with
    /// `enable_tx_v1_8k`, or 12288 bytes with `enable_tx_v1_12k`.
    pub fn max_v1_transaction_size(&self) -> Option<usize> {
        self.enable_tx_v1.then(|| self.max_large_transaction_size())
    }

    /// Largest v2 transaction sigverify accepts, or `None` while v2
    /// transactions are not accepted. The same caps as v1, but independent of
    /// `enable_tx_v1`.
    pub fn max_v2_transaction_size(&self) -> Option<usize> {
        self.enable_tx_v2.then(|| self.max_large_transaction_size())
    }

    /// The native ML-DSA account gates.
    pub fn mldsa_account_features(&self) -> x1_mldsa_account::AccountFeatures {
        x1_mldsa_account::AccountFeatures::new(self.enable_mldsa_accounts, self.enable_mldsa_87)
            .with_rekey_auth(self.enable_mldsa_accounts && self.enable_mldsa_account_rekey)
    }
}

/// Returns true if the signature on the packet verifies.
/// Caller must do packet.set_discard(true) if this returns false.
#[must_use]
fn verify_packet(
    packet: &mut BytesPacket,
    reject_non_vote: bool,
    features: SigverifyFeatures,
) -> bool {
    // If this packet was already marked as discard, drop it
    if packet.meta().discard() {
        return false;
    }

    let Some(data) = packet.data(..) else {
        return false;
    };

    let (is_simple_vote_tx, verified) = {
        let Ok(view) = SanitizedTransactionView::try_new_sanitized(data) else {
            return false;
        };

        // X1: the external transaction-view sanitizer bounds legacy / v0
        // transactions only ("V1 policy limits are enforced by the caller"):
        // v1 is dropped while it is not accepted, and above 4096 bytes (8192
        // with `enable_tx_v1_8k`, 12288 with `enable_tx_v1_12k`).
        if matches!(view.version(), TransactionVersion::V1)
            && features
                .max_v1_transaction_size()
                .is_none_or(|max_size| data.len() > max_size)
        {
            return false;
        }

        if matches!(view.version(), TransactionVersion::V2)
            && features
                .max_v2_transaction_size()
                .is_none_or(|max_size| data.len() > max_size)
        {
            return false;
        }

        // X1 (external audit M3): an Ed25519-only v1 transaction with an auth
        // instruction is verified here without its auth entries while re-key
        // auth is off (and refused by the bank then). Drop it: held across
        // the activation epoch it would reach a block whose replay verifies
        // the entries.
        if matches!(view.version(), TransactionVersion::V1)
            && !features.mldsa_account_features().enable_rekey_auth
            && !x1_mldsa_account::has_mldsa_slots(view.signatures())
            && x1_mldsa_account::has_auth_instruction(view.message_data())
        {
            return false;
        }

        let is_simple_vote_tx = is_simple_vote_transaction_view(&view);
        if reject_non_vote && !is_simple_vote_tx {
            (is_simple_vote_tx, false)
        } else {
            (
                is_simple_vote_tx,
                verify_transaction_view_signatures(&view, features.mldsa_account_features()),
            )
        }
    };

    if is_simple_vote_tx {
        packet.meta_mut().flags |= PacketFlags::SIMPLE_VOTE_TX;
    }

    verified
}

/// Returns true if every signature on the sanitized transaction verifies
/// against its corresponding static account key. Short circuit on first bad signature
///
/// X1: Ed25519 signatures are verified exactly as before; native ML-DSA
/// signer slots (`enable_mldsa_accounts`, ML-DSA-87 also `enable_mldsa_87`,
/// both in `mldsa_features`) are verified on the CPU against the auth
/// instruction in the message. A transaction with an ML-DSA signer slot fails
/// while a gate it needs is inactive.
///
/// SIMD-0759 v2 typed signatures are all verified on the CPU; of
/// `mldsa_features` only `enable_mldsa_87` applies to them. Whether v2 is
/// accepted at all is the caller's check.
pub fn verify_transaction_view_signatures<D: AsRef<[u8]>>(
    view: &SanitizedTransactionView<D>,
    mldsa_features: x1_mldsa_account::AccountFeatures,
) -> bool {
    if matches!(view.version(), TransactionVersion::V2) {
        return verify_typed_signatures(view, mldsa_features.enable_mldsa_87);
    }
    x1_mldsa_account::verify_transaction_signatures(
        view.message_data(),
        view.signatures(),
        view.static_account_keys(),
        mldsa_features,
    )
}

/// Every typed signature of a v2 transaction against its signer account key.
fn verify_typed_signatures<D: AsRef<[u8]>>(
    view: &SanitizedTransactionView<D>,
    enable_mldsa_87: bool,
) -> bool {
    let Some(signers) = view
        .static_account_keys()
        .get(..usize::from(view.num_required_signatures()))
    else {
        return false;
    };
    x1_mldsa_account::tx_v2::verify_typed_signers(
        view.typed_signatures_iter().map(|signature| {
            let public_key = signature.public_key();
            x1_mldsa_account::tx_v2::TypedSignatureFields {
                scheme: signature.scheme(),
                bump: signature.bump(),
                public_key: (!public_key.is_empty()).then_some(public_key),
                signature: signature.signature_bytes(),
            }
        }),
        view.message_data(),
        signers,
        enable_mldsa_87,
    )
}

pub fn count_packets_in_batches(batches: &[PacketBatch]) -> usize {
    batches.iter().map(|batch| batch.len()).sum()
}

pub fn count_valid_packets<'a>(batches: impl IntoIterator<Item = &'a PacketBatch>) -> usize {
    batches
        .into_iter()
        .map(|batch| batch.into_iter().filter(|p| !p.meta().discard()).count())
        .sum()
}

fn is_simple_vote_transaction_view<D: AsRef<[u8]>>(view: &SanitizedTransactionView<D>) -> bool {
    // vote could have 1 or 2 sigs; zero sig has already been excluded by sanitization.
    if view.num_signatures() > 2 {
        return false;
    }

    // simple vote should only be legacy message
    if !matches!(view.version(), TransactionVersion::Legacy) {
        return false;
    }

    // skip if has more than 1 instruction
    if view.num_instructions() != 1 {
        return false;
    }

    let mut instructions = view.instructions_iter();
    let Some(instruction) = instructions.next() else {
        return false;
    };
    if instructions.next().is_some() {
        return false;
    }

    let program_id_index = usize::from(instruction.program_id_index);
    let Some(program_id) = view.static_account_keys().get(program_id_index) else {
        return false;
    };

    *program_id == solana_sdk_ids::vote::id()
}

pub fn ed25519_verify(
    thread_pool: &rayon::ThreadPool,
    batches: &mut [PacketBatch],
    reject_non_vote: bool,
    packet_count: usize,
    features: SigverifyFeatures,
) {
    debug!("CPU ECDSA for {packet_count}");
    thread_pool.install(|| {
        batches.par_iter_mut().flatten().for_each(|packet| {
            if !packet.meta().discard() && !verify_packet(packet, reject_non_vote, features) {
                packet.meta_mut().set_discard(true);
            }
        });
    });
}

pub fn ed25519_verify_serial(
    batch: &mut PacketBatch,
    reject_non_vote: bool,
    features: SigverifyFeatures,
) {
    for packet in batch.iter_mut() {
        if !packet.meta().discard() && !verify_packet(packet, reject_non_vote, features) {
            packet.meta_mut().set_discard(true);
        }
    }
}

#[cfg(feature = "dev-context-only-utils")]
pub fn threadpool_for_tests() -> rayon::ThreadPool {
    // Four threads is sufficient for unit tests
    rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .thread_name(|i| format!("solSigVerTest{i:02}"))
        .build()
        .expect("new rayon threadpool")
}

#[cfg(feature = "dev-context-only-utils")]
pub fn threadpool_for_benches() -> rayon::ThreadPool {
    let num_threads = (num_cpus::get() / 2).max(1);
    rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .thread_name(|i| format!("solSigVerBnch{i:02}"))
        .build()
        .expect("new rayon threadpool")
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use {
        super::*,
        crate::{
            packet::{BytesPacket, BytesPacketBatch},
            sigverify::{self},
            test_tx::{new_test_vote_tx, test_multisig_tx, test_tx},
        },
        agave_transaction_view::result::TransactionViewError,
        bytes::Bytes,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_message::{
            AccountMeta, Instruction, MESSAGE_VERSION_PREFIX, Message, MessageHeader,
            VersionedMessage, compiled_instruction::CompiledInstruction,
        },
        solana_pubkey::Pubkey,
        solana_signature::Signature,
        solana_signer::Signer,
        solana_system_interface::instruction as system_instruction,
        solana_transaction::{Transaction, versioned::VersionedTransaction},
        std::assert_matches,
        test_case::test_case,
    };

    fn new_test_vote_tx_v0() -> VersionedTransaction {
        let payer = Keypair::new();
        let instruction = Instruction {
            program_id: solana_vote_program::id(),
            accounts: vec![AccountMeta::new(payer.pubkey(), true)],
            data: vec![1, 2, 3],
        };
        let message = solana_message::v0::Message::try_compile(
            &payer.pubkey(),
            &[instruction],
            &[],
            Hash::new_unique(),
        )
        .unwrap();
        VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap()
    }

    fn test_tx_v1() -> VersionedTransaction {
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let instruction = system_instruction::transfer(&payer.pubkey(), &recipient, 1);
        let message = solana_message::v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[instruction],
            Hash::new_unique(),
            solana_message::v1::TransactionConfig::empty(),
        )
        .unwrap();

        VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap()
    }

    fn packet_from_num_sigs(required_num_sigs: u8, actual_num_sigs: usize) -> BytesPacket {
        let message = Message {
            header: MessageHeader {
                num_required_signatures: required_num_sigs,
                num_readonly_signed_accounts: 12,
                num_readonly_unsigned_accounts: 11,
            },
            account_keys: vec![],
            recent_blockhash: Hash::default(),
            instructions: vec![],
        };
        let mut tx = Transaction::new_unsigned(message);
        tx.signatures = vec![Signature::default(); actual_num_sigs];
        BytesPacket::from_data(tx).unwrap()
    }

    #[test]
    fn test_untrustworthy_sigs() {
        let required_num_sigs = 14;
        let actual_num_sigs = 5;

        let mut packet = packet_from_num_sigs(required_num_sigs, actual_num_sigs);
        assert!(!sigverify::verify_packet(
            &mut packet,
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_small_packet() {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        data[0] = 0xff;
        data[1] = 0xff;
        data.truncate(2);

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(
            &mut packet,
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_pubkey_too_small() {
        agave_logger::setup();
        let mut tx = test_tx();
        let sig = tx.signatures[0];
        const NUM_SIG: usize = 18;
        tx.signatures = vec![sig; NUM_SIG];
        tx.message.account_keys = vec![];
        tx.message.header.num_required_signatures = NUM_SIG as u8;
        let mut packet = BytesPacket::from_data(tx).unwrap();

        assert!(!verify_packet(
            &mut packet,
            false,
            SigverifyFeatures::default()
        ));

        packet.meta_mut().set_discard(false);
        let mut batches = generate_packet_batches(&packet, 1, 1);
        ed25519_verify(&mut batches);
        assert!(batches[0].first().unwrap().meta().discard());
    }

    #[test]
    fn test_pubkey_len() {
        // See that the verify cannot walk off the end of the packet
        // trying to index into the account_keys to access pubkey.
        agave_logger::setup();

        const NUM_SIG: usize = 17;
        let keypair1 = Keypair::new();
        let pubkey1 = keypair1.pubkey();
        let mut message = Message::new(&[], Some(&pubkey1));
        message.account_keys.push(pubkey1);
        message.account_keys.push(pubkey1);
        message.header.num_required_signatures = NUM_SIG as u8;
        message.recent_blockhash = Hash::new_from_array(pubkey1.to_bytes());
        let mut tx = Transaction::new_unsigned(message);

        info!("message: {:?}", tx.message_data());
        info!("tx: {tx:?}");
        let sig = keypair1.try_sign_message(&tx.message_data()).unwrap();
        tx.signatures = vec![sig; NUM_SIG];

        let mut packet = BytesPacket::from_data(tx).unwrap();

        assert!(!verify_packet(
            &mut packet,
            false,
            SigverifyFeatures::default()
        ));

        packet.meta_mut().set_discard(false);
        let mut batches = generate_packet_batches(&packet, 1, 1);
        ed25519_verify(&mut batches);
        assert!(batches[0].first().unwrap().meta().discard());
    }

    #[test]
    fn test_large_sig_len() {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        // Make the signatures len huge
        data[0] = 0x7f;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(
            &mut packet,
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_really_large_sig_len() {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        // Make the signatures len huge
        data[0] = 0xff;
        data[1] = 0xff;
        data[2] = 0xff;
        data[3] = 0xff;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(
            &mut packet,
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_invalid_pubkey_len() {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        // make pubkey len huge
        const PUBKEY_OFFSET: usize =
            1 + core::mem::size_of::<Signature>() + core::mem::size_of::<MessageHeader>();
        data[PUBKEY_OFFSET] = 0x7f;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(
            &mut packet,
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_fee_payer_is_debitable() {
        let message = Message {
            header: MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 1,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![],
            recent_blockhash: Hash::default(),
            instructions: vec![],
        };
        let mut tx = Transaction::new_unsigned(message);
        tx.signatures = vec![Signature::default()];
        let mut packet = BytesPacket::from_data(tx).unwrap();
        assert!(!sigverify::verify_packet(
            &mut packet,
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_unsupported_version() {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        // Set message version to 2. V1 is supported by transaction-view, but
        // still explicitly feature-gated by sigverify.
        const MESSAGE_OFFSET: usize = 1 + core::mem::size_of::<Signature>();
        data[MESSAGE_OFFSET] = MESSAGE_VERSION_PREFIX + 2;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(
            &mut packet,
            false,
            SigverifyFeatures::default()
        ));
    }

    fn generate_bytes_packet_batches(
        packet: &BytesPacket,
        num_packets_per_batch: usize,
        num_batches: usize,
    ) -> Vec<BytesPacketBatch> {
        let batches: Vec<BytesPacketBatch> = (0..num_batches)
            .map(|_| {
                let mut packet_batch = BytesPacketBatch::with_capacity(num_packets_per_batch);
                for _ in 0..num_packets_per_batch {
                    packet_batch.push(packet.clone());
                }
                assert_eq!(packet_batch.len(), num_packets_per_batch);
                packet_batch
            })
            .collect();
        assert_eq!(batches.len(), num_batches);

        batches
    }

    fn generate_packet_batches(
        packet: &BytesPacket,
        num_packets_per_batch: usize,
        num_batches: usize,
    ) -> Vec<PacketBatch> {
        // generate packet vector
        let batches: Vec<PacketBatch> = (0..num_batches)
            .map(|_| {
                let mut packet_batch = BytesPacketBatch::with_capacity(num_packets_per_batch);
                for _ in 0..num_packets_per_batch {
                    packet_batch.push(packet.clone());
                }
                assert_eq!(packet_batch.len(), num_packets_per_batch);
                packet_batch.into()
            })
            .collect();
        assert_eq!(batches.len(), num_batches);

        batches
    }

    fn test_verify_n(n: usize, modify_data: bool) {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        // jumble some data to test failure
        if modify_data {
            data[20] = data[20].wrapping_add(10);
        }

        let packet = BytesPacket::from_bytes(None, Bytes::from(data));
        let mut batches = generate_packet_batches(&packet, n, 2);

        // verify packets
        ed25519_verify(&mut batches);

        // check result
        let should_discard = modify_data;
        assert!(
            batches
                .iter()
                .flat_map(|batch| batch.iter())
                .all(|p| p.meta().discard() == should_discard)
        );
    }

    fn ed25519_verify(batches: &mut [PacketBatch]) {
        let threadpool = threadpool_for_tests();
        let packet_count = sigverify::count_packets_in_batches(batches);
        sigverify::ed25519_verify(
            &threadpool,
            batches,
            false,
            packet_count,
            SigverifyFeatures::default(),
        );
    }

    #[test]
    fn test_verify_tampered_sig_len() {
        let mut tx = test_tx();
        // pretend malicious leader dropped a signature...
        tx.signatures.pop();
        let packet = BytesPacket::from_data(tx).unwrap();

        let mut batches = generate_packet_batches(&packet, 1, 1);

        // verify packets
        ed25519_verify(&mut batches);
        assert!(
            batches
                .iter()
                .flat_map(|batch| batch.iter())
                .all(|p| p.meta().discard())
        );
    }

    #[test]
    fn test_verify_zero() {
        test_verify_n(0, false);
    }

    #[test]
    fn test_verify_one() {
        test_verify_n(1, false);
    }

    #[test]
    fn test_verify_seventy_one() {
        test_verify_n(71, false);
    }

    #[test]
    fn test_verify_medium_pass() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE, false);
    }

    #[test]
    fn test_verify_large_pass() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE * 32, false);
    }

    #[test]
    fn test_verify_medium_fail() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE, true);
    }

    #[test]
    fn test_verify_large_fail() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE * 32, true);
    }

    #[test]
    fn test_verify_multisig() {
        agave_logger::setup();

        let tx = test_multisig_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        let n = 4;
        let num_batches = 3;
        let packet = BytesPacket::from_bytes(None, Bytes::from(data.clone()));
        let mut batches = generate_bytes_packet_batches(&packet, n, num_batches);

        data[40] = data[40].wrapping_add(8);
        let packet = BytesPacket::from_bytes(None, Bytes::from(data.clone()));

        batches[0].push(packet);

        // verify packets
        let mut batches: Vec<PacketBatch> = batches.into_iter().map(PacketBatch::from).collect();
        ed25519_verify(&mut batches);

        // check result
        let ref_ans = 1u8;
        let mut ref_vec = vec![vec![ref_ans; n]; num_batches];
        ref_vec[0].push(0u8);
        assert!(
            batches
                .iter()
                .flat_map(|batch| batch.iter())
                .zip(ref_vec.into_iter().flatten())
                .all(|(p, discard)| {
                    if discard == 0 {
                        p.meta().discard()
                    } else {
                        !p.meta().discard()
                    }
                })
        );
    }

    #[test]
    fn test_verify_fail() {
        test_verify_n(5, true);
    }

    #[test]
    fn test_is_simple_vote_transaction() {
        agave_logger::setup();
        let mut rng = rand::rng();

        // transfer tx is not
        {
            let mut tx = test_tx();
            tx.message.instructions[0].data = vec![1, 2, 3];
            let packet = BytesPacket::from_data(tx).unwrap();
            let view =
                SanitizedTransactionView::try_new_sanitized(packet.data(..).unwrap()).unwrap();
            assert!(!is_simple_vote_transaction_view(&view));
        }

        // single legacy vote tx is
        {
            let mut tx = new_test_vote_tx(&mut rng);
            tx.message.instructions[0].data = vec![1, 2, 3];
            let packet = BytesPacket::from_data(tx).unwrap();
            let view =
                SanitizedTransactionView::try_new_sanitized(packet.data(..).unwrap()).unwrap();
            assert!(is_simple_vote_transaction_view(&view));
        }

        // single versioned vote tx is not
        {
            let tx = new_test_vote_tx_v0();
            let packet = BytesPacket::from_data(tx).unwrap();

            let view =
                SanitizedTransactionView::try_new_sanitized(packet.data(..).unwrap()).unwrap();
            assert!(!is_simple_vote_transaction_view(&view));
            assert!(!packet.meta().is_simple_vote_tx());
        }

        // multiple mixed tx is not
        {
            let key = Keypair::new();
            let key1 = Pubkey::new_unique();
            let key2 = Pubkey::new_unique();
            let tx = Transaction::new_with_compiled_instructions(
                &[&key],
                &[key1, key2],
                Hash::default(),
                vec![solana_vote_program::id(), Pubkey::new_unique()],
                vec![
                    CompiledInstruction::new(3, &(), vec![0, 1]),
                    CompiledInstruction::new(4, &(), vec![0, 2]),
                ],
            );
            let packet = BytesPacket::from_data(tx).unwrap();
            let view =
                SanitizedTransactionView::try_new_sanitized(packet.data(..).unwrap()).unwrap();
            assert!(!is_simple_vote_transaction_view(&view));
        }

        // single legacy vote tx with extra (invalid) signature is not
        {
            let mut tx = new_test_vote_tx(&mut rng);
            tx.signatures.push(Signature::default());
            tx.message.header.num_required_signatures = 3;
            tx.message.instructions[0].data = vec![1, 2, 3];
            let packet = BytesPacket::from_data(tx).unwrap();
            let view =
                SanitizedTransactionView::try_new_sanitized(packet.data(..).unwrap()).unwrap();
            assert!(!is_simple_vote_transaction_view(&view));
        }
    }

    #[test]
    fn test_verify_packet_tx_v1() {
        let tx = test_tx_v1();
        let mut packet = BytesPacket::from_bytes(None, wincode::serialize(&tx).unwrap());

        assert!(verify_packet(
            &mut packet,
            false,
            v1_features(true, false, false)
        ));
    }

    /// X1 (external audit M3): an Ed25519-only v1 transaction carrying an
    /// auth instruction (junk entry) is dropped while re-key auth is off; with
    /// it on, its entry is verified (and the junk one fails).
    #[test]
    fn test_verify_packet_drops_unverified_rekey_auth() {
        let payer = Keypair::new();
        let mut data = vec![1u8, x1_mldsa_account::AUTH_VERSION, 0, 1];
        data.resize(
            x1_mldsa_account::AUTH_HEADER_SIZE + x1_mldsa_account::AUTH_ENTRY_SIZE,
            0,
        );
        let message = solana_message::v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[Instruction::new_with_bytes(
                x1_mldsa_account::id(),
                &data,
                vec![],
            )],
            Hash::new_unique(),
            solana_message::v1::TransactionConfig::empty(),
        )
        .unwrap();
        let tx = VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap();
        let bytes = wincode::serialize(&tx).unwrap();
        let features = |rekey: bool| SigverifyFeatures {
            enable_mldsa_accounts: true,
            enable_mldsa_account_rekey: rekey,
            ..v1_features(true, true, true)
        };
        for rekey in [false, true] {
            let mut packet = BytesPacket::from_bytes(None, Bytes::from(bytes.clone()));
            assert!(!verify_packet(&mut packet, false, features(rekey)));
        }
        // Without the auth instruction the same payer's transaction passes.
        let tx = test_tx_v1();
        let mut packet = BytesPacket::from_bytes(None, wincode::serialize(&tx).unwrap());
        assert!(verify_packet(&mut packet, false, features(false)));
    }

    /// X1: v1 transactions are dropped while v1 is not accepted
    /// (`FeatureSnapshot::accepts_tx_v1`).
    #[test]
    fn test_verify_packet_tx_v1_not_accepted() {
        let tx = test_tx_v1();
        let mut packet = BytesPacket::from_bytes(None, wincode::serialize(&tx).unwrap());

        assert!(!verify_packet(
            &mut packet,
            false,
            SigverifyFeatures::default()
        ));
        // The 8K gate alone does not accept v1.
        packet.meta_mut().set_discard(false);
        assert!(!verify_packet(
            &mut packet,
            false,
            v1_features(false, true, true)
        ));
    }

    #[test]
    fn test_verify_packet_tx_v1_no_signatures() {
        let mut tx = test_tx_v1();
        let VersionedMessage::V1(message) = &mut tx.message else {
            unreachable!()
        };

        message.header.num_required_signatures = 0;
        tx.signatures.clear();
        let data = wincode::serialize(&tx).unwrap();

        assert_matches!(
            SanitizedTransactionView::try_new_sanitized(data.as_slice()),
            Err(TransactionViewError::SanitizeError)
        );
        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!verify_packet(
            &mut packet,
            false,
            v1_features(true, true, true)
        ));
    }

    /// A signed v1 transaction of exactly `size` serialized bytes.
    fn signed_v1_tx_of_size(size: usize) -> Vec<u8> {
        let payer = Keypair::new();
        let program_id = Pubkey::new_unique();
        let build = |data_len: usize| {
            let instruction = Instruction::new_with_bytes(program_id, &vec![7u8; data_len], vec![]);
            let message = solana_message::v1::Message::try_compile_with_config(
                &payer.pubkey(),
                &[instruction],
                Hash::default(),
                solana_message::v1::TransactionConfig::empty(),
            )
            .unwrap();
            let tx =
                VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap();
            wincode::serialize(&tx).unwrap()
        };
        let overhead = build(512).len() - 512;
        let data = build(size - overhead);
        assert_eq!(data.len(), size);
        data
    }

    fn v1_features(enable_tx_v1: bool, large_8k: bool, large_12k: bool) -> SigverifyFeatures {
        SigverifyFeatures {
            enable_tx_v1,
            enable_tx_v1_8k: large_8k,
            enable_tx_v1_12k: large_12k,
            ..SigverifyFeatures::default()
        }
    }

    #[test_case(false, false, false, None; "v1_disabled")]
    #[test_case(false, true, true, None; "v1_disabled_large_on")]
    #[test_case(true, false, false, Some(4096); "v1_4k")]
    #[test_case(true, true, false, Some(8192); "v1_8k")]
    #[test_case(true, false, true, Some(12_288); "v1_12k_alone")]
    #[test_case(true, true, true, Some(12_288); "v1_8k_12k")]
    fn test_max_v1_transaction_size(
        v1: bool,
        large_8k: bool,
        large_12k: bool,
        expected: Option<usize>,
    ) {
        assert_eq!(
            v1_features(v1, large_8k, large_12k).max_v1_transaction_size(),
            expected
        );
    }

    // (size, enable_tx_v1, enable_tx_v1_8k, enable_tx_v1_12k, expected)
    #[test_case(4096, false, false, false, false; "v1_disabled")]
    #[test_case(4096, true, false, false, true; "4096_no_large_gate")]
    #[test_case(4097, true, false, false, false; "4097_no_large_gate")]
    #[test_case(4097, true, true, false, true; "4097_8k")]
    #[test_case(8192, true, true, false, true; "8192_8k")]
    #[test_case(8193, true, true, false, false; "8193_8k_only")]
    #[test_case(12_288, true, true, false, false; "12288_8k_only")]
    #[test_case(8193, true, true, true, true; "8193_12k")]
    #[test_case(12_288, true, true, true, true; "12288_12k")]
    #[test_case(12_288, true, false, true, true; "12288_12k_alone")]
    #[test_case(12_289, true, true, true, false; "12289_12k")]
    fn test_verify_packet_tx_v1_size(
        size: usize,
        v1: bool,
        large_8k: bool,
        large_12k: bool,
        expected: bool,
    ) {
        let mut packet = BytesPacket::from_bytes(None, Bytes::from(signed_v1_tx_of_size(size)));
        assert_eq!(
            verify_packet(&mut packet, false, v1_features(v1, large_8k, large_12k)),
            expected,
        );
    }

    #[test]
    fn test_verify_packet_legacy_size_unchanged_by_8k_gate() {
        // A legacy transaction over PACKET_DATA_SIZE is rejected even with
        // the 8K v1 limit in effect.
        let payer = Keypair::new();
        let ix = Instruction::new_with_bytes(Pubkey::new_unique(), &[7u8; 1200], vec![]);
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&payer.pubkey()),
            &[&payer],
            Hash::default(),
        );
        let data = wincode::serialize(&tx).unwrap();
        assert!(data.len() > solana_packet::PACKET_DATA_SIZE);
        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!verify_packet(
            &mut packet,
            false,
            v1_features(true, true, true)
        ));

        // Likewise v0.
        let message = solana_message::v0::Message::try_compile(
            &payer.pubkey(),
            &[Instruction::new_with_bytes(
                Pubkey::new_unique(),
                &[7u8; 1200],
                vec![],
            )],
            &[],
            Hash::default(),
        )
        .unwrap();
        let tx = VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap();
        let data = wincode::serialize(&tx).unwrap();
        assert!(data.len() > solana_packet::PACKET_DATA_SIZE);
        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!verify_packet(
            &mut packet,
            false,
            v1_features(true, true, true)
        ));
    }

    fn mldsa_transfer_tx() -> VersionedTransaction {
        let key = x1_mldsa_account::builder::MlDsaAccountKeypair::from_seed_44(&[5u8; 32]);
        x1_mldsa_account::builder::transfer(&key, &Pubkey::new_unique(), 42, Hash::default())
            .unwrap()
    }

    fn mldsa_87_transfer_tx() -> VersionedTransaction {
        let key = x1_mldsa_account::builder::MlDsaAccountKeypair::from_seed_87(&[6u8; 32]);
        x1_mldsa_account::builder::transfer(&key, &Pubkey::new_unique(), 42, Hash::default())
            .unwrap()
    }

    fn packet_of(tx: &VersionedTransaction) -> BytesPacket {
        BytesPacket::from_bytes(None, Bytes::from(wincode::serialize(tx).unwrap()))
    }

    /// X1 gap 5: an Ed25519 fee payer with a re-key auth entry. With
    /// `enable_mldsa_account_rekey` the entry's ML-DSA signature is verified
    /// (a corrupted one is dropped); without it the auth instruction of an
    /// Ed25519-only transaction is not verified here (the bank rejects it).
    #[test]
    fn test_rekey_auth_entries_are_verified_with_the_gate() {
        let payer = Keypair::new();
        let key = x1_mldsa_account::builder::MlDsaAccountKeypair::from_seed_44(&[7u8; 32]);
        let mut tx = x1_mldsa_account::builder::build_v1_rekeyed_transaction(
            &payer,
            &key,
            &[Instruction::new_with_bytes(
                Pubkey::new_unique(),
                &[1],
                vec![AccountMeta::new(payer.pubkey(), true)],
            )],
            &[],
            Hash::default(),
            solana_message::v1::TransactionConfig::empty(),
        )
        .unwrap();
        let rekey = SigverifyFeatures {
            enable_tx_v1: true,
            enable_mldsa_accounts: true,
            enable_mldsa_account_rekey: true,
            ..SigverifyFeatures::default()
        };
        assert!(rekey.mldsa_account_features().enable_rekey_auth);
        // Needs the accounts gate too.
        assert!(
            !SigverifyFeatures {
                enable_mldsa_accounts: false,
                ..rekey
            }
            .mldsa_account_features()
            .enable_rekey_auth
        );
        assert!(verify_packet(&mut packet_of(&tx), false, rekey));
        if let VersionedMessage::V1(message) = &mut tx.message {
            let auth = message.instructions.last_mut().unwrap();
            let last = auth.data.len() - 1;
            auth.data[last] ^= 1;
        }
        tx.signatures[0] = payer.sign_message(&tx.message.serialize());
        assert!(!verify_packet(&mut packet_of(&tx), false, rekey));
        let no_rekey = SigverifyFeatures {
            enable_mldsa_account_rekey: false,
            ..rekey
        };
        // External audit M3: without re-key auth such a transaction is
        // dropped (before, it passed on its Ed25519 signature alone).
        assert!(!verify_packet(&mut packet_of(&tx), false, no_rekey));
    }

    /// A native ML-DSA-44 transfer verifies with `enable_tx_v1_8k` on and
    /// off (it is under 4096 bytes).
    #[test_case(false; "8k_off")]
    #[test_case(true; "8k_on")]
    fn test_verify_packet_mldsa_signer_with_8k_gate(enable_tx_v1_8k: bool) {
        let tx = mldsa_transfer_tx();
        assert!(wincode::serialize(&tx).unwrap().len() <= solana_message::v1::MAX_TRANSACTION_SIZE);
        let features = SigverifyFeatures {
            enable_tx_v1: true,
            enable_tx_v1_8k,
            enable_tx_v1_12k: false,
            enable_mldsa_accounts: true,
            enable_mldsa_87: true,
            enable_mldsa_account_rekey: false,
            enable_tx_v2: false,
        };
        assert!(verify_packet(&mut packet_of(&tx), false, features));
    }

    /// X1 `enable_mldsa_87`: a native ML-DSA-87 transfer (7,487 bytes)
    /// verifies only with `enable_mldsa_87` and `enable_tx_v1_8k` both on;
    /// a native ML-DSA-44 transfer does not depend on either.
    // (enable_tx_v1_8k, enable_mldsa_87, expected_87)
    #[test_case(true, true, true; "8k_on_87_on")]
    #[test_case(true, false, false; "8k_on_87_off")]
    #[test_case(false, true, false; "8k_off_87_on")]
    #[test_case(false, false, false; "8k_off_87_off")]
    fn test_verify_packet_mldsa_87_signer(
        enable_tx_v1_8k: bool,
        enable_mldsa_87: bool,
        expected_87: bool,
    ) {
        let features = SigverifyFeatures {
            enable_tx_v1: true,
            enable_tx_v1_8k,
            enable_tx_v1_12k: false,
            enable_mldsa_accounts: true,
            enable_mldsa_87,
            enable_mldsa_account_rekey: false,
            enable_tx_v2: false,
        };
        let tx87 = mldsa_87_transfer_tx();
        assert_eq!(wincode::serialize(&tx87).unwrap().len(), 7487);
        assert_eq!(
            verify_packet(&mut packet_of(&tx87), false, features),
            expected_87
        );
        assert!(verify_packet(
            &mut packet_of(&mldsa_transfer_tx()),
            false,
            features
        ));
    }

    #[test]
    fn test_verify_packet_mldsa_87_signer_tampered() {
        let features = SigverifyFeatures {
            enable_tx_v1: true,
            enable_tx_v1_8k: true,
            enable_tx_v1_12k: false,
            enable_mldsa_accounts: true,
            enable_mldsa_87: true,
            enable_mldsa_account_rekey: false,
            enable_tx_v2: false,
        };
        let mut tx = mldsa_87_transfer_tx();
        if let VersionedMessage::V1(message) = &mut tx.message {
            message.instructions[0].data[4] ^= 1;
        }
        assert!(!verify_packet(&mut packet_of(&tx), false, features));
        // the accounts gate off rejects it too
        let off = SigverifyFeatures {
            enable_mldsa_accounts: false,
            ..features
        };
        assert!(!verify_packet(
            &mut packet_of(&mldsa_87_transfer_tx()),
            false,
            off
        ));
    }

    #[test_case(true, true, true; "mldsa_accounts_enabled")]
    #[test_case(true, false, false; "mldsa_accounts_disabled")]
    #[test_case(false, true, false; "tx_v1_disabled")]
    fn test_verify_packet_mldsa_signer(
        enable_tx_v1: bool,
        enable_mldsa_accounts: bool,
        expected: bool,
    ) {
        let features = SigverifyFeatures {
            enable_tx_v1,
            enable_mldsa_accounts,
            ..SigverifyFeatures::default()
        };
        assert_eq!(
            verify_packet(&mut packet_of(&mldsa_transfer_tx()), false, features),
            expected
        );
    }

    #[test]
    fn test_verify_packet_mldsa_signer_tampered() {
        let features = SigverifyFeatures {
            enable_tx_v1: true,
            enable_mldsa_accounts: true,
            ..SigverifyFeatures::default()
        };
        let mut tx = mldsa_transfer_tx();
        if let VersionedMessage::V1(message) = &mut tx.message {
            message.instructions[0].data[4] ^= 1;
        }
        let packet = packet_of(&tx);
        assert!(!verify_packet(&mut packet.clone(), false, features));

        // the batch API discards it too
        let mut batch = PacketBatch::from(BytesPacketBatch::from(vec![packet]));
        ed25519_verify_serial(&mut batch, false, features);
        assert_eq!(count_valid_packets(std::iter::once(&batch)), 0);
        let mut batch =
            PacketBatch::from(BytesPacketBatch::from(vec![
                packet_of(&mldsa_transfer_tx()),
            ]));
        ed25519_verify_serial(&mut batch, false, features);
        assert_eq!(count_valid_packets(std::iter::once(&batch)), 1);
    }

    /// `verify_transaction_view_signatures` (also used by RPC) verifies
    /// native ML-DSA signers under the given gates and Ed25519-only
    /// transactions regardless of them.
    #[test]
    fn test_verify_transaction_view_signatures_mldsa() {
        use x1_mldsa_account::AccountFeatures;
        let data = wincode::serialize(&mldsa_transfer_tx()).unwrap();
        let view = SanitizedTransactionView::try_new_sanitized(data.as_slice()).unwrap();
        assert!(verify_transaction_view_signatures(
            &view,
            AccountFeatures::all()
        ));
        assert!(!verify_transaction_view_signatures(
            &view,
            AccountFeatures::default()
        ));
        let data = wincode::serialize(&mldsa_87_transfer_tx()).unwrap();
        let view = SanitizedTransactionView::try_new_sanitized(data.as_slice()).unwrap();
        assert!(!verify_transaction_view_signatures(
            &view,
            AccountFeatures::new(true, false)
        ));
        assert!(verify_transaction_view_signatures(
            &view,
            AccountFeatures::all()
        ));
        let data = wincode::serialize(&test_tx()).unwrap();
        let view = SanitizedTransactionView::try_new_sanitized(data.as_slice()).unwrap();
        assert!(verify_transaction_view_signatures(
            &view,
            AccountFeatures::default()
        ));
    }

    use x1_mldsa_account::tx_v2::builder::{
        TypedMlDsaKeypair, TypedSigner, V2Transaction, build_v2_transaction,
    };

    fn v2_tx(signers: &[TypedSigner]) -> V2Transaction {
        let mut account_keys: Vec<Pubkey> = signers
            .iter()
            .map(|signer| signer.address().unwrap())
            .collect();
        account_keys.push(Pubkey::new_unique());
        let message = solana_message::v1::Message {
            header: MessageHeader {
                num_required_signatures: signers.len() as u8,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            config: solana_message::v1::TransactionConfig::empty(),
            lifetime_specifier: Hash::new_unique(),
            instructions: vec![CompiledInstruction {
                program_id_index: signers.len() as u8,
                accounts: vec![0],
                data: vec![1],
            }],
            account_keys,
        };
        build_v2_transaction(&message, signers).unwrap()
    }

    fn v2_packet(tx: &V2Transaction) -> BytesPacket {
        BytesPacket::from_bytes(None, Bytes::from(tx.serialize()))
    }

    fn v2_features(enable_tx_v2: bool, large: bool, enable_mldsa_87: bool) -> SigverifyFeatures {
        SigverifyFeatures {
            enable_tx_v2,
            enable_tx_v1_8k: large,
            enable_tx_v1_12k: large,
            enable_mldsa_87,
            ..SigverifyFeatures::default()
        }
    }

    fn v2_verifies(tx: &V2Transaction, features: SigverifyFeatures) -> bool {
        verify_packet(&mut v2_packet(tx), false, features)
    }

    #[test]
    fn test_verify_packet_v2_gate_and_signers() {
        let payer = Keypair::new();
        let first = TypedMlDsaKeypair::from_seed_44(&[1; 32]);
        let second = TypedMlDsaKeypair::from_seed_44(&[2; 32]);
        let ed25519 = TypedSigner::Ed25519(&payer);
        let first = TypedSigner::ml_dsa(&first).unwrap();
        let second = TypedSigner::ml_dsa(&second).unwrap();

        // (signers, needs `enable_tx_v1_8k`)
        let cases: [(&[TypedSigner], bool); 4] = [
            (&[ed25519], false),
            (&[first], false),
            (&[first, second], true),
            (&[ed25519, first], false),
        ];
        for (signers, needs_8k) in cases {
            let tx = v2_tx(signers);
            assert!(!v2_verifies(&tx, v2_features(false, true, true)));
            assert!(v2_verifies(&tx, v2_features(true, true, false)));
            assert_eq!(v2_verifies(&tx, v2_features(true, false, false)), !needs_8k);
            let mut packet = v2_packet(&tx);
            assert!(!verify_packet(
                &mut packet,
                true,
                v2_features(true, true, true)
            ));
            assert!(!packet.meta().is_simple_vote_tx());
        }
    }

    #[test]
    fn test_verify_packet_v2_mldsa_87_gate() {
        let key = TypedMlDsaKeypair::from_xi_87(&[3; 32]);
        let tx = v2_tx(&[TypedSigner::ml_dsa(&key).unwrap()]);
        assert!(v2_verifies(&tx, v2_features(true, true, true)));
        assert!(!v2_verifies(&tx, v2_features(true, true, false)));
        assert!(!v2_verifies(&tx, v2_features(true, false, true)));
        assert!(!v2_verifies(&tx, v2_features(false, true, true)));
        assert_eq!(tx.signatures[0].scheme, 0x80);
    }

    /// 0x03 is custom v1's ML-DSA-87 byte; v2 does not know it.
    #[test]
    fn test_verify_packet_v2_scheme_0x03_rejected() {
        let key = TypedMlDsaKeypair::from_xi_87(&[3; 32]);
        let mut tx = v2_tx(&[TypedSigner::ml_dsa(&key).unwrap()]);
        tx.signatures[0].scheme = 0x03;
        assert!(!v2_verifies(&tx, v2_features(true, true, true)));
    }

    /// An Ed25519-signed v2 transaction of exactly `size` serialized bytes.
    fn v2_tx_of_size(size: usize) -> V2Transaction {
        let payer = Keypair::new();
        let build = |data_len: usize| {
            let signer = TypedSigner::Ed25519(&payer);
            let message = solana_message::v1::Message {
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                config: solana_message::v1::TransactionConfig::empty(),
                lifetime_specifier: Hash::default(),
                instructions: vec![CompiledInstruction {
                    program_id_index: 1,
                    accounts: vec![0],
                    data: vec![7; data_len],
                }],
                account_keys: vec![signer.address().unwrap(), Pubkey::new_unique()],
            };
            build_v2_transaction(&message, &[signer]).unwrap()
        };
        let overhead = build(512).serialize().len() - 512;
        let tx = build(size - overhead);
        assert_eq!(tx.serialize().len(), size);
        tx
    }

    // (size, enable_tx_v1_8k, enable_tx_v1_12k, expected)
    #[test_case(4096, false, false, true; "4096_no_large_gate")]
    #[test_case(4097, false, false, false; "4097_no_large_gate")]
    #[test_case(8192, true, false, true; "8192_8k")]
    #[test_case(8193, true, false, false; "8193_8k_only")]
    #[test_case(12_288, true, false, false; "12288_8k_only")]
    #[test_case(8193, true, true, true; "8193_12k")]
    #[test_case(12_288, true, true, true; "12288_12k")]
    #[test_case(12_288, false, true, true; "12288_12k_alone")]
    #[test_case(12_289, true, true, false; "12289_12k")]
    fn test_verify_packet_v2_size(size: usize, large_8k: bool, large_12k: bool, expected: bool) {
        let tx = v2_tx_of_size(size);
        let features = SigverifyFeatures {
            enable_tx_v1_8k: large_8k,
            enable_tx_v1_12k: large_12k,
            ..v2_features(true, false, false)
        };
        assert_eq!(v2_verifies(&tx, features), expected);
    }

    #[test]
    fn test_verify_packet_v2_invalid_signatures() {
        let payer = Keypair::new();
        let key = TypedMlDsaKeypair::from_seed_44(&[4; 32]);
        let tx = v2_tx(&[
            TypedSigner::Ed25519(&payer),
            TypedSigner::ml_dsa(&key).unwrap(),
        ]);
        let features = v2_features(true, true, true);
        assert!(v2_verifies(&tx, features));
        for index in 0..2 {
            let mut bad = tx.clone();
            bad.signatures[index].signature[7] ^= 1;
            assert!(!v2_verifies(&bad, features));
        }
        // Public key and bump must derive the signer address.
        let mut bad = tx.clone();
        bad.signatures[1].public_key.as_mut().unwrap()[0] ^= 1;
        assert!(!v2_verifies(&bad, features));
        let mut bad = tx.clone();
        *bad.signatures[1].bump.as_mut().unwrap() ^= 1;
        assert!(!v2_verifies(&bad, features));
        // Changed message.
        let mut bad = tx;
        let last = bad.message_bytes.len() - 1;
        bad.message_bytes[last] ^= 1;
        assert!(!v2_verifies(&bad, features));
    }
}
