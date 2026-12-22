//! Native (off-curve) ML-DSA addresses as account owners and authorities:
//! durable nonce, stake (core-BPF program), BPF Loader Upgradeable, SPL Token /
//! Token-2022 and Associated Token Accounts.
//!
//! Every transaction is signed with real ML-DSA-44 / ML-DSA-87 keys, passes
//! full signature verification (`Bank::verify_transaction`) and is then
//! executed by the bank against the program binaries shipped in
//! `solana-program-binaries`.

#![allow(clippy::arithmetic_side_effects)]

use {
    agave_transaction_view::transaction_view::UnsanitizedTransactionView,
    bytes::Bytes,
    solana_account::{AccountSharedData, ReadableAccount, state_traits::StateMutWincode as _},
    solana_instruction::Instruction,
    solana_instruction_error::InstructionError,
    solana_keypair::Keypair,
    solana_leader_schedule::SlotLeader,
    solana_loader_v3_interface::{
        get_program_data_address, instruction as loader_instruction, state::UpgradeableLoaderState,
    },
    solana_message::{VersionedMessage, v1},
    solana_nonce::{state::State as NonceState, versions::Versions as NonceVersions},
    solana_pubkey::Pubkey,
    solana_rent::Rent,
    solana_runtime::{
        bank::{Bank, test_utils::goto_end_of_slot},
        bank_forks::BankForks,
        genesis_utils::{GenesisConfigInfo, activate_feature, create_genesis_config_with_leader},
    },
    solana_sdk_ids::{bpf_loader_upgradeable, system_program},
    solana_signature::Signature,
    solana_signer::Signer,
    solana_stake_interface::{
        instruction as stake_instruction,
        state::{Authorized, Delegation, Lockup, StakeAuthorize, StakeStateV2},
    },
    solana_svm_transaction::svm_message::SVMStaticMessage,
    solana_system_interface::instruction as system_instruction,
    solana_transaction::{TransactionVerificationMode, versioned::VersionedTransaction},
    solana_transaction_error::TransactionError,
    spl_associated_token_account_interface::{
        address::get_associated_token_address_with_program_id,
        instruction::{
            create_associated_token_account, create_associated_token_account_idempotent,
        },
    },
    spl_token_interface::instruction::{self as token_instruction, AuthorityType},
    std::sync::{Arc, RwLock},
    test_case::{test_case, test_matrix},
    x1_mldsa_account::{
        AUTH_HEADER_SIZE, SignerVerifyError,
        builder::{
            MlDsaAccountKeypair, build_v1_rekeyed_transaction, build_v1_transaction,
            new_unsigned_auth_instruction_for_scheme,
        },
        check_transaction_signatures, signature_slot, signing_payload,
    },
};

const LAMPORTS: u64 = 1_000_000_000_000;

fn config() -> v1::TransactionConfig {
    v1::TransactionConfig::empty()
        .with_compute_unit_limit(600_000)
        .with_loaded_accounts_data_size_limit(16 * 1024 * 1024)
}

/// A native ML-DSA key of `parameter_set`, checked to be off the Ed25519 curve.
fn mldsa(parameter_set: u8, seed: u8) -> MlDsaAccountKeypair {
    let key =
        MlDsaAccountKeypair::from_seed_with_parameter_set(parameter_set, &[seed; 32]).unwrap();
    assert!(!key.address().is_on_curve());
    key
}

struct Env {
    bank: Arc<Bank>,
    bank_forks: Arc<RwLock<BankForks>>,
    vote: Pubkey,
}

impl Env {
    /// A bank with the default feature set plus `opt_in` gates, the SPL and
    /// core-BPF (stake) programs, and `funded` system accounts.
    fn new(
        funded: &[Pubkey],
        opt_in: &[Pubkey],
        extra_accounts: Vec<(Pubkey, AccountSharedData)>,
    ) -> Self {
        let GenesisConfigInfo {
            mut genesis_config,
            voting_keypair,
            ..
        } = create_genesis_config_with_leader(
            1_000_000 * LAMPORTS,
            &Pubkey::new_from_array([201; 32]),
            LAMPORTS,
        );
        genesis_config.rent = Rent::default();
        let rent = genesis_config.rent.clone();
        for (address, account) in solana_program_binaries::spl_programs(&rent)
            .into_iter()
            .chain(solana_program_binaries::core_bpf_programs(&rent, |_| true))
        {
            genesis_config.add_account(address, account);
        }
        for address in funded {
            genesis_config.add_account(
                *address,
                AccountSharedData::new(100 * LAMPORTS, 0, &system_program::id()),
            );
        }
        for (address, account) in extra_accounts {
            genesis_config.add_account(address, account);
        }
        for feature_id in opt_in {
            activate_feature(&mut genesis_config, *feature_id);
        }
        let (bank, bank_forks) =
            Bank::new_for_tests(&genesis_config).wrap_with_bank_forks_for_tests();
        for feature_id in [
            agave_feature_set::enable_tx_v1::id(),
            agave_feature_set::enable_mldsa_accounts::id(),
            agave_feature_set::enable_mldsa_87::id(),
        ]
        .iter()
        .chain(opt_in)
        {
            assert!(bank.feature_set.is_active(feature_id), "{feature_id}");
        }
        let mut env = Self {
            bank,
            bank_forks,
            vote: voting_keypair.pubkey(),
        };
        env.next_slot();
        env
    }

    fn next_slot(&mut self) {
        let parent = self.bank.clone();
        let slot = parent.slot() + 1;
        goto_end_of_slot(parent.clone());
        self.bank = Bank::new_from_parent_with_bank_forks(
            self.bank_forks.as_ref(),
            parent,
            SlotLeader::default(),
            slot,
        );
    }

    /// Full signature verification (as RPC and the TPU), then execution.
    fn execute(&self, tx: VersionedTransaction) -> Result<(), TransactionError> {
        let view = UnsanitizedTransactionView::try_new_unsanitized(Bytes::from(
            wincode::serialize(&tx).unwrap(),
        ))
        .unwrap();
        let verified = self
            .bank
            .verify_transaction(view, TransactionVerificationMode::FullVerification)?;
        for (signature, key) in verified
            .signatures()
            .iter()
            .zip(verified.static_account_keys())
        {
            // An ML-DSA marker slot only ever belongs to an off-curve address.
            if x1_mldsa_account::slot_scheme(signature).is_some() {
                assert!(!key.is_on_curve());
            }
        }
        self.bank
            .try_process_entry_transactions(vec![tx])?
            .pop()
            .unwrap()
    }

    fn transaction(
        &self,
        payer: &MlDsaAccountKeypair,
        instructions: &[Instruction],
        cosigners: &[&dyn Signer],
    ) -> VersionedTransaction {
        build_v1_transaction(
            payer,
            instructions,
            cosigners,
            self.bank.last_blockhash(),
            config(),
        )
        .unwrap()
    }

    /// `payer` is the native ML-DSA fee payer (and usually the authority).
    fn send(
        &self,
        payer: &MlDsaAccountKeypair,
        instructions: &[Instruction],
        cosigners: &[&dyn Signer],
    ) -> Result<(), TransactionError> {
        self.execute(self.transaction(payer, instructions, cosigners))
    }

    fn balance(&self, address: &Pubkey) -> u64 {
        self.bank.get_balance(address)
    }

    fn data(&self, address: &Pubkey) -> Vec<u8> {
        self.bank.get_account(address).unwrap().data().to_vec()
    }
}

/// A v1 transaction whose fee payer is the Ed25519 key `payer` and whose
/// native ML-DSA signer is `authority`, not the fee payer.
fn build_with_mldsa_authority(
    payer: &Keypair,
    authority: &MlDsaAccountKeypair,
    instructions: &[Instruction],
    blockhash: solana_hash::Hash,
) -> VersionedTransaction {
    let compile = |signer_index: u8| {
        let mut all = instructions.to_vec();
        let auth = new_unsigned_auth_instruction_for_scheme(
            signer_index,
            authority.scheme(),
            authority.public_key(),
        );
        all.push(auth);
        v1::Message::try_compile_with_config(&payer.pubkey(), &all, blockhash, config()).unwrap()
    };
    let index = compile(0)
        .account_keys
        .iter()
        .position(|key| *key == authority.address())
        .unwrap();
    let mut message = compile(u8::try_from(index).unwrap());
    assert!(index > 0 && index < usize::from(message.header.num_required_signatures));
    let payload = signing_payload(&VersionedMessage::V1(message.clone()).serialize()).unwrap();
    let mldsa_signature = authority.sign(&payload).unwrap();
    let start = AUTH_HEADER_SIZE + 2 + authority.public_key().len();
    message.instructions.last_mut().unwrap().data[start..start + mldsa_signature.len()]
        .copy_from_slice(&mldsa_signature);
    let message = VersionedMessage::V1(message);
    let mut signatures =
        vec![Signature::default(); usize::from(message.header().num_required_signatures)];
    signatures[0] = payer.sign_message(&message.serialize());
    signatures[index] = signature_slot(authority.scheme(), &mldsa_signature);
    VersionedTransaction {
        signatures,
        message,
    }
}

/// `tx` (from `build_with_mldsa_authority`) with the public key and signature
/// of its auth entry replaced, the marker slot at `index` committing to that
/// signature and the fee payer's Ed25519 signature redone.
fn with_authority_entry(
    tx: &VersionedTransaction,
    payer: &Keypair,
    index: usize,
    key: &MlDsaAccountKeypair,
    signature: &[u8],
) -> VersionedTransaction {
    let mut tx = tx.clone();
    let VersionedMessage::V1(message) = &mut tx.message else {
        panic!("v1 transaction");
    };
    let data = &mut message.instructions.last_mut().unwrap().data;
    let start = AUTH_HEADER_SIZE + 2;
    let public_key_end = start + key.public_key().len();
    data[start..public_key_end].copy_from_slice(key.public_key());
    data[public_key_end..].copy_from_slice(signature);
    tx.signatures[0] = payer.sign_message(&tx.message.serialize());
    tx.signatures[index] = signature_slot(key.scheme(), signature);
    tx
}

/// Why the signature verifier accepts or refuses `tx` (the bank reports every
/// refusal as `SignatureFailure`).
fn verifier_result(env: &Env, tx: &VersionedTransaction) -> Result<(), SignerVerifyError> {
    check_transaction_signatures(
        &tx.message.serialize(),
        &tx.signatures,
        tx.message.static_account_keys(),
        env.bank.mldsa_account_features(),
    )
}

fn instruction_error(index: u8, error: InstructionError) -> Result<(), TransactionError> {
    Err(TransactionError::InstructionError(index, error))
}

// ---------------------------------------------------------------------------
// 1. Durable nonce
// ---------------------------------------------------------------------------

fn nonce_authority_and_hash(env: &Env, nonce: &Pubkey) -> (Pubkey, solana_hash::Hash) {
    let versions: NonceVersions = wincode::deserialize(&env.data(nonce)).unwrap();
    match versions.state() {
        NonceState::Initialized(data) => (data.authority, data.blockhash()),
        NonceState::Uninitialized => panic!("uninitialized nonce account"),
    }
}

/// A durable-nonce transaction: `advance_nonce_account` first, the stored
/// nonce as the blockhash.
fn durable(
    env: &Env,
    nonce: &Pubkey,
    authority: &MlDsaAccountKeypair,
    to: &Pubkey,
    lamports: u64,
) -> VersionedTransaction {
    let (_, hash) = nonce_authority_and_hash(env, nonce);
    build_v1_transaction(
        authority,
        &[
            system_instruction::advance_nonce_account(nonce, &authority.address()),
            system_instruction::transfer(&authority.address(), to, lamports),
        ],
        &[],
        hash,
        config(),
    )
    .unwrap()
}

#[test_case(44; "mldsa44")]
#[test_case(87; "mldsa87")]
fn test_offcurve_durable_nonce_authority(parameter_set: u8) {
    let authority = mldsa(parameter_set, 1);
    let next = mldsa(parameter_set, 2);
    let nonce = Keypair::new();
    let mut env = Env::new(&[authority.address(), next.address()], &[], vec![]);
    let destination = Pubkey::new_unique();

    // Create and initialize with the off-curve address as authority.
    env.send(
        &authority,
        &system_instruction::create_nonce_account(
            &authority.address(),
            &nonce.pubkey(),
            &authority.address(),
            LAMPORTS,
        ),
        &[&nonce],
    )
    .unwrap();
    let (stored, first_hash) = nonce_authority_and_hash(&env, &nonce.pubkey());
    assert_eq!(stored, authority.address());

    // A durable-nonce transaction, its blockhash no longer recent.
    env.next_slot();
    let tx = durable(&env, &nonce.pubkey(), &authority, &destination, LAMPORTS);
    assert_ne!(*tx.message.recent_blockhash(), env.bank.last_blockhash());
    env.execute(tx.clone()).unwrap();
    assert_eq!(env.balance(&destination), LAMPORTS);
    let (_, second_hash) = nonce_authority_and_hash(&env, &nonce.pubkey());
    assert_ne!(second_hash, first_hash);
    // The same transaction cannot run again.
    env.next_slot();
    // The stored nonce has moved on, so it is no longer a usable blockhash.
    assert_eq!(env.execute(tx), Err(TransactionError::BlockhashNotFound));
    assert_eq!(env.balance(&destination), LAMPORTS);

    // Authorize: hand the nonce to a second off-curve address.
    env.send(
        &authority,
        &[system_instruction::authorize_nonce_account(
            &nonce.pubkey(),
            &authority.address(),
            &next.address(),
        )],
        &[],
    )
    .unwrap();
    assert_eq!(
        nonce_authority_and_hash(&env, &nonce.pubkey()).0,
        next.address()
    );
    env.next_slot();
    assert_eq!(
        env.send(
            &authority,
            &[system_instruction::advance_nonce_account(
                &nonce.pubkey(),
                &authority.address(),
            )],
            &[],
        ),
        instruction_error(0, InstructionError::MissingRequiredSignature)
    );
    env.execute(durable(&env, &nonce.pubkey(), &next, &destination, 5))
        .unwrap();
    assert_eq!(env.balance(&destination), LAMPORTS + 5);

    // Withdraw everything with the new authority.
    env.next_slot();
    env.send(
        &next,
        &[system_instruction::withdraw_nonce_account(
            &nonce.pubkey(),
            &next.address(),
            &destination,
            LAMPORTS,
        )],
        &[],
    )
    .unwrap();
    assert_eq!(env.balance(&nonce.pubkey()), 0);
}

#[test_case(44; "mldsa44")]
#[test_case(87; "mldsa87")]
fn test_offcurve_nonce_authority_not_fee_payer(parameter_set: u8) {
    let authority = mldsa(parameter_set, 3);
    let payer = Keypair::new();
    let nonce = Keypair::new();
    let mut env = Env::new(&[authority.address(), payer.pubkey()], &[], vec![]);
    env.send(
        &authority,
        &system_instruction::create_nonce_account(
            &authority.address(),
            &nonce.pubkey(),
            &authority.address(),
            LAMPORTS,
        ),
        &[&nonce],
    )
    .unwrap();
    env.next_slot();
    let (_, before) = nonce_authority_and_hash(&env, &nonce.pubkey());
    let tx = build_with_mldsa_authority(
        &payer,
        &authority,
        &[system_instruction::advance_nonce_account(
            &nonce.pubkey(),
            &authority.address(),
        )],
        env.bank.last_blockhash(),
    );
    let index = 1;
    assert_eq!(tx.message.static_account_keys()[index], authority.address());
    assert_eq!(verifier_result(&env, &tx), Ok(()));
    // A forged ML-DSA signature (one bit flipped), with the marker slot and the
    // fee payer's Ed25519 signature redone to match it: only the ML-DSA
    // verification itself refuses it.
    let mut forged_signature = authority
        .sign(&signing_payload(&tx.message.serialize()).unwrap())
        .unwrap();
    forged_signature[0] ^= 1;
    let forged = with_authority_entry(&tx, &payer, index, &authority, &forged_signature);
    assert_eq!(
        verifier_result(&env, &forged),
        Err(SignerVerifyError::MlDsaFailure(1))
    );
    assert_eq!(env.execute(forged), Err(TransactionError::SignatureFailure));
    // A valid signature by another ML-DSA key, in the authority's name.
    let other = mldsa(parameter_set, 5);
    let mut swapped = with_authority_entry(&tx, &payer, index, &other, &forged_signature);
    let other_signature = other
        .sign(&signing_payload(&swapped.message.serialize()).unwrap())
        .unwrap();
    swapped = with_authority_entry(&swapped, &payer, index, &other, &other_signature);
    assert_eq!(
        verifier_result(&env, &swapped),
        Err(SignerVerifyError::AddressMismatch(1))
    );
    assert_eq!(
        env.execute(swapped),
        Err(TransactionError::SignatureFailure)
    );
    assert_eq!(nonce_authority_and_hash(&env, &nonce.pubkey()).1, before);
    env.execute(tx).unwrap();
    assert_ne!(nonce_authority_and_hash(&env, &nonce.pubkey()).1, before);
}

/// A re-keyed Ed25519 address keeps being the nonce authority under the
/// sunset, with the committed ML-DSA key added to its Ed25519 signature.
#[test]
fn test_rekeyed_address_durable_nonce_authority_under_sunset() {
    use {
        x1_mldsa_pq::rekey::{RekeyRecord, rekey_commitment},
        x1_mldsa_rekey_program::{RECORD_SIZE, RecordAccount, record_address},
    };
    let owner = Keypair::new();
    assert!(owner.pubkey().is_on_curve());
    let key = mldsa(44, 4);
    let record = RecordAccount {
        record: RekeyRecord {
            address: owner.pubkey(),
            parameter_set: 44,
            commitment: rekey_commitment(44, key.public_key()),
            registered_slot: 0,
        },
        sequence: 0,
    };
    let mut record_account = AccountSharedData::new(
        Rent::default().minimum_balance(RECORD_SIZE),
        RECORD_SIZE,
        &x1_mldsa_rekey_program::id(),
    );
    record_account.set_data_from_slice(&record.encode());
    let nonce = Keypair::new();
    let nonce_account = AccountSharedData::new_data(
        LAMPORTS,
        &NonceVersions::new(NonceState::Initialized(solana_nonce::state::Data::new(
            owner.pubkey(),
            solana_nonce::state::DurableNonce::default(),
            5_000,
        ))),
        &system_program::id(),
    )
    .unwrap();
    let mut env = Env::new(
        &[owner.pubkey()],
        &[
            agave_feature_set::enable_mldsa_account_rekey::id(),
            agave_feature_set::require_mldsa_rekey_signature::id(),
        ],
        vec![
            (record_address(&owner.pubkey()).0, record_account),
            (nonce.pubkey(), nonce_account),
        ],
    );
    env.next_slot();
    let (_, hash) = nonce_authority_and_hash(&env, &nonce.pubkey());
    // `prove` puts the record in the account list, which the sunset check needs.
    let instructions = [
        system_instruction::advance_nonce_account(&nonce.pubkey(), &owner.pubkey()),
        x1_mldsa_rekey_program::prove(&owner.pubkey()),
    ];
    let ed25519_only = VersionedTransaction::try_new(
        VersionedMessage::V1(
            v1::Message::try_compile_with_config(&owner.pubkey(), &instructions, hash, config())
                .unwrap(),
        ),
        &[&owner],
    )
    .unwrap();
    assert_eq!(
        env.execute(ed25519_only),
        Err(TransactionError::SignatureFailure)
    );
    let rekeyed =
        build_v1_rekeyed_transaction(&owner, &key, &instructions, &[], hash, config()).unwrap();
    env.execute(rekeyed).unwrap();
    assert_ne!(nonce_authority_and_hash(&env, &nonce.pubkey()).1, hash);
}

// ---------------------------------------------------------------------------
// 2. Stake (core-BPF stake program)
// ---------------------------------------------------------------------------

fn stake_authorities(env: &Env, stake: &Pubkey) -> Authorized {
    let state: StakeStateV2 = wincode::deserialize(&env.data(stake)).unwrap();
    match state {
        StakeStateV2::Initialized(meta) => meta.authorized,
        StakeStateV2::Stake(meta, ..) => meta.authorized,
        state => panic!("{state:?}"),
    }
}

fn delegation(env: &Env, stake: &Pubkey) -> Delegation {
    match wincode::deserialize(&env.data(stake)).unwrap() {
        StakeStateV2::Stake(_, stake, _) => stake.delegation,
        state => panic!("{state:?}"),
    }
}

#[test_matrix([44, 87], [false, true])]
fn test_offcurve_stake_authorities(parameter_set: u8, require_mldsa_stake_authority: bool) {
    let owner = mldsa(parameter_set, 11);
    let next = mldsa(parameter_set, 12);
    let gate = [agave_feature_set::require_mldsa_stake_authority::id()];
    let mut env = Env::new(
        &[owner.address(), next.address()],
        if require_mldsa_stake_authority {
            &gate
        } else {
            &[]
        },
        vec![],
    );
    // A seed address of the off-curve base: no extra signer needed.
    let stake =
        Pubkey::create_with_seed(&owner.address(), "stake", &solana_sdk_ids::stake::id()).unwrap();
    env.send(
        &owner,
        &stake_instruction::create_account_with_seed(
            &owner.address(),
            &stake,
            &owner.address(),
            "stake",
            &Authorized::auto(&owner.address()),
            &Lockup::default(),
            10 * LAMPORTS,
        ),
        &[],
    )
    .unwrap();
    assert_eq!(
        stake_authorities(&env, &stake),
        Authorized::auto(&owner.address())
    );

    env.send(
        &owner,
        &[stake_instruction::delegate_stake(
            &stake,
            &owner.address(),
            &env.vote,
        )],
        &[],
    )
    .unwrap();
    assert_eq!(delegation(&env, &stake).voter_pubkey, env.vote);
    assert_eq!(delegation(&env, &stake).deactivation_epoch, u64::MAX);
    env.send(
        &owner,
        &[stake_instruction::deactivate_stake(
            &stake,
            &owner.address(),
        )],
        &[],
    )
    .unwrap();
    assert_ne!(delegation(&env, &stake).deactivation_epoch, u64::MAX);

    // Staker, then withdrawer, move to a second off-curve address.
    env.next_slot();
    env.send(
        &owner,
        &[
            stake_instruction::authorize(
                &stake,
                &owner.address(),
                &next.address(),
                StakeAuthorize::Staker,
                None,
            ),
            stake_instruction::authorize(
                &stake,
                &owner.address(),
                &next.address(),
                StakeAuthorize::Withdrawer,
                None,
            ),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(
        stake_authorities(&env, &stake),
        Authorized::auto(&next.address())
    );

    // The old authority is refused by the stake program.
    let destination = Pubkey::new_unique();
    assert_eq!(
        env.send(
            &owner,
            &[stake_instruction::withdraw(
                &stake,
                &owner.address(),
                &destination,
                LAMPORTS,
                None,
            )],
            &[],
        ),
        instruction_error(0, InstructionError::MissingRequiredSignature)
    );
    env.send(
        &next,
        &[stake_instruction::delegate_stake(
            &stake,
            &next.address(),
            &env.vote,
        )],
        &[],
    )
    .unwrap();
    assert_eq!(delegation(&env, &stake).voter_pubkey, env.vote);
    assert_eq!(delegation(&env, &stake).deactivation_epoch, u64::MAX);
    env.send(
        &next,
        &[stake_instruction::deactivate_stake(&stake, &next.address())],
        &[],
    )
    .unwrap();
    assert_ne!(delegation(&env, &stake).deactivation_epoch, u64::MAX);
    env.next_slot();
    let lamports = env.balance(&stake);
    env.send(
        &next,
        &[stake_instruction::withdraw(
            &stake,
            &next.address(),
            &destination,
            lamports,
            None,
        )],
        &[],
    )
    .unwrap();
    assert_eq!(env.balance(&destination), lamports);
    assert_eq!(env.balance(&stake), 0);
}

/// `AuthorizeChecked` needs the new authority's signature too. Ed25519 to
/// ML-DSA works (one ML-DSA signer); ML-DSA to a different ML-DSA key needs two
/// ML-DSA signers, which a transaction cannot carry. Runs without
/// `require_mldsa_stake_authority`: under it an Ed25519 authority cannot sign.
#[test_case(44; "mldsa44")]
#[test_case(87; "mldsa87")]
fn test_offcurve_stake_authorize_checked(parameter_set: u8) {
    let owner = mldsa(parameter_set, 13);
    let next = mldsa(parameter_set, 14);
    let ed25519 = Keypair::new();
    let stake = Keypair::new();
    let env = Env::new(&[owner.address(), ed25519.pubkey()], &[], vec![]);
    env.send(
        &owner,
        &stake_instruction::create_account(
            &owner.address(),
            &stake.pubkey(),
            &Authorized::auto(&ed25519.pubkey()),
            &Lockup::default(),
            10 * LAMPORTS,
        ),
        &[&stake],
    )
    .unwrap();
    // Ed25519 pays and is the current authority; the new off-curve authority
    // co-signs with ML-DSA.
    for role in [StakeAuthorize::Staker, StakeAuthorize::Withdrawer] {
        let ix = stake_instruction::authorize_checked(
            &stake.pubkey(),
            &ed25519.pubkey(),
            &owner.address(),
            role,
            None,
        );
        env.execute(build_with_mldsa_authority(
            &ed25519,
            &owner,
            &[ix],
            env.bank.last_blockhash(),
        ))
        .unwrap();
    }
    assert_eq!(
        stake_authorities(&env, &stake.pubkey()),
        Authorized::auto(&owner.address())
    );

    // Two ML-DSA signers: an auth instruction with both entries is not a
    // valid one, so there is no payload to sign and the transaction does not
    // verify.
    let ix = stake_instruction::authorize_checked(
        &stake.pubkey(),
        &owner.address(),
        &next.address(),
        StakeAuthorize::Staker,
        None,
    );
    let mut auth = new_unsigned_auth_instruction_for_scheme(0, owner.scheme(), owner.public_key());
    let second = new_unsigned_auth_instruction_for_scheme(1, next.scheme(), next.public_key());
    auth.data[0] = 2;
    auth.data
        .extend_from_slice(&second.data[AUTH_HEADER_SIZE..]);
    let message = VersionedMessage::V1(
        v1::Message::try_compile_with_config(
            &owner.address(),
            &[ix, auth],
            env.bank.last_blockhash(),
            config(),
        )
        .unwrap(),
    );
    assert_eq!(message.header().num_required_signatures, 2);
    assert_eq!(message.static_account_keys()[1], next.address());
    assert!(signing_payload(&message.serialize()).is_err());
    let two_signers = VersionedTransaction {
        signatures: vec![
            signature_slot(owner.scheme(), &[1; 64]),
            signature_slot(next.scheme(), &[2; 64]),
        ],
        message,
    };
    assert_eq!(
        verifier_result(&env, &two_signers),
        Err(SignerVerifyError::MalformedAuthData)
    );
    // The bank checks the size first: two ML-DSA-87 entries exceed 8192 bytes.
    let expected = if parameter_set == 44 {
        TransactionError::SignatureFailure
    } else {
        TransactionError::SanitizeFailure
    };
    assert_eq!(env.execute(two_signers), Err(expected));
    assert_eq!(
        stake_authorities(&env, &stake.pubkey()),
        Authorized::auto(&owner.address())
    );
}

// ---------------------------------------------------------------------------
// 3. BPF Loader Upgradeable
// ---------------------------------------------------------------------------

fn elf(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../programs/bpf_loader/test_elfs/out/{name}.so",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn upgrade_authority(env: &Env, program: &Pubkey) -> (u64, Option<Pubkey>) {
    let data = env.data(&get_program_data_address(program));
    let metadata = UpgradeableLoaderState::size_of_programdata_metadata();
    match wincode::deserialize(&data[..metadata]).unwrap() {
        UpgradeableLoaderState::ProgramData {
            slot,
            upgrade_authority_address,
        } => (slot, upgrade_authority_address),
        state => panic!("{state:?}"),
    }
}

#[test_case(44; "mldsa44")]
#[test_case(87; "mldsa87")]
fn test_offcurve_upgrade_authority(parameter_set: u8) {
    let authority = mldsa(parameter_set, 21);
    let next = mldsa(parameter_set, 22);
    let ed25519 = Keypair::new();
    let program = Pubkey::new_unique();
    let initial_elf = elf("noop_aligned");
    let new_elf = elf("sbpfv3_return_ok");
    assert!(new_elf.len() <= initial_elf.len());
    let program_accounts = solana_program_binaries::bpf_loader_upgradeable_program_accounts(
        &program,
        &initial_elf,
        &ed25519.pubkey(),
        &Rent::default(),
    )
    .map(|(address, account)| (address, AccountSharedData::from(account)));
    let mut env = Env::new(
        &[authority.address(), next.address(), ed25519.pubkey()],
        &[],
        program_accounts.to_vec(),
    );

    // SetAuthorityChecked, Ed25519 -> off-curve: the new authority pays and
    // signs with ML-DSA, the current one co-signs.
    env.send(
        &authority,
        &[loader_instruction::set_upgrade_authority_checked(
            &program,
            &ed25519.pubkey(),
            &authority.address(),
        )],
        &[&ed25519],
    )
    .unwrap();
    assert_eq!(
        upgrade_authority(&env, &program).1,
        Some(authority.address())
    );

    // A buffer whose authority is the off-curve address, written by it.
    let buffer = Keypair::new();
    let buffer_lamports = Rent::default().minimum_balance(
        UpgradeableLoaderState::size_of_programdata(initial_elf.len()),
    );
    env.send(
        &authority,
        &loader_instruction::create_buffer(
            &authority.address(),
            &buffer.pubkey(),
            &authority.address(),
            buffer_lamports,
            new_elf.len(),
        )
        .unwrap(),
        &[&buffer],
    )
    .unwrap();
    for (i, chunk) in new_elf.chunks(400).enumerate() {
        env.send(
            &authority,
            &[loader_instruction::write(
                &buffer.pubkey(),
                &authority.address(),
                u32::try_from(i * 400).unwrap(),
                chunk.to_vec(),
            )],
            &[],
        )
        .unwrap();
    }

    // Upgrade, gated on the off-curve upgrade authority.
    env.next_slot();
    let spill = Pubkey::new_unique();
    env.send(
        &authority,
        &[loader_instruction::upgrade(
            &program,
            &buffer.pubkey(),
            &authority.address(),
            &spill,
        )],
        &[],
    )
    .unwrap();
    assert_eq!(upgrade_authority(&env, &program).0, env.bank.slot());
    let metadata = UpgradeableLoaderState::size_of_programdata_metadata();
    assert_eq!(
        env.data(&get_program_data_address(&program))[metadata..][..new_elf.len()],
        new_elf[..]
    );
    env.next_slot();
    env.send(
        &authority,
        &[Instruction::new_with_bytes(program, &[], vec![])],
        &[],
    )
    .unwrap();

    // SetAuthority (unchecked) to a second off-curve address.
    env.send(
        &authority,
        &[loader_instruction::set_upgrade_authority(
            &program,
            &authority.address(),
            Some(&next.address()),
        )],
        &[],
    )
    .unwrap();
    assert_eq!(upgrade_authority(&env, &program).1, Some(next.address()));
    env.next_slot();
    let close = |current: &Pubkey| {
        loader_instruction::close_any(
            &get_program_data_address(&program),
            &spill,
            Some(current),
            Some(&program),
        )
    };
    assert_eq!(
        env.send(&authority, &[close(&authority.address())], &[]),
        instruction_error(0, InstructionError::IncorrectAuthority)
    );
    let before = env.balance(&spill);
    env.send(&next, &[close(&next.address())], &[]).unwrap();
    assert!(env.balance(&spill) > before);
    assert_eq!(env.balance(&get_program_data_address(&program)), 0);
    assert_eq!(
        env.bank.get_account(&program).unwrap().owner(),
        &bpf_loader_upgradeable::id()
    );
    // The closed program can no longer be invoked.
    env.next_slot();
    assert_eq!(
        env.send(
            &next,
            &[Instruction::new_with_bytes(program, &[], vec![])],
            &[],
        ),
        instruction_error(0, InstructionError::UnsupportedProgramId)
    );
}

// ---------------------------------------------------------------------------
// 4 and 5. SPL Token, Token-2022 and Associated Token Accounts
// ---------------------------------------------------------------------------

/// `spl-token-interface` builds for the Token program only; Token-2022 takes
/// the same base instructions.
fn on(token_program: &Pubkey, mut instruction: Instruction) -> Instruction {
    instruction.program_id = *token_program;
    instruction
}

fn token_amount(env: &Env, account: &Pubkey) -> u64 {
    u64::from_le_bytes(env.data(account)[64..72].try_into().unwrap())
}

fn token_owner(env: &Env, account: &Pubkey) -> Pubkey {
    Pubkey::new_from_array(env.data(account)[32..64].try_into().unwrap())
}

#[test_matrix(
    [44, 87],
    [spl_generic_token::token::id(), spl_generic_token::token_2022::id()]
)]
fn test_offcurve_spl_token_and_ata(parameter_set: u8, token_program: Pubkey) {
    const BASE: Pubkey = spl_token_interface::ID;
    let tp = &token_program;
    let owner = mldsa(parameter_set, 31);
    let other = mldsa(parameter_set, 32);
    let mint = Keypair::new();
    let env = Env::new(&[owner.address(), other.address()], &[], vec![]);
    let o = owner.address();
    let d = other.address();

    // Mint with off-curve mint and freeze authorities.
    let mint_len = 82;
    env.send(
        &owner,
        &[
            system_instruction::create_account(
                &o,
                &mint.pubkey(),
                Rent::default().minimum_balance(mint_len),
                mint_len as u64,
                tp,
            ),
            on(
                tp,
                token_instruction::initialize_mint2(&BASE, &mint.pubkey(), &o, Some(&o), 6)
                    .unwrap(),
            ),
        ],
        &[&mint],
    )
    .unwrap();

    // ATA derivation: a PDA of the ATA program, for any 32-byte owner.
    let ata_of =
        |wallet: &Pubkey| get_associated_token_address_with_program_id(wallet, &mint.pubkey(), tp);
    let (ata, other_ata) = (ata_of(&o), ata_of(&d));
    assert_eq!(
        ata,
        Pubkey::find_program_address(
            &[o.as_ref(), tp.as_ref(), mint.pubkey().as_ref()],
            &spl_generic_token::associated_token_account::id(),
        )
        .0
    );
    env.send(
        &owner,
        &[
            create_associated_token_account(&o, &o, &mint.pubkey(), tp),
            create_associated_token_account_idempotent(&o, &d, &mint.pubkey(), tp),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(token_owner(&env, &ata), o);
    assert_eq!(token_owner(&env, &other_ata), d);

    // Mint authority.
    let mint_to = |authority: &Pubkey, amount| {
        on(
            tp,
            token_instruction::mint_to(&BASE, &mint.pubkey(), &ata, authority, &[], amount)
                .unwrap(),
        )
    };
    env.send(&owner, &[mint_to(&o, 1_000)], &[]).unwrap();
    assert_eq!(token_amount(&env, &ata), 1_000);

    // Token account owner.
    let transfer = |from: &Pubkey, to: &Pubkey, authority: &Pubkey, amount| {
        on(
            tp,
            token_instruction::transfer_checked(
                &BASE,
                from,
                &mint.pubkey(),
                to,
                authority,
                &[],
                amount,
                6,
            )
            .unwrap(),
        )
    };
    env.send(&owner, &[transfer(&ata, &other_ata, &o, 100)], &[])
        .unwrap();
    assert_eq!(token_amount(&env, &other_ata), 100);
    // Someone else's off-curve address cannot move it (token OwnerMismatch).
    assert_eq!(
        env.send(&other, &[transfer(&ata, &other_ata, &d, 1)], &[]),
        instruction_error(0, InstructionError::Custom(4))
    );

    // Delegate / transfer authority.
    env.send(
        &owner,
        &[on(
            tp,
            token_instruction::approve_checked(&BASE, &ata, &mint.pubkey(), &d, &o, &[], 80, 6)
                .unwrap(),
        )],
        &[],
    )
    .unwrap();
    env.send(&other, &[transfer(&ata, &other_ata, &d, 50)], &[])
        .unwrap();
    assert_eq!(token_amount(&env, &other_ata), 150);
    env.send(
        &owner,
        &[on(
            tp,
            token_instruction::revoke(&BASE, &ata, &o, &[]).unwrap(),
        )],
        &[],
    )
    .unwrap();
    // 30 were still delegated: the revoked delegate is refused (OwnerMismatch).
    assert_eq!(
        env.send(&other, &[transfer(&ata, &other_ata, &d, 2)], &[]),
        instruction_error(0, InstructionError::Custom(4))
    );

    // Freeze authority.
    let freeze = on(
        tp,
        token_instruction::freeze_account(&BASE, &other_ata, &mint.pubkey(), &o, &[]).unwrap(),
    );
    env.send(&owner, &[freeze], &[]).unwrap();
    // AccountFrozen.
    assert_eq!(
        env.send(&other, &[transfer(&other_ata, &ata, &d, 1)], &[]),
        instruction_error(0, InstructionError::Custom(17))
    );
    let thaw = on(
        tp,
        token_instruction::thaw_account(&BASE, &other_ata, &mint.pubkey(), &o, &[]).unwrap(),
    );
    env.send(&owner, &[thaw], &[]).unwrap();
    env.send(&other, &[transfer(&other_ata, &ata, &d, 10)], &[])
        .unwrap();
    assert_eq!(token_amount(&env, &other_ata), 140);

    // Burn and close by the off-curve owner.
    env.send(
        &other,
        &[
            on(
                tp,
                token_instruction::burn(&BASE, &other_ata, &mint.pubkey(), &d, &[], 140).unwrap(),
            ),
            on(
                tp,
                token_instruction::close_account(&BASE, &other_ata, &d, &d, &[]).unwrap(),
            ),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(env.balance(&other_ata), 0);

    // Hand mint authority to the second off-curve address.
    env.send(
        &owner,
        &[on(
            tp,
            token_instruction::set_authority(
                &BASE,
                &mint.pubkey(),
                Some(&d),
                AuthorityType::MintTokens,
                &o,
                &[],
            )
            .unwrap(),
        )],
        &[],
    )
    .unwrap();
    env.send(&other, &[mint_to(&d, 7)], &[]).unwrap();
    assert_eq!(token_amount(&env, &ata), 860 + 7);
    // The former mint authority is refused (token OwnerMismatch).
    assert_eq!(
        env.send(&owner, &[mint_to(&o, 8)], &[]),
        instruction_error(0, InstructionError::Custom(4))
    );
}

/// ATA addresses of a fixed native ML-DSA owner (ML-DSA-44 seed `00..1f`, mint
/// `[7; 32]`), shared with `tools/mldsa-js/test/offcurve.test.js`.
#[test]
fn test_offcurve_ata_derivation_vector() {
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let owner = MlDsaAccountKeypair::from_seed_44(&seed).address();
    assert!(!owner.is_on_curve());
    assert_eq!(
        owner.to_string(),
        "5EHN7kYgTKYTRqxUgqNNvwcBSW6bKQYGeWxLzM9NtL7L"
    );
    let mint = Pubkey::new_from_array([7; 32]);
    for (token_program, expected) in [
        (
            spl_generic_token::token::id(),
            "EgjaAUDZ9ubSeGfQ2nQnfTNhDhBkazBnYN7s8vNA68Jx",
        ),
        (
            spl_generic_token::token_2022::id(),
            "G2j6vdhPFJb4FNLyA7dXdmwoU2s8zxutymdojpMCZw4f",
        ),
    ] {
        let ata = get_associated_token_address_with_program_id(&owner, &mint, &token_program);
        assert_eq!(ata.to_string(), expected);
    }
}
