//! X1 SIGAUDIT NC6: the authorizations the PQ gates demand, as transactions.
//!
//! * Vote-account authority changes on an anchored account
//!   (`enable_mldsa_anchor_authority`): voter, withdrawer, voter with BLS key,
//!   commission, commission collector and partial withdraw, each with the
//!   anchored identity key's ML-DSA authorization
//!   (`x1_mldsa_identity::anchor::authority_change_authorization`).
//! * Stake operations whose authority is a native ML-DSA account
//!   (`require_mldsa_stake_authority`): the account pays and signs.
//! * Re-key records (`x1_mldsa_rekey_program`): `register` (Ed25519 owner
//!   plus proof of possession), `replace` (the committed key only) and a
//!   transfer by a re-keyed Ed25519 signer under the sunset (auth entry by
//!   the committed key plus `prove`).
//!
//! The current authority of a vote or stake account signs either as an
//! Ed25519 keypair (then it, or `--payer`, pays) or as a native ML-DSA
//! account (then it pays: one auth entry).

use {
    crate::{MlDsaKeypair, native, tx},
    anyhow::{Result, anyhow, ensure},
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_keypair::Keypair,
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    solana_vote_interface::{
        instruction as vote_instruction,
        state::{VoteAuthorize, VoterWithBLSArgs},
    },
    x1_mldsa_account::builder::MlDsaAccountKeypair,
    x1_mldsa_identity::{MlDsaIdentityKeypair, anchor::AnchorRecord},
};

/// Who signs as the current authority.
pub enum Authority<'a> {
    /// An Ed25519 keypair; `payer` pays (the authority itself if `None`).
    Ed25519 {
        authority: &'a Keypair,
        payer: Option<&'a Keypair>,
    },
    /// A native ML-DSA account: pays and signs (one auth entry).
    MlDsa(&'a MlDsaKeypair),
    /// Review 16 S4: an Ed25519 keypair with a re-key record committing it
    /// to `committed` (`require_mldsa_rekey_signature`): it pays, and the
    /// committed key signs the transaction's one auth entry. Only one
    /// re-keyed signer fits in a transaction (`MAX_AUTH_ENTRIES`).
    Rekeyed {
        authority: &'a Keypair,
        committed: &'a MlDsaKeypair,
    },
}

impl Authority<'_> {
    pub fn pubkey(&self) -> Result<Pubkey> {
        match self {
            Authority::Ed25519 { authority, .. } | Authority::Rekeyed { authority, .. } => {
                Ok(authority.pubkey())
            }
            Authority::MlDsa(key) => native::address(key),
        }
    }

    /// Build and sign a v1 transaction of `instructions`; `extra` Ed25519
    /// keypairs co-sign (e.g. a new identity or a new voter).
    pub fn build(
        &self,
        instructions: &[Instruction],
        extra: &[&Keypair],
        recent_blockhash: Hash,
        opts: &tx::TxOptions,
    ) -> Result<VersionedTransaction> {
        match self {
            Authority::Ed25519 { authority, payer } => {
                let payer = payer.unwrap_or(authority);
                let mut signers = vec![*authority];
                signers.extend_from_slice(extra);
                tx::build_v1_signed(payer, &signers, instructions, recent_blockhash, opts)
            }
            Authority::MlDsa(key) => {
                native::build_transaction(key, instructions, extra, recent_blockhash, opts)
            }
            Authority::Rekeyed {
                authority,
                committed,
            } => rekeyed_transaction(
                authority,
                committed,
                instructions,
                extra,
                recent_blockhash,
                opts,
            ),
        }
    }
}

/// A vote-program operation that changes who controls an anchored vote
/// account or its funds (`is_authority_change` in the vote program).
pub enum VoteOp {
    AuthorizeVoter(Pubkey),
    AuthorizeWithdrawer(Pubkey),
    /// New authorized voter with its BLS public key and proof of possession.
    AuthorizeVoterWithBls {
        new_voter: Pubkey,
        bls_pubkey: [u8; 48],
        bls_proof_of_possession: [u8; 96],
    },
    Commission(u8),
    /// Partial withdraw (a full one closes the account: `vote-close`).
    Withdraw {
        lamports: u64,
        to: Pubkey,
    },
}

/// The vote instruction for `op`, signed by `authority`.
pub fn vote_instruction(vote_account: &Pubkey, authority: &Pubkey, op: &VoteOp) -> Instruction {
    match op {
        VoteOp::AuthorizeVoter(new) => {
            vote_instruction::authorize(vote_account, authority, new, VoteAuthorize::Voter)
        }
        VoteOp::AuthorizeWithdrawer(new) => {
            vote_instruction::authorize(vote_account, authority, new, VoteAuthorize::Withdrawer)
        }
        VoteOp::AuthorizeVoterWithBls {
            new_voter,
            bls_pubkey,
            bls_proof_of_possession,
        } => vote_instruction::authorize(
            vote_account,
            authority,
            new_voter,
            VoteAuthorize::VoterWithBLS(VoterWithBLSArgs {
                bls_pubkey: *bls_pubkey,
                bls_proof_of_possession: *bls_proof_of_possession,
            }),
        ),
        VoteOp::Commission(commission) => {
            vote_instruction::update_commission(vote_account, authority, *commission)
        }
        VoteOp::Withdraw { lamports, to } => {
            vote_instruction::withdraw(vote_account, authority, *lamports, to)
        }
    }
}

/// `vote_ix` preceded by the anchored key's authorization if the account
/// holds an active record (`record`), as `enable_mldsa_anchor_authority`
/// requires. With a record, `identity_key` must be given and open it. S17:
/// callers pass `None` while that gate is not active.
pub fn anchor_authorized_vote_instructions(
    identity_key: Option<&MlDsaIdentityKeypair>,
    genesis_hash: &[u8; 32],
    vote_account: &Pubkey,
    record: Option<&AnchorRecord>,
    vote_ix: Instruction,
) -> Result<Vec<Instruction>> {
    let Some(record) = record else {
        return Ok(vec![vote_ix]);
    };
    let key = identity_key.ok_or_else(|| {
        anyhow!("{vote_account} is anchored: the anchored ML-DSA identity key must sign (--key)")
    })?;
    let authorization = x1_mldsa_identity::anchor::authority_change_authorization(
        key,
        genesis_hash,
        vote_account,
        record,
        &vote_ix,
    )
    .map_err(|e| anyhow!("building the ML-DSA authorization: {e}"))?;
    Ok(vec![authorization, vote_ix])
}

/// Default compute-unit limit of an [`AnchorOp`] transaction: an ML-DSA-87
/// precompile signature (38,400) plus the vote program, with margin.
pub const ANCHOR_OP_CU: u32 = 45_000;
/// Default loaded-accounts-data limit of an [`AnchorOp`] transaction.
pub const ANCHOR_OP_LOADED: u32 = 64 * 1024;

/// Review 16 M1: the identity anchor (set or rotate), identity change and
/// close of a vote account, signed by its authorized withdrawer as an
/// Ed25519 keypair or as a native ML-DSA account (which
/// `require_mldsa_identity_anchor` demands for `OP_SET` and an identity
/// change). `identity` (anchor) or `new_identity` (identity change) co-sign.
pub enum AnchorOp<'a> {
    /// `OP_SET` of `key` (`new_key` `None`) or rotation from the anchored
    /// `key` to `new_key`, at the stored record's `position`.
    Anchor {
        identity: &'a Keypair,
        key: &'a MlDsaIdentityKeypair,
        new_key: Option<&'a MlDsaIdentityKeypair>,
        position: x1_mldsa_identity::anchor::RecordPosition,
    },
    /// `UpdateValidatorIdentity`; `key` authorizes it while `record` is
    /// active.
    IdentityChange {
        new_identity: &'a Keypair,
        key: Option<&'a MlDsaIdentityKeypair>,
        record: Option<&'a AnchorRecord>,
    },
    /// Withdraw of the whole `balance` to `recipient`; `key` authorizes it
    /// while `record` is active.
    Close {
        balance: u64,
        recipient: Pubkey,
        key: Option<&'a MlDsaIdentityKeypair>,
        record: Option<&'a AnchorRecord>,
    },
}

/// The instructions of `op` on `vote_account` with withdrawer `withdrawer`,
/// and the Ed25519 keypairs that co-sign besides the withdrawer.
pub fn anchor_op_instructions<'a>(
    op: &AnchorOp<'a>,
    vote_account: &Pubkey,
    withdrawer: &Pubkey,
    genesis_hash: &[u8; 32],
) -> Result<(Vec<Instruction>, Vec<&'a Keypair>)> {
    use x1_mldsa_identity::anchor::{
        AnchorTarget, close_authorization, identity_change_authorization,
        rotate_anchor_instructions, set_anchor_instructions,
    };
    let err = |e| anyhow!("building the anchor instructions: {e}");
    let need_key = |key: Option<&'a MlDsaIdentityKeypair>| {
        key.ok_or_else(|| {
            anyhow!(
                "{vote_account} is anchored: the anchored ML-DSA identity key must sign (--key)"
            )
        })
    };
    Ok(match op {
        AnchorOp::Anchor {
            identity,
            key,
            new_key,
            position,
        } => {
            let identity_pk = identity.pubkey();
            let target = AnchorTarget {
                vote_account,
                node_identity: &identity_pk,
                withdrawer,
            };
            let instructions = match new_key {
                None => set_anchor_instructions(key, genesis_hash, target, *position),
                Some(new_key) => {
                    rotate_anchor_instructions(key, new_key, genesis_hash, target, *position)
                }
            }
            .map_err(err)?;
            (instructions.to_vec(), vec![*identity])
        }
        AnchorOp::IdentityChange {
            new_identity,
            key,
            record,
        } => {
            let update = vote_instruction::update_validator_identity(
                vote_account,
                withdrawer,
                &new_identity.pubkey(),
            );
            let mut instructions = vec![];
            if let Some(record) = record {
                instructions.push(
                    identity_change_authorization(
                        need_key(*key)?,
                        genesis_hash,
                        vote_account,
                        record,
                        &new_identity.pubkey(),
                    )
                    .map_err(err)?,
                );
            }
            instructions.push(update);
            (instructions, vec![*new_identity])
        }
        AnchorOp::Close {
            balance,
            recipient,
            key,
            record,
        } => {
            let withdraw =
                vote_instruction::withdraw(vote_account, withdrawer, *balance, recipient);
            let mut instructions = vec![];
            if let Some(record) = record {
                instructions.push(
                    close_authorization(
                        need_key(*key)?,
                        genesis_hash,
                        vote_account,
                        record,
                        recipient,
                    )
                    .map_err(err)?,
                );
            }
            instructions.push(withdraw);
            (instructions, vec![])
        }
    })
}

/// The signed transaction of `op`, the withdrawer signing as `withdrawer`.
pub fn anchor_op_transaction(
    op: &AnchorOp<'_>,
    vote_account: &Pubkey,
    withdrawer: &Authority<'_>,
    genesis_hash: &[u8; 32],
    recent_blockhash: Hash,
    opts: &tx::TxOptions,
) -> Result<VersionedTransaction> {
    let (instructions, extra) =
        anchor_op_instructions(op, vote_account, &withdrawer.pubkey()?, genesis_hash)?;
    withdrawer.build(&instructions, &extra, recent_blockhash, opts)
}

/// A stake-program operation by the account's current authority.
pub enum StakeOp {
    AuthorizeStaker(Pubkey),
    AuthorizeWithdrawer(Pubkey),
    Delegate(Pubkey),
    Deactivate,
    Withdraw { lamports: u64, to: Pubkey },
}

pub fn stake_instruction(stake_account: &Pubkey, authority: &Pubkey, op: &StakeOp) -> Instruction {
    use solana_stake_interface::{instruction as si, state::StakeAuthorize};
    match op {
        StakeOp::AuthorizeStaker(new) => {
            si::authorize(stake_account, authority, new, StakeAuthorize::Staker, None)
        }
        StakeOp::AuthorizeWithdrawer(new) => si::authorize(
            stake_account,
            authority,
            new,
            StakeAuthorize::Withdrawer,
            None,
        ),
        StakeOp::Delegate(vote) => si::delegate_stake(stake_account, authority, vote),
        StakeOp::Deactivate => si::deactivate_stake(stake_account, authority),
        StakeOp::Withdraw { lamports, to } => {
            si::withdraw(stake_account, authority, to, *lamports, None)
        }
    }
}

/// The re-key account keypair for a CLI key file.
pub fn account_keypair(key: &MlDsaKeypair) -> Result<MlDsaAccountKeypair> {
    MlDsaAccountKeypair::from_seed_with_parameter_set(u8::from(key.parameter_set()), key.seed())
        .ok_or_else(|| anyhow!("re-key records take ML-DSA-44 or ML-DSA-87 keys"))
}

/// `register`: `owner` (Ed25519) commits to `key`, proved by `key`'s
/// signature over the register message; `payer` funds the record.
pub fn rekey_register_instruction(
    payer: &Pubkey,
    owner: &Pubkey,
    key: &MlDsaKeypair,
    genesis_hash: &[u8; 32],
) -> Result<Instruction> {
    let account_key = account_keypair(key)?;
    let parameter_set = account_key.parameter_set();
    let message = x1_mldsa_rekey_program::register_message(
        genesis_hash,
        owner,
        parameter_set,
        account_key.public_key(),
    );
    let proof = account_key
        .sign_rekey_message(&message)
        .map_err(|err| anyhow!("re-key proof: {err}"))?;
    Ok(x1_mldsa_rekey_program::register(
        payer,
        owner,
        parameter_set,
        account_key.public_key(),
        &proof,
    ))
}

/// `replace`: the committed key `current` re-points `owner`'s record (at
/// `sequence`) to `new`.
pub fn rekey_replace_instruction(
    owner: &Pubkey,
    current: &MlDsaKeypair,
    new: &MlDsaKeypair,
    genesis_hash: &[u8; 32],
    sequence: u64,
) -> Result<Instruction> {
    let current = account_keypair(current)?;
    let new = account_keypair(new)?;
    let new_commitment =
        x1_mldsa_pq::rekey::rekey_commitment(new.parameter_set(), new.public_key());
    let message = x1_mldsa_rekey_program::replace_message(
        genesis_hash,
        owner,
        new.parameter_set(),
        &new_commitment,
        sequence,
    );
    let signature = current
        .sign_rekey_message(&message)
        .map_err(|err| anyhow!("re-key replacement: {err}"))?;
    Ok(x1_mldsa_rekey_program::replace(
        owner,
        current.parameter_set(),
        current.public_key(),
        new.parameter_set(),
        &new_commitment,
        &signature,
    ))
}

/// Whether `record_data` commits `owner` to `key` (and its sequence).
pub fn rekey_record_commits_to(
    record_data: &[u8],
    owner: &Pubkey,
    key: &MlDsaKeypair,
) -> Result<u64> {
    let account_key = account_keypair(key)?;
    let decoded = x1_mldsa_rekey_program::RecordAccount::decode(record_data)
        .ok_or_else(|| anyhow!("not a re-key record"))?;
    ensure!(
        decoded.record.address == *owner,
        "the record is for another address"
    );
    ensure!(
        decoded.record.commitment
            == x1_mldsa_pq::rekey::rekey_commitment(
                account_key.parameter_set(),
                account_key.public_key()
            ),
        "the record does not commit to this key"
    );
    Ok(decoded.sequence)
}

/// A v1 transaction by the re-keyed Ed25519 signer `owner` (fee payer):
/// `instructions` plus `prove(owner)`, with an auth entry by `committed`
/// (what the sunset, `require_mldsa_rekey_signature`, demands).
pub fn rekeyed_transaction(
    owner: &Keypair,
    committed: &MlDsaKeypair,
    instructions: &[Instruction],
    extra: &[&Keypair],
    recent_blockhash: Hash,
    opts: &tx::TxOptions,
) -> Result<VersionedTransaction> {
    let committed = account_keypair(committed)?;
    let mut all = instructions.to_vec();
    all.push(x1_mldsa_rekey_program::prove(&owner.pubkey()));
    let extra: Vec<&dyn solana_signer::Signer> = extra
        .iter()
        .filter(|k| k.pubkey() != owner.pubkey())
        .map(|k| *k as &dyn solana_signer::Signer)
        .collect();
    x1_mldsa_account::builder::build_v1_rekeyed_transaction(
        owner,
        &committed,
        &all,
        &extra,
        recent_blockhash,
        opts.config(),
    )
    .map_err(|e| anyhow!("building the re-keyed transaction: {e:?}"))
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_message::VersionedMessage,
        x1_mldsa_identity::Level,
        x1_mldsa_program::{
            MlDsaParameterSet,
            identity_anchor::{
                OP_AUTHORITY, RecordPosition, anchor_message, authority_subject,
                parse_self_contained,
            },
        },
    };

    fn mldsa(seed: u8) -> MlDsaKeypair {
        MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [seed; 32])
    }

    fn opts() -> tx::TxOptions {
        tx::TxOptions {
            compute_unit_limit: Some(60_000),
            loaded_accounts_data_size_limit: Some(64 * 1024),
            priority_fee: None,
        }
    }

    fn static_keys(tx: &VersionedTransaction) -> Vec<Pubkey> {
        tx.message.static_account_keys().to_vec()
    }

    #[test]
    fn vote_authority_changes_carry_the_anchor_authorization() {
        let vote = Pubkey::new_unique();
        let node = Pubkey::new_unique();
        let genesis = [9u8; 32];
        let identity = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[5; 32]).unwrap();
        let record = AnchorRecord {
            level: identity.level().as_u8(),
            retired: false,
            sequence: 3,
            anchored_slot: 77,
            node_identity: node,
            commitment: x1_mldsa_identity::anchor::anchor_commitment(&identity, &node, &vote),
        };
        let withdrawer = mldsa(1);
        let withdrawer_address = native::address(&withdrawer).unwrap();
        let ops = [
            VoteOp::AuthorizeVoter(Pubkey::new_unique()),
            VoteOp::AuthorizeWithdrawer(Pubkey::new_unique()),
            VoteOp::AuthorizeVoterWithBls {
                new_voter: Pubkey::new_unique(),
                bls_pubkey: [1; 48],
                bls_proof_of_possession: [2; 96],
            },
            VoteOp::Commission(7),
            VoteOp::Withdraw {
                lamports: 10,
                to: Pubkey::new_unique(),
            },
        ];
        for op in &ops {
            let vote_ix = vote_instruction(&vote, &withdrawer_address, op);
            // Unanchored: the vote instruction alone.
            let plain =
                anchor_authorized_vote_instructions(None, &genesis, &vote, None, vote_ix.clone())
                    .unwrap();
            assert_eq!(plain, vec![vote_ix.clone()]);
            // Anchored without the key: refused.
            assert!(
                anchor_authorized_vote_instructions(
                    None,
                    &genesis,
                    &vote,
                    Some(&record),
                    vote_ix.clone()
                )
                .is_err()
            );
            let ixs = anchor_authorized_vote_instructions(
                Some(&identity),
                &genesis,
                &vote,
                Some(&record),
                vote_ix.clone(),
            )
            .unwrap();
            assert_eq!(ixs.len(), 2);
            // The authorization signs exactly this instruction (data and
            // account keys) at the record's position, as the vote program
            // checks (`authorize_authority_change`).
            let parsed = parse_self_contained(&ixs[0].data).unwrap();
            let keys: Vec<Pubkey> = vote_ix.accounts.iter().map(|m| m.pubkey).collect();
            let subject = authority_subject(&vote_ix.data, keys.iter());
            assert_eq!(
                parsed.message,
                anchor_message(
                    OP_AUTHORITY,
                    &genesis,
                    &vote,
                    &node,
                    record.level,
                    &subject,
                    RecordPosition::of(Some(&record)),
                )
            );
            assert_eq!(parsed.public_key, identity.public_key());
            // Signed by the native ML-DSA withdrawer: it pays and signs.
            let tx = Authority::MlDsa(&withdrawer)
                .build(&ixs, &[], Hash::default(), &opts())
                .unwrap();
            native::verify_transaction(&tx).unwrap();
            assert_eq!(static_keys(&tx)[0], withdrawer_address);
            assert!(tx::check_size(&tx).unwrap() <= tx::MAX_V1_TX_SIZE_12K);
        }
        // Signed by an Ed25519 withdrawer with a separate payer.
        let ed = Keypair::new();
        let payer = Keypair::new();
        let ix = vote_instruction(&vote, &ed.pubkey(), &VoteOp::Commission(5));
        let tx = Authority::Ed25519 {
            authority: &ed,
            payer: Some(&payer),
        }
        .build(&[ix], &[], Hash::default(), &opts())
        .unwrap();
        let bytes = tx.message.serialize();
        assert!(
            tx.signatures
                .iter()
                .zip(static_keys(&tx))
                .all(|(signature, key)| signature.verify(key.as_ref(), &bytes))
        );
        assert_eq!(&static_keys(&tx)[..2], &[payer.pubkey(), ed.pubkey()]);
    }

    #[test]
    fn stake_operations_by_a_native_mldsa_authority() {
        let key = mldsa(2);
        let authority = native::address(&key).unwrap();
        assert!(!authority.is_on_curve());
        let stake = Pubkey::new_unique();
        for op in [
            StakeOp::AuthorizeStaker(Pubkey::new_unique()),
            StakeOp::AuthorizeWithdrawer(Pubkey::new_unique()),
            StakeOp::Delegate(Pubkey::new_unique()),
            StakeOp::Deactivate,
            StakeOp::Withdraw {
                lamports: 5,
                to: Pubkey::new_unique(),
            },
        ] {
            let ix = stake_instruction(&stake, &authority, &op);
            assert_eq!(ix.program_id, solana_sdk_ids::stake::id());
            // The authority signs the stake instruction.
            assert!(
                ix.accounts
                    .iter()
                    .any(|m| m.pubkey == authority && m.is_signer)
            );
            let tx = Authority::MlDsa(&key)
                .build(&[ix], &[], Hash::default(), &opts())
                .unwrap();
            native::verify_transaction(&tx).unwrap();
            assert_eq!(static_keys(&tx)[0], authority);
            assert!(tx::check_size(&tx).unwrap() <= tx::MAX_V1_TX_SIZE);
        }
    }

    #[test]
    fn rekey_register_replace_and_rekeyed_transfer() {
        use x1_mldsa_rekey_program as rekey;
        let owner = Keypair::new();
        let key = mldsa(3);
        let new_key = mldsa(4);
        let genesis = [8u8; 32];
        let account_key = account_keypair(&key).unwrap();

        // register: proof of possession over the register message.
        let ix =
            rekey_register_instruction(&owner.pubkey(), &owner.pubkey(), &key, &genesis).unwrap();
        assert_eq!(ix.program_id, rekey::id());
        assert_eq!(
            ix.accounts[1].pubkey,
            rekey::record_address(&owner.pubkey()).0
        );
        let pk_len = account_key.public_key().len();
        assert_eq!(&ix.data[2..2 + pk_len], account_key.public_key());
        let proof = &ix.data[2 + pk_len..];
        let message = rekey::register_message(
            &genesis,
            &owner.pubkey(),
            account_key.parameter_set(),
            account_key.public_key(),
        );
        assert!(crate::key::verify(
            MlDsaParameterSet::MlDsa44,
            account_key.public_key(),
            &message,
            x1_mldsa_account::REKEY_CONTEXT,
            proof,
        ));
        let tx = tx::build_v1_signed(&owner, &[], &[ix], Hash::default(), &opts()).unwrap();
        assert!(tx::check_size(&tx).unwrap() <= tx::MAX_V1_TX_SIZE);

        // The record decodes and commits to the key; replace signs the
        // replace message at the record's sequence.
        let record = rekey::RecordAccount {
            record: x1_mldsa_pq::rekey::RekeyRecord {
                address: owner.pubkey(),
                parameter_set: account_key.parameter_set(),
                commitment: x1_mldsa_pq::rekey::rekey_commitment(
                    account_key.parameter_set(),
                    account_key.public_key(),
                ),
                registered_slot: 3,
            },
            sequence: 2,
        };
        let sequence = rekey_record_commits_to(&record.encode(), &owner.pubkey(), &key).unwrap();
        assert_eq!(sequence, 2);
        assert!(rekey_record_commits_to(&record.encode(), &owner.pubkey(), &new_key).is_err());
        let ix =
            rekey_replace_instruction(&owner.pubkey(), &key, &new_key, &genesis, sequence).unwrap();
        assert_eq!(ix.accounts.len(), 1);
        let new_account_key = account_keypair(&new_key).unwrap();
        let new_commitment = x1_mldsa_pq::rekey::rekey_commitment(
            new_account_key.parameter_set(),
            new_account_key.public_key(),
        );
        let signature = &ix.data[ix.data.len() - 2420..];
        let message = rekey::replace_message(
            &genesis,
            &owner.pubkey(),
            new_account_key.parameter_set(),
            &new_commitment,
            sequence,
        );
        assert!(crate::key::verify(
            MlDsaParameterSet::MlDsa44,
            account_key.public_key(),
            &message,
            x1_mldsa_account::REKEY_CONTEXT,
            signature,
        ));

        // A transfer by the re-keyed owner: auth entry by the committed key
        // (signer index 0) and the record referenced read-only.
        let transfer = tx::system_transfer(&owner.pubkey(), &Pubkey::new_unique(), 5);
        let tx =
            rekeyed_transaction(&owner, &key, &[transfer], &[], Hash::default(), &opts()).unwrap();
        let VersionedMessage::V1(m) = &tx.message else {
            panic!()
        };
        assert_eq!(m.account_keys[0], owner.pubkey());
        assert!(
            m.account_keys
                .contains(&rekey::record_address(&owner.pubkey()).0)
        );
        let auth = m
            .instructions
            .iter()
            .find(|ix| m.account_keys[usize::from(ix.program_id_index)] == x1_mldsa_account::id())
            .unwrap();
        assert_eq!(auth.data[2], 0);
        assert!(tx::check_size(&tx).unwrap() <= tx::MAX_V1_TX_SIZE);

        // Review 16 S4: a vote authority change by a re-keyed Ed25519
        // withdrawer, with a co-signer: the withdrawer pays, the auth entry
        // (index 0) is by the committed key, both Ed25519 signatures present.
        let vote_account = Pubkey::new_unique();
        let new_identity = Keypair::new();
        let authority = Authority::Rekeyed {
            authority: &owner,
            committed: &key,
        };
        assert_eq!(authority.pubkey().unwrap(), owner.pubkey());
        let ix = vote_instruction::update_validator_identity(
            &vote_account,
            &owner.pubkey(),
            &new_identity.pubkey(),
        );
        let tx = authority
            .build(&[ix], &[&new_identity, &owner], Hash::default(), &opts())
            .unwrap();
        let VersionedMessage::V1(m) = &tx.message else {
            panic!()
        };
        assert_eq!(m.account_keys[0], owner.pubkey());
        assert_eq!(m.header.num_required_signatures, 2);
        assert_eq!(tx.signatures.len(), 2);
        let bytes = tx.message.serialize();
        assert!(
            tx.signatures
                .iter()
                .zip(&m.account_keys)
                .all(|(signature, key)| signature.verify(key.as_ref(), &bytes))
        );
        let auth = m
            .instructions
            .iter()
            .find(|ix| m.account_keys[usize::from(ix.program_id_index)] == x1_mldsa_account::id())
            .unwrap();
        assert_eq!(auth.data[2], 0);
    }
}
