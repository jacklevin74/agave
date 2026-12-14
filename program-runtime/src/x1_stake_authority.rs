//! X1 (gap 2, stake; `require_mldsa_stake_authority`): no Ed25519 signature
//! controls a stake account.
//!
//! The stake program is a core BPF program built outside this repository,
//! so its signer checks are not changed. Instead the program runtime checks,
//! on **every** invocation of the stake program (top-level and CPI: both go
//! through `InvokeContext::process_executable_chain`):
//!
//! 1. **before** it runs: no instruction account that *signs* and is the
//!    staker, withdrawer or lockup custodian of a writable stake account of
//!    the instruction may be **on-curve**. An on-curve signer can only be an
//!    Ed25519 key (native ML-DSA addresses and PDAs are off-curve, and a
//!    CPI's signer privileges come from transaction signers or PDAs), so a
//!    quantum forger of that key gets `MissingRequiredSignature`;
//!
//!    The same rule covers seed authorities (SIGAUDIT GD3):
//!    `AuthorizeWithSeed` and `AuthorizeCheckedWithSeed` are signed by the
//!    **base** key of a derived authority, and the derived address (the
//!    stored authority) never signs, so the check above does not see it.
//!    Both instructions are refused when their base account (account 1)
//!    signs and is on-curve: an Ed25519 base controls every authority
//!    derived from it;
//! 2. **after** it succeeds: no writable stake account of the instruction
//!    holds a staker, withdrawer or custodian that the instruction
//!    **changed** (or set, on initialization) to an on-curve address
//!    (`InvalidAccountData`), so no new Ed25519-controlled stake appears.
//!
//! Stake authorities must therefore be native ML-DSA addresses (or PDAs of
//! programs, or seed addresses of an off-curve base) before the gate is
//! activated. An account still on Ed25519 authorities is frozen for good
//! (it keeps its delegation and rewards): neither rule reads gap 5's re-key
//! records, so re-keying the address does not unfreeze it (review 2 S5).
//!
//! **PDAs (SIGAUDIT GD3).** An off-curve authority is taken as ML-DSA
//! controlled, but a PDA is only as strong as its program: whoever can
//! upgrade that program (an Ed25519 upgrade authority unless it is re-keyed
//! or a native ML-DSA address) or make it sign controls the stake. Choosing
//! such a program is the account owner's decision; the rules cannot tell a
//! PDA from a native ML-DSA address (both are off-curve).
//!
//! An uninitialized stake-owned account (no `Meta`) has no authorities: its
//! own on-curve key signing a `Withdraw` passes both rules, as upstream.
//!
//! Both rules read only the instruction's own accounts, in the state the
//! instruction sees, so the outcome is the same on every node and in every
//! replay order. Permissionless instructions (`DeactivateDelinquent`) pass no
//! authority signer and are unaffected.

use {
    solana_instruction_error::InstructionError,
    solana_pubkey::Pubkey,
    solana_transaction_context::{IndexOfAccount, instruction::InstructionContext},
};

/// `StakeInstruction` tags (bincode, u32 LE) of the seed-authorize
/// instructions; their account 1 is the base key that signs.
const AUTHORIZE_WITH_SEED: u32 = 8;
const AUTHORIZE_CHECKED_WITH_SEED: u32 = 11;
const SEED_BASE: IndexOfAccount = 1;

/// `StakeStateV2` tags (bincode, u32 LE) that carry a `Meta`.
const INITIALIZED: u32 = 1;
const STAKE: u32 = 2;
/// Offsets in a `StakeStateV2` account: tag (4), `Meta` { rent-exempt
/// reserve (8), staker (32), withdrawer (32), lockup { unix timestamp (8),
/// epoch (8), custodian (32) } }.
const STAKER: usize = 12;
const WITHDRAWER: usize = 44;
const CUSTODIAN: usize = 92;
const META_END: usize = 124;

/// Staker, withdrawer and lockup custodian of an initialized or delegated
/// stake account's data.
pub fn stake_authorities(data: &[u8]) -> Option<[Pubkey; 3]> {
    if data.len() < META_END {
        return None;
    }
    let tag = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?);
    if tag != INITIALIZED && tag != STAKE {
        return None;
    }
    let key = |at: usize| Pubkey::try_from(data.get(at..at.checked_add(32)?)?).ok();
    Some([key(STAKER)?, key(WITHDRAWER)?, key(CUSTODIAN)?])
}

/// An authority an Ed25519 key controls: on-curve and not the all-zero
/// "no custodian" key.
fn is_ed25519_authority(key: &Pubkey) -> bool {
    *key != Pubkey::default() && key.is_on_curve()
}

/// The stake accounts of the instruction (writable, owned by the stake
/// program) and their authorities before it runs.
pub type StakeAuthoritiesBefore = Vec<(IndexOfAccount, Option<[Pubkey; 3]>)>;

/// Rule 1 (see the module docs). Returns the writable stake accounts and
/// their authorities, for [`check_after`].
pub fn check_before(
    instruction_context: &InstructionContext,
) -> Result<StakeAuthoritiesBefore, InstructionError> {
    let stake_program = solana_sdk_ids::stake::id();
    let mut before = Vec::new();
    let mut ed25519_signers = Vec::new();
    for index in 0..instruction_context.get_number_of_instruction_accounts() {
        let key = *instruction_context.get_key_of_instruction_account(index)?;
        if instruction_context.is_instruction_account_signer(index)? && key.is_on_curve() {
            ed25519_signers.push(key);
        }
        if instruction_context.is_instruction_account_writable(index)? {
            let account = instruction_context.try_borrow_instruction_account(index)?;
            if *account.get_owner() == stake_program {
                before.push((index, stake_authorities(account.get_data())));
            }
        }
    }
    let controlled_by_ed25519 = before.iter().any(|(_, authorities)| {
        authorities.is_some_and(|authorities| {
            authorities
                .iter()
                .any(|a| is_ed25519_authority(a) && ed25519_signers.contains(a))
        })
    });
    // Seed authorities (SIGAUDIT GD3): the base key signs for the derived
    // authority.
    let tag = instruction_context
        .get_instruction_data()
        .get(0..4)
        .and_then(|tag| tag.try_into().ok())
        .map(u32::from_le_bytes);
    let ed25519_seed_base = matches!(tag, Some(AUTHORIZE_WITH_SEED | AUTHORIZE_CHECKED_WITH_SEED))
        && SEED_BASE < instruction_context.get_number_of_instruction_accounts()
        && instruction_context.is_instruction_account_signer(SEED_BASE)?
        && instruction_context
            .get_key_of_instruction_account(SEED_BASE)?
            .is_on_curve();
    if controlled_by_ed25519 || ed25519_seed_base {
        Err(InstructionError::MissingRequiredSignature)
    } else {
        Ok(before)
    }
}

/// Rule 2 (see the module docs), after a successful stake instruction.
pub fn check_after(
    instruction_context: &InstructionContext,
    before: &StakeAuthoritiesBefore,
) -> Result<(), InstructionError> {
    for (index, old) in before {
        let account = instruction_context.try_borrow_instruction_account(*index)?;
        let Some(new) = stake_authorities(account.get_data()) else {
            continue;
        };
        let changed_to_ed25519 = new.iter().enumerate().any(|(i, key)| {
            old.is_none_or(|old| old.get(i) != Some(key)) && is_ed25519_authority(key)
        });
        if changed_to_ed25519 {
            return Err(InstructionError::InvalidAccountData);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn stake_data(tag: u32, staker: &Pubkey, withdrawer: &Pubkey, custodian: &Pubkey) -> Vec<u8> {
        // StakeStateV2::size_of() = 200.
        let mut data = vec![0u8; 200];
        data[0..4].copy_from_slice(&tag.to_le_bytes());
        data[STAKER..STAKER + 32].copy_from_slice(staker.as_ref());
        data[WITHDRAWER..WITHDRAWER + 32].copy_from_slice(withdrawer.as_ref());
        data[CUSTODIAN..CUSTODIAN + 32].copy_from_slice(custodian.as_ref());
        data
    }

    #[test]
    fn layout_matches_the_stake_interface() {
        use solana_stake_interface::state::{Authorized, Lockup, Meta, StakeStateV2};
        let staker = Pubkey::new_unique();
        let withdrawer = Pubkey::new_unique();
        let custodian = Pubkey::new_unique();
        #[allow(deprecated)]
        let meta = Meta {
            rent_exempt_reserve: 7,
            authorized: Authorized { staker, withdrawer },
            lockup: Lockup {
                unix_timestamp: 1,
                epoch: 2,
                custodian,
            },
        };
        let data = bincode::serialize(&StakeStateV2::Initialized(meta)).unwrap();
        assert_eq!(
            stake_authorities(&data),
            Some([staker, withdrawer, custodian])
        );
        let mut padded = vec![0u8; StakeStateV2::size_of()];
        padded[..data.len()].copy_from_slice(&data);
        assert_eq!(
            stake_authorities(&padded),
            Some([staker, withdrawer, custodian])
        );
        assert_eq!(
            stake_authorities(&bincode::serialize(&StakeStateV2::Uninitialized).unwrap()),
            None
        );
        assert_eq!(
            stake_authorities(&stake_data(STAKE, &staker, &withdrawer, &custodian)),
            Some([staker, withdrawer, custodian])
        );
        assert_eq!(
            stake_authorities(&stake_data(3, &staker, &withdrawer, &custodian)),
            None
        );
        assert!(!is_ed25519_authority(&Pubkey::default()));
    }

    /// A stand-in for the stake program (registered at the stake program
    /// id): data `[1, key (32)]` sets account 0's withdrawer to `key`, any
    /// other data does nothing.
    mod mock {
        use {
            super::WITHDRAWER,
            crate::declare_process_instruction,
            solana_instruction::{AccountMeta, Instruction},
        };

        declare_process_instruction!(MockStake, 1, |invoke_context| {
            let instruction_context = invoke_context
                .transaction_context
                .get_current_instruction_context()?;
            let data = instruction_context.get_instruction_data().to_vec();
            if data.first() == Some(&1) && data.len() == 33 {
                let mut account = instruction_context.try_borrow_instruction_account(0)?;
                account.get_data_mut()?[WITHDRAWER..WITHDRAWER + 32].copy_from_slice(&data[1..]);
            }
            Ok(())
        });

        // Forwards its instruction to the stake program by CPI, with
        // accounts [stake (writable), authority (signer)].
        declare_process_instruction!(MockCaller, 1, |invoke_context| {
            let (stake, authority, data) = {
                let instruction_context = invoke_context
                    .transaction_context
                    .get_current_instruction_context()?;
                (
                    *instruction_context.get_key_of_instruction_account(0)?,
                    *instruction_context.get_key_of_instruction_account(1)?,
                    instruction_context.get_instruction_data().to_vec(),
                )
            };
            invoke_context.native_invoke_signed(
                Instruction::new_with_bytes(
                    solana_sdk_ids::stake::id(),
                    &data,
                    vec![
                        AccountMeta::new(stake, false),
                        AccountMeta::new_readonly(authority, true),
                    ],
                ),
                &[],
            )
        });
    }

    /// Run one top-level instruction (to the stake program, or to a caller
    /// that CPIs into it) over a stake account whose staker and withdrawer
    /// are `authority`, signed by `signer`.
    fn run(
        gate: bool,
        cpi: bool,
        authority: Pubkey,
        signer: Pubkey,
        data: Vec<u8>,
    ) -> Result<(), InstructionError> {
        use {
            crate::{
                program_cache_entry::ProgramCacheEntry, with_mock_invoke_context_with_feature_set,
            },
            solana_account::{AccountSharedData, WritableAccount},
            solana_sbpf::program::BuiltinFunctionDefinition,
            solana_svm_feature_set::SVMFeatureSet,
            solana_svm_timings::ExecuteTimings,
            solana_transaction_context::instruction_accounts::InstructionAccount,
            std::sync::Arc,
        };
        let stake_program = solana_sdk_ids::stake::id();
        let caller = Pubkey::new_unique();
        let native = |key: Pubkey| {
            let mut account = AccountSharedData::new(1, 0, &solana_sdk_ids::native_loader::id());
            account.set_executable(true);
            (key, account)
        };
        let stake = AccountSharedData::create_from_existing_shared_data(
            1_000_000,
            stake_data(INITIALIZED, &authority, &authority, &Pubkey::default()).into(),
            stake_program,
            false,
            0,
        );
        let transaction_accounts = vec![
            (Pubkey::new_unique(), stake),
            (
                signer,
                AccountSharedData::new(1, 0, &solana_sdk_ids::system_program::id()),
            ),
            native(stake_program),
            native(caller),
        ];
        let feature_set = &SVMFeatureSet {
            require_mldsa_stake_authority: gate,
            ..SVMFeatureSet::default()
        };
        with_mock_invoke_context_with_feature_set!(
            invoke_context,
            transaction_context,
            feature_set,
            transaction_accounts
        );
        let mut cache = ProgramCacheForTxBatch::default();
        cache.replenish(
            stake_program,
            Arc::new(ProgramCacheEntry::new_builtin(mock::MockStake::register)),
        );
        cache.replenish(
            caller,
            Arc::new(ProgramCacheEntry::new_builtin(mock::MockCaller::register)),
        );
        invoke_context.program_cache_for_tx_batch = &mut cache;
        invoke_context
            .transaction_context
            .configure_top_level_instruction_for_tests(
                if cpi { 3 } else { 2 },
                vec![
                    InstructionAccount::new(0, false, true),
                    InstructionAccount::new(1, true, false),
                    InstructionAccount::new(2, false, false),
                ],
                data,
            )
            .unwrap();
        invoke_context.process_instruction(&mut 0, &mut ExecuteTimings::default())
    }

    #[test]
    fn ed25519_authority_refused_top_level_and_through_cpi() {
        use {solana_keypair::Keypair, solana_signer::Signer};
        let ed25519 = Keypair::new().pubkey();
        assert!(ed25519.is_on_curve());
        let (mldsa_like, _) = Pubkey::find_program_address(&[b"x1"], &Pubkey::new_unique());
        for cpi in [false, true] {
            // The authority signs with Ed25519: refused only with the gate.
            assert_eq!(
                run(true, cpi, ed25519, ed25519, vec![0]),
                Err(InstructionError::MissingRequiredSignature),
                "cpi {cpi}"
            );
            assert_eq!(
                run(false, cpi, ed25519, ed25519, vec![0]),
                Ok(()),
                "cpi {cpi}"
            );
            // An off-curve (ML-DSA or PDA) authority signs: allowed.
            assert_eq!(
                run(true, cpi, mldsa_like, mldsa_like, vec![0]),
                Ok(()),
                "cpi {cpi}"
            );
            // An on-curve signer that is no authority of the account: allowed.
            assert_eq!(
                run(true, cpi, mldsa_like, ed25519, vec![0]),
                Ok(()),
                "cpi {cpi}"
            );
            // Setting an on-curve withdrawer: refused with the gate; an
            // off-curve one: allowed.
            let mut to_ed25519 = vec![1];
            to_ed25519.extend_from_slice(ed25519.as_ref());
            assert_eq!(
                run(true, cpi, mldsa_like, mldsa_like, to_ed25519.clone()),
                Err(InstructionError::InvalidAccountData),
                "cpi {cpi}"
            );
            assert_eq!(
                run(false, cpi, mldsa_like, mldsa_like, to_ed25519),
                Ok(()),
                "cpi {cpi}"
            );
            let mut to_pda = vec![1];
            to_pda.extend_from_slice(
                Pubkey::find_program_address(&[b"y"], &Pubkey::new_unique())
                    .0
                    .as_ref(),
            );
            assert_eq!(
                run(true, cpi, mldsa_like, mldsa_like, to_pda),
                Ok(()),
                "cpi {cpi}"
            );
        }
    }

    /// SIGAUDIT GD3: `AuthorizeWithSeed` / `AuthorizeCheckedWithSeed` signed
    /// by an on-curve base are refused under the gate, whatever the stored
    /// (derived, off-curve) authority; an off-curve base passes, and other
    /// instructions with an on-curve signer that is no authority still pass.
    #[test]
    fn ed25519_seed_base_refused_top_level_and_through_cpi() {
        use {
            solana_keypair::Keypair,
            solana_signer::Signer,
            solana_stake_interface::{
                instruction::{
                    AuthorizeCheckedWithSeedArgs, AuthorizeWithSeedArgs, StakeInstruction,
                },
                state::StakeAuthorize,
            },
        };
        let base = Keypair::new().pubkey();
        assert!(base.is_on_curve());
        let (derived, _) = Pubkey::find_program_address(&[b"seed"], &Pubkey::new_unique());
        let (off_curve_base, _) = Pubkey::find_program_address(&[b"base"], &Pubkey::new_unique());
        let with_seed = bincode::serialize(&StakeInstruction::AuthorizeWithSeed(
            AuthorizeWithSeedArgs {
                new_authorized_pubkey: derived,
                stake_authorize: StakeAuthorize::Withdrawer,
                authority_seed: "x".to_string(),
                authority_owner: Pubkey::new_unique(),
            },
        ))
        .unwrap();
        let checked_with_seed = bincode::serialize(&StakeInstruction::AuthorizeCheckedWithSeed(
            AuthorizeCheckedWithSeedArgs {
                stake_authorize: StakeAuthorize::Staker,
                authority_seed: "x".to_string(),
                authority_owner: Pubkey::new_unique(),
            },
        ))
        .unwrap();
        assert_eq!(with_seed[0..4], AUTHORIZE_WITH_SEED.to_le_bytes());
        assert_eq!(
            checked_with_seed[0..4],
            AUTHORIZE_CHECKED_WITH_SEED.to_le_bytes()
        );
        for cpi in [false, true] {
            for data in [&with_seed, &checked_with_seed] {
                assert_eq!(
                    run(true, cpi, derived, base, data.clone()),
                    Err(InstructionError::MissingRequiredSignature),
                    "cpi {cpi}"
                );
                assert_eq!(
                    run(false, cpi, derived, base, data.clone()),
                    Ok(()),
                    "cpi {cpi}"
                );
                assert_eq!(
                    run(true, cpi, derived, off_curve_base, data.clone()),
                    Ok(()),
                    "cpi {cpi}"
                );
            }
            // Authorize (tag 1) with an on-curve signer that is no
            // authority: unaffected.
            let authorize = bincode::serialize(&StakeInstruction::Authorize(
                derived,
                StakeAuthorize::Staker,
            ))
            .unwrap();
            assert_eq!(
                run(true, cpi, derived, base, authorize),
                Ok(()),
                "cpi {cpi}"
            );
        }
    }
}
