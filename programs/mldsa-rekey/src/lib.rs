//! X1 gap 5 (`docs/x1-pq/05-user-transactions.md`): the re-key program.
//!
//! The owner of an on-curve (Ed25519) address `A` registers a **re-key
//! record**, a commitment to an ML-DSA key, while Ed25519 is still safe. The
//! record is a PDA of this program (seeds `["x1-rekey", A]`):
//!
//! ```text
//! version (1) || parameter set (1) || A (32) || commitment (32)
//! || registered slot (u64 LE) || sequence (u64 LE)
//! ```
//!
//! with `commitment = x1_mldsa_pq::rekey::rekey_commitment(parameter set,
//! public key)`.
//!
//! * [`register`] (`enable_mldsa_account_rekey`): `A` signs (Ed25519) and
//!   the instruction carries the public key and a **proof of possession**,
//!   an ML-DSA signature by that key over [`register_message`] with
//!   [`REKEY_CONTEXT`]. The record is write-once; once
//!   `require_mldsa_rekey_signature` (the sunset) is active, registration is
//!   closed, because an Ed25519 signature then no longer proves ownership.
//! * [`replace`]: the **committed key** alone re-points the record (no
//!   Ed25519 signature: a forger of `A`'s Ed25519 key cannot).
//! * [`prove`]: references the record read-only. Under the sunset a
//!   transaction signed by a re-keyed `A` must reference its record (so the
//!   bank reads it under the transaction's account lock) and carry an auth
//!   entry by the committed key (`x1_mldsa_account`); the bank checks both
//!   (`Bank::check_rekeyed_signers`).

use {
    solana_instruction::{AccountMeta, Instruction},
    solana_instruction_error::InstructionError,
    solana_program_runtime::{declare_process_instruction, invoke_context::InvokeContext},
    solana_pubkey::Pubkey,
    x1_mldsa_account::REKEY_CONTEXT,
    x1_mldsa_pq::rekey::{RekeyRecord, rekey_commitment},
    x1_mldsa_verify::Level,
};

solana_pubkey::declare_id!("FnhkPUWq4cLw2VrXyxdjDM5p7i4WF5446rCShCyLEfQc");

/// PDA seed prefix of a record.
pub const RECORD_SEED: &[u8] = b"x1-rekey";
pub const RECORD_VERSION: u8 = 1;
/// Size of a record account.
pub const RECORD_SIZE: usize = 1 + 1 + 32 + 32 + 8 + 8;
/// Domain of the proof of possession.
pub const REGISTER_DOMAIN: &[u8] = x1_mldsa_account::REKEY_REGISTER_DOMAIN;
/// Domain of a replacement authorization.
pub const REPLACE_DOMAIN: &[u8] = x1_mldsa_account::REKEY_REPLACE_DOMAIN;
/// Compute units of an instruction, before ML-DSA verification.
pub const DEFAULT_COMPUTE_UNITS: u64 = 1_000;

const TAG_REGISTER: u8 = 0;
const TAG_REPLACE: u8 = 1;
const TAG_PROVE: u8 = 2;

/// Custom errors (`InstructionError::Custom`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RekeyError {
    /// `require_mldsa_rekey_signature` is active: no new records.
    RegistrationClosed = 0,
    /// The proof of possession or replacement signature does not verify.
    InvalidSignature = 1,
    /// The key does not open the record's commitment.
    NotTheCommittedKey = 2,
    /// Only on-curve (Ed25519) addresses are re-keyed; native ML-DSA
    /// addresses and PDAs have no Ed25519 key.
    NotOnCurve = 3,
    /// An ML-DSA-87 key while `enable_mldsa_87` is inactive.
    LevelNotEnabled = 4,
    /// `register` through a cross-program invocation (external audit L2):
    /// the address's Ed25519 signature must sign the transaction that
    /// registers, not reach the program as a forwarded signer flag.
    NotTopLevel = 5,
}

impl From<RekeyError> for InstructionError {
    fn from(e: RekeyError) -> Self {
        InstructionError::Custom(e as u32)
    }
}

/// The record address of `address` and its bump.
pub fn record_address(address: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[RECORD_SEED, address.as_ref()], &id())
}

/// The ML-DSA level of a parameter set (44 or 87).
pub fn level(parameter_set: u8) -> Option<Level> {
    match parameter_set {
        44 => Some(Level::MlDsa44),
        87 => Some(Level::MlDsa87),
        _ => None,
    }
}

/// A decoded record account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordAccount {
    pub record: RekeyRecord,
    /// Number of replacements so far (signed into each replacement).
    pub sequence: u64,
}

impl RecordAccount {
    pub fn decode(data: &[u8]) -> Option<Self> {
        let data: &[u8; RECORD_SIZE] = data.try_into().ok()?;
        if data[0] != RECORD_VERSION {
            return None;
        }
        level(data[1])?;
        Some(Self {
            record: RekeyRecord {
                parameter_set: data[1],
                address: Pubkey::try_from(&data[2..34]).ok()?,
                commitment: data[34..66].try_into().ok()?,
                registered_slot: u64::from_le_bytes(data[66..74].try_into().ok()?),
            },
            sequence: u64::from_le_bytes(data[74..82].try_into().ok()?),
        })
    }

    pub fn encode(&self) -> [u8; RECORD_SIZE] {
        let mut out = [0u8; RECORD_SIZE];
        out[0] = RECORD_VERSION;
        out[1] = self.record.parameter_set;
        out[2..34].copy_from_slice(self.record.address.as_ref());
        out[34..66].copy_from_slice(&self.record.commitment);
        out[66..74].copy_from_slice(&self.record.registered_slot.to_le_bytes());
        out[74..82].copy_from_slice(&self.sequence.to_le_bytes());
        out
    }
}

/// What the proof of possession signs. Bound to the cluster by its
/// genesis hash (review 2 S4), like every other X1 ML-DSA message.
pub fn register_message(
    genesis_hash: &[u8; 32],
    address: &Pubkey,
    parameter_set: u8,
    public_key: &[u8],
) -> Vec<u8> {
    [
        REGISTER_DOMAIN,
        genesis_hash,
        address.as_ref(),
        &[parameter_set],
        public_key,
    ]
    .concat()
}

/// What the committed key signs to re-point the record. Bound to the
/// cluster by its genesis hash (review 2 S4): `replace` needs no other
/// signer, so without it an owner who uses one address and key on two X1
/// clusters would let anyone replay a replacement from one on the other.
pub fn replace_message(
    genesis_hash: &[u8; 32],
    address: &Pubkey,
    new_parameter_set: u8,
    new_commitment: &[u8; 32],
    sequence: u64,
) -> Vec<u8> {
    [
        REPLACE_DOMAIN,
        genesis_hash,
        address.as_ref(),
        &[new_parameter_set],
        new_commitment,
        &sequence.to_le_bytes(),
    ]
    .concat()
}

/// Register `address`'s commitment to `public_key`. `proof`: the key's
/// signature over [`register_message`] with [`REKEY_CONTEXT`]. `payer` funds
/// the record (rent exempt).
pub fn register(
    payer: &Pubkey,
    address: &Pubkey,
    parameter_set: u8,
    public_key: &[u8],
    proof: &[u8],
) -> Instruction {
    let data = [&[TAG_REGISTER, parameter_set], public_key, proof].concat();
    Instruction::new_with_bytes(
        id(),
        &data,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(record_address(address).0, false),
            AccountMeta::new_readonly(*address, true),
            AccountMeta::new_readonly(solana_sdk_ids::system_program::id(), false),
        ],
    )
}

/// Re-point `address`'s record to `new_commitment`, authorized by the
/// current key (`signature` over [`replace_message`] with the record's
/// current sequence).
pub fn replace(
    address: &Pubkey,
    current_parameter_set: u8,
    current_public_key: &[u8],
    new_parameter_set: u8,
    new_commitment: &[u8; 32],
    signature: &[u8],
) -> Instruction {
    let data = [
        &[TAG_REPLACE, current_parameter_set],
        current_public_key,
        &[new_parameter_set],
        new_commitment,
        signature,
    ]
    .concat();
    Instruction::new_with_bytes(
        id(),
        &data,
        vec![AccountMeta::new(record_address(address).0, false)],
    )
}

/// Reference `address`'s record read-only (what a re-keyed signer's
/// transaction adds under the sunset). Fails unless it is a record.
pub fn prove(address: &Pubkey) -> Instruction {
    Instruction::new_with_bytes(
        id(),
        &[TAG_PROVE],
        vec![AccountMeta::new_readonly(record_address(address).0, false)],
    )
}

fn verify_compute_units(level: Level) -> u64 {
    match level {
        Level::MlDsa87 => x1_mldsa_account::MLDSA_87_SIGNER_VERIFY_COMPUTE_UNITS,
        _ => x1_mldsa_account::MLDSA_SIGNER_VERIFY_COMPUTE_UNITS,
    }
}

fn checked_level(
    invoke_context: &InvokeContext,
    parameter_set: u8,
) -> Result<Level, InstructionError> {
    let level = level(parameter_set).ok_or(InstructionError::InvalidInstructionData)?;
    if level == Level::MlDsa87 && !invoke_context.get_feature_set().enable_mldsa_87 {
        return Err(RekeyError::LevelNotEnabled.into());
    }
    Ok(level)
}

fn verify(
    invoke_context: &InvokeContext,
    level: Level,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), InstructionError> {
    invoke_context
        .consume_checked(verify_compute_units(level))
        .map_err(|_| InstructionError::ComputationalBudgetExceeded)?;
    x1_mldsa_verify::verify(level, public_key, message, REKEY_CONTEXT, signature)
        .map_err(|_| RekeyError::InvalidSignature.into())
}

declare_process_instruction!(Entrypoint, DEFAULT_COMPUTE_UNITS, |invoke_context| {
    let data = invoke_context
        .transaction_context
        .get_current_instruction_context()?
        .get_instruction_data()
        .to_vec();
    match data.split_first() {
        Some((&TAG_REGISTER, rest)) => process_register(invoke_context, rest),
        Some((&TAG_REPLACE, rest)) => process_replace(invoke_context, rest),
        Some((&TAG_PROVE, [])) => process_prove(invoke_context),
        _ => Err(InstructionError::InvalidInstructionData),
    }
});

/// External audit L2: `register` runs only as a top-level instruction.
fn check_top_level(stack_height: usize) -> Result<(), InstructionError> {
    if stack_height == solana_instruction::TRANSACTION_LEVEL_STACK_HEIGHT {
        Ok(())
    } else {
        Err(RekeyError::NotTopLevel.into())
    }
}

fn process_register(
    invoke_context: &mut InvokeContext,
    data: &[u8],
) -> Result<(), InstructionError> {
    if invoke_context
        .get_feature_set()
        .require_mldsa_rekey_signature
    {
        return Err(RekeyError::RegistrationClosed.into());
    }
    check_top_level(invoke_context.get_stack_height())?;
    let (&parameter_set, rest) = data
        .split_first()
        .ok_or(InstructionError::InvalidInstructionData)?;
    let level = checked_level(invoke_context, parameter_set)?;
    if rest.len()
        != level
            .public_key_size()
            .saturating_add(level.signature_size())
    {
        return Err(InstructionError::InvalidInstructionData);
    }
    let (public_key, proof) = rest.split_at(level.public_key_size());
    let (payer, record, address, existing_lamports) = {
        let instruction_context = invoke_context
            .transaction_context
            .get_current_instruction_context()?;
        instruction_context.check_number_of_instruction_accounts(4)?;
        if !instruction_context.is_instruction_account_signer(2)? {
            return Err(InstructionError::MissingRequiredSignature);
        }
        let record = instruction_context.try_borrow_instruction_account(1)?;
        if !record.get_data().is_empty()
            || *record.get_owner() != solana_sdk_ids::system_program::id()
        {
            return Err(InstructionError::AccountAlreadyInitialized);
        }
        (
            *instruction_context.get_key_of_instruction_account(0)?,
            *record.get_key(),
            *instruction_context.get_key_of_instruction_account(2)?,
            record.get_lamports(),
        )
    };
    if !address.is_on_curve() {
        return Err(RekeyError::NotOnCurve.into());
    }
    let (expected, bump) = record_address(&address);
    if record != expected {
        return Err(InstructionError::InvalidSeeds);
    }
    verify(
        invoke_context,
        level,
        public_key,
        &register_message(
            &invoke_context.get_genesis_hash(),
            &address,
            parameter_set,
            public_key,
        ),
        proof,
    )?;

    // Create the record. Lamports someone sent to the address beforehand
    // must not block registration: top up, allocate and assign instead.
    let rent = invoke_context
        .environment_config
        .sysvar_cache()
        .get_rent()?;
    let required = rent.minimum_balance(RECORD_SIZE);
    let seeds: &[&[u8]] = &[RECORD_SEED, address.as_ref(), &[bump]];
    if existing_lamports == 0 {
        invoke_context.native_invoke_signed(
            solana_system_interface::instruction::create_account(
                &payer,
                &record,
                required,
                RECORD_SIZE as u64,
                &id(),
            ),
            &[seeds],
        )?;
    } else {
        let top_up = required.saturating_sub(existing_lamports);
        if top_up > 0 {
            invoke_context.native_invoke_signed(
                solana_system_interface::instruction::transfer(&payer, &record, top_up),
                &[],
            )?;
        }
        invoke_context.native_invoke_signed(
            solana_system_interface::instruction::allocate(&record, RECORD_SIZE as u64),
            &[seeds],
        )?;
        invoke_context.native_invoke_signed(
            solana_system_interface::instruction::assign(&record, &id()),
            &[seeds],
        )?;
    }
    let registered_slot = invoke_context
        .environment_config
        .sysvar_cache()
        .get_clock()?
        .slot;
    let account = RecordAccount {
        record: RekeyRecord {
            address,
            parameter_set,
            commitment: rekey_commitment(parameter_set, public_key),
            registered_slot,
        },
        sequence: 0,
    };
    invoke_context
        .transaction_context
        .get_current_instruction_context()?
        .try_borrow_instruction_account(1)?
        .set_data_from_slice(&account.encode())
}

fn load_record(invoke_context: &InvokeContext) -> Result<RecordAccount, InstructionError> {
    let instruction_context = invoke_context
        .transaction_context
        .get_current_instruction_context()?;
    instruction_context.check_number_of_instruction_accounts(1)?;
    let account = instruction_context.try_borrow_instruction_account(0)?;
    if *account.get_owner() != id() {
        return Err(InstructionError::InvalidAccountOwner);
    }
    let record =
        RecordAccount::decode(account.get_data()).ok_or(InstructionError::InvalidAccountData)?;
    if *account.get_key() != record_address(&record.record.address).0 {
        return Err(InstructionError::InvalidAccountData);
    }
    Ok(record)
}

fn process_replace(
    invoke_context: &mut InvokeContext,
    data: &[u8],
) -> Result<(), InstructionError> {
    let (&current_set, rest) = data
        .split_first()
        .ok_or(InstructionError::InvalidInstructionData)?;
    let current_level = level(current_set).ok_or(InstructionError::InvalidInstructionData)?;
    let key_size = current_level.public_key_size();
    if rest.len()
        != key_size
            .saturating_add(1 + 32)
            .saturating_add(current_level.signature_size())
    {
        return Err(InstructionError::InvalidInstructionData);
    }
    let (current_key, rest) = rest.split_at(key_size);
    let (&new_set, rest) = rest
        .split_first()
        .ok_or(InstructionError::InvalidInstructionData)?;
    checked_level(invoke_context, new_set)?;
    let (new_commitment, signature) = rest.split_at(32);
    let new_commitment: [u8; 32] = new_commitment
        .try_into()
        .map_err(|_| InstructionError::InvalidInstructionData)?;
    let mut account = load_record(invoke_context)?;
    if !account.record.opens(current_set, current_key) {
        return Err(RekeyError::NotTheCommittedKey.into());
    }
    verify(
        invoke_context,
        current_level,
        current_key,
        &replace_message(
            &invoke_context.get_genesis_hash(),
            &account.record.address,
            new_set,
            &new_commitment,
            account.sequence,
        ),
        signature,
    )?;
    account.record.parameter_set = new_set;
    account.record.commitment = new_commitment;
    account.sequence = account.sequence.saturating_add(1);
    invoke_context
        .transaction_context
        .get_current_instruction_context()?
        .try_borrow_instruction_account(0)?
        .set_data_from_slice(&account.encode())
}

fn process_prove(invoke_context: &mut InvokeContext) -> Result<(), InstructionError> {
    load_record(invoke_context).map(|_| ())
}

#[cfg(test)]
mod tests {
    use {super::*, x1_mldsa_account::builder::MlDsaAccountKeypair};

    #[test]
    fn register_is_top_level_only() {
        assert_eq!(check_top_level(1), Ok(()));
        for height in [0, 2, 5] {
            assert_eq!(
                check_top_level(height),
                Err(InstructionError::Custom(RekeyError::NotTopLevel as u32))
            );
        }
        assert_eq!(RekeyError::NotTopLevel as u32, 5);
    }

    #[test]
    fn record_layout_and_messages() {
        let key = MlDsaAccountKeypair::from_seed_44(&[1; 32]);
        let address = Pubkey::new_from_array([2; 32]);
        let account = RecordAccount {
            record: RekeyRecord {
                address,
                parameter_set: 44,
                commitment: rekey_commitment(44, key.public_key()),
                registered_slot: 7,
            },
            sequence: 3,
        };
        let bytes = account.encode();
        assert_eq!(bytes.len(), RECORD_SIZE);
        assert_eq!(RecordAccount::decode(&bytes), Some(account.clone()));
        assert!(account.record.opens(44, key.public_key()));
        assert_eq!(RecordAccount::decode(&bytes[1..]), None);
        let mut bad = bytes;
        bad[1] = 65;
        assert_eq!(RecordAccount::decode(&bad), None);
        // The proof of possession verifies under the re-key context only.
        let message = register_message(&[3; 32], &address, 44, key.public_key());
        // Another cluster signs another message.
        assert_ne!(
            message,
            register_message(&[4; 32], &address, 44, key.public_key())
        );
        assert_ne!(
            replace_message(&[3; 32], &address, 44, &[1; 32], 0),
            replace_message(&[4; 32], &address, 44, &[1; 32], 0)
        );
        let proof = key.sign_rekey_message(&message).unwrap();
        // MF3: the re-key context signs re-key messages only.
        assert!(x1_mldsa_account::is_rekey_message(&message));
        assert!(x1_mldsa_account::is_rekey_message(&replace_message(
            &[3; 32], &address, 44, &[1; 32], 0
        )));
        assert!(key.sign_rekey_message(&message[1..]).is_err());
        assert!(
            key.sign_rekey_message(&message[..message.len() - 1])
                .is_err()
        );
        assert!(key.sign_rekey_message(b"any bytes").is_err());
        assert!(
            x1_mldsa_verify::verify(
                Level::MlDsa44,
                key.public_key(),
                &message,
                REKEY_CONTEXT,
                &proof
            )
            .is_ok()
        );
        assert!(
            x1_mldsa_verify::verify(
                Level::MlDsa44,
                key.public_key(),
                &message,
                x1_mldsa_account::SIGNING_CONTEXT,
                &proof
            )
            .is_err()
        );
        let (record, _) = record_address(&address);
        assert!(!record.is_on_curve());
        assert_eq!(
            register(&address, &address, 44, key.public_key(), &proof).accounts[1].pubkey,
            record
        );
    }
}
