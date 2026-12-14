//! X1 SIGAUDIT NC1 governance transactions (`mldsa-cli governance`): the
//! transactions the governance ML-DSA key signs to activate a
//! governance-derived gate or to approve an on-curve feature under
//! `require_mldsa_feature_governance`. Mirrors
//! `solana_runtime::x1_feature_governance` (derivation, instructions).
//!
//! The key file is read only to sign; nothing here prints or stores it.

use {
    crate::{MlDsaKeypair, native, tx::TxOptions},
    anyhow::{Result, anyhow, bail, ensure},
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_pubkey::Pubkey,
    solana_transaction::versioned::VersionedTransaction,
};

/// Seed prefix of the approval addresses
/// (`solana_runtime::x1_feature_governance::APPROVAL_SEED_PREFIX`).
pub const APPROVAL_SEED_PREFIX: &str = "x1-feature-approval/";

/// Size of a `Feature` account (bincode `Option<u64>`).
pub const FEATURE_ACCOUNT_SIZE: u64 = 9;

/// The governance address this build of the cluster uses.
pub const GOVERNANCE: Pubkey = agave_feature_set::x1_feature_governance::GOVERNANCE;

/// The id of the governance-derived gate `name` under `governance`, and its
/// seed: the first off-curve `create_with_seed(governance, "<name, 28
/// chars>/<n>", feature program)`.
pub fn derive_feature_id(governance: &Pubkey, name: &str) -> Option<(String, Pubkey)> {
    let base: String = name.chars().take(28).collect();
    (0..=255u8).find_map(|n| {
        let seed = format!("{base}/{n}");
        Pubkey::create_with_seed(governance, &seed, &solana_sdk_ids::feature::id())
            .ok()
            .filter(|id| !id.is_on_curve())
            .map(|id| (seed, id))
    })
}

/// The approval address of `feature_id` under `governance`, and its seed.
pub fn approval_seed_and_address(
    governance: &Pubkey,
    feature_id: &Pubkey,
) -> Option<(String, Pubkey)> {
    (0..=255u8).find_map(|n| {
        let seed = format!("{APPROVAL_SEED_PREFIX}{n}");
        Pubkey::create_with_seed(governance, &seed, feature_id)
            .ok()
            .filter(|address| !address.is_on_curve())
            .map(|address| (seed, address))
    })
}

/// The governance-derived gate called `name` (its declared id).
pub fn governance_feature(name: &str) -> Option<Pubkey> {
    agave_feature_set::X1_GOVERNANCE_FEATURES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, id)| *id)
}

/// The instruction creating the pending feature account of gate `name`
/// (base and funder `governance`).
pub fn activation_instruction(
    governance: &Pubkey,
    name: &str,
    lamports: u64,
) -> Result<Instruction> {
    let (seed, id) =
        derive_feature_id(governance, name).ok_or_else(|| anyhow!("no off-curve id for {name}"))?;
    Ok(
        solana_system_interface::instruction::create_account_with_seed(
            governance,
            &id,
            governance,
            &seed,
            lamports,
            FEATURE_ACCOUNT_SIZE,
            &solana_sdk_ids::feature::id(),
        ),
    )
}

/// The instruction creating the approval of the on-curve feature
/// `feature_id` (an empty account owned by the feature id).
pub fn approval_instruction(
    governance: &Pubkey,
    feature_id: &Pubkey,
    lamports: u64,
) -> Result<Instruction> {
    ensure!(
        feature_id.is_on_curve(),
        "{feature_id} is off-curve: it needs no approval"
    );
    let (seed, address) = approval_seed_and_address(governance, feature_id)
        .ok_or_else(|| anyhow!("no off-curve approval address for {feature_id}"))?;
    Ok(
        solana_system_interface::instruction::create_account_with_seed(
            governance, &address, governance, &seed, lamports, 0, feature_id,
        ),
    )
}

/// The governance key's address, checked against `expected` (the cluster's
/// `GOVERNANCE`) unless `expected` is `None`.
pub fn governance_address(key: &MlDsaKeypair, expected: Option<&Pubkey>) -> Result<Pubkey> {
    let address = native::address(key)?;
    if let Some(expected) = expected {
        if address != *expected {
            bail!(
                "the key's native address {address} is not the governance address {expected} \
                 (use --governance-address for a cluster built with another one)"
            );
        }
    }
    Ok(address)
}

/// Whether `data` is a pending `Feature` account (`activated_at: None`).
pub fn is_pending_feature(owner: &Pubkey, data: &[u8]) -> bool {
    *owner == solana_sdk_ids::feature::id() && data.first() == Some(&0)
}

/// A v1 transaction signed and paid by the governance key.
pub fn build(
    key: &MlDsaKeypair,
    instruction: Instruction,
    recent_blockhash: Hash,
    opts: &TxOptions,
) -> Result<VersionedTransaction> {
    native::build_transaction(key, &[instruction], &[], recent_blockhash, opts)
}

#[cfg(test)]
mod tests {
    use {
        super::*, solana_message::VersionedMessage,
        solana_system_interface::instruction::SystemInstruction,
        x1_mldsa_program::MlDsaParameterSet,
    };

    /// A throwaway key (never the governance key).
    fn throwaway() -> MlDsaKeypair {
        MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [42u8; 32])
    }

    fn decode(tx: &VersionedTransaction) -> (Vec<Pubkey>, SystemInstruction, Vec<u8>) {
        let VersionedMessage::V1(m) = &tx.message else {
            panic!("not v1")
        };
        let ix = m
            .instructions
            .iter()
            .find(|ix| {
                m.account_keys[usize::from(ix.program_id_index)] == crate::tx::SYSTEM_PROGRAM_ID
            })
            .unwrap();
        let keys = ix
            .accounts
            .iter()
            .map(|i| m.account_keys[usize::from(*i)])
            .collect();
        (
            keys,
            wincode::deserialize(&ix.data).unwrap(),
            ix.data.clone(),
        )
    }

    #[test]
    fn declared_ids_are_derived_from_governance() {
        assert!(!GOVERNANCE.is_on_curve());
        for (name, id) in agave_feature_set::X1_GOVERNANCE_FEATURES {
            assert_eq!(
                derive_feature_id(&GOVERNANCE, name).unwrap().1,
                *id,
                "{name}"
            );
            assert_eq!(governance_feature(name), Some(*id));
        }
    }

    #[test]
    fn activation_and_approval_transactions() {
        let key = throwaway();
        let address = native::address(&key).unwrap();
        assert_ne!(address, GOVERNANCE);
        // The cluster check refuses a key that is not the governance key.
        assert!(governance_address(&key, Some(&GOVERNANCE)).is_err());
        assert_eq!(governance_address(&key, None).unwrap(), address);
        let opts = native::default_options();
        let blockhash = Hash::new_from_array([3; 32]);

        // Activation of a governance-derived gate under this key.
        let name = "require_mldsa_feature_governance";
        let tx = build(
            &key,
            activation_instruction(&address, name, 1_000).unwrap(),
            blockhash,
            &opts,
        )
        .unwrap();
        native::verify_transaction(&tx).unwrap();
        // About 4.1 KB: over the 4096-byte v1 limit, so the cluster needs
        // enable_tx_v1_8k (a prerequisite of require_mldsa_feature_governance).
        let size = crate::tx::check_size(&tx).unwrap();
        assert!(crate::tx::needs_tx_v1_8k(size), "{size}");
        let (keys, ix, _) = decode(&tx);
        let (seed, id) = derive_feature_id(&address, name).unwrap();
        assert!(!id.is_on_curve());
        assert_eq!(keys, vec![address, id]);
        let SystemInstruction::CreateAccountWithSeed {
            base,
            seed: s,
            lamports,
            space,
            owner,
        } = ix
        else {
            panic!("not create_account_with_seed")
        };
        assert_eq!(
            (base, s.as_str(), lamports, space),
            (address, seed.as_str(), 1_000, 9)
        );
        assert_eq!(owner, solana_sdk_ids::feature::id());
        assert_eq!(
            Pubkey::create_with_seed(&address, &seed, &owner).unwrap(),
            id
        );

        // Approval of an on-curve feature.
        let feature = agave_feature_set::disable_classical_signature_verifiers::id();
        assert!(feature.is_on_curve());
        let tx = build(
            &key,
            approval_instruction(&address, &feature, 500).unwrap(),
            blockhash,
            &opts,
        )
        .unwrap();
        native::verify_transaction(&tx).unwrap();
        let (keys, ix, _) = decode(&tx);
        let (seed, approval) = approval_seed_and_address(&address, &feature).unwrap();
        assert!(!approval.is_on_curve());
        assert_eq!(keys, vec![address, approval]);
        let SystemInstruction::CreateAccountWithSeed { space, owner, .. } = ix else {
            panic!()
        };
        assert_eq!((space, owner), (0, feature));
        assert!(seed.starts_with(APPROVAL_SEED_PREFIX));
        // Off-curve ids need no approval.
        let off = agave_feature_set::require_mldsa_feature_governance::id();
        assert!(approval_instruction(&address, &off, 500).is_err());
        // A tampered signature fails the client check.
        assert!(native::verify_transaction(&native::tamper(tx).unwrap()).is_err());
    }

    #[test]
    fn pending_feature_account() {
        let feature = solana_sdk_ids::feature::id();
        assert!(is_pending_feature(&feature, &[0; 9]));
        assert!(!is_pending_feature(&feature, &[1, 5, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!is_pending_feature(&Pubkey::default(), &[0; 9]));
    }
}
