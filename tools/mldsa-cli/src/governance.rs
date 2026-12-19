//! X1 SIGAUDIT NC1 governance transactions (`mldsa-cli governance`): the
//! transactions the governance ML-DSA key signs to activate a
//! governance-derived gate or to approve any other feature under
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

/// The state of the address a governance transaction creates (Review 16
/// M3): anyone can send lamports to a governance-derived id or an approval
/// address, and `create_account_with_seed` then fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// No account.
    Absent,
    /// A system account without data holding `lamports` (pre-funded).
    Funded { lamports: u64 },
    /// Already owned by the intended owner: nothing to do.
    Done,
}

/// The [`Target`] state of an account (`owner`, `lamports`, data length;
/// `None`: no account) that should end up owned by `owner_wanted`.
pub fn target_state(
    account: Option<(&Pubkey, u64, usize)>,
    owner_wanted: &Pubkey,
) -> Result<Target> {
    Ok(match account {
        None | Some((_, 0, _)) => Target::Absent,
        Some((owner, _, _)) if owner == owner_wanted => Target::Done,
        Some((owner, lamports, 0)) if *owner == solana_sdk_ids::system_program::id() => {
            Target::Funded { lamports }
        }
        Some((owner, _, len)) => bail!(
            "the target account is owned by {owner} with {len} data bytes: the governance key \
             cannot take it over"
        ),
    })
}

/// The instructions by which `governance` makes `address` (=
/// `create_with_seed(governance, seed, owner)`) an account of `space` bytes
/// owned by `owner` holding at least `rent` lamports, given its state:
/// `create_account_with_seed` if absent; if pre-funded, a top-up transfer
/// (if needed) and `allocate_with_seed` (which also assigns).
pub fn create_instructions(
    governance: &Pubkey,
    address: &Pubkey,
    seed: &str,
    space: u64,
    owner: &Pubkey,
    rent: u64,
    target: Target,
) -> Result<Vec<Instruction>> {
    use solana_system_interface::instruction as si;
    ensure!(
        Pubkey::create_with_seed(governance, seed, owner).ok() == Some(*address),
        "{address} is not create_with_seed(governance, {seed:?}, {owner})"
    );
    Ok(match target {
        Target::Absent => vec![si::create_account_with_seed(
            governance, address, governance, seed, rent, space, owner,
        )],
        Target::Funded { lamports } => {
            let mut instructions = vec![];
            if lamports < rent {
                instructions.push(si::transfer(governance, address, rent - lamports));
            }
            instructions.push(si::allocate_with_seed(
                address, governance, seed, space, owner,
            ));
            instructions
        }
        Target::Done => bail!("{address} is already owned by {owner}: nothing to do"),
    })
}

/// The activation instructions of gate `name` given its id's state.
pub fn activation_instructions(
    governance: &Pubkey,
    name: &str,
    rent: u64,
    target: Target,
) -> Result<Vec<Instruction>> {
    let (seed, id) =
        derive_feature_id(governance, name).ok_or_else(|| anyhow!("no off-curve id for {name}"))?;
    create_instructions(
        governance,
        &id,
        &seed,
        FEATURE_ACCOUNT_SIZE,
        &solana_sdk_ids::feature::id(),
        rent,
        target,
    )
}

/// Whether `feature_id` is a governance-derived gate
/// (`X1_GOVERNANCE_FEATURES`), the only ids that need no approval: the
/// same check as the runtime (`agave_feature_set::is_x1_governance_feature`).
pub fn is_governance_feature(feature_id: &Pubkey) -> bool {
    agave_feature_set::is_x1_governance_feature(feature_id)
}

/// The approval instructions of `feature_id` given the approval address's
/// state. Any id outside `X1_GOVERNANCE_FEATURES` needs an approval, an
/// off-curve upstream id too (artifact T12).
pub fn approval_instructions(
    governance: &Pubkey,
    feature_id: &Pubkey,
    rent: u64,
    target: Target,
) -> Result<Vec<Instruction>> {
    ensure!(
        !is_governance_feature(feature_id),
        "{feature_id} is a governance-derived gate: it needs no approval (use `governance \
         activate`)"
    );
    let (seed, address) = approval_seed_and_address(governance, feature_id)
        .ok_or_else(|| anyhow!("no off-curve approval address for {feature_id}"))?;
    create_instructions(governance, &address, &seed, 0, feature_id, rent, target)
}

/// Review 16 S1: the prerequisites (`X1_GATE_PREREQUISITES`) of the gate
/// `id`, a declared or reissued id.
pub fn prerequisites(id: &Pubkey) -> Vec<Pubkey> {
    let original = agave_feature_set::X1_REISSUED_FEATURES
        .iter()
        .find(|(_, reissued)| reissued == id)
        .map_or(*id, |(original, _)| *original);
    agave_feature_set::X1_GATE_PREREQUISITES
        .iter()
        .filter(|(gate, _)| *gate == original)
        .flat_map(|(_, needs)| needs.iter().copied())
        .collect()
}

/// The ids whose activation activates the gate `id`: itself and its
/// reissued id, if any.
pub fn activating_ids(id: &Pubkey) -> Vec<Pubkey> {
    let mut ids = vec![*id];
    ids.extend(
        agave_feature_set::X1_REISSUED_FEATURES
            .iter()
            .filter(|(original, _)| original == id)
            .map(|(_, reissued)| *reissued),
    );
    ids
}

/// Whether `data` (owned by `owner`) is an activated `Feature` account.
pub fn is_active_feature(owner: &Pubkey, data: &[u8]) -> bool {
    *owner == solana_sdk_ids::feature::id() && data.first() == Some(&1)
}

/// S17: whether any of the feature accounts (owner, data) is activated
/// (a gate read through its [`activating_ids`]).
pub fn any_active_feature<'a>(accounts: impl IntoIterator<Item = (&'a Pubkey, &'a [u8])>) -> bool {
    accounts
        .into_iter()
        .any(|(owner, data)| is_active_feature(owner, data))
}

/// The governance key's address, checked against `expected` (the cluster's
/// `GOVERNANCE`) unless `expected` is `None`.
pub fn governance_address(key: &MlDsaKeypair, expected: Option<&Pubkey>) -> Result<Pubkey> {
    let address = native::address(key)?;
    if let Some(expected) = expected
        && address != *expected
    {
        bail!(
            "the key's native address {address} is not the governance address {expected} (use \
             --governance-address for a cluster built with another one)"
        );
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
    instructions: &[Instruction],
    recent_blockhash: Hash,
    opts: &TxOptions,
) -> Result<VersionedTransaction> {
    native::build_transaction(key, instructions, &[], recent_blockhash, opts)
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
            &activation_instructions(&address, name, 1_000, Target::Absent).unwrap(),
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
            &approval_instructions(&address, &feature, 500, Target::Absent).unwrap(),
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
        // Governance-derived ids need no approval.
        let off = agave_feature_set::require_mldsa_feature_governance::id();
        assert!(is_governance_feature(&off));
        assert!(approval_instructions(&address, &off, 500, Target::Absent).is_err());
        // Artifact T12: an upstream off-curve id does.
        let upstream = agave_feature_set::alpenglow_fast_leader_handover::id();
        assert!(!upstream.is_on_curve());
        assert!(!is_governance_feature(&upstream));
        let ixs = approval_instructions(&address, &upstream, 500, Target::Absent).unwrap();
        let (_, approval) = approval_seed_and_address(&address, &upstream).unwrap();
        assert_eq!(ixs.len(), 1);
        assert_eq!(ixs[0].accounts[1].pubkey, approval);
        // A tampered signature fails the client check.
        assert!(native::verify_transaction(&native::tamper(tx).unwrap()).is_err());
    }

    /// Review 16 M3: a pre-funded target is topped up and allocated
    /// (allocate_with_seed also assigns); an owned one is done; another
    /// owner's is refused.
    #[test]
    fn pre_funded_targets() {
        use solana_system_interface::instruction::SystemInstruction;
        let system = solana_sdk_ids::system_program::id();
        let feature = solana_sdk_ids::feature::id();
        assert_eq!(target_state(None, &feature).unwrap(), Target::Absent);
        assert_eq!(
            target_state(Some((&system, 7, 0)), &feature).unwrap(),
            Target::Funded { lamports: 7 }
        );
        assert_eq!(
            target_state(Some((&feature, 7, 9)), &feature).unwrap(),
            Target::Done
        );
        assert!(target_state(Some((&system, 7, 3)), &feature).is_err());
        assert!(target_state(Some((&Pubkey::new_unique(), 7, 0)), &feature).is_err());

        let governance = native::address(&throwaway()).unwrap();
        let name = "require_mldsa_feature_governance";
        let (seed, id) = derive_feature_id(&governance, name).unwrap();
        let decode =
            |ix: &Instruction| -> SystemInstruction { wincode::deserialize(&ix.data).unwrap() };
        let ixs = activation_instructions(&governance, name, 1_000, Target::Funded { lamports: 1 })
            .unwrap();
        assert_eq!(ixs.len(), 2);
        assert_eq!(
            decode(&ixs[0]),
            SystemInstruction::Transfer { lamports: 999 }
        );
        assert_eq!(ixs[0].accounts[1].pubkey, id);
        assert_eq!(
            decode(&ixs[1]),
            SystemInstruction::AllocateWithSeed {
                base: governance,
                seed: seed.clone(),
                space: FEATURE_ACCOUNT_SIZE,
                owner: feature,
            }
        );
        // Enough lamports already: no transfer.
        let ixs =
            activation_instructions(&governance, name, 1_000, Target::Funded { lamports: 5_000 })
                .unwrap();
        assert_eq!(ixs.len(), 1);
        assert!(activation_instructions(&governance, name, 1_000, Target::Done).is_err());
    }

    /// Review 16 S1: prerequisites, also through a reissued id.
    #[test]
    fn gate_prerequisites() {
        use agave_feature_set as fs;
        assert_eq!(
            prerequisites(&fs::require_mldsa_tpu_identity::id()),
            vec![
                fs::enable_mldsa_server_attestation::id(),
                fs::enable_mlkem_hybrid_kex::id(),
                fs::enable_mldsa_peer_attestation::id(),
                fs::enable_mldsa_crds_attestation::id(),
            ]
        );
        let (original, reissued) = fs::X1_REISSUED_FEATURES[0];
        assert_eq!(prerequisites(&reissued), prerequisites(&original));
        assert_eq!(activating_ids(&original), vec![original, reissued]);
        let feature = solana_sdk_ids::feature::id();
        assert!(is_active_feature(&feature, &[1, 5, 0, 0, 0, 0, 0, 0, 0]));
        // S17: a gate is active if any of its activating ids is.
        let pending: &[u8] = &[0; 9];
        let active: &[u8] = &[1, 5, 0, 0, 0, 0, 0, 0, 0];
        let other = Pubkey::new_unique();
        assert!(!any_active_feature([]));
        assert!(!any_active_feature([(&feature, pending), (&other, active)]));
        assert!(any_active_feature([
            (&feature, pending),
            (&feature, active)
        ]));
        assert!(!is_active_feature(&feature, &[0; 9]));
    }

    #[test]
    fn pending_feature_account() {
        let feature = solana_sdk_ids::feature::id();
        assert!(is_pending_feature(&feature, &[0; 9]));
        assert!(!is_pending_feature(&feature, &[1, 5, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!is_pending_feature(&Pubkey::default(), &[0; 9]));
    }
}
