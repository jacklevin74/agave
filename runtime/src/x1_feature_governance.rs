//! X1 SIGAUDIT NC1: feature activation without Ed25519
//! (`agave_feature_set::x1_feature_governance`).
//!
//! * **Approval** (`require_mldsa_feature_governance`): a pending feature
//!   account at an **on-curve** id activates only if the governance key
//!   approved it ([`approved`]). The approval is an account at
//!   [`approval_address`], a `create_with_seed(GOVERNANCE,
//!   "x1-feature-approval/<n>", feature id)` address that is off-curve, so
//!   only a transaction signed by the governance ML-DSA key (the base) can
//!   create it, and its owner is the feature id (the owner the address is
//!   derived with). Nothing is verified at the epoch boundary: the account's
//!   existence is the proof, checked once when it was created. Off-curve ids
//!   (the governance-derived ones) need no approval: no Ed25519 key exists
//!   for them.
//! * **Reissued ids** (`agave_feature_set::X1_REISSUED_FEATURES`): an X1
//!   opt-in gate is active once its original or its reissued id is; the
//!   original is activated with the reissued one (same slot, same
//!   activation hooks), so every reader of the original id sees it.
//!
//! With the governance gate inactive and no reissued id active (every
//! existing cluster) nothing changes.

use {agave_feature_set::x1_feature_governance::GOVERNANCE, solana_pubkey::Pubkey};

/// Seed prefix of the approval addresses.
pub const APPROVAL_SEED_PREFIX: &str = "x1-feature-approval/";

/// The approval address of `feature_id`: the first off-curve
/// `create_with_seed(GOVERNANCE, "x1-feature-approval/<n>", feature_id)`,
/// n = 0..=255 (`None` if none is, which has probability 2^-256).
pub fn approval_address(feature_id: &Pubkey) -> Option<Pubkey> {
    approval_seed_and_address(&GOVERNANCE, feature_id).map(|(_, address)| address)
}

/// The seed [`approval_address`] uses for `feature_id` (for the governance
/// transaction that creates the approval).
pub fn approval_seed(feature_id: &Pubkey) -> Option<String> {
    approval_seed_and_address(&GOVERNANCE, feature_id).map(|(seed, _)| seed)
}

fn approval_seed_and_address(governance: &Pubkey, feature_id: &Pubkey) -> Option<(String, Pubkey)> {
    (0..=255u8).find_map(|n| {
        let seed = format!("{APPROVAL_SEED_PREFIX}{n}");
        Pubkey::create_with_seed(governance, &seed, feature_id)
            .ok()
            .filter(|address| !address.is_on_curve())
            .map(|address| (seed, address))
    })
}

/// Tooling: the instruction that activates the governance-derived gate
/// `name` (a pending `Feature` account: `Feature::size_of()` zero bytes are
/// `activated_at: None`). Its base `governance` must sign: put it in a v1
/// transaction signed by the governance ML-DSA key (fee payer
/// `governance`, `x1_mldsa_account::builder::build_v1_transaction`).
/// `lamports`: rent exemption of the feature account.
pub fn activation_instruction(
    governance: &Pubkey,
    name: &str,
    lamports: u64,
) -> Option<solana_instruction::Instruction> {
    let (seed, id) = derive_feature_id(governance, name)?;
    Some(
        solana_system_interface::instruction::create_account_with_seed(
            governance,
            &id,
            governance,
            &seed,
            lamports,
            solana_feature_gate_interface::Feature::size_of() as u64,
            &solana_sdk_ids::feature::id(),
        ),
    )
}

/// Tooling: the instruction that approves the pending activation of the
/// on-curve feature `feature_id` under `require_mldsa_feature_governance`
/// (an empty account owned by `feature_id` at its approval address). Signed
/// like [`activation_instruction`]. If someone funded the approval address
/// first (a system account), `assign_with_seed` with the same seed, also
/// signed by the governance key, turns it into the approval.
pub fn approval_instruction(
    governance: &Pubkey,
    feature_id: &Pubkey,
    lamports: u64,
) -> Option<solana_instruction::Instruction> {
    let (seed, address) = approval_seed_and_address(governance, feature_id)?;
    Some(
        solana_system_interface::instruction::create_account_with_seed(
            governance, &address, governance, &seed, lamports, 0, feature_id,
        ),
    )
}

/// Whether a pending feature account at `feature_id` may activate under
/// `require_mldsa_feature_governance`: an off-curve id, or an approval
/// account (owned by `feature_id`, with lamports) at its approval address.
pub fn approved(
    feature_id: &Pubkey,
    get_account: impl Fn(&Pubkey) -> Option<(u64, Pubkey)>,
) -> bool {
    !feature_id.is_on_curve()
        || approval_address(feature_id)
            .and_then(|address| get_account(&address))
            .is_some_and(|(lamports, owner)| lamports > 0 && owner == *feature_id)
}

/// Seed of the governance-derived id of gate `name` under `governance`: the
/// first off-curve `create_with_seed(governance, "<name, 28 chars>/<n>",
/// feature program)`, and that id.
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

/// The governance-derived gates (name, declared id): the gates added for
/// the signature audit and the reissued ids.
pub fn derived_feature_ids() -> Vec<(&'static str, Pubkey)> {
    use agave_feature_set::{x1_reissued as r, *};
    vec![
        (
            "require_mldsa_feature_governance",
            require_mldsa_feature_governance::id(),
        ),
        (
            "enable_mldsa_checkpoint_consensus",
            enable_mldsa_checkpoint_consensus::id(),
        ),
        (
            "require_mldsa_transaction_signers",
            require_mldsa_transaction_signers::id(),
        ),
        (
            "require_mldsa_identity_anchor",
            r::require_mldsa_identity_anchor::id(),
        ),
        (
            "disable_classical_signature_verifiers",
            r::disable_classical_signature_verifiers::id(),
        ),
        (
            "enforce_mldsa_identity_binding",
            r::enforce_mldsa_identity_binding::id(),
        ),
        (
            "require_mldsa_stake_authority",
            r::require_mldsa_stake_authority::id(),
        ),
        (
            "enable_mldsa_finality_checkpoints",
            r::enable_mldsa_finality_checkpoints::id(),
        ),
        (
            "enable_mldsa_account_rekey",
            r::enable_mldsa_account_rekey::id(),
        ),
        (
            "require_mldsa_rekey_signature",
            r::require_mldsa_rekey_signature::id(),
        ),
        (
            "enable_mldsa_shred_equivocation_proofs",
            r::enable_mldsa_shred_equivocation_proofs::id(),
        ),
        (
            "enable_mldsa_crds_attestation",
            r::enable_mldsa_crds_attestation::id(),
        ),
        (
            "enable_mldsa_peer_attestation",
            r::enable_mldsa_peer_attestation::id(),
        ),
        (
            "enable_mldsa_repair_sessions",
            r::enable_mldsa_repair_sessions::id(),
        ),
        (
            "enable_mldsa_fec_signatures",
            r::enable_mldsa_fec_signatures::id(),
        ),
        ("enable_mlkem_hybrid_kex", r::enable_mlkem_hybrid_kex::id()),
        (
            "enable_mldsa_server_attestation",
            r::enable_mldsa_server_attestation::id(),
        ),
        (
            "enable_mldsa_repair_ping",
            r::enable_mldsa_repair_ping::id(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use {super::*, agave_feature_set::X1_REISSUED_FEATURES};

    #[test]
    fn derived_ids_are_off_curve_seed_addresses_of_the_governance_key() {
        assert!(!GOVERNANCE.is_on_curve());
        let ids = derived_feature_ids();
        assert_eq!(ids.len(), 3 + X1_REISSUED_FEATURES.len());
        for (name, id) in &ids {
            let (seed, derived) = derive_feature_id(&GOVERNANCE, name).unwrap();
            assert!(seed.len() <= 32);
            assert_eq!(derived, *id, "{name}: re-derive after changing GOVERNANCE");
            assert!(!id.is_on_curve(), "{name}");
            assert!(agave_feature_set::FEATURE_NAMES.contains_key(id));
            assert!(agave_feature_set::X1_OPT_IN_FEATURES.contains(id));
        }
        for (original, reissued) in X1_REISSUED_FEATURES {
            assert!(ids.iter().any(|(_, id)| id == reissued));
            assert!(agave_feature_set::X1_OPT_IN_FEATURES.contains(original));
        }
    }

    #[test]
    fn approval_address_is_off_curve_and_owned_by_the_feature() {
        let feature = agave_feature_set::disable_classical_signature_verifiers::id();
        assert!(feature.is_on_curve());
        let address = approval_address(&feature).unwrap();
        assert!(!address.is_on_curve());
        let seed = approval_seed(&feature).unwrap();
        assert_eq!(
            Pubkey::create_with_seed(&GOVERNANCE, &seed, &feature).unwrap(),
            address
        );
        assert!(!approved(&feature, |_| None));
        assert!(approved(&feature, |a| (*a == address).then_some((1, feature))));
        // Wrong owner, no lamports, wrong address: not an approval.
        assert!(!approved(&feature, |a| (*a == address)
            .then_some((1, Pubkey::default()))));
        assert!(!approved(&feature, |a| (*a == address).then_some((0, feature))));
        assert!(!approved(&feature, |a| (*a != address).then_some((1, feature))));
        // Off-curve ids need nothing.
        let reissued = agave_feature_set::x1_reissued::enable_mldsa_repair_ping::id();
        assert!(approved(&reissued, |_| None));
    }

    /// Tooling: the ids and seeds for a governance address
    /// (`X1_GOVERNANCE_ADDRESS`, default [`GOVERNANCE`]). Needs only the
    /// address, never the key.
    #[test]
    #[ignore]
    fn print_governance_feature_ids() {
        let governance = std::env::var("X1_GOVERNANCE_ADDRESS")
            .map(|address| address.parse::<Pubkey>().unwrap())
            .unwrap_or(GOVERNANCE);
        assert!(!governance.is_on_curve(), "not a native ML-DSA address");
        println!("governance {governance}");
        for (name, _) in derived_feature_ids() {
            let (seed, id) = derive_feature_id(&governance, name).unwrap();
            println!("{name} seed {seed} id {id}");
        }
    }
}
