//! X1 SIGAUDIT NC1: feature activation without Ed25519
//! (`agave_feature_set::x1_feature_governance`).
//!
//! * **Approval** (`require_mldsa_feature_governance`): a pending feature
//!   account at any id outside `agave_feature_set::X1_GOVERNANCE_FEATURES`
//!   activates only if the governance key approved it ([`approved`]). The
//!   approval is an account at [`approval_address`], a
//!   `create_with_seed(GOVERNANCE, "x1-feature-approval/<n>", feature id)`
//!   address that is off-curve, so only a transaction signed by the
//!   governance ML-DSA key (the base) can create it, and its owner is the
//!   feature id (the owner the address is derived with). Nothing is
//!   verified at the epoch boundary: the account's existence is the proof,
//!   checked once when it was created. The governance-derived ids
//!   (`X1_GOVERNANCE_FEATURES`) need no approval: only the governance key
//!   can create them. Being off-curve is not enough (artifact T12): some
//!   upstream ids are off-curve too, and they need an approval like any
//!   other id. How they were derived is not known (some are placeholder
//!   names); if from a seed or program address, the authority behind them
//!   may be classical.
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
/// feature `feature_id` (any id outside `X1_GOVERNANCE_FEATURES`) under
/// `require_mldsa_feature_governance` (an empty account owned by
/// `feature_id` at its approval address). Signed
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

/// Whether `feature_id` is a governance-derived gate
/// (`agave_feature_set::X1_GOVERNANCE_FEATURES`): its feature account can
/// only be created by the governance key.
pub fn is_governance_feature(feature_id: &Pubkey) -> bool {
    agave_feature_set::is_x1_governance_feature(feature_id)
}

/// Whether a pending feature account at `feature_id` may activate under
/// `require_mldsa_feature_governance`: a governance-derived id
/// ([`is_governance_feature`]), or an approval account (owned by
/// `feature_id`, with lamports) at its approval address. Any other id,
/// on-curve or off-curve, needs the approval (artifact T12).
pub fn approved(
    feature_id: &Pubkey,
    get_account: impl Fn(&Pubkey) -> Option<(u64, Pubkey)>,
) -> bool {
    is_governance_feature(feature_id)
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

/// The governance-derived gates (name, declared id):
/// `agave_feature_set::X1_GOVERNANCE_FEATURES`.
pub fn derived_feature_ids() -> Vec<(&'static str, Pubkey)> {
    agave_feature_set::X1_GOVERNANCE_FEATURES.to_vec()
}

#[cfg(test)]
mod tests {
    use {super::*, agave_feature_set::X1_REISSUED_FEATURES};

    #[test]
    fn derived_ids_are_off_curve_seed_addresses_of_the_governance_key() {
        assert!(!GOVERNANCE.is_on_curve());
        let ids = derived_feature_ids();
        assert_eq!(
            ids.len(),
            3 + agave_feature_set::X1_PHASE16_FEATURES.len() + X1_REISSUED_FEATURES.len()
        );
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
        // Governance-derived ids need nothing.
        let reissued = agave_feature_set::x1_reissued::enable_mldsa_repair_ping::id();
        assert!(approved(&reissued, |_| None));
        // Artifact T14: every original X1 id is on-curve and needs the
        // approval; its reissued id does not.
        for (original, reissued) in X1_REISSUED_FEATURES {
            let name = agave_feature_set::FEATURE_NAMES[original];
            assert!(original.is_on_curve(), "{name}");
            assert!(!is_governance_feature(original), "{name}");
            assert!(!approved(original, |_| None), "{name}");
            let address = approval_address(original).unwrap();
            assert!(!address.is_on_curve(), "{name}");
            assert!(
                approved(original, |a| (*a == address).then_some((1, *original))),
                "{name}"
            );
            assert!(approved(reissued, |_| None), "{name}");
        }
    }

    /// Artifact T12: only the governance-derived ids
    /// (`X1_GOVERNANCE_FEATURES`) skip the approval. An off-curve id is not
    /// enough: upstream declares off-curve ids too, and they need the
    /// approval like on-curve ones.
    #[test]
    fn only_governance_derived_ids_skip_the_approval() {
        for (name, id) in agave_feature_set::X1_GOVERNANCE_FEATURES {
            assert!(is_governance_feature(id), "{name}");
            assert!(approved(id, |_| None), "{name}");
        }

        // An upstream off-curve id.
        let upstream = agave_feature_set::alpenglow_fast_leader_handover::id();
        assert!(!upstream.is_on_curve());
        assert!(!is_governance_feature(&upstream));
        assert!(!approved(&upstream, |_| None));
        let address = approval_address(&upstream).unwrap();
        assert!(approved(&upstream, |a| (*a == address).then_some((1, upstream))));
        assert!(!approved(&upstream, |a| (*a == address)
            .then_some((1, Pubkey::default()))));

        // Every other declared id, on-curve or off-curve, needs the approval
        // and can get one.
        let mut off_curve = 0;
        for (id, name) in agave_feature_set::FEATURE_NAMES.iter() {
            if is_governance_feature(id) {
                continue;
            }
            if !id.is_on_curve() {
                off_curve += 1;
            }
            assert!(!approved(id, |_| None), "{name}");
            let address = approval_address(id).unwrap();
            assert!(
                approved(id, |a| (*a == address).then_some((1, *id))),
                "{name}"
            );
        }
        // The loop above already shows that each of them needs an approval.
        // The count (21 at the time of review T12, 20 from upstream v4.5.0;
        // before this fix they activated without an approval) only flags a
        // change in the set of off-curve ids, so it gets a look.
        assert_eq!(
            off_curve, 21,
            "the number of off-curve declared ids outside X1_GOVERNANCE_FEATURES changed; each \
             still needs an approval (checked above). If the change comes from an upstream merge, \
             update the count; if it is a new X1 gate, give it a governance-derived id instead"
        );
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
