//! X1 (phase 2, review S1): ML-DSA identity anchors and the opt-in
//! post-quantum gates at genesis.
//!
//! `--mldsa-identity-anchor VOTE_PUBKEY:PUBLIC_KEY_FILE` writes an active
//! anchor record into a genesis vote account for its node identity
//! (`solana_runtime::genesis_utils::anchor_genesis_vote_account`). The file
//! is an identity **public**-key file (`mldsa-cli pubkey --key KEY --out
//! FILE`); secret key files are refused, so the genesis creator never
//! handles validators' seeds.
//!
//! `--activate-x1-pq-features` activates the opt-in gates
//! ([`x1_pq_genesis_features`]: `agave_feature_set::X1_OPT_IN_FEATURES`
//! except the re-key sunset `require_mldsa_rekey_signature`) and then
//! requires
//! * every genesis vote account to hold an active anchor
//!   ([`check_genesis_vote_accounts_anchored`]): with
//!   `require_mldsa_identity_anchor` active an unanchored genesis leader's
//!   slots are dead, and the cluster would not start;
//! * every genesis stake account to have a staker and withdrawer that is
//!   not an Ed25519 key ([`check_genesis_stake_authorities`], review 2 S5):
//!   with `require_mldsa_stake_authority` active such an account could
//!   never be deactivated or withdrawn.
//!
//! The re-key sunset is left out (review 2 S5): active from slot 0 it would
//! close re-key registration before any address could register. Activate it
//! later with a feature transaction, after the registration window.

use {
    solana_genesis_config::GenesisConfig,
    solana_pubkey::Pubkey,
    std::path::{Path, PathBuf},
    x1_mldsa_program::identity_anchor::{AnchorRecord, vote_account_node_identity},
};

/// Parse `VOTE_PUBKEY:PUBLIC_KEY_FILE`.
pub fn parse_mldsa_identity_anchor(arg: &str) -> Result<(Pubkey, PathBuf), String> {
    let (vote, path) = arg
        .split_once(':')
        .ok_or_else(|| format!("{arg}: expected VOTE_PUBKEY:PUBLIC_KEY_FILE"))?;
    let vote = vote
        .parse::<Pubkey>()
        .map_err(|err| format!("{arg}: invalid vote account pubkey: {err}"))?;
    if path.is_empty() {
        return Err(format!("{arg}: missing public-key file"));
    }
    Ok((vote, PathBuf::from(path)))
}

/// Anchor the key in `path` (a public-key file) in the genesis vote account
/// `vote`.
pub fn anchor_from_public_key_file(
    genesis_config: &mut GenesisConfig,
    vote: &Pubkey,
    path: &Path,
) -> Result<AnchorRecord, String> {
    let (level, public_key) = x1_mldsa_identity::read_public_key_file(path)
        .map_err(|err| format!("{}: {err}", path.display()))?;
    solana_runtime::genesis_utils::anchor_genesis_vote_account(
        genesis_config,
        vote,
        level.as_u8(),
        &public_key,
    )
}

/// The gates `--activate-x1-pq-features` activates: every opt-in X1 gate
/// of `solana_runtime::genesis_utils::x1_pq_genesis_features` (not the
/// reissued aliases, not the final `require_mldsa_transaction_signers`, not
/// the re-key sunset `require_mldsa_rekey_signature`, which that list leaves
/// out too since external audit L3).
pub fn x1_pq_genesis_features() -> impl Iterator<Item = Pubkey> {
    solana_runtime::genesis_utils::x1_pq_genesis_features()
        .into_iter()
        .filter(|id| *id != agave_feature_set::require_mldsa_rekey_signature::id())
}

/// External audit R2-LM1: `--activate-x1-pq-features` fails instead of
/// activating a gate that `features_to_deactivate` (the cluster type's
/// list or `--deactivate-feature`) turns off, or a gate whose prerequisite
/// (`agave_feature_set::X1_GATE_PREREQUISITES`) is not active at genesis.
/// Review 15 S1: `--activate-x1-pq-features` needs the real governance
/// address (it activates `require_mldsa_feature_governance`, and the
/// governance-derived ids change when the address is set).
///
/// PR4 e2e S1: the branch's address is marked a placeholder until it is
/// replaced with the address of a key generated offline for the chain, so a
/// real genesis refuses it by default. A test cluster passes
/// `--x1-allow-placeholder-governance` (`allow_placeholder`) to build one
/// with it anyway, and gets a warning instead.
pub fn check_x1_governance_address(
    is_placeholder: bool,
    allow_placeholder: bool,
) -> Result<(), String> {
    if is_placeholder && !allow_placeholder {
        return Err(String::from(
            "--activate-x1-pq-features: x1_feature_governance::GOVERNANCE is still the \
             placeholder address of this branch; before a real genesis set the address of a \
             governance key generated offline for the chain and re-derive the governance ids. \
             A test cluster can pass --x1-allow-placeholder-governance",
        ));
    }
    if is_placeholder {
        eprintln!(
            "Warning: --x1-allow-placeholder-governance: this genesis uses the placeholder \
             governance address {} (test clusters only)",
            agave_feature_set::x1_feature_governance::GOVERNANCE
        );
    }
    Ok(())
}

pub fn check_x1_pq_genesis_features(
    genesis_config: &GenesisConfig,
    features_to_deactivate: &[Pubkey],
) -> Result<(), String> {
    // SIGAUDIT NC5: TowerBFT votes are Ed25519 only, and the migration to
    // Alpenglow picks its genesis block from them: a PQ cluster starts in
    // Alpenglow at genesis.
    if features_to_deactivate.contains(&agave_feature_set::alpenglow::id()) {
        return Err(
            "--activate-x1-pq-features: the genesis deactivates alpenglow (TowerBFT start). Start \
             an X1 PQ cluster in Alpenglow at genesis: TowerBFT votes and the migration's \
             genesis-block choice are Ed25519 only (SIGAUDIT NC5)"
                .to_string(),
        );
    }
    let activated: Vec<Pubkey> = x1_pq_genesis_features().collect();
    let conflicts: Vec<&Pubkey> = activated
        .iter()
        .filter(|id| features_to_deactivate.contains(id))
        .collect();
    if !conflicts.is_empty() {
        return Err(format!(
            "--activate-x1-pq-features: these gates are also deactivated (cluster type or \
             --deactivate-feature): {conflicts:?}"
        ));
    }
    let active_at_genesis = |id: &Pubkey| {
        activated.contains(id)
            || genesis_config.accounts.get(id).is_some_and(|account| {
                solana_feature_gate_interface::from_account(
                    &solana_account::AccountSharedData::from(account.clone()),
                )
                .is_some_and(|feature| feature.activated_at.is_some())
            })
    };
    let missing: Vec<(Pubkey, Pubkey)> = agave_feature_set::X1_GATE_PREREQUISITES
        .iter()
        .filter(|(gate, _)| activated.contains(gate))
        .flat_map(|(gate, needs)| {
            needs
                .iter()
                .filter(|need| !active_at_genesis(need))
                .map(|need| (*gate, *need))
        })
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "--activate-x1-pq-features: prerequisites not active at genesis (gate, needs): \
             {missing:?}"
        ));
    }
    Ok(())
}

/// Activate [`x1_pq_genesis_features`] in `genesis_config`.
pub fn activate_x1_pq_genesis_features(genesis_config: &mut GenesisConfig) -> Vec<Pubkey> {
    x1_pq_genesis_features()
        .inspect(|id| solana_runtime::genesis_utils::activate_feature(genesis_config, *id))
        .collect()
}

/// `StakeStateV2` (bincode) tags with a `Meta`, and the offsets of the
/// staker and withdrawer in it.
const STAKE_INITIALIZED: u32 = 1;
const STAKE_DELEGATED: u32 = 2;
const STAKER: usize = 12;
const WITHDRAWER: usize = 44;

/// The staker and withdrawer of an initialized or delegated stake account.
fn stake_authorities(data: &[u8]) -> Option<[Pubkey; 2]> {
    let tag = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?);
    if tag != STAKE_INITIALIZED && tag != STAKE_DELEGATED {
        return None;
    }
    let key = |at: usize| Pubkey::try_from(data.get(at..at.checked_add(32)?)?).ok();
    Some([key(STAKER)?, key(WITHDRAWER)?])
}

/// No stake account in `genesis_config` has an Ed25519 (on-curve) staker or
/// withdrawer; else the offending ones. Under `require_mldsa_stake_authority`
/// such an account is frozen for good: every instruction it needs is
/// signed by an on-curve key.
pub fn check_genesis_stake_authorities(genesis_config: &GenesisConfig) -> Result<(), String> {
    let ed25519: Vec<String> = genesis_config
        .accounts
        .iter()
        .filter(|(_, account)| account.owner == solana_sdk_ids::stake::id())
        .filter(|(_, account)| {
            stake_authorities(&account.data).is_some_and(|authorities| {
                authorities
                    .iter()
                    .any(|key| *key != Pubkey::default() && key.is_on_curve())
            })
        })
        .map(|(address, _)| address.to_string())
        .collect();
    if ed25519.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "--activate-x1-pq-features activates require_mldsa_stake_authority, under which a \
             stake account with an Ed25519 staker or withdrawer can never be deactivated or \
             withdrawn; give genesis stake accounts native ML-DSA authorities (for the bootstrap \
             validator: --bootstrap-stake-authorized-pubkey). Ed25519 authorities: {}",
            ed25519.join(", ")
        ))
    }
}

/// Every vote account in `genesis_config` holds an active anchor for its
/// node identity; else the unanchored ones.
pub fn check_genesis_vote_accounts_anchored(genesis_config: &GenesisConfig) -> Result<(), String> {
    let unanchored: Vec<String> = genesis_config
        .accounts
        .iter()
        .filter(|(_, account)| account.owner == solana_sdk_ids::vote::id())
        .filter(|(_, account)| {
            vote_account_node_identity(&account.data)
                .and_then(|node| AnchorRecord::for_identity(&account.data, &node))
                .is_none()
        })
        .map(|(address, _)| address.to_string())
        .collect();
    if unanchored.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "--activate-x1-pq-features needs an ML-DSA identity anchor in every genesis vote \
             account (--mldsa-identity-anchor); unanchored: {}",
            unanchored.join(", ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_runtime::genesis_utils::{GenesisConfigInfo, create_genesis_config_with_leader},
        std::io::Write,
        x1_mldsa_identity::{Level, MlDsaIdentityKeypair, public_key_file_json},
    };

    /// External audit R2-LM1: conflicts with the deactivation list and
    /// missing prerequisites fail.
    #[test]
    fn x1_pq_genesis_features_conflicts_and_prerequisites() {
        let mut genesis = GenesisConfig::default();
        solana_runtime::genesis_utils::activate_all_features(&mut genesis);
        assert_eq!(check_x1_pq_genesis_features(&genesis, &[]), Ok(()));
        // Review 15 S1: refused while the governance address is a placeholder,
        // unless a test cluster allows it (PR4 e2e S1).
        assert!(check_x1_governance_address(true, false).is_err());
        assert_eq!(check_x1_governance_address(true, true), Ok(()));
        assert_eq!(check_x1_governance_address(false, false), Ok(()));
        assert_eq!(check_x1_governance_address(false, true), Ok(()));
        // The branch's address is a placeholder: a genesis without the
        // override refuses it, a test cluster's genesis accepts it.
        let placeholder = agave_feature_set::x1_feature_governance::GOVERNANCE_IS_PLACEHOLDER;
        assert_eq!(
            check_x1_governance_address(placeholder, false).is_err(),
            placeholder
        );
        assert_eq!(check_x1_governance_address(placeholder, true), Ok(()));
        // A gate on the deactivation list (as the mainnet-beta cluster type
        // would put it) conflicts.
        let gate = agave_feature_set::require_mldsa_stake_authority::id();
        assert!(
            check_x1_pq_genesis_features(&genesis, &[gate])
                .unwrap_err()
                .contains(&gate.to_string())
        );
        // SIGAUDIT NC5: a TowerBFT genesis (alpenglow deactivated) is refused.
        assert!(
            check_x1_pq_genesis_features(&genesis, &[agave_feature_set::alpenglow::id()])
                .unwrap_err()
                .contains("NC5")
        );
        // A deactivated prerequisite (not itself an opt-in gate) is missing.
        let need = agave_feature_set::enable_mldsa_identity_anchor::id();
        solana_runtime::genesis_utils::deactivate_features(&mut genesis, &vec![need]);
        let err = check_x1_pq_genesis_features(&genesis, &[]).unwrap_err();
        assert!(err.contains("prerequisites") && err.contains(&need.to_string()));
        // Every prerequisite of a genesis gate is a gate of dev genesis or
        // of the genesis set itself.
        let mut genesis = GenesisConfig::default();
        solana_runtime::genesis_utils::activate_all_features(&mut genesis);
        for (gate, needs) in agave_feature_set::X1_GATE_PREREQUISITES {
            assert!(agave_feature_set::FEATURE_NAMES.contains_key(gate));
            for need in *needs {
                assert!(agave_feature_set::FEATURE_NAMES.contains_key(need));
            }
        }
    }

    /// Review 2 S5: the genesis gate set leaves out the re-key sunset, and
    /// genesis stake accounts with an Ed25519 staker or withdrawer are
    /// refused (they could never be deactivated or withdrawn).
    #[test]
    fn genesis_gates_and_stake_authorities() {
        let features: Vec<Pubkey> = x1_pq_genesis_features().collect();
        // The runtime's list leaves the re-key sunset out too (external
        // audit L3): the same gates.
        assert_eq!(
            features,
            solana_runtime::genesis_utils::x1_pq_genesis_features()
        );
        assert!(!features.contains(&agave_feature_set::require_mldsa_rekey_signature::id()));
        assert!(!features.contains(&agave_feature_set::require_mldsa_transaction_signers::id()));
        for (_, reissued) in agave_feature_set::X1_REISSUED_FEATURES {
            assert!(!features.contains(reissued));
        }
        assert!(features.contains(&agave_feature_set::require_mldsa_stake_authority::id()));
        assert!(features.contains(&agave_feature_set::require_mldsa_identity_anchor::id()));

        let stake_account = |tag: u32, staker: Pubkey, withdrawer: Pubkey| {
            let mut data = vec![0u8; 200];
            data[0..4].copy_from_slice(&tag.to_le_bytes());
            data[STAKER..STAKER + 32].copy_from_slice(staker.as_ref());
            data[WITHDRAWER..WITHDRAWER + 32].copy_from_slice(withdrawer.as_ref());
            solana_account::AccountSharedData::from(solana_account::Account {
                lamports: 1_000_000_000,
                data,
                owner: solana_sdk_ids::stake::id(),
                executable: false,
                rent_epoch: 0,
            })
        };
        let off_curve = |seed: &[u8]| Pubkey::find_program_address(&[seed], &Pubkey::default()).0;
        let ed25519 = solana_signer::Signer::pubkey(&solana_keypair::Keypair::new());
        assert!(ed25519.is_on_curve());
        let mut genesis_config = GenesisConfig::default();
        genesis_config.add_account(
            Pubkey::new_unique(),
            stake_account(2, off_curve(b"a"), off_curve(b"b")),
        );
        // Uninitialized: no authorities.
        genesis_config.add_account(Pubkey::new_unique(), stake_account(0, ed25519, ed25519));
        check_genesis_stake_authorities(&genesis_config).unwrap();
        let bad = Pubkey::new_unique();
        genesis_config.add_account(bad, stake_account(1, off_curve(b"c"), ed25519));
        let err = check_genesis_stake_authorities(&genesis_config).unwrap_err();
        assert!(
            err.ends_with(&format!("Ed25519 authorities: {bad}")),
            "{err}"
        );
    }

    #[test]
    fn anchors_from_public_key_files() {
        let leader = Pubkey::new_unique();
        let GenesisConfigInfo {
            mut genesis_config,
            voting_keypair,
            ..
        } = create_genesis_config_with_leader(1_000_000_000_000, &leader, 1_000_000_000);
        let vote = solana_signer::Signer::pubkey(&voting_keypair);
        assert!(check_genesis_vote_accounts_anchored(&genesis_config).is_err());

        let dir = tempfile::tempdir().unwrap();
        let key = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[4; 32]).unwrap();
        let public = dir.path().join("identity.pub.json");
        std::fs::File::create(&public)
            .unwrap()
            .write_all(public_key_file_json(key.level(), key.public_key()).as_bytes())
            .unwrap();
        let arg = format!("{vote}:{}", public.display());
        let (parsed_vote, path) = parse_mldsa_identity_anchor(&arg).unwrap();
        assert_eq!(parsed_vote, vote);
        let record = anchor_from_public_key_file(&mut genesis_config, &vote, &path).unwrap();
        assert_eq!(record.node_identity, leader);
        assert_eq!(record.anchored_slot, 0);
        check_genesis_vote_accounts_anchored(&genesis_config).unwrap();

        // A secret key file is refused, and so are malformed arguments.
        let secret = dir.path().join("identity.json");
        key.write_key_file(&secret, false).unwrap();
        assert!(
            anchor_from_public_key_file(&mut genesis_config, &vote, &secret)
                .unwrap_err()
                .contains("secret")
        );
        assert!(parse_mldsa_identity_anchor("no-colon").is_err());
        assert!(parse_mldsa_identity_anchor(&format!("{vote}:")).is_err());
        assert!(parse_mldsa_identity_anchor("bad:file").is_err());
    }
}
