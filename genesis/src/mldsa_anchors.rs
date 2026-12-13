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
//! `--activate-x1-pq-features` activates `agave_feature_set::X1_OPT_IN_FEATURES`
//! and then requires every genesis vote account to hold an active anchor
//! ([`check_genesis_vote_accounts_anchored`]): with
//! `require_mldsa_identity_anchor` active an unanchored genesis leader's
//! slots are dead, and the cluster would not start.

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
