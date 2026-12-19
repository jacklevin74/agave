//! X1 (SIGAUDIT NC7): `create-snapshot --bootstrap-validator` recreates every
//! vote account. A kept validator (the same node identity at the same vote
//! address) keeps its BLS public key and its ML-DSA identity anchor record;
//! without this every validator would be unanchored after such a restart,
//! and with `require_mldsa_identity_anchor` active its slots would be dead.
//!
//! The anchor's commitment binds the key to the node identity **and** the
//! vote address, so a record is kept only at the same vote address; a
//! validator given a new vote address must anchor again (`OP_SET`), which
//! under `require_mldsa_identity_anchor` needs an ML-DSA withdrawer: the
//! recreated account's withdrawer is the node identity (Ed25519), so under
//! that gate `create-snapshot` refuses a bootstrap validator it cannot keep
//! anchored (Review 15 S11). A kept validator also keeps its withdrawer.

use {
    solana_account::{AccountSharedData, WritableAccount},
    solana_pubkey::Pubkey,
    solana_vote_program::vote_state::{BLS_PUBLIC_KEY_COMPRESSED_SIZE, VoteStateV4},
    x1_mldsa_program::identity_anchor::AnchorRecord,
};

/// What a kept validator keeps of its old vote account.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct KeptVoteKeys {
    pub bls_pubkey: Option<[u8; BLS_PUBLIC_KEY_COMPRESSED_SIZE]>,
    pub anchor: Option<AnchorRecord>,
    /// Review 15 S11: the old account's authorized withdrawer.
    pub withdrawer: Option<Pubkey>,
}

/// The BLS key and active anchor of the old vote account at `vote_pubkey`
/// if its node identity is `identity` (nothing otherwise: another
/// validator's keys are never carried over).
pub fn kept_vote_keys(old_data: &[u8], vote_pubkey: &Pubkey, identity: &Pubkey) -> KeptVoteKeys {
    let Ok(state) = VoteStateV4::deserialize(old_data, vote_pubkey) else {
        return KeptVoteKeys::default();
    };
    if state.node_pubkey != *identity {
        return KeptVoteKeys::default();
    }
    KeptVoteKeys {
        bls_pubkey: state.bls_pubkey_compressed,
        anchor: AnchorRecord::for_identity(old_data, identity),
        withdrawer: Some(state.authorized_withdrawer),
    }
}

/// Write the kept anchor record into the new vote account. `false` if the
/// new account cannot hold it (not a V4 account of the anchored size).
pub fn restore_anchor(new_vote_account: &mut AccountSharedData, kept: &KeptVoteKeys) -> bool {
    match kept.anchor {
        Some(record) => record
            .write_to_vote_account_data(new_vote_account.data_as_mut_slice())
            .is_some(),
        None => true,
    }
}

/// Whether a new vote account's data reads back the kept anchor.
#[cfg(test)]
fn has_anchor(account: &AccountSharedData, identity: &Pubkey) -> Option<AnchorRecord> {
    AnchorRecord::for_identity(solana_account::ReadableAccount::data(account), identity)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_account::ReadableAccount,
        solana_vote_program::vote_state::{self, VoteStateV4},
    };

    fn vote_account(identity: &Pubkey, vote: &Pubkey, bls: [u8; 48]) -> AccountSharedData {
        vote_state::create_v4_account_with_authorized(
            identity, identity, bls, identity, 10_000, vote, 10_000, identity, 1_000_000,
        )
    }

    #[test]
    fn kept_validator_keeps_bls_key_and_anchor() {
        let identity = Pubkey::new_unique();
        let vote = Pubkey::new_unique();
        let bls = [7u8; BLS_PUBLIC_KEY_COMPRESSED_SIZE];
        let mut old = vote_account(&identity, &vote, bls);
        assert_eq!(
            old.data().len(),
            x1_mldsa_program::identity_anchor::VOTE_ACCOUNT_SIZE
        );
        let record = AnchorRecord::genesis(
            44,
            &[3u8; x1_mldsa_program::ML_DSA_44_PUBLIC_KEY_SIZE],
            &identity,
            &vote,
        )
        .unwrap();
        record
            .write_to_vote_account_data(old.data_as_mut_slice())
            .unwrap();
        let kept = kept_vote_keys(old.data(), &vote, &identity);
        assert_eq!(kept.anchor, Some(record));
        assert!(kept.bls_pubkey.is_some());
        assert_eq!(kept.withdrawer, Some(identity));

        // The recreated account (what create-snapshot builds), with the kept
        // BLS key, gets the record back.
        let mut new = vote_account(&identity, &vote, kept.bls_pubkey.unwrap());
        assert_eq!(has_anchor(&new, &identity), None);
        assert!(restore_anchor(&mut new, &kept));
        assert_eq!(has_anchor(&new, &identity), Some(record));
        assert_eq!(
            VoteStateV4::deserialize(new.data(), &vote)
                .unwrap()
                .bls_pubkey_compressed,
            kept.bls_pubkey
        );

        // Another identity at that address keeps nothing.
        let other = Pubkey::new_unique();
        assert_eq!(
            kept_vote_keys(old.data(), &vote, &other),
            KeptVoteKeys::default()
        );
        // An unanchored old account keeps its BLS key only.
        let plain = vote_account(&identity, &vote, bls);
        let kept = kept_vote_keys(plain.data(), &vote, &identity);
        assert_eq!(kept.anchor, None);
        assert!(kept.bls_pubkey.is_some());
    }
}
