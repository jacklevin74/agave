//! Local warning for an under-funded node identity around the Alpenglow
//! migration.
//!
//! While `alpenglow` is active every vote transaction pays the normal fee
//! (21,000 lamports on X1), and the fee payer is the node identity. Until the
//! Alpenglow genesis block is found the migration still depends on landed
//! vote transactions, and once vote-only mode starts a system transfer cannot
//! land, so an identity that runs dry cannot be refilled on chain. This module
//! only logs: it never changes what banking or replay do and has no effect on
//! the bank hash.

use {
    agave_feature_set::alpenglow,
    agave_votor_messages::migration::MigrationStatus,
    log::warn,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    std::time::{Duration, Instant},
};

/// Minimum identity balance asked of every staked node before `alpenglow`
/// activates, on top of the rent-exempt minimum: 1 XNT/SOL. 5,000 votes at
/// 21,000 lamports is 0.105 SOL, but that is only a lower bound: votes are paid
/// from activation until the genesis certificate exists, vote-only mode has
/// no fixed length, and failed or refreshed votes pay as well.
pub const ALPENGLOW_MIN_IDENTITY_BALANCE: u64 = 1_000_000_000;

/// How often the replay loop re-checks the identity balance.
pub const IDENTITY_FUNDING_CHECK_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlpenglowFeatureState {
    /// No feature account on chain.
    Inactive,
    /// The feature account exists but the feature is not active yet.
    Pending,
    /// The feature is active in this bank.
    Active,
}

impl AlpenglowFeatureState {
    pub fn from_bank(bank: &Bank) -> Self {
        if bank.feature_set.is_active(&alpenglow::id()) {
            Self::Active
        } else if bank.get_account(&alpenglow::id()).is_some() {
            Self::Pending
        } else {
            Self::Inactive
        }
    }
}

/// The balance an identity should hold: the stated minimum plus the
/// rent-exempt minimum of a system account.
pub fn required_identity_balance(rent_exempt_minimum: u64) -> u64 {
    ALPENGLOW_MIN_IDENTITY_BALANCE.saturating_add(rent_exempt_minimum)
}

/// Pure threshold check: returns the warning text, or `None` when there is
/// nothing to warn about.
pub fn identity_funding_warning(
    identity: &Pubkey,
    feature_state: AlpenglowFeatureState,
    alpenglow_genesis_reached: bool,
    identity_balance: u64,
    rent_exempt_minimum: u64,
) -> Option<String> {
    if feature_state == AlpenglowFeatureState::Inactive || alpenglow_genesis_reached {
        return None;
    }
    let required = required_identity_balance(rent_exempt_minimum);
    if identity_balance >= required {
        return None;
    }
    let state = match feature_state {
        AlpenglowFeatureState::Pending => "pending",
        _ => "active",
    };
    Some(format!(
        "Node identity {identity} holds {identity_balance} lamports, below the {required} \
         lamports required for the Alpenglow migration (alpenglow feature {state}, genesis not \
         reached). Votes pay the normal fee while alpenglow is active, and the identity cannot \
         be refilled once vote-only mode starts. Fund the identity now."
    ))
}

/// Checks `bank` and logs a warning if the identity is under-funded. Returns
/// the warning that was logged.
pub fn check_identity_funding(
    bank: &Bank,
    identity: &Pubkey,
    migration_status: &MigrationStatus,
) -> Option<String> {
    let warning = identity_funding_warning(
        identity,
        AlpenglowFeatureState::from_bank(bank),
        migration_status.is_alpenglow_enabled(),
        bank.get_balance(identity),
        bank.get_minimum_balance_for_rent_exemption(0),
    )?;
    warn!("{warning}");
    Some(warning)
}

/// Rate limit for the periodic check in the replay loop.
#[derive(Debug)]
pub struct IdentityFundingCheck {
    last_check: Option<Instant>,
    interval: Duration,
}

impl Default for IdentityFundingCheck {
    fn default() -> Self {
        Self::new(IDENTITY_FUNDING_CHECK_INTERVAL)
    }
}

impl IdentityFundingCheck {
    pub fn new(interval: Duration) -> Self {
        Self {
            last_check: None,
            interval,
        }
    }

    /// Returns true, and restarts the interval, when a check is due at `now`.
    pub fn is_due(&mut self, now: Instant) -> bool {
        match self.last_check {
            Some(last) if now.saturating_duration_since(last) < self.interval => false,
            _ => {
                self.last_check = Some(now);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use {super::*, test_case::test_case};

    const RENT: u64 = 890_880;

    #[test]
    fn test_required_balance_is_well_above_vote_lower_bound() {
        let lower_bound = 5_000 * 21_000;
        assert_eq!(lower_bound, 105_000_000);
        assert!(required_identity_balance(RENT) >= 9 * lower_bound);
        assert_eq!(
            required_identity_balance(RENT),
            ALPENGLOW_MIN_IDENTITY_BALANCE + RENT
        );
        assert_eq!(required_identity_balance(u64::MAX), u64::MAX);
    }

    #[test_case(AlpenglowFeatureState::Inactive, false, 0, false; "inactive never warns")]
    #[test_case(AlpenglowFeatureState::Pending, false, 0, true; "pending empty")]
    #[test_case(AlpenglowFeatureState::Active, false, 0, true; "active empty")]
    #[test_case(AlpenglowFeatureState::Active, false, 105_000_000 + RENT, true; "lower bound is not enough")]
    #[test_case(AlpenglowFeatureState::Active, false, ALPENGLOW_MIN_IDENTITY_BALANCE + RENT - 1, true; "one short")]
    #[test_case(AlpenglowFeatureState::Active, false, ALPENGLOW_MIN_IDENTITY_BALANCE + RENT, false; "exactly enough")]
    #[test_case(AlpenglowFeatureState::Pending, false, u64::MAX, false; "rich")]
    #[test_case(AlpenglowFeatureState::Active, true, 0, false; "genesis reached")]
    #[test_case(AlpenglowFeatureState::Pending, true, 0, false; "genesis reached while pending")]
    fn test_identity_funding_warning(
        state: AlpenglowFeatureState,
        genesis_reached: bool,
        balance: u64,
        expect_warning: bool,
    ) {
        let identity = Pubkey::new_unique();
        let warning = identity_funding_warning(&identity, state, genesis_reached, balance, RENT);
        assert_eq!(warning.is_some(), expect_warning, "{warning:?}");
        if let Some(warning) = warning {
            assert!(warning.contains(&identity.to_string()));
            assert!(warning.contains(&balance.to_string()));
        }
    }

    #[test]
    fn test_identity_funding_check_rate_limit() {
        let mut check = IdentityFundingCheck::new(Duration::from_secs(60));
        let start = Instant::now();
        assert!(check.is_due(start));
        assert!(!check.is_due(start));
        assert!(!check.is_due(start + Duration::from_secs(59)));
        assert!(check.is_due(start + Duration::from_secs(60)));
        assert!(!check.is_due(start + Duration::from_secs(61)));
        assert!(check.is_due(start + Duration::from_secs(120)));
    }

    #[test]
    fn test_feature_state_from_bank() {
        use {
            solana_account::{Account, AccountSharedData},
            solana_runtime::genesis_utils::{
                create_genesis_config_with_leader, create_genesis_config_with_tower_leader,
            },
        };
        let leader = Pubkey::new_unique();

        let genesis = create_genesis_config_with_leader(1_000_000_000, &leader, 100);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        assert_eq!(
            AlpenglowFeatureState::from_bank(&bank),
            AlpenglowFeatureState::Active
        );

        let mut genesis = create_genesis_config_with_tower_leader(1_000_000_000, &leader, 100);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        assert_eq!(
            AlpenglowFeatureState::from_bank(&bank),
            AlpenglowFeatureState::Inactive
        );

        // A feature account on chain that is not activated yet is pending.
        genesis.genesis_config.accounts.insert(
            alpenglow::id(),
            Account::from(AccountSharedData::new(1, 0, &Pubkey::new_unique())),
        );
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        assert_eq!(
            AlpenglowFeatureState::from_bank(&bank),
            AlpenglowFeatureState::Pending
        );
    }
}
