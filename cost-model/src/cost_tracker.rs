//! `cost_tracker` keeps tracking transaction cost per chained accounts as well as for entire block
//! The main function is:
//! - try_add, checks the configured limits and records the transaction's cost when it fits.
use {
    crate::{
        block_cost_limits::*,
        cost_tracker_post_analysis::CostTrackerPostAnalysis,
        transaction_cost::{TrackedCost, TransactionCost},
    },
    solana_pubkey::Pubkey,
    solana_transaction_error::TransactionError,
    std::{
        collections::{HashMap, hash_map::Entry},
        num::Saturating,
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
    },
};

const WRITABLE_ACCOUNTS_PER_BLOCK: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CostTrackerError {
    /// would exceed block max limit
    WouldExceedBlockMaxLimit,

    /// would exceed account max limit
    WouldExceedAccountMaxLimit,

    /// would exceed account data block limit
    WouldExceedAccountDataBlockLimit,

    /// would exceed account data total limit
    WouldExceedAccountDataTotalLimit,

    /// would exceed the per-block transaction byte budget (applied with
    /// `enable_tx_v1`, `enable_tx_v1_8k` or `enable_tx_v1_12k` active, or v2
    /// transactions accepted)
    WouldExceedBlockTxBytesLimit,
}

impl From<CostTrackerError> for TransactionError {
    fn from(err: CostTrackerError) -> Self {
        match err {
            CostTrackerError::WouldExceedBlockMaxLimit => Self::WouldExceedMaxBlockCostLimit,
            CostTrackerError::WouldExceedAccountMaxLimit => Self::WouldExceedMaxAccountCostLimit,
            CostTrackerError::WouldExceedAccountDataBlockLimit => {
                Self::WouldExceedAccountDataBlockLimit
            }
            CostTrackerError::WouldExceedAccountDataTotalLimit => {
                Self::WouldExceedAccountDataTotalLimit
            }
            // `TransactionError` has no byte-budget variant; a block that is
            // full in bytes is reported like a block that is full in compute
            // units (retryable in banking, a dead block in replay).
            CostTrackerError::WouldExceedBlockTxBytesLimit => Self::WouldExceedMaxBlockCostLimit,
        }
    }
}

/// Relevant block costs that were updated after successful `try_add()`
#[derive(Debug, Default)]
pub struct UpdatedCosts {
    pub updated_block_cost: u64,
    // for all write-locked accounts `try_add()` successfully updated, the highest account cost
    // can be useful info.
    pub updated_costliest_account_cost: u64,
}

/// A snapshot of cost-tracker state used for reporting and post-processing.
pub struct CostTrackerStats {
    pub block_cost: u64,
    pub transaction_count: u64,
    pub number_of_accounts: usize,
    pub costliest_account: Pubkey,
    pub costliest_account_cost: u64,
    pub allocated_accounts_data_size: u64,
    pub in_flight_transaction_count: usize,
    pub number_of_contended_accounts: usize,
    /// X1: summed wire size of the block's v1 transactions (0 while no byte
    /// budget is set).
    pub block_tx_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CostTrackerLimits {
    pub account_cost: u64,
    pub block_cost: u64,
    // Maximum new account allocation data per block in bytes.
    pub allocated_data_size: u64,
}

impl CostTrackerLimits {
    const MAX: Self = Self::new(u64::MAX, u64::MAX, u64::MAX);

    pub const fn new(account_cost: u64, block_cost: u64, allocated_data_size: u64) -> Self {
        Self {
            account_cost,
            block_cost,
            allocated_data_size,
        }
    }
}

impl Default for CostTrackerLimits {
    fn default() -> Self {
        const _: () = assert!(MAX_WRITABLE_ACCOUNT_UNITS <= MAX_BLOCK_UNITS);
        Self {
            account_cost: MAX_WRITABLE_ACCOUNT_UNITS,
            block_cost: MAX_BLOCK_UNITS,
            allocated_data_size: MAX_BLOCK_ACCOUNTS_DATA_SIZE_DELTA,
        }
    }
}

#[derive(Debug)]
pub struct CostTracker {
    limits: CostTrackerLimits,
    cost_by_writable_accounts: HashMap<Pubkey, u64, ahash::RandomState>,
    block_cost: SharedBlockCost,
    transaction_count: Saturating<u64>,
    allocated_accounts_data_size: SharedAllocatedAccountsDataSize,
    /// The number of transactions that have had their estimated cost added to
    /// the tracker, but are still waiting for an update with actual usage or
    /// removal if the transaction does not end up getting committed.
    in_flight_transaction_count: Saturating<usize>,
    /// Per-block budget for the summed wire size of the block's v1
    /// transactions (`MAX_BLOCK_TX_BYTES` once `enable_tx_v1` is active;
    /// legacy and v0 transactions do not count). `None` (the default)
    /// disables both the check and the byte accounting.
    ///
    /// X1 4.5 port: kept beside [`CostTrackerLimits`] rather than in it, so
    /// the upstream `CostTrackerLimits` constructors and slot params are
    /// unchanged; `Bank` sets it from the active features.
    block_tx_bytes_limit: Option<u64>,
    /// Summed wire size of the v1 transactions added while a limit is set.
    block_tx_bytes: Saturating<u64>,
}

impl Default for CostTracker {
    fn default() -> Self {
        Self::with_capacity(WRITABLE_ACCOUNTS_PER_BLOCK)
    }
}

impl CostTracker {
    /// Creates a tracker with default limits and space for at least `capacity` writable accounts.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            limits: CostTrackerLimits::default(),
            cost_by_writable_accounts: HashMap::with_capacity_and_hasher(
                capacity,
                ahash::RandomState::new(),
            ),
            block_cost: SharedBlockCost::new(0),
            transaction_count: Saturating(0),
            allocated_accounts_data_size: SharedAllocatedAccountsDataSize::new(0),
            in_flight_transaction_count: Saturating(0),
            block_tx_bytes_limit: None,
            block_tx_bytes: Saturating(0),
        }
    }

    /// Clears all accounting and applies new limits, retaining writable-account map capacity.
    /// The block transaction byte budget (`block_tx_bytes_limit`) is kept;
    /// its counter is cleared.
    ///
    /// Existing shared counters observe the reset. Outstanding work must not subsequently
    /// update or remove costs from before the reset.
    pub fn reset(&mut self, limits: CostTrackerLimits) {
        let Self {
            limits: current_limits,
            cost_by_writable_accounts,
            block_cost,
            transaction_count,
            allocated_accounts_data_size,
            in_flight_transaction_count,
            block_tx_bytes_limit: _,
            block_tx_bytes,
        } = self;
        *current_limits = limits;
        cost_by_writable_accounts.clear();
        block_cost.store(0);
        *transaction_count = Saturating(0);
        allocated_accounts_data_size.store(0);
        *in_flight_transaction_count = Saturating(0);
        *block_tx_bytes = Saturating(0);
    }

    /// Shrinks writable-account map capacity without removing tracked accounts.
    /// Capacity stays at least `capacity` or the current length, subject to map rounding;
    /// a smaller map is not grown. Returns whether capacity was reduced.
    pub fn shrink_to(&mut self, capacity: usize) -> bool {
        let previous_capacity = self.cost_by_writable_accounts.capacity();
        self.cost_by_writable_accounts.shrink_to(capacity);
        self.cost_by_writable_accounts.capacity() < previous_capacity
    }

    pub fn new_from_parent_limits(&self) -> Self {
        let mut new = Self::default();
        new.set_limits(self.limits);
        new.set_block_tx_bytes_limit(self.block_tx_bytes_limit);
        new
    }

    /// Get the cost tracker limits.
    pub fn get_limits(&self) -> CostTrackerLimits {
        self.limits
    }

    /// Get the overall account limit.
    pub fn get_account_limit(&self) -> u64 {
        self.limits.account_cost
    }

    /// Get the overall block limit.
    pub fn get_block_limit(&self) -> u64 {
        self.limits.block_cost
    }

    /// Get the overall allocated account data size limit.
    pub fn get_allocated_data_size_limit(&self) -> u64 {
        self.limits.allocated_data_size
    }

    /// allows to adjust limits initiated during construction
    pub fn set_limits(&mut self, limits: CostTrackerLimits) {
        self.limits = limits;
    }

    pub fn set_limits_max(&mut self) {
        self.set_limits(CostTrackerLimits::MAX);
        self.set_block_tx_bytes_limit(None);
    }

    /// Set the per-block transaction byte budget; `None` disables it.
    pub fn set_block_tx_bytes_limit(&mut self, block_tx_bytes_limit: Option<u64>) {
        self.block_tx_bytes_limit = block_tx_bytes_limit;
    }

    /// Get the per-block transaction byte budget, if any.
    pub fn get_block_tx_bytes_limit(&self) -> Option<u64> {
        self.block_tx_bytes_limit
    }

    /// Summed wire size of the v1 transactions in the block (0 while no
    /// byte budget is set).
    pub fn block_tx_bytes(&self) -> u64 {
        self.block_tx_bytes.0
    }

    pub fn in_flight_transaction_count(&self) -> usize {
        self.in_flight_transaction_count.0
    }

    pub fn add_transactions_in_flight(&mut self, in_flight_transaction_count: usize) {
        self.in_flight_transaction_count += in_flight_transaction_count;
    }

    pub fn sub_transactions_in_flight(&mut self, in_flight_transaction_count: usize) {
        self.in_flight_transaction_count -= in_flight_transaction_count
    }

    /// Checks the block and account limits and, if the transaction fits,
    /// adds its cost to the tracker.
    ///
    /// A failed call leaves the tracker equivalent to the pre-call state.
    /// Account costs applied before the failing account are rolled back,
    /// and the block-level state (including the lock free shared `block_cost`)
    /// is only published after every check has passed.
    pub fn try_add<'a>(
        &mut self,
        transaction_cost: &TransactionCost,
        writable_accounts: impl Iterator<Item = &'a Pubkey> + Clone,
    ) -> Result<UpdatedCosts, CostTrackerError> {
        self.try_add_cost(transaction_cost.tracked_cost(), writable_accounts)
    }

    /// Checks the limits and reserves total cost units and allocated account-data bytes.
    ///
    /// A failed call leaves the tracker equivalent to the pre-call state.
    pub fn try_add_cost<'a>(
        &mut self,
        TrackedCost {
            cost,
            allocated_accounts_data_size: allocated_data_size,
            block_tx_bytes: tx_bytes,
        }: TrackedCost,
        writable_accounts: impl Iterator<Item = &'a Pubkey> + Clone,
    ) -> Result<UpdatedCosts, CostTrackerError> {
        if self.block_cost().saturating_add(cost) > self.limits.block_cost {
            // check against the total package cost
            return Err(CostTrackerError::WouldExceedBlockMaxLimit);
        }

        // check if the transaction itself is more costly than the account_cost_limit
        if cost > self.limits.account_cost {
            return Err(CostTrackerError::WouldExceedAccountMaxLimit);
        }

        let allocated_accounts_data_size = self
            .allocated_accounts_data_size
            .load()
            .saturating_add(allocated_data_size);

        if allocated_accounts_data_size > self.limits.allocated_data_size {
            return Err(CostTrackerError::WouldExceedAccountDataBlockLimit);
        }

        // X1 enable_tx_v1: the per-block v1 byte budget. Checked before any
        // account cost is applied so a failure leaves the tracker unchanged.
        if let Some(block_tx_bytes_limit) = self.block_tx_bytes_limit {
            if self.block_tx_bytes.0.saturating_add(tx_bytes) > block_tx_bytes_limit {
                return Err(CostTrackerError::WouldExceedBlockTxBytesLimit);
            }
        }

        // Check each account against account_cost_limit and apply the cost in
        // the same lookup. On failure, undo the applied prefix.
        let mut updated_costliest_account_cost = 0;
        for (index, account_key) in writable_accounts.clone().enumerate() {
            let new_account_cost = match self.cost_by_writable_accounts.entry(*account_key) {
                Entry::Occupied(mut entry) => {
                    let new_account_cost = entry.get().saturating_add(cost);
                    if new_account_cost > self.limits.account_cost {
                        None
                    } else {
                        *entry.get_mut() = new_account_cost;
                        Some(new_account_cost)
                    }
                }
                Entry::Vacant(entry) => {
                    // `cost <= limits.account_cost` was checked above, so an
                    // account without chained cost always fits
                    entry.insert(cost);
                    Some(cost)
                }
            };
            let Some(new_account_cost) = new_account_cost else {
                // the first `index` accounts were applied before this failure
                self.roll_back_applied_costs(writable_accounts, cost, index);
                return Err(CostTrackerError::WouldExceedAccountMaxLimit);
            };
            updated_costliest_account_cost = updated_costliest_account_cost.max(new_account_cost);
        }

        // every check passed: publish the block-level state
        if self.block_tx_bytes_limit.is_some() {
            self.block_tx_bytes += tx_bytes;
        }
        self.allocated_accounts_data_size
            .store(allocated_accounts_data_size);
        self.transaction_count += 1;
        self.block_cost.fetch_add(cost);

        Ok(UpdatedCosts {
            updated_block_cost: self.block_cost(),
            updated_costliest_account_cost,
        })
    }

    /// Updates tracked cost by the difference between corresponding old and new cost components.
    pub fn update_cost<'a>(
        &mut self,
        old_cost_component: u64,
        new_cost_component: u64,
        writable_accounts: impl Iterator<Item = &'a Pubkey>,
    ) {
        match new_cost_component.cmp(&old_cost_component) {
            std::cmp::Ordering::Equal => (),
            std::cmp::Ordering::Greater => {
                self.add_cost(writable_accounts, new_cost_component - old_cost_component);
            }
            std::cmp::Ordering::Less => {
                self.sub_cost(writable_accounts, old_cost_component - new_cost_component);
            }
        }
    }

    /// Undoes the first `num_applied` per account cost applications of a
    /// partially applied transaction by subtracting the cost each one added.
    /// Entries left with zero cost are removed.
    fn roll_back_applied_costs<'a>(
        &mut self,
        writable_accounts: impl Iterator<Item = &'a Pubkey>,
        cost: u64,
        num_applied: usize,
    ) {
        for account_key in writable_accounts.take(num_applied) {
            if let Entry::Occupied(mut entry) = self.cost_by_writable_accounts.entry(*account_key) {
                let new_account_cost = entry.get().saturating_sub(cost);
                if new_account_cost == 0 {
                    entry.remove();
                } else {
                    *entry.get_mut() = new_account_cost;
                }
            }
        }
    }

    pub fn remove<'a>(
        &mut self,
        transaction_cost: &TransactionCost,
        writable_accounts: impl Iterator<Item = &'a Pubkey>,
    ) {
        self.remove_cost(transaction_cost.tracked_cost(), writable_accounts);
    }

    /// Removes a transaction's reserved cost units and allocated account-data bytes.
    pub fn remove_cost<'a>(
        &mut self,
        TrackedCost {
            cost,
            allocated_accounts_data_size: allocated_data_size,
            block_tx_bytes: tx_bytes,
        }: TrackedCost,
        writable_accounts: impl Iterator<Item = &'a Pubkey>,
    ) {
        self.sub_cost(writable_accounts, cost);
        if self.block_tx_bytes_limit.is_some() {
            self.block_tx_bytes -= tx_bytes;
        }
        self.allocated_accounts_data_size.store(
            self.allocated_accounts_data_size
                .load()
                .saturating_sub(allocated_data_size),
        );
        self.transaction_count -= 1;
    }

    pub fn block_cost(&self) -> u64 {
        self.block_cost.load()
    }

    pub fn shared_block_cost(&self) -> SharedBlockCost {
        self.block_cost.clone()
    }

    pub fn shared_allocated_accounts_data_size(&self) -> SharedAllocatedAccountsDataSize {
        self.allocated_accounts_data_size.clone()
    }

    pub fn transaction_count(&self) -> u64 {
        self.transaction_count.0
    }

    pub fn stats(&self) -> CostTrackerStats {
        let (costliest_account, costliest_account_cost) = self.find_costliest_account();
        CostTrackerStats {
            block_cost: self.block_cost(),
            transaction_count: self.transaction_count.0,
            number_of_accounts: self.number_of_accounts(),
            costliest_account,
            costliest_account_cost,
            allocated_accounts_data_size: self.allocated_accounts_data_size.load(),
            in_flight_transaction_count: self.in_flight_transaction_count.0,
            number_of_contended_accounts: self.find_number_of_contended_accounts(),
            block_tx_bytes: self.block_tx_bytes.0,
        }
    }

    fn find_costliest_account(&self) -> (Pubkey, u64) {
        self.cost_by_writable_accounts
            .iter()
            .max_by_key(|(_, cost)| **cost)
            .map(|(&pubkey, &cost)| (pubkey, cost))
            .unwrap_or_default()
    }

    fn find_number_of_contended_accounts(&self) -> usize {
        // accounts has more than 95% of account_cu_limit is considered as highly contended
        let contended_cost_mark: u64 = self
            .limits
            .account_cost
            .saturating_mul(95)
            .saturating_div(100);

        self.cost_by_writable_accounts
            .values()
            .filter(|&&cost| cost >= contended_cost_mark)
            .count()
    }

    fn add_cost<'a>(
        &mut self,
        writable_accounts: impl Iterator<Item = &'a Pubkey>,
        adjustment: u64,
    ) {
        for account_key in writable_accounts {
            let account_cost = self
                .cost_by_writable_accounts
                .entry(*account_key)
                .or_insert(0);
            *account_cost = account_cost.saturating_add(adjustment);
        }
        self.block_cost.fetch_add(adjustment);
    }

    fn sub_cost<'a>(
        &mut self,
        writable_accounts: impl Iterator<Item = &'a Pubkey>,
        adjustment: u64,
    ) {
        for account_key in writable_accounts {
            let account_cost = self
                .cost_by_writable_accounts
                .entry(*account_key)
                .or_insert(0);
            *account_cost = account_cost.saturating_sub(adjustment);
        }
        self.block_cost.fetch_sub(adjustment);
    }

    /// count number of none-zero CU accounts
    fn number_of_accounts(&self) -> usize {
        self.cost_by_writable_accounts
            .values()
            .filter(|units| **units > 0)
            .count()
    }
}

/// Implement the trait for the cost tracker
/// This is only used for post-analysis to avoid lock contention
/// Do not use in the hot path
impl CostTrackerPostAnalysis for CostTracker {
    fn get_cost_by_writable_accounts(&self) -> &HashMap<Pubkey, u64, ahash::RandomState> {
        &self.cost_by_writable_accounts
    }
}

/// Wrapper around blockcost to allow fast sharing of the value without locking.
/// Value is read-only outside of cost-tracker.
#[derive(Debug, Clone)]
pub struct SharedBlockCost(Arc<AtomicU64>);

impl SharedBlockCost {
    pub fn new(value: u64) -> Self {
        Self(Arc::new(AtomicU64::new(value)))
    }

    fn store(&self, value: u64) {
        self.0.store(value, Ordering::Release);
    }

    fn fetch_add(&self, value: u64) -> u64 {
        self.0.fetch_add(value, Ordering::Release)
    }

    fn fetch_sub(&self, value: u64) -> u64 {
        self.0.fetch_sub(value, Ordering::Release)
    }

    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

/// Wrapper around the allocated accounts data size to allow fast sharing of the value without
/// locking. Value is read-only outside of cost-tracker.
#[derive(Debug, Clone)]
pub struct SharedAllocatedAccountsDataSize(Arc<AtomicU64>);

impl SharedAllocatedAccountsDataSize {
    pub fn new(value: u64) -> Self {
        Self(Arc::new(AtomicU64::new(value)))
    }

    fn store(&self, value: u64) {
        self.0.store(value, Ordering::Release);
    }

    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use {super::*, std::cmp};

    fn test_cost(cost_units: u64) -> TransactionCost {
        TransactionCost {
            signature_cost: 0,
            write_lock_cost: 0,
            data_bytes_cost: 0,
            programs_execution_cost: cost_units,
            loaded_accounts_data_size_cost: 0,
            allocated_accounts_data_size: 0,
            block_tx_bytes: 0,
        }
    }

    impl CostTracker {
        fn new(account_cost_limit: u64, block_cost_limit: u64) -> Self {
            assert!(account_cost_limit <= block_cost_limit);
            let mut cost_tracker = Self::default();
            cost_tracker.set_limits(CostTrackerLimits {
                account_cost: account_cost_limit,
                block_cost: block_cost_limit,
                ..CostTrackerLimits::default()
            });
            cost_tracker
        }
    }

    fn test_setup() -> Pubkey {
        agave_logger::setup();
        Pubkey::new_unique()
    }

    fn vote_cost() -> u64 {
        1 + 2 + solana_vote_program::vote_processor::DEFAULT_COMPUTE_UNITS + 8
    }

    #[test]
    fn test_add_and_remove_aggregate_cost() {
        let mut tracker = CostTracker::default();
        let accounts = [Pubkey::new_unique(), Pubkey::new_unique()];
        let cost = TrackedCost {
            cost: 10,
            allocated_accounts_data_size: 7,
            block_tx_bytes: 0,
        };
        let updated = tracker.try_add_cost(cost, accounts.iter()).unwrap();
        assert_eq!(updated.updated_block_cost, 10);
        assert_eq!(updated.updated_costliest_account_cost, 10);
        assert_eq!(tracker.block_cost(), 10);
        assert_eq!(tracker.allocated_accounts_data_size.load(), 7);
        assert_eq!(tracker.transaction_count(), 1);
        assert_eq!(tracker.cost_by_writable_accounts[&accounts[0]], 10);
        assert_eq!(tracker.cost_by_writable_accounts[&accounts[1]], 10);

        tracker.remove_cost(cost, accounts.iter());
        assert_eq!(tracker.block_cost(), 0);
        assert_eq!(tracker.allocated_accounts_data_size.load(), 0);
        assert_eq!(tracker.transaction_count(), 0);
        assert_eq!(tracker.cost_by_writable_accounts[&accounts[0]], 0);
        assert_eq!(tracker.cost_by_writable_accounts[&accounts[1]], 0);
    }

    #[test]
    fn test_reset() {
        let mut tracker = CostTracker::new(10, 20);
        let accounts = [Pubkey::new_unique()];
        let limits = CostTrackerLimits::new(25, 50, 100);
        tracker
            .try_add(
                &TransactionCost {
                    allocated_accounts_data_size: 7,
                    block_tx_bytes: 0,
                    ..test_cost(10)
                },
                accounts.iter(),
            )
            .unwrap();
        tracker.add_transactions_in_flight(1);
        let capacity = tracker.cost_by_writable_accounts.capacity();
        let block_cost = tracker.shared_block_cost();
        let allocated_data = tracker.shared_allocated_accounts_data_size();

        tracker.reset(limits);

        assert_eq!(tracker.get_limits(), limits);
        assert!(tracker.cost_by_writable_accounts.is_empty());
        assert_eq!(tracker.cost_by_writable_accounts.capacity(), capacity);
        assert_eq!(block_cost.load(), 0);
        assert_eq!(allocated_data.load(), 0);
        assert_eq!(tracker.transaction_count(), 0);
        assert_eq!(tracker.in_flight_transaction_count(), 0);

        tracker
            .try_add(
                &TransactionCost {
                    allocated_accounts_data_size: 7,
                    block_tx_bytes: 0,
                    ..test_cost(25)
                },
                accounts.iter(),
            )
            .unwrap();
        assert_eq!(block_cost.load(), 25);
        assert_eq!(allocated_data.load(), 7);
    }

    #[test]
    fn test_cost_tracker_initialization() {
        let testee = CostTracker::new(10, 11);
        assert_eq!(10, testee.limits.account_cost);
        assert_eq!(11, testee.limits.block_cost);
        assert_eq!(0, testee.cost_by_writable_accounts.len());
        assert_eq!(0, testee.block_cost());
    }

    #[test]
    fn test_cost_tracker_ok_add_one() {
        let mint_keypair = test_setup();
        let accts = [mint_keypair];
        let cost = 5;

        // build testee to have capacity for one cost
        let mut testee = CostTracker::new(cost, cost);
        assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
        assert_eq!(cost, testee.block_cost());
        let (_costliest_account, costliest_account_cost) = testee.find_costliest_account();
        assert_eq!(cost, costliest_account_cost);
    }

    #[test]
    fn test_cost_tracker_ok_add_one_vote() {
        let mint_keypair = test_setup();
        let accts = [mint_keypair];
        let cost = vote_cost();

        // build testee to have capacity for one cost
        let mut testee = CostTracker::new(cost, cost);
        assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
        assert_eq!(cost, testee.block_cost());
        let (_costliest_account, costliest_account_cost) = testee.find_costliest_account();
        assert_eq!(cost, costliest_account_cost);
    }

    #[test]
    fn test_cost_tracker_add_data() {
        let mint_keypair = test_setup();
        let accts = [mint_keypair];
        let cost = 5;
        let transaction_cost = TransactionCost {
            allocated_accounts_data_size: 1,
            block_tx_bytes: 0,
            ..test_cost(cost)
        };

        // build testee to have capacity for one cost
        let mut testee = CostTracker::new(cost, cost);
        let shared_allocated_accounts_data_size = testee.shared_allocated_accounts_data_size();
        let old = shared_allocated_accounts_data_size.load();
        assert!(testee.try_add(&transaction_cost, accts.iter()).is_ok());
        assert_eq!(old + 1, shared_allocated_accounts_data_size.load());
    }

    #[test]
    fn test_cost_tracker_ok_add_two_same_accounts() {
        let mint_keypair = test_setup();
        // use the same writable account for both costs
        let accts1 = [mint_keypair];
        let cost1 = 5;
        let accts2 = [mint_keypair];
        let cost2 = 5;

        // build testee to have capacity for both costs on the same account
        let mut testee = CostTracker::new(cost1 + cost2, cost1 + cost2);
        {
            assert!(testee.try_add(&test_cost(cost1), accts1.iter()).is_ok());
        }
        {
            assert!(testee.try_add(&test_cost(cost2), accts2.iter()).is_ok());
        }
        assert_eq!(cost1 + cost2, testee.block_cost());
        assert_eq!(1, testee.cost_by_writable_accounts.len());
        let (_ccostliest_account, costliest_account_cost) = testee.find_costliest_account();
        assert_eq!(cost1 + cost2, costliest_account_cost);
    }

    #[test]
    fn test_cost_tracker_ok_add_two_diff_accounts() {
        let mint_keypair = test_setup();
        // use a different writable account for each cost
        let second_account = Pubkey::new_unique();
        let accts1 = [mint_keypair];
        let cost1 = 5;

        let accts2 = [second_account];
        let cost2 = 5;

        // build testee to have capacity for both costs
        let mut testee = CostTracker::new(cmp::max(cost1, cost2), cost1 + cost2);
        {
            assert!(testee.try_add(&test_cost(cost1), accts1.iter()).is_ok());
        }
        {
            assert!(testee.try_add(&test_cost(cost2), accts2.iter()).is_ok());
        }
        assert_eq!(cost1 + cost2, testee.block_cost());
        assert_eq!(2, testee.cost_by_writable_accounts.len());
        let (_ccostliest_account, costliest_account_cost) = testee.find_costliest_account();
        assert_eq!(std::cmp::max(cost1, cost2), costliest_account_cost);
    }

    #[test]
    fn test_cost_tracker_chain_reach_limit() {
        let mint_keypair = test_setup();
        // use the same writable account for both costs
        let accts1 = [mint_keypair];
        let cost1 = 5;
        let accts2 = [mint_keypair];
        let cost2 = 5;

        // build testee to have block capacity for both costs, but account capacity for only one
        let mut testee = CostTracker::new(cmp::min(cost1, cost2), cost1 + cost2);
        // should have room for the first cost
        {
            assert!(testee.try_add(&test_cost(cost1), accts1.iter()).is_ok());
        }
        // but no more sapce on the same chain (same signer account)
        {
            assert!(testee.try_add(&test_cost(cost2), accts2.iter()).is_err());
        }
    }

    #[test]
    fn test_cost_tracker_reach_limit() {
        let mint_keypair = test_setup();
        // use a different writable account for each cost
        let second_account = Pubkey::new_unique();
        let accts1 = [mint_keypair];
        let cost1 = 5;
        let accts2 = [second_account];
        let cost2 = 5;

        // build testee with account capacity for each cost, but insufficient block capacity for both
        let mut testee = CostTracker::new(cmp::max(cost1, cost2), cost1 + cost2 - 1);
        // should have room for the first cost
        {
            assert!(testee.try_add(&test_cost(cost1), accts1.iter()).is_ok());
        }
        // but no more room for package as whole
        {
            assert!(testee.try_add(&test_cost(cost2), accts2.iter()).is_err());
        }
    }

    #[test]
    fn test_cost_tracker_vote_transactions_use_regular_limits() {
        let mint_keypair = test_setup();
        // use a different writable account for each vote cost
        let second_account = Pubkey::new_unique();
        let accts1 = [mint_keypair];
        let cost1 = vote_cost();
        let accts2 = [second_account];
        let cost2 = vote_cost();

        // build testee to have capacity for both vote costs
        let mut testee = CostTracker::new(cmp::max(cost1, cost2), cost1 + cost2);
        // should have room for first vote
        {
            assert!(testee.try_add(&test_cost(cost1), accts1.iter()).is_ok());
        }
        assert!(testee.try_add(&test_cost(cost2), accts2.iter()).is_ok());
    }

    #[test]
    fn test_cost_tracker_reach_data_block_limit() {
        let mint_keypair = test_setup();
        // use a different writable account for each cost
        let second_account = Pubkey::new_unique();
        let accts1 = [mint_keypair];
        let accts2 = [second_account];
        let cost1 = 5;
        let cost2 = 5;

        // build testee that passes
        let mut testee = CostTracker::new(cmp::max(cost1, cost2), cost1 + cost2);
        assert!(
            testee
                .try_add(
                    &TransactionCost {
                        allocated_accounts_data_size: MAX_BLOCK_ACCOUNTS_DATA_SIZE_DELTA,
                        block_tx_bytes: 0,
                        ..test_cost(cost1)
                    },
                    accts1.iter(),
                )
                .is_ok()
        );
        // data is too big
        assert!(matches!(
            testee.try_add(
                &TransactionCost {
                    allocated_accounts_data_size: MAX_BLOCK_ACCOUNTS_DATA_SIZE_DELTA + 1,
                    block_tx_bytes: 0,
                    ..test_cost(cost2)
                },
                accts2.iter(),
            ),
            Err(CostTrackerError::WouldExceedAccountDataBlockLimit),
        ));
    }

    #[test]
    fn test_cost_tracker_respects_custom_allocated_data_size_limit() {
        // Set up a cost that allocates 2 bytes.
        let mint_keypair = test_setup();
        let accts = [mint_keypair];

        // Transaction fits with default limit.
        let mut testee = CostTracker::new(u64::MAX, u64::MAX);
        assert!(
            testee
                .try_add(
                    &TransactionCost {
                        allocated_accounts_data_size: 2,
                        block_tx_bytes: 0,
                        ..test_cost(5)
                    },
                    accts.iter(),
                )
                .is_ok()
        );

        // Transaction does not fit with 1B limit.
        testee.set_limits(CostTrackerLimits {
            allocated_data_size: 1,
            ..testee.get_limits()
        });
        assert!(matches!(
            testee.try_add(
                &TransactionCost {
                    allocated_accounts_data_size: 2,
                    block_tx_bytes: 0,
                    ..test_cost(5)
                },
                accts.iter(),
            ),
            Err(CostTrackerError::WouldExceedAccountDataBlockLimit),
        ));
    }

    #[test]
    fn test_cost_tracker_remove() {
        let mint_keypair = test_setup();
        // use a different writable account for each cost
        let second_account = Pubkey::new_unique();
        let accts1 = [mint_keypair];
        let accts2 = [second_account];
        let cost1 = 5;
        let cost2 = 5;

        // build testee
        let mut testee = CostTracker::new(cost1 + cost2, cost1 + cost2);

        assert!(testee.try_add(&test_cost(cost1), accts1.iter()).is_ok());
        assert!(testee.try_add(&test_cost(cost2), accts2.iter()).is_ok());
        assert_eq!(cost1 + cost2, testee.block_cost());

        // removing a cost affects block_cost
        testee.remove(&test_cost(cost1), accts1.iter());
        assert_eq!(cost2, testee.block_cost());

        // add back the first cost
        assert!(testee.try_add(&test_cost(cost1), accts1.iter()).is_ok());
        assert_eq!(cost1 + cost2, testee.block_cost());

        // cannot add the first cost again, cost limit would be exceeded
        assert!(testee.try_add(&test_cost(cost1), accts1.iter()).is_err());
    }

    #[test]
    fn test_cost_tracker_try_add_is_atomic() {
        let acct1 = Pubkey::new_unique();
        let acct2 = Pubkey::new_unique();
        let acct3 = Pubkey::new_unique();
        let cost = 100;
        let account_max = cost * 2;
        let block_max = account_max * 3; // for three accts

        let mut testee = CostTracker::new(account_max, block_max);

        // case 1: apply the cost to 3 accounts; we will have:
        // | acct1 | $cost |
        // | acct2 | $cost |
        // | acct3 | $cost |
        // and block_cost = $cost
        {
            let accts = [acct1, acct2, acct3];
            assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
            let (_costliest_account, costliest_account_cost) = testee.find_costliest_account();
            assert_eq!(cost, testee.block_cost());
            assert_eq!(3, testee.cost_by_writable_accounts.len());
            assert_eq!(cost, costliest_account_cost);
        }

        // case 2: apply the cost to acct2, resulting in:
        // | acct1 | $cost |
        // | acct2 | $cost * 2 |
        // | acct3 | $cost |
        // and block_cost = $cost * 2
        {
            let accts = [acct2];
            assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
            let (costliest_account, costliest_account_cost) = testee.find_costliest_account();
            assert_eq!(cost * 2, testee.block_cost());
            assert_eq!(3, testee.cost_by_writable_accounts.len());
            assert_eq!(cost * 2, costliest_account_cost);
            assert_eq!(acct2, costliest_account);
        }

        // case 3: apply the cost to [acct1, acct2]; acct2 exceeds the limit, so this fails atomically,
        // we should still have:
        // | acct1 | $cost |
        // | acct2 | $cost * 2 |
        // | acct3 | $cost |
        // and block_cost = $cost * 2
        {
            let accts = [acct1, acct2];
            assert!(testee.try_add(&test_cost(cost), accts.iter()).is_err());
            let (costliest_account, costliest_account_cost) = testee.find_costliest_account();
            assert_eq!(cost * 2, testee.block_cost());
            assert_eq!(3, testee.cost_by_writable_accounts.len());
            assert_eq!(cost * 2, costliest_account_cost);
            assert_eq!(acct2, costliest_account);
            // the pre-existing acct1 entry was decremented back, not removed
            assert_eq!(Some(&cost), testee.cost_by_writable_accounts.get(&acct1));
        }

        // case 4: apply the cost to [acct4 (unseen), acct2]; acct2 exceeds the limit,
        // the entry freshly inserted for acct4 must be removed by the rollback,
        // leaving the tracker exactly as after case 2
        {
            let acct4 = Pubkey::new_unique();
            let accts = [acct4, acct2];
            assert!(matches!(
                testee.try_add(&test_cost(cost), accts.iter()),
                Err(CostTrackerError::WouldExceedAccountMaxLimit)
            ));
            let (costliest_account, costliest_account_cost) = testee.find_costliest_account();
            assert_eq!(cost * 2, testee.block_cost());
            assert_eq!(3, testee.cost_by_writable_accounts.len());
            assert!(!testee.cost_by_writable_accounts.contains_key(&acct4));
            assert_eq!(cost * 2, costliest_account_cost);
            assert_eq!(acct2, costliest_account);
        }
    }

    #[test]
    fn test_try_add_rollback_many_accounts() {
        let cost = 100;
        let hot_account = Pubkey::new_unique();
        let mut testee = CostTracker::new(cost * 2, cost * 1000);

        // drive hot_account to the limit so the next charge fails
        let accts = [hot_account];
        assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
        assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
        let block_cost_before = testee.block_cost();

        // 100 fresh accounts followed by hot_account, all 100 fresh entries
        // are inserted before the failure at index 100
        let mut keys: Vec<Pubkey> = (0..100).map(|_| Pubkey::new_unique()).collect();
        keys.push(hot_account);
        let accts = keys;
        assert!(matches!(
            testee.try_add(&test_cost(cost), accts.iter()),
            Err(CostTrackerError::WouldExceedAccountMaxLimit)
        ));

        assert_eq!(1, testee.cost_by_writable_accounts.len());
        assert_eq!(
            Some(&(cost * 2)),
            testee.cost_by_writable_accounts.get(&hot_account)
        );
        assert_eq!(block_cost_before, testee.block_cost());
    }

    // Duplicate writable keys net out.
    // Each occurrence's undo subtracts what it added, and the entry is removed when it reaches zero
    #[test]
    fn test_try_add_rollback_with_duplicate_keys() {
        let cost = 100;
        let dup = Pubkey::new_unique();
        let hot_account = Pubkey::new_unique();
        let mut testee = CostTracker::new(cost * 4, cost * 1000);

        // drive hot_account to the limit so any further charge fails
        let accts = [hot_account];
        for _ in 0..4 {
            assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
        }
        let block_cost_before = testee.block_cost();

        // fresh dup - each undo subtracts what that occurrence added; the entry reaches zero on the second undo and is removed
        let accts = [dup, dup, hot_account];
        assert!(matches!(
            testee.try_add(&test_cost(cost), accts.iter()),
            Err(CostTrackerError::WouldExceedAccountMaxLimit)
        ));
        assert!(!testee.cost_by_writable_accounts.contains_key(&dup));
        assert_eq!(block_cost_before, testee.block_cost());

        // pre-existing dup
        let accts = [dup];
        assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
        let block_cost_before = testee.block_cost();

        let accts = [dup, dup, hot_account];
        assert!(matches!(
            testee.try_add(&test_cost(cost), accts.iter()),
            Err(CostTrackerError::WouldExceedAccountMaxLimit)
        ));
        assert_eq!(Some(&cost), testee.cost_by_writable_accounts.get(&dup));
        assert_eq!(block_cost_before, testee.block_cost());
    }

    #[test]
    fn test_try_add_rollback_removes_zeroed_entries() {
        let cost = 100;
        let zeroed = Pubkey::new_unique();
        let hot_account = Pubkey::new_unique();
        let mut testee = CostTracker::new(cost * 2, cost * 1000);

        // leave `zeroed` in the map with zero cost
        let accts = [zeroed];
        assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
        testee.remove(&test_cost(cost), accts.iter());
        assert_eq!(Some(&0), testee.cost_by_writable_accounts.get(&zeroed));

        // drive hot_account to the limit so the next charge fails
        let accts = [hot_account];
        assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
        assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
        let block_cost_before = testee.block_cost();

        let accts = [zeroed, hot_account];
        assert!(matches!(
            testee.try_add(&test_cost(cost), accts.iter()),
            Err(CostTrackerError::WouldExceedAccountMaxLimit)
        ));
        assert!(!testee.cost_by_writable_accounts.contains_key(&zeroed));
        assert_eq!(
            Some(&(cost * 2)),
            testee.cost_by_writable_accounts.get(&hot_account)
        );
        assert_eq!(block_cost_before, testee.block_cost());
    }

    #[test]
    fn test_adjust_cost() {
        let acct1 = Pubkey::new_unique();
        let acct2 = Pubkey::new_unique();
        let acct3 = Pubkey::new_unique();
        let cost = 100;
        let account_max = cost * 2;
        let block_max = account_max * 3; // for three accts

        let mut testee = CostTracker::new(account_max, block_max);
        let accts = [acct1, acct2, acct3];
        let mut expected_block_cost = cost;
        let expected_tx_count = 1;
        assert!(testee.try_add(&test_cost(cost), accts.iter()).is_ok());
        assert_eq!(expected_block_cost, testee.block_cost());
        assert_eq!(expected_tx_count, testee.transaction_count());
        testee
            .cost_by_writable_accounts
            .iter()
            .for_each(|(_key, units)| {
                assert_eq!(expected_block_cost, *units);
            });

        // adjust down
        {
            let adjustment = 50u64;
            let new_cost = expected_block_cost - adjustment;
            testee.update_cost(expected_block_cost, new_cost, accts.iter());
            expected_block_cost = new_cost;
            assert_eq!(expected_block_cost, testee.block_cost());
            assert_eq!(expected_tx_count, testee.transaction_count());
            testee
                .cost_by_writable_accounts
                .iter()
                .for_each(|(_key, units)| {
                    assert_eq!(expected_block_cost, *units);
                });
        }

        // adjust up
        {
            let new_cost = expected_block_cost + 25;
            testee.update_cost(expected_block_cost, new_cost, accts.iter());
            expected_block_cost = new_cost;
            assert_eq!(expected_block_cost, testee.block_cost());
            assert_eq!(expected_tx_count, testee.transaction_count());
        }

        // no adjustment
        testee.update_cost(expected_block_cost, expected_block_cost, accts.iter());
        assert_eq!(expected_block_cost, testee.block_cost());
    }

    #[test]
    fn test_remove_cost() {
        let mut cost_tracker = CostTracker::default();

        let cost = 100u64;
        let accts = [Pubkey::new_unique()];
        let transaction_cost = || TransactionCost {
            allocated_accounts_data_size: 7,
            block_tx_bytes: 0,
            ..test_cost(cost)
        };
        cost_tracker
            .try_add(&transaction_cost(), accts.iter())
            .unwrap();
        // assert cost_tracker is reverted to default
        assert_eq!(1, cost_tracker.transaction_count.0);
        assert_eq!(1, cost_tracker.number_of_accounts());
        assert_eq!(cost, cost_tracker.block_cost());
        assert_eq!(7, cost_tracker.allocated_accounts_data_size.load());

        cost_tracker.remove(&transaction_cost(), accts.iter());
        // assert cost_tracker is reverted to default
        assert_eq!(0, cost_tracker.transaction_count.0);
        assert_eq!(0, cost_tracker.number_of_accounts());
        assert_eq!(0, cost_tracker.block_cost());
        assert_eq!(0, cost_tracker.allocated_accounts_data_size.load());
        let stats = cost_tracker.stats();
        assert_eq!(stats.block_cost, 0);
        assert_eq!(stats.transaction_count, 0);
        assert_eq!(stats.number_of_accounts, 0);
        assert_eq!(stats.costliest_account, accts[0]);
        assert_eq!(stats.costliest_account_cost, 0);
        assert_eq!(stats.allocated_accounts_data_size, 0);
        assert_eq!(stats.in_flight_transaction_count, 0);
        assert_eq!(stats.number_of_contended_accounts, 0);
    }

    #[test]
    fn test_cost_tracker_stats() {
        let mint_keypair = test_setup();
        let accts = [mint_keypair];
        let transaction_cost = TransactionCost {
            allocated_accounts_data_size: 7,
            block_tx_bytes: 0,
            ..test_cost(95)
        };

        let mut cost_tracker = CostTracker::new(100, 1_000);
        cost_tracker
            .try_add(&transaction_cost, accts.iter())
            .unwrap();
        cost_tracker.add_transactions_in_flight(2);

        let stats = cost_tracker.stats();
        assert_eq!(stats.block_cost, 95);
        assert_eq!(stats.transaction_count, 1);
        assert_eq!(stats.number_of_accounts, 1);
        assert_eq!(stats.costliest_account, mint_keypair);
        assert_eq!(stats.costliest_account_cost, 95);
        assert_eq!(stats.allocated_accounts_data_size, 7);
        assert_eq!(stats.in_flight_transaction_count, 2);
        assert_eq!(stats.number_of_contended_accounts, 1);

        cost_tracker.update_cost(95, 90, accts.iter());
        let adjusted_stats = cost_tracker.stats();
        assert_eq!(adjusted_stats.block_cost, 90);
        assert_eq!(adjusted_stats.costliest_account_cost, 90);
        assert_eq!(adjusted_stats.number_of_contended_accounts, 0);
    }

    #[test]
    fn test_get_cost_by_writable_accounts_post_analysis() {
        let mut cost_tracker = CostTracker::default();
        let cost = 100u64;
        let accts = [Pubkey::new_unique()];
        cost_tracker
            .try_add(&test_cost(cost), accts.iter())
            .unwrap();
        let cost_by_writable_accounts = cost_tracker.get_cost_by_writable_accounts();
        assert_eq!(1, cost_by_writable_accounts.len());
        assert_eq!(cost, *cost_by_writable_accounts.values().next().unwrap());
        assert_eq!(
            *cost_by_writable_accounts,
            cost_tracker.cost_by_writable_accounts
        );
    }
}

// X1 4.5 port: `TransactionCost` carries no transaction, so sizes are taken
// from the transaction (`transaction_wire_size(&tx)`) and `try_add` /
// `remove` take the writable accounts (none here: these tests exercise the
// block-level byte budget only). `set_limits` takes `CostTrackerLimits`.
#[cfg(test)]
mod block_tx_bytes_tests {
    use {
        super::*,
        crate::{cost_model::CostModel, transaction_cost::transaction_wire_size},
        agave_feature_set::FeatureSet,
        agave_transaction_view::transaction_view::TransactionView,
        solana_hash::Hash,
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_message::{
            AddressLookupTableAccount, SimpleAddressLoader, VersionedMessage,
            v0::{self, LoadedAddresses},
            v1,
        },
        solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
        solana_signer::Signer,
        solana_transaction::{
            sanitized::{MessageHash, SanitizedTransaction},
            versioned::VersionedTransaction,
        },
        std::collections::HashSet,
    };

    const BLOCKHASH: Hash = Hash::new_from_array([7u8; 32]);

    fn instruction(data_len: usize) -> Instruction {
        Instruction::new_with_bytes(
            Pubkey::new_unique(),
            &vec![1u8; data_len],
            vec![AccountMeta::new(Pubkey::new_unique(), false)],
        )
    }

    fn v1_tx(
        payer: &Keypair,
        data_len: usize,
        config: v1::TransactionConfig,
    ) -> VersionedTransaction {
        let message = v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[instruction(data_len)],
            BLOCKHASH,
            config,
        )
        .unwrap();
        VersionedTransaction::try_new(VersionedMessage::V1(message), &[payer]).unwrap()
    }

    fn wire_len(tx: &VersionedTransaction) -> u64 {
        wincode::serialized_size(tx).unwrap()
    }

    fn runtime_tx(
        tx: VersionedTransaction,
        loaded: Option<LoadedAddresses>,
    ) -> RuntimeTransaction<SanitizedTransaction> {
        let loader = match loaded {
            Some(loaded) => SimpleAddressLoader::Enabled(loaded),
            None => SimpleAddressLoader::Disabled,
        };
        RuntimeTransaction::try_create(tx, MessageHash::Compute, None, loader, &HashSet::new())
            .unwrap()
    }

    /// The size the cost tracker charges, computed from both the
    /// `SanitizedTransaction` (replay) and the `TransactionView` (banking)
    /// representations, which must agree.
    fn charged_size(tx: &VersionedTransaction, loaded: Option<LoadedAddresses>) -> u64 {
        let bytes = wincode::serialize(tx).unwrap();
        let view = TransactionView::try_new_sanitized(&bytes[..]).unwrap();
        let from_view = transaction_wire_size(&view);
        let from_sanitized = transaction_wire_size(&runtime_tx(tx.clone(), loaded));
        assert_eq!(from_view, from_sanitized);
        from_sanitized
    }

    #[test]
    fn test_transaction_wire_size_legacy_and_v0_exact() {
        let payer = Keypair::new();
        let second = Keypair::new();
        // Legacy: two signers, large data so the data length needs a 2-byte
        // compact-u16 prefix.
        let legacy = solana_transaction::Transaction::new_signed_with_payer(
            &[
                instruction(300),
                Instruction::new_with_bytes(
                    Pubkey::new_unique(),
                    &[2u8; 10],
                    vec![AccountMeta::new_readonly(second.pubkey(), true)],
                ),
            ],
            Some(&payer.pubkey()),
            &[&payer, &second],
            BLOCKHASH,
        );
        let legacy = VersionedTransaction::from(legacy);
        assert_eq!(charged_size(&legacy, None), wire_len(&legacy));

        // v0 with one address lookup table.
        let table_key = Pubkey::new_unique();
        let table_addresses: Vec<Pubkey> = (0..4).map(|_| Pubkey::new_unique()).collect();
        let ix = Instruction::new_with_bytes(
            Pubkey::new_unique(),
            &[3u8; 40],
            vec![
                AccountMeta::new(table_addresses[0], false),
                AccountMeta::new_readonly(table_addresses[1], false),
                AccountMeta::new_readonly(table_addresses[2], false),
            ],
        );
        let message = v0::Message::try_compile(
            &payer.pubkey(),
            &[ix],
            &[AddressLookupTableAccount {
                key: table_key,
                addresses: table_addresses.clone(),
            }],
            BLOCKHASH,
        )
        .unwrap();
        assert_eq!(message.address_table_lookups.len(), 1);
        let v0_tx =
            VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap();
        let loaded = LoadedAddresses {
            writable: vec![table_addresses[0]],
            readonly: vec![table_addresses[1], table_addresses[2]],
        };
        assert_eq!(charged_size(&v0_tx, Some(loaded)), wire_len(&v0_tx));
    }

    #[test]
    fn test_transaction_wire_size_v1_upper_bound() {
        let payer = Keypair::new();
        // Without config values the charged size over-counts by exactly the
        // 20-byte maximal config section.
        let tx = v1_tx(&payer, 5000, v1::TransactionConfig::default());
        assert_eq!(charged_size(&tx, None), wire_len(&tx) + 20);
        // With every config value present it is exact.
        let full = v1::TransactionConfig {
            priority_fee: Some(1),
            compute_unit_limit: Some(200_000),
            loaded_accounts_data_size_limit: Some(64 * 1024),
            heap_size: Some(64 * 1024),
        };
        let tx = v1_tx(&payer, 5000, full);
        assert_eq!(charged_size(&tx, None), wire_len(&tx));
    }

    fn feature_set() -> FeatureSet {
        FeatureSet::all_enabled()
    }

    // A large-transaction gate on: the byte budget rejects the transaction that would
    // push the block past it, atomically, and `remove` gives the bytes back.
    /// ML-DSA-87: a block of native ML-DSA-87 transfers (7,487 bytes
    /// each) stops at `MAX_BLOCK_TX_BYTES` when only the byte budget limits
    /// it; with the default compute-unit limits the block cost limit binds
    /// first (ML-DSA-87 signers are priced at 38,400 CU), so the byte budget
    /// does not need tightening for ML-DSA-87.
    #[test]
    fn test_block_tx_bytes_limit_mldsa_87_block() {
        use {
            crate::block_cost_limits::{MAX_BLOCK_TX_BYTES, MAX_BLOCK_UNITS},
            x1_mldsa_account::builder::{MlDsaAccountKeypair, transfer},
        };
        let key = MlDsaAccountKeypair::from_seed_87(&[87u8; 32]);
        let tx = runtime_tx(
            transfer(&key, &Pubkey::new_unique(), 1, BLOCKHASH).unwrap(),
            None,
        );
        let feature_set = feature_set();
        let cost = CostModel::calculate_cost(&tx, &feature_set);
        let size = transaction_wire_size(&tx);
        assert_eq!(cost.block_budget_bytes(), size);
        // v1 is charged an upper bound of the wire size (7,487 bytes)
        assert!((7_487..=7_487 + 16).contains(&size), "{size}");
        assert_eq!(
            cost.signature_cost(),
            SIGNATURE_COST + crate::block_cost_limits::MLDSA_87_VERIFY_COST
        );

        // Byte budget only.
        let mut tracker = CostTracker::default();
        tracker.set_limits(CostTrackerLimits::MAX);
        tracker.set_block_tx_bytes_limit(Some(MAX_BLOCK_TX_BYTES));
        let fit = MAX_BLOCK_TX_BYTES / size;
        for _ in 0..fit {
            tracker.try_add(&cost, std::iter::empty()).unwrap();
        }
        assert_eq!(tracker.block_tx_bytes(), fit * size);
        assert_eq!(
            tracker.try_add(&cost, std::iter::empty()).unwrap_err(),
            CostTrackerError::WouldExceedBlockTxBytesLimit
        );
        assert_eq!(tracker.transaction_count(), fit);

        // Default limits: the block cost limit is reached first.
        let mut tracker = CostTracker::default();
        tracker.set_limits(CostTrackerLimits::new(u64::MAX, MAX_BLOCK_UNITS, u64::MAX));
        tracker.set_block_tx_bytes_limit(Some(MAX_BLOCK_TX_BYTES));
        let mut added = 0u64;
        let err = loop {
            match tracker.try_add(&cost, std::iter::empty()) {
                Ok(_) => added += 1,
                Err(err) => break err,
            }
        };
        assert_eq!(err, CostTrackerError::WouldExceedBlockMaxLimit);
        // 1,410 transfers (about 10.6 MB) by compute units vs 2,237 by bytes.
        assert_eq!(added, MAX_BLOCK_UNITS / cost.sum());
        assert_eq!(added, 1_410);
        assert_eq!(tracker.block_tx_bytes(), added * size);
        assert_eq!(tracker.block_tx_bytes(), 10_573_590);
        assert_eq!(fit, 2_237);
        assert!(tracker.block_tx_bytes() < MAX_BLOCK_TX_BYTES);
    }

    #[test]
    fn test_block_tx_bytes_limit_enforced_8k() {
        run_block_tx_bytes_limit_enforced(7_900, 8_000, 8_192);
    }

    #[test]
    fn test_block_tx_bytes_limit_enforced_12k() {
        run_block_tx_bytes_limit_enforced(12_000, 12_000, 12_288);
    }

    fn run_block_tx_bytes_limit_enforced(data_len: usize, min_size: u64, max_size: u64) {
        let payer = Keypair::new();
        let txs: Vec<_> = (0..3)
            .map(|_| {
                runtime_tx(
                    v1_tx(&payer, data_len, v1::TransactionConfig::default()),
                    None,
                )
            })
            .collect();
        let feature_set = feature_set();
        let costs: Vec<_> = txs
            .iter()
            .map(|tx| CostModel::calculate_cost(tx, &feature_set))
            .collect();
        let size = transaction_wire_size(&txs[0]);
        assert!(size > min_size && size <= max_size, "{size}");

        let mut tracker = CostTracker::default();
        tracker.set_block_tx_bytes_limit(Some(2 * size));
        assert!(tracker.try_add(&costs[0], std::iter::empty()).is_ok());
        assert!(tracker.try_add(&costs[1], std::iter::empty()).is_ok());
        assert_eq!(tracker.block_tx_bytes(), 2 * size);
        let block_cost = tracker.block_cost();
        assert_eq!(
            tracker.try_add(&costs[2], std::iter::empty()).unwrap_err(),
            CostTrackerError::WouldExceedBlockTxBytesLimit
        );
        assert_eq!(
            TransactionError::from(CostTrackerError::WouldExceedBlockTxBytesLimit),
            TransactionError::WouldExceedMaxBlockCostLimit
        );
        // Nothing was added by the failed attempt.
        assert_eq!(tracker.block_tx_bytes(), 2 * size);
        assert_eq!(tracker.block_cost(), block_cost);
        assert_eq!(tracker.transaction_count(), 2);

        tracker.remove(&costs[1], std::iter::empty());
        assert_eq!(tracker.block_tx_bytes(), size);
        assert!(tracker.try_add(&costs[2], std::iter::empty()).is_ok());
        assert_eq!(tracker.block_tx_bytes(), 2 * size);

        // The limit is inherited by the child bank's tracker and cleared by
        // `set_limits_max` (ledger-tool --no-block-cost-limits).
        let child = tracker.new_from_parent_limits();
        assert_eq!(child.get_block_tx_bytes_limit(), Some(2 * size));
        assert_eq!(child.block_tx_bytes(), 0);
        tracker.set_limits_max();
        assert_eq!(tracker.get_block_tx_bytes_limit(), None);
    }

    // enable_tx_v1 off: no byte budget and no byte accounting, so the
    // tracker behaves exactly as before.
    #[test]
    fn test_block_tx_bytes_limit_unset_by_default() {
        let payer = Keypair::new();
        let feature_set = feature_set();
        let txs: Vec<_> = (0..64)
            .map(|_| runtime_tx(v1_tx(&payer, 7_900, v1::TransactionConfig::default()), None))
            .collect();
        let mut tracker = CostTracker::default();
        assert_eq!(tracker.get_block_tx_bytes_limit(), None);
        for tx in &txs {
            let cost = CostModel::calculate_cost(tx, &feature_set);
            assert!(tracker.try_add(&cost, std::iter::empty()).is_ok());
        }
        assert_eq!(tracker.transaction_count(), 64);
        assert_eq!(tracker.block_tx_bytes(), 0);
    }

    /// Only v1 transactions count toward the byte budget: a block of legacy
    /// and v0 transactions (any block that was valid before `enable_tx_v1`)
    /// never reaches it, however many bytes it carries, so turning the
    /// budget on does not change the validity of such a block.
    #[test]
    fn test_block_tx_bytes_limit_ignores_legacy_and_v0() {
        let payer = Keypair::new();
        let feature_set = feature_set();
        let legacy = VersionedTransaction::try_new(
            VersionedMessage::Legacy(solana_message::Message::new(
                &[instruction(1_000)],
                Some(&payer.pubkey()),
            )),
            &[&payer],
        )
        .unwrap();
        let v0 = VersionedTransaction::try_new(
            VersionedMessage::V0(
                v0::Message::try_compile(&payer.pubkey(), &[instruction(1_000)], &[], BLOCKHASH)
                    .unwrap(),
            ),
            &[&payer],
        )
        .unwrap();
        let v1 = v1_tx(&payer, 1_000, v1::TransactionConfig::default());
        let txs = [
            runtime_tx(legacy, None),
            runtime_tx(v0, Some(LoadedAddresses::default())),
            runtime_tx(v1, None),
        ];
        let costs: Vec<_> = txs
            .iter()
            .map(|tx| CostModel::calculate_cost(tx, &feature_set))
            .collect();
        assert_eq!(costs[0].block_budget_bytes(), 0);
        assert_eq!(costs[1].block_budget_bytes(), 0);
        assert!(transaction_wire_size(&txs[0]) > 1_000);
        assert_eq!(
            costs[2].block_budget_bytes(),
            transaction_wire_size(&txs[2])
        );

        // A budget smaller than one legacy transaction: 100 legacy and v0
        // transactions still fit, the first v1 transaction does not.
        let mut tracker = CostTracker::default();
        tracker.set_limits(CostTrackerLimits::MAX);
        tracker.set_block_tx_bytes_limit(Some(512));
        for _ in 0..50 {
            tracker.try_add(&costs[0], std::iter::empty()).unwrap();
            tracker.try_add(&costs[1], std::iter::empty()).unwrap();
        }
        assert_eq!(tracker.block_tx_bytes(), 0);
        assert_eq!(
            tracker.try_add(&costs[2], std::iter::empty()).unwrap_err(),
            CostTrackerError::WouldExceedBlockTxBytesLimit
        );
        tracker.remove(&costs[0], std::iter::empty());
        assert_eq!(tracker.block_tx_bytes(), 0);
    }

    #[test]
    fn test_max_block_tx_bytes_value() {
        // 16 MiB: 1,365 maximal 12 KiB v1 transactions.
        assert_eq!(MAX_BLOCK_TX_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_BLOCK_TX_BYTES / 12_288, 1365);
    }
}
