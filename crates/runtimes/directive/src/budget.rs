use ryeos_accounting::AmountSet;
use ryeos_runtime::envelope::{RuntimeCost, RuntimeCostError, UsageStatus, UsdNanos};

pub struct BudgetTracker {
    total_input: u64,
    total_output: u64,
    /// Spend so far, per unit. A total: zero units are omitted.
    spend: AmountSet,
    /// Spend caps, per unit. A cap set: an absent unit has no cap and `"0"`
    /// is an explicit unlimited cap in that unit.
    max_spend: AmountSet,
    /// `None` until a member reports a status, so the aggregate is seeded
    /// from its first member (an all-unavailable run reports unavailable,
    /// not partial). Tokens and spend settled through `report` are real
    /// measurements; this records only whether usage was left out.
    usage_status: Option<UsageStatus>,
}

impl BudgetTracker {
    pub fn new(max_spend: AmountSet) -> Self {
        Self {
            total_input: 0,
            total_output: 0,
            spend: AmountSet::new(),
            max_spend,
            usage_status: None,
        }
    }

    /// Fold one member's usage status into the run's: complete only when every
    /// member is, unavailable only when every member is, otherwise partial.
    pub fn note_usage_status(&mut self, status: UsageStatus) {
        self.usage_status = Some(match self.usage_status {
            None => status,
            Some(current) => current.combine(status),
        });
    }

    pub fn report(
        &mut self,
        input: u64,
        output: u64,
        spend: AmountSet,
    ) -> Result<(), RuntimeCostError> {
        self.accumulate(&RuntimeCost {
            input_tokens: input,
            output_tokens: output,
            spend,
            basis: None,
            usage_status: Default::default(),
        })
    }

    /// Account for already-validated child execution cost as one atomic update.
    /// Hook children use this path so both successful and failed hook dispatches
    /// remain part of the directive's terminal cost.
    pub fn accumulate(&mut self, cost: &RuntimeCost) -> Result<(), RuntimeCostError> {
        let mut accumulated = self.cost();
        accumulated.checked_accumulate(cost)?;
        self.total_input = accumulated.input_tokens;
        self.total_output = accumulated.output_tokens;
        self.spend = accumulated.spend;
        self.note_usage_status(cost.usage_status);
        Ok(())
    }

    pub fn reseed(
        &mut self,
        input: u64,
        output: u64,
        spend: AmountSet,
        prior_status: Option<UsageStatus>,
    ) -> Result<(), RuntimeCostError> {
        let cost = RuntimeCost {
            input_tokens: input,
            output_tokens: output,
            spend,
            basis: None,
            usage_status: prior_status.unwrap_or_default(),
        };
        cost.validate()?;
        self.total_input = input;
        self.total_output = output;
        self.spend = cost.spend;
        // The earlier turns' status is the run's starting point, so a later
        // settled turn can only fold into it, never reset it to complete.
        // `None` means there were no earlier turns: the first new member then
        // seeds the aggregate, as in a fresh run.
        self.usage_status = prior_status;
        Ok(())
    }

    /// Exhausted when ANY unit with a finite cap has spent at least its cap.
    pub fn is_exhausted(&self) -> bool {
        self.max_spend.iter().any(|(unit, cap)| {
            !cap.is_zero() && self.spend.get(unit).unwrap_or(UsdNanos::ZERO) >= cap
        })
    }

    /// What is left under each finite cap, per unit (floored at zero). A unit
    /// with no cap, or an explicit unlimited `"0"` cap, is absent. Empty when
    /// no unit has a finite cap.
    pub fn remaining_spend(&self) -> AmountSet {
        let mut remaining = AmountSet::new();
        for (unit, cap) in self.max_spend.iter().filter(|(_, cap)| !cap.is_zero()) {
            let left = cap
                .checked_sub(self.spend.get(unit).unwrap_or(UsdNanos::ZERO))
                .unwrap_or(UsdNanos::ZERO);
            remaining
                .insert(
                    ryeos_accounting::Amount::new(unit, left)
                        .expect("a unit already in a validated cap set is valid"),
                )
                .expect("each unit of a cap set appears once");
        }
        remaining
    }

    /// Whether any unit carries a finite spend cap.
    pub fn has_finite_spend_cap(&self) -> bool {
        !self.max_spend.finite_units().is_empty()
    }

    pub fn cost(&self) -> RuntimeCost {
        RuntimeCost {
            input_tokens: self.total_input,
            output_tokens: self.total_output,
            spend: self.spend.clone(),
            basis: None,
            usage_status: self.usage_status.unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usd(canonical: &str) -> UsdNanos {
        UsdNanos::parse_canonical(canonical).unwrap()
    }

    fn spend(unit: &str, canonical: &str) -> AmountSet {
        AmountSet::single(unit, usd(canonical)).unwrap()
    }

    fn make_tracker(max_usd: &str) -> BudgetTracker {
        BudgetTracker::new(spend("usd", max_usd))
    }

    #[tokio::test]
    async fn reserve_and_release() {
        let mut tracker = make_tracker("1");
        tracker.report(0, 0, AmountSet::new()).unwrap();
    }

    #[test]
    fn usage_status_is_seeded_from_the_first_member_then_folded() {
        let mut tracker = make_tracker("10");
        assert_eq!(tracker.cost().usage_status, UsageStatus::Complete);
        tracker.note_usage_status(UsageStatus::Unavailable);
        tracker.note_usage_status(UsageStatus::Unavailable);
        assert_eq!(tracker.cost().usage_status, UsageStatus::Unavailable);
        tracker.note_usage_status(UsageStatus::Complete);
        assert_eq!(tracker.cost().usage_status, UsageStatus::Partial);

        let mut tracker = make_tracker("10");
        tracker.note_usage_status(UsageStatus::Complete);
        tracker.note_usage_status(UsageStatus::Partial);
        assert_eq!(tracker.cost().usage_status, UsageStatus::Partial);
        // Settled tokens and spend are measurements and do not change it.
        tracker.report(1, 1, spend("usd", "0.01")).unwrap();
        assert_eq!(tracker.cost().usage_status, UsageStatus::Partial);
    }

    #[test]
    fn a_resumed_run_keeps_the_status_its_earlier_turns_earned() {
        // Earlier turns were partial: a clean new turn does not clear that.
        let mut tracker = make_tracker("10");
        tracker
            .reseed(10, 5, spend("usd", "0.01"), Some(UsageStatus::Partial))
            .unwrap();
        assert_eq!(tracker.cost().usage_status, UsageStatus::Partial);
        tracker.note_usage_status(UsageStatus::Complete);
        assert_eq!(tracker.cost().usage_status, UsageStatus::Partial);

        // Earlier turns were all unavailable: an unavailable new turn stays so,
        // a measured one makes the run partial.
        let mut tracker = make_tracker("10");
        tracker
            .reseed(0, 0, AmountSet::new(), Some(UsageStatus::Unavailable))
            .unwrap();
        tracker.note_usage_status(UsageStatus::Unavailable);
        assert_eq!(tracker.cost().usage_status, UsageStatus::Unavailable);
        tracker.note_usage_status(UsageStatus::Complete);
        assert_eq!(tracker.cost().usage_status, UsageStatus::Partial);

        // Earlier turns were complete: one unavailable new turn makes it partial.
        let mut tracker = make_tracker("10");
        tracker
            .reseed(10, 5, spend("usd", "0.01"), Some(UsageStatus::Complete))
            .unwrap();
        tracker.note_usage_status(UsageStatus::Unavailable);
        assert_eq!(tracker.cost().usage_status, UsageStatus::Partial);

        // No earlier turns at all: the first new member seeds it, as in a fresh run.
        let mut tracker = make_tracker("10");
        tracker.reseed(0, 0, AmountSet::new(), None).unwrap();
        tracker.note_usage_status(UsageStatus::Unavailable);
        assert_eq!(tracker.cost().usage_status, UsageStatus::Unavailable);
    }

    #[test]
    fn report_accumulates_exactly() {
        let mut tracker = make_tracker("10");
        tracker.report(100, 50, spend("usd", "0.01")).unwrap();
        tracker.report(200, 100, spend("usd", "0.02")).unwrap();
        let cost = tracker.cost();
        assert_eq!(cost.input_tokens, 300);
        assert_eq!(cost.output_tokens, 150);
        // Integer-nano accumulation is exact — no epsilon needed.
        assert_eq!(cost.spend, spend("usd", "0.03"));
    }

    #[test]
    fn is_exhausted() {
        let mut tracker = make_tracker("1");
        assert!(!tracker.is_exhausted());
        tracker.report(0, 0, spend("usd", "1")).unwrap();
        assert!(tracker.is_exhausted());
    }

    #[test]
    fn no_max_means_never_exhausted() {
        let mut tracker = make_tracker("0");
        tracker.report(0, 0, spend("usd", "99999")).unwrap();
        assert!(!tracker.is_exhausted());
    }

    #[test]
    fn report_is_transactional_on_token_overflow() {
        let mut tracker = make_tracker("0");
        tracker
            .report(i64::MAX as u64, 0, spend("usd", "1"))
            .unwrap();
        assert!(tracker.report(1, 0, spend("usd", "1")).is_err());
        let cost = tracker.cost();
        assert_eq!(cost.input_tokens, i64::MAX as u64);
        assert_eq!(cost.spend, spend("usd", "1"));
    }

    #[test]
    fn report_is_transactional_on_money_overflow() {
        let mut tracker = make_tracker("0");
        tracker
            .report(1, 0, AmountSet::single("usd", UsdNanos::MAX).unwrap())
            .unwrap();
        assert!(tracker.report(1, 0, spend("usd", "0.000000001")).is_err());
        let cost = tracker.cost();
        assert_eq!(cost.input_tokens, 1);
        assert_eq!(cost.spend, AmountSet::single("usd", UsdNanos::MAX).unwrap());
    }

    #[test]
    fn remaining_spend_floors_at_zero() {
        let mut tracker = make_tracker("1");
        assert_eq!(tracker.remaining_spend(), spend("usd", "1"));
        tracker.report(0, 0, spend("usd", "0.25")).unwrap();
        assert_eq!(tracker.remaining_spend(), spend("usd", "0.75"));
        tracker.report(0, 0, spend("usd", "2")).unwrap();
        assert_eq!(
            tracker.remaining_spend(),
            AmountSet::single("usd", UsdNanos::ZERO).unwrap()
        );
    }

    #[test]
    fn accumulate_includes_child_runtime_cost() {
        let mut tracker = make_tracker("10");
        tracker.report(100, 50, spend("usd", "0.01")).unwrap();
        tracker
            .accumulate(&RuntimeCost {
                input_tokens: 20,
                output_tokens: 10,
                spend: spend("usd", "0.005"),
                basis: Some("rollup".to_string()),
                usage_status: Default::default(),
            })
            .unwrap();

        let cost = tracker.cost();
        assert_eq!(cost.input_tokens, 120);
        assert_eq!(cost.output_tokens, 60);
        assert_eq!(cost.spend, spend("usd", "0.015"));
    }

    #[test]
    fn budget_exhausts_on_any_finite_unit() {
        let mut caps = spend("usd", "1");
        caps.insert(ryeos_accounting::Amount::new("eur", usd("2")).unwrap())
            .unwrap();
        let mut tracker = BudgetTracker::new(caps);
        assert!(!tracker.is_exhausted());
        tracker.report(0, 0, spend("usd", "0.5")).unwrap();
        assert!(!tracker.is_exhausted());
        // The first-build single-unit gate refuses a second unit in one run
        // (the run's cost is one unit), so exhaustion is checked on the held
        // unit: spending the cap in it exhausts the tracker.
        tracker.report(0, 0, spend("usd", "0.5")).unwrap();
        assert!(tracker.is_exhausted());
        let remaining = tracker.remaining_spend();
        assert_eq!(remaining.get("usd"), Some(UsdNanos::ZERO));
        assert_eq!(remaining.get("eur"), Some(usd("2")));
    }

    #[test]
    fn budget_with_no_cap_never_exhausts() {
        let mut tracker = BudgetTracker::new(AmountSet::new());
        tracker.report(0, 0, spend("usd", "99999")).unwrap();
        assert!(!tracker.is_exhausted());
        assert!(tracker.remaining_spend().is_empty());
        assert!(!tracker.has_finite_spend_cap());
        // An explicit "0" cap is explicit unlimited.
        let mut tracker = BudgetTracker::new(spend("usd", "0"));
        tracker.report(0, 0, spend("usd", "5")).unwrap();
        assert!(!tracker.is_exhausted());
        assert!(!tracker.has_finite_spend_cap());
    }

    #[test]
    fn a_second_unit_in_one_run_is_a_mismatch_at_arithmetic() {
        let mut tracker = make_tracker("10");
        tracker.report(1, 1, spend("usd", "1")).unwrap();
        let error = tracker.report(1, 1, spend("eur", "1")).unwrap_err();
        assert!(matches!(
            error,
            RuntimeCostError::Amount(ryeos_accounting::AmountArithmeticError::Mismatch(_))
        ));
        assert_eq!(tracker.cost().spend, spend("usd", "1"));
    }
}
