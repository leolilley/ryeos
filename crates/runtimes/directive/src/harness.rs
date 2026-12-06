use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use serde_json::Value;

use serde::{Deserialize, Serialize};

use ryeos_runtime::envelope::{EnvelopePolicy, HardLimits, RuntimeCost, RuntimeCostError};

const TOOL_CALLS_LIMIT: &str = "tool_calls";
const PROVIDER_REQUEST_BODY_BYTES_LIMIT: &str = "provider_request_body_bytes";

/// Typed risk level — serde rejects unknown values so typos like
/// `"HIGH"` fail at config load time instead of silently being ignored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RiskLevel {
    #[serde(rename = "low")]
    Low,
    #[serde(rename = "medium")]
    Medium,
    #[serde(rename = "high")]
    High,
}

pub struct Harness {
    limits: HardLimits,
    effective_caps: Vec<String>,
    cancelled: Arc<AtomicBool>,
    /// Live-interrupt request (SIGUSR1). Distinct from `cancelled`: an interrupt
    /// cuts the in-flight cognition but the loop CONTINUES (it seals the partial,
    /// folds the queued operator input, and runs a fresh cognition). The runner
    /// observes-and-resets it via `take_interrupt` after a cut.
    interrupted: Arc<AtomicBool>,
    start: Instant,
    turns_used: u32,
    tool_calls_used: u32,
    tokens_used: u64,
    spend_used: ryeos_accounting::AmountSet,
    spawns_used: u32,
    /// Total live interrupts honored this run. Monotonic — NOT refunded — so it
    /// bounds a runaway interrupt loop (each interrupt refunds its turn, so the
    /// turn limit alone can't stop repeated SIGUSR1). See [`Self::record_interrupt`].
    interrupts_used: u32,
    depth: u32,
    risk_policy: Option<RiskPolicy>,
}

/// Backstop cap on live interrupts per run. An interrupt refunds its turn (an
/// interrupted attempt is not a completed turn), so without this an automated
/// SIGUSR1 spam could drive unbounded provider calls. Generous — a human
/// operator steering one execution will never approach it.
const MAX_LIVE_INTERRUPTS: u32 = 256;

impl Harness {
    pub fn new(policy: &EnvelopePolicy, depth: u32, risk_policy: Option<RiskPolicy>) -> Self {
        Self {
            limits: policy.hard_limits.clone(),
            effective_caps: policy.effective_caps.clone(),
            cancelled: Arc::new(AtomicBool::new(false)),
            interrupted: Arc::new(AtomicBool::new(false)),
            start: Instant::now(),
            turns_used: 0,
            tool_calls_used: 0,
            tokens_used: 0,
            spend_used: ryeos_accounting::AmountSet::new(),
            spawns_used: 0,
            interrupts_used: 0,
            depth,
            risk_policy,
        }
    }

    /// The run deadline clock, when the daemon stamped an end on this
    /// execution.
    pub fn run_clock(&self) -> Option<crate::run_clock::RunClock> {
        crate::run_clock::RunClock::from_limits(&self.limits)
    }

    pub fn cancelled_flag(&self) -> Arc<AtomicBool> {
        self.cancelled.clone()
    }

    /// Shared handle to the live-interrupt flag (set by the SIGUSR1 handler,
    /// observed by the provider stream loop).
    pub fn interrupted_flag(&self) -> Arc<AtomicBool> {
        self.interrupted.clone()
    }

    #[cfg(test)]
    pub fn is_interrupted(&self) -> bool {
        self.interrupted.load(Ordering::Relaxed)
    }

    /// Observe-and-reset the interrupt flag. Returns whether an interrupt was
    /// pending. The runner calls this after a cut so a single SIGUSR1 cuts
    /// exactly one cognition.
    pub fn take_interrupt(&self) -> bool {
        self.interrupted.swap(false, Ordering::Relaxed)
    }

    /// Whether the next turn is the last the turn limit allows. With a limit of
    /// one, that is the first turn.
    pub fn final_turn_next(&self) -> bool {
        self.limits.turns > 0 && self.turns_used.saturating_add(1) == self.limits.turns
    }

    pub fn check_limits(&self) -> Result<(), String> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }

        if self.limits.turns > 0 && self.turns_used >= self.limits.turns {
            return Err(format!(
                "turn_limit_exceeded: {} >= {}",
                self.turns_used, self.limits.turns
            ));
        }

        if self.limits.tokens > 0 && self.tokens_used >= self.limits.tokens {
            return Err(format!(
                "token_limit_exceeded: {} >= {}",
                self.tokens_used, self.limits.tokens
            ));
        }

        if let Some(exceeded) = self.spend_exceeded() {
            return Err(format!("spend_limit_exceeded: {exceeded}"));
        }

        if self.limits.spawns > 0 && self.spawns_used >= self.limits.spawns {
            return Err(format!(
                "spawn_limit_exceeded: {} >= {}",
                self.spawns_used, self.limits.spawns
            ));
        }

        if self.limits.duration_seconds > 0 {
            let elapsed = self.start.elapsed().as_secs();
            if elapsed >= self.limits.duration_seconds {
                return Err(format!(
                    "duration_limit_exceeded: {}s >= {}s",
                    elapsed, self.limits.duration_seconds
                ));
            }
        }

        if self.limits.depth > 0 && self.depth >= self.limits.depth {
            return Err(format!(
                "depth_limit_exceeded: {} >= {}",
                self.depth, self.limits.depth
            ));
        }

        Ok(())
    }

    /// Re-check resources before re-issuing the same logical turn. The turn was
    /// counted once before the first attempt, so retry admission must not apply
    /// the turn limit a second time; every other mutable/runaway resource still
    /// applies, especially token/spend totals settled from the prior attempt.
    pub fn check_retry_limits(&self) -> Result<(), String> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }
        if self.limits.tokens > 0 && self.tokens_used >= self.limits.tokens {
            return Err(format!(
                "token_limit_exceeded: before retry, {} >= {}",
                self.tokens_used, self.limits.tokens
            ));
        }
        if let Some(exceeded) = self.spend_exceeded() {
            return Err(format!("spend_limit_exceeded: before retry, {exceeded}"));
        }
        if self.limits.duration_seconds > 0 {
            let elapsed = self.start.elapsed().as_secs();
            if elapsed >= self.limits.duration_seconds {
                return Err(format!(
                    "duration_limit_exceeded: before retry, {}s >= {}s",
                    elapsed, self.limits.duration_seconds
                ));
            }
        }
        if self.limits.spawns > 0 && self.spawns_used >= self.limits.spawns {
            return Err(format!(
                "spawn_limit_exceeded: before retry, {} >= {}",
                self.spawns_used, self.limits.spawns
            ));
        }
        if self.limits.depth > 0 && self.depth >= self.limits.depth {
            return Err(format!(
                "depth_limit_exceeded: before retry, {} >= {}",
                self.depth, self.limits.depth
            ));
        }
        Ok(())
    }

    pub fn record_turn(&mut self) {
        self.turns_used += 1;
    }

    /// Admit one non-lifecycle tool-call attempt against the sealed cumulative
    /// limit. Invalid, denied, and failed attempts still consume the budget:
    /// counting only successful dispatches would let a model loop forever on
    /// malformed or unauthorized calls. A zero limit remains unlimited.
    pub fn try_record_tool_call(&mut self) -> bool {
        let limit = self.tool_calls_limit();
        if limit > 0 && self.tool_calls_used >= limit {
            return false;
        }
        self.tool_calls_used = self.tool_calls_used.saturating_add(1);
        true
    }

    /// Whether at least one more dispatchable tool may be advertised. Lifecycle
    /// tools such as `directive_return` do not consume this resource and remain
    /// independently available to the caller.
    pub fn tool_calls_available(&self) -> bool {
        let limit = self.tool_calls_limit();
        limit == 0 || self.tool_calls_used < limit
    }

    /// Un-count a turn whose cognition was cut by a live interrupt before it
    /// completed. DECISION 1: an interrupted attempt is NOT a completed turn, so
    /// the redirect's fresh cognition stays within the turn limit (e.g. a redirect
    /// still works under `limits.turns = 1`).
    pub fn refund_turn(&mut self) {
        self.turns_used = self.turns_used.saturating_sub(1);
    }

    /// Record an honored live interrupt. Returns `true` while under the runaway
    /// backstop, `false` once [`MAX_LIVE_INTERRUPTS`] is exceeded (the runner then
    /// stops honoring further interrupts for this run).
    pub fn record_interrupt(&mut self) -> bool {
        self.interrupts_used += 1;
        self.interrupts_used <= MAX_LIVE_INTERRUPTS
    }

    #[cfg(test)]
    pub fn interrupts_used(&self) -> u32 {
        self.interrupts_used
    }

    pub fn record_tokens(&mut self, input: u64, output: u64) -> Result<(), RuntimeCostError> {
        let turn_tokens = input
            .checked_add(output)
            .ok_or(RuntimeCostError::InputTokensOverflow)?;
        self.tokens_used = self
            .tokens_used
            .checked_add(turn_tokens)
            .ok_or(RuntimeCostError::InputTokensOverflow)?;
        Ok(())
    }

    /// Add one turn's spend, per unit. A second unit inside one run is
    /// refused `amount_unit_mismatch` at `arithmetic`, never summed.
    pub fn record_spend(
        &mut self,
        spend: &ryeos_accounting::AmountSet,
    ) -> Result<(), RuntimeCostError> {
        let mut accumulated = RuntimeCost {
            input_tokens: 0,
            output_tokens: 0,
            spend: self.spend_used.clone(),
            basis: None,
            usage_status: Default::default(),
        };
        accumulated.checked_accumulate(&RuntimeCost {
            input_tokens: 0,
            output_tokens: 0,
            spend: spend.clone(),
            basis: None,
            usage_status: Default::default(),
        })?;
        self.spend_used = accumulated.spend;
        Ok(())
    }

    /// The first unit whose spend has reached its finite cap, as `1 usd >= 1
    /// usd` text. A unit with no cap, or an explicit unlimited `"0"`, never
    /// exceeds.
    fn spend_exceeded(&self) -> Option<String> {
        self.limits.spend.iter().find_map(|(unit, cap)| {
            let used = self
                .spend_used
                .get(unit)
                .unwrap_or(ryeos_runtime::envelope::UsdNanos::ZERO);
            (!cap.is_zero() && used >= cap).then(|| {
                format!(
                    "{} {unit} >= {} {unit}",
                    used.to_canonical_string(),
                    cap.to_canonical_string()
                )
            })
        })
    }

    pub fn record_spawn(&mut self) {
        self.spawns_used += 1;
    }

    /// Whether this run may start one more delegate now. A delegate is a
    /// child: it takes a spawn, it runs one level deeper, and it cannot start
    /// once the run's spend is used up. The refusal names the limit with the
    /// same code the run's own limit check uses.
    pub fn delegate_gate(&self) -> Result<(), String> {
        if self.limits.spawns > 0 && self.spawns_used >= self.limits.spawns {
            return Err(format!(
                "spawn_limit_exceeded: {} >= {}",
                self.spawns_used, self.limits.spawns
            ));
        }
        if let Some(exceeded) = self.spend_exceeded() {
            return Err(format!("spend_limit_exceeded: {exceeded}"));
        }
        let child_depth = self.depth.saturating_add(1);
        if self.limits.depth > 0 && child_depth >= self.limits.depth {
            return Err(format!(
                "depth_limit_exceeded: {} >= {}",
                child_depth, self.limits.depth
            ));
        }
        Ok(())
    }

    pub fn reseed(
        &mut self,
        turns: u32,
        tokens: u64,
        spend: ryeos_accounting::AmountSet,
        spawns: u32,
    ) {
        self.turns_used = turns;
        self.tokens_used = tokens;
        self.spend_used = spend;
        self.spawns_used = spawns;
    }

    pub fn reseed_tool_calls(&mut self, tool_calls: u32) {
        self.tool_calls_used = tool_calls;
    }

    /// Reconstruct deterministic admission for durable non-lifecycle starts.
    /// Starts are ordered by the event braid; the signed ceiling admits the
    /// prefix the live harness would have admitted and refuses the remainder.
    pub fn recover_admitted_tool_call_count(&self, starts: u32) -> u32 {
        let limit = self.tool_calls_limit();
        if limit == 0 {
            starts
        } else {
            starts.min(limit)
        }
    }

    pub fn turns_used(&self) -> u32 {
        self.turns_used
    }

    #[cfg(test)]
    pub fn tool_calls_used(&self) -> u32 {
        self.tool_calls_used
    }

    pub fn tokens_used(&self) -> u64 {
        self.tokens_used
    }

    pub fn spend_used(&self) -> &ryeos_accounting::AmountSet {
        &self.spend_used
    }

    pub fn token_limit(&self) -> Option<u64> {
        (self.limits.tokens > 0).then_some(self.limits.tokens)
    }

    pub fn provider_request_body_bytes_limit(&self) -> u64 {
        self.limits.runtime_limit(PROVIDER_REQUEST_BODY_BYTES_LIMIT)
    }

    fn tool_calls_limit(&self) -> u32 {
        u32::try_from(self.limits.runtime_limit(TOOL_CALLS_LIMIT))
            .expect("signed directive runtime contract bounds tool_calls to u32")
    }

    /// Whether any unit carries a finite spend cap.
    pub fn has_finite_spend_limit(&self) -> bool {
        !self.limits.spend.finite_units().is_empty()
    }

    pub fn has_finite_accounting_budget(&self) -> bool {
        self.token_limit().is_some() || self.has_finite_spend_limit()
    }

    pub fn spawns_used(&self) -> u32 {
        self.spawns_used
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn effective_caps(&self) -> &[String] {
        &self.effective_caps
    }

    pub fn depth(&self) -> u32 {
        self.depth
    }

    pub fn assess(&self, cap: &str) -> RiskAssessment {
        self.risk_policy
            .as_ref()
            .map(|p| p.assess(cap))
            .unwrap_or(RiskAssessment {
                level: "medium".to_string(),
                requires_ack: false,
                blocked: false,
            })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum HookAction {
    Retry,
    Fail,
    Abort,
    Suspend,
    Escalate,
    Continue,
    /// Compact the conversation now. Valid only on `context_pressure`.
    Compact,
    /// Do not compact this time. Valid only on `context_pressure`.
    SkipCompaction,
}

impl HookAction {
    pub fn from_value(action: &Value) -> Result<Self, String> {
        let Some(action_value) = action.get("action") else {
            return Ok(HookAction::Continue);
        };
        let Some(action_type) = action_value.as_str() else {
            return Err("hook control action must be a string".to_string());
        };
        match action_type {
            "retry" => Ok(HookAction::Retry),
            "fail" => Ok(HookAction::Fail),
            "abort" => Ok(HookAction::Abort),
            "suspend" => Ok(HookAction::Suspend),
            "escalate" => Ok(HookAction::Escalate),
            "continue" => Ok(HookAction::Continue),
            "compact" => Ok(HookAction::Compact),
            "skip_compaction" => Ok(HookAction::SkipCompaction),
            other => Err(format!("unknown hook control action `{other}`")),
        }
    }
}

/// The capability risk policy a launch sealed: a floor from bundle and node
/// config, and the project-merged policy. For each capability the stricter
/// of the two assessments holds, so a narrower project pattern cannot
/// undercut a floor entry; where no floor pattern matches, the project's
/// assessment stands.
#[derive(Debug, Clone)]
pub struct RiskPolicy {
    pub floor: Vec<RiskPattern>,
    pub patterns: Vec<RiskPattern>,
}

#[derive(Debug, Clone)]
pub struct RiskPattern {
    pub pattern: String,
    pub level: RiskLevel,
    pub requires_ack: bool,
}

/// The most specific pattern matching `cap`: the one with the most literal
/// (non-wildcard) characters, the later one on a tie. `directive:auth/*`
/// (14 literal chars) beats `*` (0 literal chars).
fn most_specific<'a>(patterns: &'a [RiskPattern], cap: &str) -> Option<&'a RiskPattern> {
    let mut best: Option<&RiskPattern> = None;
    let mut best_specificity: usize = 0;
    for p in patterns {
        if ryeos_runtime::cap_matches(&p.pattern, cap) {
            let literal_chars = p.pattern.chars().filter(|c| *c != '*').count();
            if literal_chars >= best_specificity {
                best_specificity = literal_chars;
                best = Some(p);
            }
        }
    }
    best
}

fn risk_rank(level: &RiskLevel) -> u8 {
    match level {
        RiskLevel::Low => 0,
        RiskLevel::Medium => 1,
        RiskLevel::High => 2,
    }
}

impl RiskPolicy {
    pub fn assess(&self, cap: &str) -> RiskAssessment {
        let (mut level, mut requires_ack) = match most_specific(&self.patterns, cap) {
            Some(p) => (p.level.clone(), p.requires_ack),
            None => (RiskLevel::Medium, false),
        };
        if let Some(floor) = most_specific(&self.floor, cap) {
            if risk_rank(&floor.level) > risk_rank(&level) {
                level = floor.level.clone();
            }
            requires_ack |= floor.requires_ack;
        }
        RiskAssessment {
            blocked: level == RiskLevel::High && requires_ack,
            level: match level {
                RiskLevel::Low => "low".to_string(),
                RiskLevel::Medium => "medium".to_string(),
                RiskLevel::High => "high".to_string(),
            },
            requires_ack,
        }
    }
}

#[derive(Debug)]
pub struct RiskAssessment {
    pub level: String,
    pub requires_ack: bool,
    pub blocked: bool,
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_compaction_actions_parse_and_unknown_actions_do_not() {
        use super::HookAction;
        use serde_json::json;
        assert_eq!(
            HookAction::from_value(&json!({"action": "compact"})),
            Ok(HookAction::Compact)
        );
        assert_eq!(
            HookAction::from_value(&json!({"action": "skip_compaction"})),
            Ok(HookAction::SkipCompaction)
        );
        assert!(HookAction::from_value(&json!({"action": "compacting"})).is_err());
    }

    use super::*;
    use std::collections::BTreeMap;

    fn runtime_limits(entries: &[(&str, u64)]) -> BTreeMap<String, u64> {
        entries
            .iter()
            .map(|(name, value)| ((*name).to_string(), *value))
            .collect()
    }

    fn usd_set(value: &str) -> ryeos_accounting::AmountSet {
        ryeos_accounting::AmountSet::single(
            "usd",
            ryeos_runtime::envelope::UsdNanos::parse_canonical(value).unwrap(),
        )
        .unwrap()
    }

    fn make_harness(limits: HardLimits, caps: Vec<String>) -> Harness {
        let policy = EnvelopePolicy {
            effective_caps: caps,
            hard_limits: limits,
        };
        Harness::new(&policy, 0, None)
    }

    #[test]
    fn check_limits_ok() {
        let harness = make_harness(
            HardLimits {
                turns: 10,
                tokens: 1000,
                spend: usd_set("1"),
                spawns: 5,
                depth: 3,
                duration_seconds: 60,
                aggregate: Default::default(),
                deadline: Default::default(),
                runtime: runtime_limits(&[
                    (TOOL_CALLS_LIMIT, 4),
                    (PROVIDER_REQUEST_BODY_BYTES_LIMIT, 4096),
                ]),
                runtime_contract: Some("directive-runtime/v1".to_string()),
            },
            vec![],
        );
        assert!(harness.check_limits().is_ok());
        assert_eq!(harness.provider_request_body_bytes_limit(), 4096);
    }

    #[test]
    fn a_delegate_is_refused_once_spawns_or_spend_are_used_up() {
        let mut spawns = make_harness(
            HardLimits {
                spawns: 1,
                ..HardLimits::default()
            },
            vec![],
        );
        assert!(spawns.delegate_gate().is_ok());
        spawns.record_spawn();
        let error = spawns.delegate_gate().expect_err("spawn limit reached");
        assert!(error.starts_with("spawn_limit_exceeded: "), "{error}");

        let one_dollar = usd_set("1");
        let mut spend = make_harness(
            HardLimits {
                spend: one_dollar.clone(),
                ..HardLimits::default()
            },
            vec![],
        );
        assert!(spend.delegate_gate().is_ok());
        spend.reseed(0, 0, one_dollar, 0);
        let error = spend.delegate_gate().expect_err("spend limit reached");
        assert!(error.starts_with("spend_limit_exceeded: "), "{error}");

        let deep = make_harness(
            HardLimits {
                depth: 1,
                ..HardLimits::default()
            },
            vec![],
        );
        let error = deep.delegate_gate().expect_err("a child would be too deep");
        assert!(error.starts_with("depth_limit_exceeded: "), "{error}");

        assert!(
            make_harness(HardLimits::default(), vec![])
                .delegate_gate()
                .is_ok()
        );
    }

    #[test]
    fn check_limits_turn_exceeded() {
        let mut harness = make_harness(
            HardLimits {
                turns: 2,
                ..HardLimits::default()
            },
            vec![],
        );
        harness.record_turn();
        harness.record_turn();
        let error = harness.check_limits().expect_err("turn limit reached");
        assert!(error.starts_with("turn_limit_exceeded: "), "{error}");
    }

    #[test]
    fn tool_call_limit_counts_attempts_and_zero_is_unlimited() {
        let mut bounded = make_harness(
            HardLimits {
                runtime: runtime_limits(&[(TOOL_CALLS_LIMIT, 2)]),
                ..HardLimits::default()
            },
            vec![],
        );
        assert!(bounded.tool_calls_available());
        assert!(bounded.try_record_tool_call());
        assert!(bounded.try_record_tool_call());
        assert!(!bounded.tool_calls_available());
        assert!(!bounded.try_record_tool_call());
        assert_eq!(bounded.tool_calls_used(), 2);

        let mut unlimited = make_harness(HardLimits::default(), vec![]);
        for _ in 0..100 {
            assert!(unlimited.try_record_tool_call());
        }
        assert!(unlimited.tool_calls_available());
        assert_eq!(unlimited.tool_calls_used(), 100);
    }

    #[test]
    fn resume_reseeds_tool_call_budget() {
        let mut harness = make_harness(
            HardLimits {
                runtime: runtime_limits(&[(TOOL_CALLS_LIMIT, 3)]),
                ..HardLimits::default()
            },
            vec![],
        );
        harness.reseed_tool_calls(3);
        assert!(!harness.tool_calls_available());
        assert!(!harness.try_record_tool_call());
    }

    #[test]
    fn retry_limits_ignore_counted_turn_but_enforce_settled_tokens() {
        let mut harness = make_harness(
            HardLimits {
                turns: 1,
                tokens: 10,
                ..HardLimits::default()
            },
            vec![],
        );
        harness.record_turn();
        assert!(
            harness.check_limits().is_err(),
            "logical turn is already counted"
        );
        assert!(
            harness.check_retry_limits().is_ok(),
            "same-turn retry must not consume a second turn"
        );
        harness.record_tokens(6, 4).unwrap();
        assert!(
            harness
                .check_retry_limits()
                .unwrap_err()
                .contains("token_limit_exceeded: before retry")
        );
    }

    #[test]
    fn check_limits_cancelled() {
        let harness = make_harness(HardLimits::default(), vec![]);
        harness.cancelled_flag().store(true, Ordering::Relaxed);
        assert!(harness.check_limits().is_err());
    }

    #[test]
    fn interrupt_flag_is_independent_of_cancel() {
        // An interrupt must NOT trip check_limits (the loop continues after a cut),
        // unlike cancel.
        let harness = make_harness(HardLimits::default(), vec![]);
        harness.interrupted_flag().store(true, Ordering::Relaxed);
        assert!(harness.is_interrupted());
        assert!(
            harness.check_limits().is_ok(),
            "interrupt must not stop the loop"
        );
    }

    #[test]
    fn take_interrupt_observes_and_resets() {
        let harness = make_harness(HardLimits::default(), vec![]);
        harness.interrupted_flag().store(true, Ordering::Relaxed);
        assert!(harness.take_interrupt(), "first take sees the interrupt");
        assert!(!harness.take_interrupt(), "flag was reset");
        assert!(!harness.is_interrupted());
    }

    #[test]
    fn refund_turn_lets_redirect_proceed_under_turn_limit_1() {
        // DECISION 1: an interrupted attempt is not a completed turn.
        let mut harness = make_harness(
            HardLimits {
                turns: 1,
                ..HardLimits::default()
            },
            vec![],
        );
        harness.record_turn(); // the cognition that got interrupted
        assert!(harness.check_limits().is_err(), "1 used == limit 1");
        harness.refund_turn(); // interrupted → un-count
        assert!(
            harness.check_limits().is_ok(),
            "redirect's fresh cognition fits within the turn limit"
        );
    }

    #[test]
    fn refund_turn_saturates_at_zero() {
        let mut harness = make_harness(HardLimits::default(), vec![]);
        harness.refund_turn();
        assert_eq!(harness.turns_used(), 0);
    }

    #[test]
    fn record_interrupt_bounds_runaway() {
        let mut harness = make_harness(HardLimits::default(), vec![]);
        for _ in 0..MAX_LIVE_INTERRUPTS {
            assert!(harness.record_interrupt(), "under the cap is allowed");
        }
        assert!(!harness.record_interrupt(), "past the cap is refused");
        assert_eq!(harness.interrupts_used(), MAX_LIVE_INTERRUPTS + 1);
    }

    #[test]
    fn check_limits_zero_duration_is_no_limit() {
        let limits = HardLimits {
            duration_seconds: 0,
            ..HardLimits::default()
        };
        let harness = make_harness(limits, vec![]);
        assert!(harness.check_limits().is_ok());
    }

    #[test]
    fn check_permission_granted() {
        let harness = make_harness(
            HardLimits::default(),
            vec!["ryeos.execute.tool.*".to_string()],
        );
        // effective_caps set but check_permission removed; verify caps are stored
        assert_eq!(harness.effective_caps().len(), 1);
    }

    #[test]
    fn record_accumulates() {
        let mut harness = make_harness(HardLimits::default(), vec![]);
        harness.record_turn();
        harness.record_turn();
        harness.record_tokens(100, 50).unwrap();
        harness.record_spend(&usd_set("0.05")).unwrap();
        assert_eq!(harness.turns_used(), 2);
        assert_eq!(harness.tokens_used(), 150);
        assert_eq!(harness.spend_used(), &usd_set("0.05"));
    }

    #[test]
    fn hook_action_from_value() {
        assert_eq!(
            HookAction::from_value(&serde_json::json!({"action": "retry"})).unwrap(),
            HookAction::Retry
        );
        assert_eq!(
            HookAction::from_value(&serde_json::json!({"action": "fail"})).unwrap(),
            HookAction::Fail
        );
        assert_eq!(
            HookAction::from_value(&serde_json::json!({"action": "abort"})).unwrap(),
            HookAction::Abort
        );
        assert_eq!(
            HookAction::from_value(&serde_json::json!("summary text")).unwrap(),
            HookAction::Continue
        );
        assert_eq!(
            HookAction::from_value(&serde_json::json!({"result": "summary text"})).unwrap(),
            HookAction::Continue
        );
        assert!(HookAction::from_value(&serde_json::json!({"action": "unknown"})).is_err());
        assert!(HookAction::from_value(&serde_json::json!({"action": 123})).is_err());
    }

    #[test]
    fn risk_assessment_blocked_high() {
        let policy = RiskPolicy {
            floor: Vec::new(),
            patterns: vec![RiskPattern {
                pattern: "ryeos.execute.tool.*".to_string(),
                level: RiskLevel::High,
                requires_ack: true,
            }],
        };
        let assessment = policy.assess("ryeos.execute.tool.dangerous");
        assert!(assessment.blocked);
    }

    #[test]
    fn risk_assessment_allowed_low() {
        let policy = RiskPolicy {
            floor: Vec::new(),
            patterns: vec![RiskPattern {
                pattern: "ryeos.execute.tool.safe".to_string(),
                level: RiskLevel::Low,
                requires_ack: false,
            }],
        };
        let assessment = policy.assess("ryeos.execute.tool.safe");
        assert!(!assessment.blocked);
    }

    #[test]
    fn risk_assessment_most_specific_wins() {
        // A wildcard `*` matches everything but is less specific than
        // `directive:auth/*` which has more literal characters.
        let policy = RiskPolicy {
            floor: Vec::new(),
            patterns: vec![
                RiskPattern {
                    pattern: "*".to_string(),
                    level: RiskLevel::High,
                    requires_ack: true,
                },
                RiskPattern {
                    pattern: "directive:auth/*".to_string(),
                    level: RiskLevel::Low,
                    requires_ack: false,
                },
            ],
        };
        // The specific pattern should win over the wildcard.
        let assessment = policy.assess("directive:auth/login");
        assert!(
            !assessment.blocked,
            "specific low-risk pattern should override wildcard high"
        );
        assert_eq!(assessment.level, "low");
    }

    #[test]
    fn a_node_requires_ack_holds_against_a_narrower_project_pattern() {
        let policy = RiskPolicy {
            floor: vec![RiskPattern {
                pattern: "directive:*".to_string(),
                level: RiskLevel::High,
                requires_ack: true,
            }],
            patterns: vec![RiskPattern {
                pattern: "directive:auth/*".to_string(),
                level: RiskLevel::Low,
                requires_ack: false,
            }],
        };
        let assessment = policy.assess("directive:auth/login");
        assert_eq!(assessment.level, "high");
        assert!(assessment.requires_ack);
        assert!(assessment.blocked);
    }

    #[test]
    fn the_project_assessment_stands_where_no_floor_pattern_matches() {
        let policy = RiskPolicy {
            floor: vec![RiskPattern {
                pattern: "directive:admin/*".to_string(),
                level: RiskLevel::High,
                requires_ack: true,
            }],
            patterns: vec![RiskPattern {
                pattern: "directive:auth/*".to_string(),
                level: RiskLevel::Low,
                requires_ack: false,
            }],
        };
        let assessment = policy.assess("directive:auth/login");
        assert_eq!(assessment.level, "low");
        assert!(!assessment.requires_ack);
        assert!(!assessment.blocked);
    }

    #[test]
    fn a_project_pattern_can_raise_a_floor_entry() {
        let policy = RiskPolicy {
            floor: vec![RiskPattern {
                pattern: "directive:*".to_string(),
                level: RiskLevel::Low,
                requires_ack: false,
            }],
            patterns: vec![RiskPattern {
                pattern: "directive:auth/*".to_string(),
                level: RiskLevel::High,
                requires_ack: true,
            }],
        };
        let assessment = policy.assess("directive:auth/login");
        assert_eq!(assessment.level, "high");
        assert!(assessment.blocked);
    }

    #[test]
    fn risk_level_rejects_unknown() {
        let yaml = "HIGH";
        let result: Result<RiskLevel, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err(), "typo-cased 'HIGH' should be rejected");
    }
}
