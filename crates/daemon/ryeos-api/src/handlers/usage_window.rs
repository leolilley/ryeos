//! `threads.usage.window` — tokens, completed turns, tokens per second and
//! unit-keyed spend for a named window ending at the node's clock.
//!
//! The totals come from the same continuation-aware usage projection as
//! `threads.usage.summary`. Tokens per second needs each thread's duration,
//! which the projection does not hold: it is read from the `turn_metrics` of
//! each counted thread's verified snapshot, so the rate adds no stored data.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use ryeos_accounting::money::UsdNanos;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::owner_filter::OwnerFilter;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::grant_check::Proof;
use ryeos_state::objects::TurnMetrics;
use ryeos_state::queries::UsageWindowFilter;

/// The newest threads whose turn metrics are read for the rate. A window with
/// more threads reports `truncated: true`; its plain totals still cover all.
pub const MAX_RATE_THREADS: usize = 500;

const SECONDS_PER_DAY: u64 = 86_400;

/// The capability the gate admits this service with.
const CAPABILITY: &str = "ryeos.execute.service.threads/usage/window";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Window {
    #[serde(rename = "last_hour")]
    LastHour,
    #[serde(rename = "today")]
    Today,
    #[serde(rename = "last_7d")]
    Last7d,
}

impl Window {
    fn name(self) -> &'static str {
        match self {
            Window::LastHour => "last_hour",
            Window::Today => "today",
            Window::Last7d => "last_7d",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// The caller's own subjects, as `threads.usage.summary` scopes them.
    #[default]
    Own,
    /// Every subject on the node. Read only at scope any.
    Node,
}

impl Scope {
    fn name(self) -> &'static str {
        match self {
            Scope::Own => "own",
            Scope::Node => "node",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub window: Window,
    #[serde(default)]
    pub scope: Scope,
}

/// The half-open window `[start, end)` in Unix seconds, ending at `now_secs`.
/// `today` starts at 00:00 UTC of the day `now_secs` falls in.
pub fn window_bounds(window: Window, now_secs: u64) -> (u64, u64) {
    let start = match window {
        Window::LastHour => now_secs.saturating_sub(3_600),
        Window::Today => now_secs - now_secs % SECONDS_PER_DAY,
        Window::Last7d => now_secs.saturating_sub(7 * SECONDS_PER_DAY),
    };
    (start, now_secs)
}

/// What one usage row's spend reads as: an exact amount in a unit, or the
/// stated reason there is none. Never a default unit, never a float.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowSpend {
    Amount { unit: String, amount: UsdNanos },
    Unavailable(&'static str),
}

/// A row's spend from its figure and its unit. The unit is node-admitted data
/// (the sealed tariff) and is never inferred from the provider; with none the
/// spend is unavailable and the figure is not shown. The projection's figure
/// enters the exact fixed-point domain once, here, through the sanctioned
/// boundary conversion.
pub fn row_spend(unit: Option<&str>, spend_usd: f64) -> RowSpend {
    let Some(unit) = unit else {
        return RowSpend::Unavailable("unit_unknown");
    };
    match UsdNanos::quantize_reported_f64_round_up(spend_usd) {
        Ok((amount, _)) => RowSpend::Amount {
            unit: unit.to_owned(),
            amount,
        },
        Err(_) => RowSpend::Unavailable("amount_unrepresentable"),
    }
}

/// The spend total per unit, keyed in byte order. Amounts of different units
/// are never added together; an unavailable row adds nothing.
pub fn spend_total(rows: &[RowSpend]) -> Result<BTreeMap<String, UsdNanos>, HandlerError> {
    let mut total: BTreeMap<String, UsdNanos> = BTreeMap::new();
    for row in rows {
        if let RowSpend::Amount { unit, amount } = row {
            let entry = total.entry(unit.clone()).or_insert(UsdNanos::ZERO);
            *entry = entry
                .checked_add(*amount)
                .map_err(|e| HandlerError::Internal(format!("spend total: {e}")))?;
        }
    }
    Ok(total)
}

/// One thread of the rate set: its output tokens and, when its snapshot
/// carries `turn_metrics`, its active milliseconds (`elapsed_ms - paused_ms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateSample {
    pub output_tokens: i64,
    pub active_ms: Option<u64>,
}

impl RateSample {
    /// A thread's sample: active time is the daemon's `elapsed_ms` less the
    /// time it waited on a person's approval (`paused_ms`).
    pub fn of(output_tokens: i64, metrics: Option<&TurnMetrics>) -> Self {
        Self {
            output_tokens,
            active_ms: metrics.map(|m| m.elapsed_ms.saturating_sub(m.paused_ms)),
        }
    }
}

/// Whether a window holds more threads than the rate reads.
pub fn is_truncated(threads_in_window: i64) -> bool {
    threads_in_window > MAX_RATE_THREADS as i64
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rate {
    pub tokens_per_second: Option<f64>,
    pub active_seconds: u64,
    pub threads_counted: usize,
    pub threads_without_metrics: usize,
}

/// Tokens per second over one thread set: the output tokens of the threads
/// with metrics over their summed active seconds. A thread without metrics
/// leaves both the numerator and the denominator.
pub fn rate(samples: &[RateSample]) -> Rate {
    let mut tokens: i64 = 0;
    let mut active_ms: u64 = 0;
    let mut counted = 0;
    let mut without = 0;
    for sample in samples {
        match sample.active_ms {
            Some(ms) => {
                tokens = tokens.saturating_add(sample.output_tokens);
                active_ms = active_ms.saturating_add(ms);
                counted += 1;
            }
            None => without += 1,
        }
    }
    let tokens_per_second =
        (active_ms > 0).then(|| tokens.max(0) as f64 / (active_ms as f64 / 1000.0));
    Rate {
        tokens_per_second,
        active_seconds: active_ms / 1000,
        threads_counted: counted,
        threads_without_metrics: without,
    }
}

fn amount_json(unit: &str, amount: UsdNanos) -> Value {
    json!({ "unit": unit, "value": amount.to_canonical_string() })
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    proof: &Proof,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    handle_at(req, ctx, proof, state, lillux::time::unix_secs_now()).await
}

pub async fn handle_at(
    req: Request,
    ctx: HandlerContext,
    proof: &Proof,
    state: Arc<AppState>,
    now_secs: u64,
) -> Result<Value, HandlerError> {
    ctx.require_verified()?;
    let asserted_by = match req.scope {
        Scope::Own => Some(ctx.fingerprint.as_str()),
        Scope::Node => {
            // Every subject on the node is read only at scope any. A browser
            // seat reads its own subjects alone.
            if OwnerFilter::for_call(&ctx, &state.engine.trust_store, proof, CAPABILITY)
                != OwnerFilter::Every
            {
                return Err(ryeos_app::handler_error::typed_refusal(
                    "node_scope_requires_scope_any",
                    403,
                    "scope \"node\" needs this capability at scope any; ask for scope \"own\"",
                )
                .into());
            }
            None
        }
    };

    let (start_secs, end_secs) = window_bounds(req.window, now_secs);
    let window_start = lillux::time::iso8601_from_unix_secs(start_secs);
    let window_end = lillux::time::iso8601_from_unix_secs(end_secs);
    let filter = UsageWindowFilter {
        asserted_by,
        settled_at_gte: &window_start,
        settled_at_lt: &window_end,
    };

    let rows = state
        .state_store
        .summarize_usage_window(filter.clone())
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let threads = state
        .state_store
        .usage_window_threads_with_metrics(filter, MAX_RATE_THREADS as i64)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    // No row carries a unit today: the projection and `ThreadUsage` hold only
    // a bare figure, so every spend is unavailable until a node-admitted unit
    // reaches the row.
    let spends: Vec<RowSpend> = rows
        .iter()
        .map(|row| row_spend(None, row.spend_usd))
        .collect();
    let total = spend_total(&spends)?;

    let mut thread_count = 0_i64;
    let mut completed_turns = 0_i64;
    let mut input_tokens = 0_i64;
    let mut output_tokens = 0_i64;
    let mut response_rows = Vec::with_capacity(rows.len());
    for (row, spend) in rows.iter().zip(&spends) {
        thread_count += row.thread_count;
        completed_turns += row.completed_turns;
        input_tokens += row.input_tokens;
        output_tokens += row.output_tokens;
        let mut entry = json!({
            "provider_id": row.provider_id,
            "model": row.model,
            "profile": row.profile,
            "thread_count": row.thread_count,
            "completed_turns": row.completed_turns,
            "input_tokens": row.input_tokens,
            "output_tokens": row.output_tokens,
        });
        match spend {
            RowSpend::Amount { unit, amount } => {
                entry["spend"] = amount_json(unit, *amount);
            }
            RowSpend::Unavailable(reason) => {
                entry["spend"] = Value::Null;
                entry["spend_unavailable"] = json!(reason);
            }
        }
        response_rows.push(entry);
    }

    let samples: Vec<RateSample> = threads
        .iter()
        .map(|(thread, metrics)| RateSample::of(thread.output_tokens, metrics.as_ref()))
        .collect();
    let rate = rate(&samples);

    let mut spend_total_json = serde_json::Map::new();
    for (unit, amount) in &total {
        spend_total_json.insert(unit.clone(), json!(amount.to_canonical_string()));
    }

    let mut response = json!({
        "window": req.window.name(),
        "scope": req.scope.name(),
        "window_start": window_start,
        "window_end": window_end,
        "attribution": "thread_settled_in_window",
        "totals": {
            "threads": thread_count,
            "completed_turns": completed_turns,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
        },
        "rows": response_rows,
        "spend_total": Value::Object(spend_total_json),
        "tokens_per_second": rate.tokens_per_second,
        "duration": "active",
        "active_seconds": rate.active_seconds,
        "threads_counted": rate.threads_counted,
        "threads_without_metrics": rate.threads_without_metrics,
        "truncated": is_truncated(thread_count),
    });
    if rate.tokens_per_second.is_none() {
        response["reason"] = json!("no_thread_duration_in_window");
    }
    Ok(response)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/usage/window",
    endpoint: "threads.usage.window",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, &proof, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-06-02T10:30:45Z
    const NOW: u64 = 1_780_396_245;

    fn iso(secs: u64) -> String {
        lillux::time::iso8601_from_unix_secs(secs)
    }

    #[test]
    fn named_windows_end_at_the_clock_and_today_starts_at_utc_midnight() {
        assert_eq!(iso(NOW), "2026-06-02T10:30:45Z");
        let (start, end) = window_bounds(Window::LastHour, NOW);
        assert_eq!(
            (iso(start), iso(end)),
            ("2026-06-02T09:30:45Z".into(), iso(NOW))
        );
        let (start, end) = window_bounds(Window::Today, NOW);
        assert_eq!(
            (iso(start), iso(end)),
            ("2026-06-02T00:00:00Z".into(), iso(NOW))
        );
        let (start, _) = window_bounds(Window::Last7d, NOW);
        assert_eq!(iso(start), "2026-05-26T10:30:45Z");
    }

    #[test]
    fn today_changes_day_exactly_at_utc_midnight() {
        let midnight = NOW - NOW % SECONDS_PER_DAY;
        let (start, end) = window_bounds(Window::Today, midnight - 1);
        assert_eq!(iso(start), "2026-06-01T00:00:00Z");
        assert_eq!(iso(end), "2026-06-01T23:59:59Z");
        // At the stroke of midnight the new day's window is empty: [start, end)
        // with start == end holds no second.
        let (start, end) = window_bounds(Window::Today, midnight);
        assert_eq!(iso(start), "2026-06-02T00:00:00Z");
        assert_eq!(start, end);
    }

    fn sample(output_tokens: i64, active_s: Option<u64>) -> RateSample {
        RateSample {
            output_tokens,
            active_ms: active_s.map(|s| s * 1000),
        }
    }

    #[test]
    fn rate_drops_threads_without_metrics_from_numerator_and_denominator() {
        // 100 tokens over 10 s, 50 over 10 s; the metric-less threads' 9000
        // tokens would swamp the rate if they stayed in the numerator.
        let report = rate(&[
            sample(100, Some(10)),
            sample(9_000, None),
            sample(50, Some(10)),
            sample(1_000, None),
        ]);
        assert_eq!(report.tokens_per_second, Some(7.5));
        assert_eq!(report.active_seconds, 20);
        assert_eq!(report.threads_counted, 2);
        assert_eq!(report.threads_without_metrics, 2);
    }

    #[test]
    fn paused_time_is_not_active_time() {
        // 30 s elapsed, 20 s waiting on an approval: 10 s active.
        let metrics = TurnMetrics::new(30_000, 20_000, false, 0, 0);
        let sample = RateSample::of(100, Some(&metrics));
        assert_eq!(sample.active_ms, Some(10_000));
        let report = rate(&[sample]);
        assert_eq!(report.tokens_per_second, Some(10.0));
        assert_eq!(report.active_seconds, 10);
        assert_eq!(RateSample::of(100, None).active_ms, None);
    }

    #[test]
    fn a_window_is_truncated_only_above_five_hundred_threads() {
        assert!(!is_truncated(500));
        assert!(is_truncated(501));
        assert!(!is_truncated(0));
    }

    #[test]
    fn rate_is_null_when_no_thread_has_a_positive_active_duration() {
        let report = rate(&[sample(500, None), sample(10, Some(0))]);
        assert_eq!(report.tokens_per_second, None);
        assert_eq!(report.active_seconds, 0);
        assert_eq!(report.threads_counted, 1);
        assert_eq!(report.threads_without_metrics, 1);
        assert_eq!(rate(&[]).tokens_per_second, None);
    }

    #[test]
    fn an_unknown_unit_is_unavailable_and_never_defaulted_or_totalled() {
        let spends = [row_spend(None, 0.5), row_spend(None, 3.0)];
        assert_eq!(spends[0], RowSpend::Unavailable("unit_unknown"));
        assert!(spend_total(&spends).unwrap().is_empty());
    }

    #[test]
    fn two_units_total_under_two_byte_sorted_keys_and_are_never_summed() {
        let spends = [
            row_spend(Some("usd"), 0.1234),
            row_spend(Some("credits"), 2.0),
            row_spend(None, 99.0),
            row_spend(Some("usd"), 3.8766),
        ];
        assert_eq!(
            amount_json("usd", UsdNanos::parse_canonical("0.1234").unwrap()),
            json!({"unit": "usd", "value": "0.1234"})
        );
        assert_eq!(
            spends[0],
            RowSpend::Amount {
                unit: "usd".into(),
                amount: UsdNanos::parse_canonical("0.1234").unwrap()
            }
        );
        let total = spend_total(&spends).unwrap();
        let rendered: Vec<(String, String)> = total
            .iter()
            .map(|(unit, amount)| (unit.clone(), amount.to_canonical_string()))
            .collect();
        assert_eq!(
            rendered,
            [
                ("credits".to_owned(), "2".to_owned()),
                ("usd".to_owned(), "4".to_owned())
            ]
        );
    }

    #[test]
    fn a_figure_that_is_not_an_exact_amount_is_unavailable_with_its_reason() {
        assert_eq!(
            row_spend(Some("usd"), f64::NAN),
            RowSpend::Unavailable("amount_unrepresentable")
        );
        assert_eq!(
            row_spend(Some("usd"), -1.0),
            RowSpend::Unavailable("amount_unrepresentable")
        );
    }
}
