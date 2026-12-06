//! The daemon's measure of one run's turn, taken when the run settles.
//!
//! Every number here is the daemon's own: its stored events and its own
//! clock, never a runtime's report. Times are whole seconds multiplied by
//! 1000, because the daemon's timestamps have second resolution.
//!
//! The counted event types are named lists in this module, so what a number
//! means is one place to read and one place to pin by test.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow};
use ryeos_state::objects::{TurnMetrics, parse_canonical_timestamp};
use ryeos_state::queries::EventStamp;

/// The events that count as one step: a tool call the run began and a graph
/// step it began. A model turn is not a step; it stays in `completed_turns`.
pub const STEP_EVENT_TYPES: &[&str] = &["tool_call_start", "graph_step_started"];

/// The worker-authored compaction event the daemon counts.
pub const COMPACTION_EVENT_TYPE: &str = "cognition_compaction";

/// A hosted session's approval request, stored on the settling thread's own
/// id when the daemon accepts the worker's observation. It opens a pause.
pub const APPROVAL_REQUESTED_EVENT_TYPE: &str = "hosted_session.approval_requested";

/// The person's decision on an approval, reserved by the daemon when the
/// owner answers (`origin: owner_authorized`). It ends the pause: delivery of
/// the decision to the worker comes after it and is not a pause, so the
/// `hosted_approval.delivery_*` events, `delivery_unknown` and
/// `delivery_expired` among them, never end or extend one.
pub const APPROVAL_DECIDED_EVENT_TYPE: &str = "hosted_approval.decision_reserved";

/// The worker-observed expiry of an approval, accepted by the daemon. It ends
/// the pause when no decision came first. (`delivery_expired` is not this: it
/// only explains an `absent` answer to a decision already reserved, and an
/// expiry fact precedes it.)
pub const APPROVAL_EXPIRED_EVENT_TYPE: &str = "hosted_session.approval_expired";

/// The event types the pause is read from.
pub const PAUSE_EVENT_TYPES: &[&str] = &[
    APPROVAL_REQUESTED_EVENT_TYPE,
    APPROVAL_DECIDED_EVENT_TYPE,
    APPROVAL_EXPIRED_EVENT_TYPE,
];

fn seconds(stamp: &str) -> Result<i64> {
    parse_canonical_timestamp(stamp)
        .map_err(|error| anyhow!("stored event stamp `{stamp}` is not canonical: {error:#}"))
}

/// Whole seconds the run spent waiting on a person, within `[start, finish]`,
/// and whether an approval was still open at `finish`.
///
/// An approval opens at its request and closes at the earliest decision or
/// expiry stored for the same `approval_id`. One still open counts to
/// `finish`. Overlapping approvals count once.
pub fn paused_seconds(stamps: &[EventStamp], start: i64, finish: i64) -> Result<(u64, bool)> {
    let mut opened: BTreeMap<&str, i64> = BTreeMap::new();
    let mut closed: BTreeMap<&str, i64> = BTreeMap::new();
    for stamp in stamps {
        let Some(approval_id) = stamp.approval_id.as_deref() else {
            continue;
        };
        let at = seconds(&stamp.ts)?;
        match stamp.event_type.as_str() {
            APPROVAL_REQUESTED_EVENT_TYPE => {
                let earliest = opened.entry(approval_id).or_insert(at);
                *earliest = (*earliest).min(at);
            }
            APPROVAL_DECIDED_EVENT_TYPE | APPROVAL_EXPIRED_EVENT_TYPE => {
                let earliest = closed.entry(approval_id).or_insert(at);
                *earliest = (*earliest).min(at);
            }
            _ => {}
        }
    }
    let mut open_at_settle = false;
    let mut intervals = Vec::new();
    for (approval_id, requested) in opened {
        if requested > finish {
            continue;
        }
        let (end, still_open) = match closed.get(approval_id) {
            Some(end) if *end <= finish => (*end, false),
            _ => (finish, true),
        };
        open_at_settle |= still_open;
        let from = requested.max(start);
        let to = end.min(finish);
        if to > from {
            intervals.push((from, to));
        }
    }
    intervals.sort_unstable();
    let mut total = 0_i64;
    let mut reach = i64::MIN;
    for (from, to) in intervals {
        let from = from.max(reach);
        if to > from {
            total += to - from;
        }
        reach = reach.max(to);
    }
    Ok((u64::try_from(total)?, open_at_settle))
}

/// The turn metrics of a run settling at `finished_at`, from the stored
/// events of its thread counted by type and its approval stamps.
///
/// `elapsed_ms` is `finished_at` minus `started_at`, or `created_at` when the
/// thread never recorded a start.
pub fn settled_turn_metrics(
    counts: &BTreeMap<String, u64>,
    pause_stamps: &[EventStamp],
    started_at: &str,
    finished_at: &str,
) -> Result<TurnMetrics> {
    let start = seconds(started_at)?;
    let finish = seconds(finished_at)?;
    let elapsed = u64::try_from((finish - start).max(0))?;
    let (paused, open_at_settle) = paused_seconds(pause_stamps, start, finish)?;
    let counted = |event_type: &str| counts.get(event_type).copied().unwrap_or(0);
    let steps: u64 = STEP_EVENT_TYPES.iter().map(|t| counted(t)).sum();
    let seconds_to_ms = |value: u64| {
        value
            .checked_mul(1000)
            .ok_or_else(|| anyhow!("turn duration overflows milliseconds"))
    };
    Ok(TurnMetrics::new(
        seconds_to_ms(elapsed)?,
        seconds_to_ms(paused)?,
        open_at_settle,
        steps,
        counted(COMPACTION_EVENT_TYPE),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recording_observation::{EXCLUDED_EVENT_TYPES, TYPED_EFFECT_EVENT_TYPES};

    fn stamp(event_type: &str, ts: &str, approval_id: &str) -> EventStamp {
        EventStamp {
            event_type: event_type.to_owned(),
            ts: ts.to_owned(),
            approval_id: Some(approval_id.to_owned()),
        }
    }

    const T0: &str = "2026-12-05T01:00:00Z";
    const T2: &str = "2026-12-05T01:00:02Z";
    const T3: &str = "2026-12-05T01:00:03Z";
    const T10: &str = "2026-12-05T01:00:10Z";

    /// Steps are exactly these two event types. Changing the list changes what
    /// a step means for every reader, so the list is pinned here and in the
    /// documentation, and each member must be a typed action the recording
    /// observation already counts.
    #[test]
    fn the_step_list_is_pinned_and_each_step_is_a_typed_action() {
        assert_eq!(STEP_EVENT_TYPES, ["tool_call_start", "graph_step_started"]);
        for event_type in STEP_EVENT_TYPES {
            assert!(
                TYPED_EFFECT_EVENT_TYPES.contains(event_type),
                "{event_type} is a step but not a typed action"
            );
        }
    }

    /// The compaction event is model-side and excluded from typed actions;
    /// the pause facts are classified too, so a renamed event cannot leave
    /// this module counting something the observation no longer knows.
    #[test]
    fn the_counted_and_pause_event_types_are_classified_by_the_observation() {
        assert_eq!(COMPACTION_EVENT_TYPE, "cognition_compaction");
        assert!(
            EXCLUDED_EVENT_TYPES
                .iter()
                .any(|(event_type, _)| *event_type == COMPACTION_EVENT_TYPE)
        );
        assert_eq!(
            PAUSE_EVENT_TYPES,
            [
                "hosted_session.approval_requested",
                "hosted_approval.decision_reserved",
                "hosted_session.approval_expired",
            ]
        );
        for event_type in PAUSE_EVENT_TYPES {
            assert!(
                TYPED_EFFECT_EVENT_TYPES.contains(event_type)
                    || EXCLUDED_EVENT_TYPES
                        .iter()
                        .any(|(excluded, _)| excluded == event_type),
                "{event_type} is unclassified"
            );
        }
        for delivery in [
            "hosted_approval.delivery_contacting",
            "hosted_approval.delivery_unknown",
            "hosted_approval.delivery_settled",
            "hosted_approval.delivery_expired",
        ] {
            assert!(!PAUSE_EVENT_TYPES.contains(&delivery));
        }
    }

    #[test]
    fn an_approval_gap_of_two_seconds_pauses_for_two_seconds() {
        let stamps = [
            stamp(APPROVAL_REQUESTED_EVENT_TYPE, T0, "a1"),
            stamp(APPROVAL_DECIDED_EVENT_TYPE, T2, "a1"),
        ];
        let start = seconds(T0).unwrap();
        assert_eq!(
            paused_seconds(&stamps, start, seconds(T10).unwrap()).unwrap(),
            (2, false)
        );
    }

    #[test]
    fn an_expiry_ends_the_pause_when_no_decision_came_first() {
        let stamps = [
            stamp(APPROVAL_REQUESTED_EVENT_TYPE, T0, "a1"),
            stamp(APPROVAL_EXPIRED_EVENT_TYPE, T3, "a1"),
        ];
        assert_eq!(
            paused_seconds(&stamps, seconds(T0).unwrap(), seconds(T10).unwrap()).unwrap(),
            (3, false)
        );
        // A decision before the expiry wins; the later expiry fact is not a
        // second pause and does not extend this one.
        let decided_first = [
            stamp(APPROVAL_REQUESTED_EVENT_TYPE, T0, "a1"),
            stamp(APPROVAL_DECIDED_EVENT_TYPE, T2, "a1"),
            stamp(APPROVAL_EXPIRED_EVENT_TYPE, T10, "a1"),
        ];
        assert_eq!(
            paused_seconds(&decided_first, seconds(T0).unwrap(), seconds(T10).unwrap()).unwrap(),
            (2, false)
        );
    }

    #[test]
    fn an_approval_still_open_at_settle_counts_to_the_finish() {
        let stamps = [stamp(APPROVAL_REQUESTED_EVENT_TYPE, T3, "a1")];
        assert_eq!(
            paused_seconds(&stamps, seconds(T0).unwrap(), seconds(T10).unwrap()).unwrap(),
            (7, true)
        );
    }

    /// `delivery_unknown` follows the decision and does not reopen or extend
    /// the pause; with no decision it is not a decision either.
    #[test]
    fn delivery_unknown_does_not_end_or_extend_a_pause() {
        let after_decision = [
            stamp(APPROVAL_REQUESTED_EVENT_TYPE, T0, "a1"),
            stamp(APPROVAL_DECIDED_EVENT_TYPE, T2, "a1"),
            stamp("hosted_approval.delivery_unknown", T10, "a1"),
        ];
        assert_eq!(
            paused_seconds(&after_decision, seconds(T0).unwrap(), seconds(T10).unwrap()).unwrap(),
            (2, false)
        );
        let without_decision = [
            stamp(APPROVAL_REQUESTED_EVENT_TYPE, T0, "a1"),
            stamp("hosted_approval.delivery_unknown", T2, "a1"),
        ];
        assert_eq!(
            paused_seconds(
                &without_decision,
                seconds(T0).unwrap(),
                seconds(T10).unwrap()
            )
            .unwrap(),
            (10, true)
        );
    }

    #[test]
    fn overlapping_approvals_count_once_and_other_ids_do_not_close_a_pause() {
        let stamps = [
            stamp(APPROVAL_REQUESTED_EVENT_TYPE, T0, "a1"),
            stamp(APPROVAL_REQUESTED_EVENT_TYPE, T2, "a2"),
            stamp(APPROVAL_DECIDED_EVENT_TYPE, T3, "a1"),
            stamp(APPROVAL_DECIDED_EVENT_TYPE, T10, "a2"),
        ];
        assert_eq!(
            paused_seconds(&stamps, seconds(T0).unwrap(), seconds(T10).unwrap()).unwrap(),
            (10, false)
        );
    }

    #[test]
    fn no_approval_facts_means_no_pause() {
        assert_eq!(
            paused_seconds(&[], seconds(T0).unwrap(), seconds(T10).unwrap()).unwrap(),
            (0, false)
        );
    }

    #[test]
    fn steps_are_tool_calls_and_graph_steps_only_and_compactions_are_counted() {
        let counts = BTreeMap::from([
            ("tool_call_start".to_owned(), 3),
            ("tool_call_result".to_owned(), 3),
            ("graph_step_started".to_owned(), 2),
            ("graph_step_completed".to_owned(), 2),
            ("cognition_in".to_owned(), 9),
            ("cognition_out".to_owned(), 9),
            ("cognition_compaction".to_owned(), 4),
        ]);
        let metrics = settled_turn_metrics(&counts, &[], T0, T10).unwrap();
        assert_eq!(metrics.steps, 5);
        assert_eq!(metrics.compactions, 4);
        assert_eq!(metrics.elapsed_ms, 10_000);
        assert_eq!(metrics.paused_ms, 0);
        assert!(!metrics.pause_open_at_settle);
        assert_eq!(metrics.checks, None);
        assert_eq!(metrics.checks_reason.as_deref(), Some("check_not_recorded"));
        assert_eq!(metrics.context_left_out, None);
        assert_eq!(
            metrics.context_left_out_reason.as_deref(),
            Some("context_budget_not_reported")
        );
    }

    #[test]
    fn elapsed_is_whole_seconds_times_one_thousand_from_the_start() {
        let metrics = settled_turn_metrics(&BTreeMap::new(), &[], T3, T10).unwrap();
        assert_eq!(metrics.elapsed_ms, 7_000);
    }
}
