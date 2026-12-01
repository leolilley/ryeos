//! Durable graph nodes that publish a new effect record on every run and
//! never replay one, as the graph runtime recorded it in each run's node
//! receipts.
//!
//! The graph runtime publishes one `graph_node_receipt` thread artifact per
//! committed node step. Its metadata names the graph (`definition_ref`), the
//! node, and the daemon's dispatch evidence for that step. For a durable node
//! (effect class `recorded` or `sealed`) the evidence says whether the step
//! was served from an effect record (a replay) or executed and published a new
//! record (a miss).
//!
//! A (graph, node) is reported when its newest N observed runs were all
//! misses, where N is the signed `never_replayed_after_runs` threshold:
//! - a run observes the node when one of its receipts names the node with
//!   durable dispatch evidence that is a miss or a replay;
//! - a replay (`source: effect_record`) in the window clears the node;
//! - a fold (another run published the same record first) and any other
//!   evidence count as neither: such a run is not observed;
//! - a run with no receipt for the node is not observed either, so a lost or
//!   skipped receipt write never makes a miss;
//! - fewer than N observed runs reports nothing.
//!
//! Receipt writes are best effort in the runtime, so a lost replay receipt can
//! leave older misses in the window. The report is advisory: it says the
//! node's action key likely carries a run-scoped value.
//!
//! The scan is bounded: at most [`MAX_GRAPH_ITEMS`] graph items, at most
//! [`MAX_RUNS_PER_ITEM`] runs of each, newest first, and at most
//! [`MAX_THREADS_LISTED`] graph threads listed. `truncated` says a bound was
//! hit. A row carries only the graph item ref, the node, the counts, the last
//! miss's thread id and its record hash; no result or evidence body is copied.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use ryeos_runtime::callback_contract::{
    RuntimeDispatchEffectClass, RuntimeDispatchEvidence, RuntimeDispatchPublication,
    RuntimeDispatchSource,
};
use ryeos_state::queries::{ThreadListCursor, ThreadListFilter, ThreadSort};

use crate::state_store::StateStore;

pub const REPORT_SCHEMA: &str = "ryeos.graph_replay_report.v1";

/// The signed config item that holds the threshold, relative to a bundle's
/// `config` directory.
pub const CONFIG_PATH: &str = "ryeos/graph/replay-report.yaml";

/// The smallest and largest threshold the loader accepts.
pub const THRESHOLD_MIN: u64 = 2;
pub const THRESHOLD_MAX: u64 = 100;

/// Most distinct graph items the scan reads runs of.
pub const MAX_GRAPH_ITEMS: usize = 32;
/// Most runs of one graph item the scan reads, newest first. It is at least
/// the largest threshold, so any accepted threshold can be met.
pub const MAX_RUNS_PER_ITEM: usize = THRESHOLD_MAX as usize;
/// Most graph threads the scan lists before it stops.
pub const MAX_THREADS_LISTED: usize = 4096;

/// The thread kind a graph run executes under.
const GRAPH_THREAD_KIND: &str = "graph_run";
/// The artifact type the graph runtime publishes for each node receipt.
const GRAPH_NODE_RECEIPT: &str = "graph_node_receipt";
/// Rows read per listing page.
const LIST_PAGE: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayReportConfig {
    #[serde(default, rename = "category")]
    _category: Option<String>,
    #[serde(default, rename = "version")]
    _version: Option<String>,
    #[serde(default, rename = "description")]
    _description: Option<String>,
    never_replayed_after_runs: u64,
}

/// The threshold from the signed config item's body. A value outside
/// [`THRESHOLD_MIN`]..=[`THRESHOLD_MAX`] is refused; there is no default.
pub fn threshold_from_config(value: Value) -> Result<u32> {
    let config: ReplayReportConfig = serde_json::from_value(value)
        .context("the graph replay-report config does not match its shape")?;
    let runs = config.never_replayed_after_runs;
    if !(THRESHOLD_MIN..=THRESHOLD_MAX).contains(&runs) {
        bail!(
            "never_replayed_after_runs is {runs}; it must be between {THRESHOLD_MIN} and {THRESHOLD_MAX}"
        );
    }
    Ok(u32::try_from(runs).expect("bounded threshold fits u32"))
}

/// One durable dispatch a node receipt recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptDispatch {
    pub definition_ref: String,
    pub node: String,
    pub step: u64,
    pub source: RuntimeDispatchSource,
    pub publication: RuntimeDispatchPublication,
    pub record_hash: Option<String>,
}

impl ReceiptDispatch {
    /// The durable dispatch a receipt's metadata records, or `None` when the
    /// receipt names no node, no graph, no dispatch evidence, or a live
    /// dispatch.
    pub fn from_receipt_metadata(metadata: &Value) -> Option<Self> {
        let node = metadata.get("node")?.as_str()?;
        let definition_ref = metadata.get("definition_ref")?.as_str()?;
        let step = metadata.get("step")?.as_u64()?;
        let evidence: RuntimeDispatchEvidence =
            serde_json::from_value(metadata.get("dispatch")?.clone()).ok()?;
        match evidence.effect_class {
            RuntimeDispatchEffectClass::Recorded | RuntimeDispatchEffectClass::Sealed => {}
            RuntimeDispatchEffectClass::Live => return None,
        }
        Some(Self {
            definition_ref: definition_ref.to_owned(),
            node: node.to_owned(),
            step,
            source: evidence.source,
            publication: evidence.publication,
            record_hash: evidence.record_hash,
        })
    }
}

/// One graph run's durable dispatches, as its receipts recorded them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedRun {
    pub thread_id: String,
    pub dispatches: Vec<ReceiptDispatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayReportRow {
    pub graph_item_ref: String,
    pub node: String,
    pub runs_observed: u32,
    pub misses: u32,
    pub last_miss_thread_id: String,
    pub last_record_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphReplayReport {
    pub schema: String,
    pub never_replayed_after_runs: u32,
    pub truncated: bool,
    pub rows: Vec<ReplayReportRow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunClass {
    Replay,
    Miss,
}

#[derive(Default)]
struct NodeWindow {
    observed: u32,
    misses: u32,
    last_miss: Option<(String, Option<String>)>,
}

/// The reported (graph, node) pairs over `runs`, newest run first.
pub fn aggregate(runs: &[ObservedRun], threshold: u32) -> Vec<ReplayReportRow> {
    let mut windows: BTreeMap<(String, String), NodeWindow> = BTreeMap::new();
    for run in runs {
        // One class per (graph, node) per run: a replay anywhere in the run
        // wins, otherwise the latest-step miss.
        let mut per_node: BTreeMap<(&str, &str), (RunClass, u64, Option<&str>)> = BTreeMap::new();
        for dispatch in &run.dispatches {
            let class = match (dispatch.source, dispatch.publication) {
                (RuntimeDispatchSource::EffectRecord, _) => RunClass::Replay,
                (RuntimeDispatchSource::Executed, RuntimeDispatchPublication::Inserted) => {
                    RunClass::Miss
                }
                _ => continue,
            };
            let key = (dispatch.definition_ref.as_str(), dispatch.node.as_str());
            let candidate = (class, dispatch.step, dispatch.record_hash.as_deref());
            per_node
                .entry(key)
                .and_modify(|held| {
                    let replace = match (held.0, class) {
                        (RunClass::Replay, _) => false,
                        (RunClass::Miss, RunClass::Replay) => true,
                        (RunClass::Miss, RunClass::Miss) => dispatch.step > held.1,
                    };
                    if replace {
                        *held = candidate;
                    }
                })
                .or_insert(candidate);
        }
        for ((graph, node), (class, _, record_hash)) in per_node {
            let window = windows
                .entry((graph.to_owned(), node.to_owned()))
                .or_default();
            if window.observed >= threshold {
                continue;
            }
            window.observed += 1;
            if class == RunClass::Miss {
                window.misses += 1;
                if window.last_miss.is_none() {
                    window.last_miss =
                        Some((run.thread_id.clone(), record_hash.map(str::to_owned)));
                }
            }
        }
    }
    windows
        .into_iter()
        .filter(|(_, window)| window.observed == threshold && window.misses == threshold)
        .filter_map(|((graph_item_ref, node), window)| {
            let (last_miss_thread_id, last_record_hash) = window.last_miss?;
            Some(ReplayReportRow {
                graph_item_ref,
                node,
                runs_observed: window.observed,
                misses: window.misses,
                last_miss_thread_id,
                last_record_hash,
            })
        })
        .collect()
}

/// The graph runs the scan reads, chosen newest first within the bounds.
#[derive(Debug, Default)]
pub struct RunSelection {
    runs_per_item: HashMap<String, usize>,
    pub thread_ids: Vec<String>,
    pub truncated: bool,
}

impl RunSelection {
    /// Offer the next listed graph thread, newest first.
    pub fn offer(&mut self, thread_id: &str, item_ref: &str) {
        if let Some(runs) = self.runs_per_item.get_mut(item_ref) {
            if *runs >= MAX_RUNS_PER_ITEM {
                self.truncated = true;
                return;
            }
            *runs += 1;
        } else if self.runs_per_item.len() >= MAX_GRAPH_ITEMS {
            self.truncated = true;
            return;
        } else {
            self.runs_per_item.insert(item_ref.to_owned(), 1);
        }
        self.thread_ids.push(thread_id.to_owned());
    }
}

/// Read the report from the node's thread projection. Only the local
/// configured operator may be served it; the caller checks that first.
pub fn read(store: &StateStore, threshold: u32) -> Result<GraphReplayReport> {
    let filter = ThreadListFilter {
        kind: Some(GRAPH_THREAD_KIND.to_owned()),
        ..Default::default()
    };
    let mut selection = RunSelection::default();
    let mut listed = 0usize;
    let mut cursor: Option<ThreadListCursor> = None;
    loop {
        let page_limit = LIST_PAGE.min(MAX_THREADS_LISTED - listed).max(1);
        let page = store.list_threads_candidate_page(
            page_limit,
            &filter,
            ThreadSort::Newest,
            cursor.as_ref(),
        )?;
        if listed >= MAX_THREADS_LISTED {
            // The probe page only says whether older graph threads exist.
            if !page.is_empty() {
                selection.truncated = true;
            }
            break;
        }
        let full = page.len() == page_limit;
        for row in &page {
            listed += 1;
            // The kind filter matches by substring; keep exact graph runs.
            if row.kind == GRAPH_THREAD_KIND {
                selection.offer(&row.thread_id, &row.item_ref);
            }
        }
        let Some(last) = page.last() else { break };
        cursor = Some(ThreadListCursor::from_position(
            &last.created_at,
            &last.thread_id,
            &last.status,
        ));
        if !full {
            break;
        }
    }

    let mut runs = Vec::with_capacity(selection.thread_ids.len());
    for thread_id in &selection.thread_ids {
        // A run whose artifacts cannot be read is not observed, as a run
        // with no receipt is not.
        let Ok(artifacts) = store.list_thread_artifacts(thread_id) else {
            continue;
        };
        let dispatches = artifacts
            .iter()
            .filter(|artifact| artifact.artifact_type == GRAPH_NODE_RECEIPT)
            .filter_map(|artifact| artifact.metadata.as_ref())
            .filter_map(ReceiptDispatch::from_receipt_metadata)
            .collect();
        runs.push(ObservedRun {
            thread_id: thread_id.clone(),
            dispatches,
        });
    }

    Ok(GraphReplayReport {
        schema: REPORT_SCHEMA.to_owned(),
        never_replayed_after_runs: threshold,
        truncated: selection.truncated,
        rows: aggregate(&runs, threshold),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const GRAPH: &str = "graph:test/recorded";

    fn dispatch(
        node: &str,
        source: RuntimeDispatchSource,
        publication: RuntimeDispatchPublication,
        record: char,
    ) -> ReceiptDispatch {
        ReceiptDispatch {
            definition_ref: GRAPH.to_owned(),
            node: node.to_owned(),
            step: 1,
            source,
            publication,
            record_hash: Some(record.to_string().repeat(64)),
        }
    }

    fn miss(node: &str, record: char) -> ReceiptDispatch {
        dispatch(
            node,
            RuntimeDispatchSource::Executed,
            RuntimeDispatchPublication::Inserted,
            record,
        )
    }

    fn replay(node: &str) -> ReceiptDispatch {
        dispatch(
            node,
            RuntimeDispatchSource::EffectRecord,
            RuntimeDispatchPublication::NotApplicable,
            'f',
        )
    }

    fn fold(node: &str) -> ReceiptDispatch {
        dispatch(
            node,
            RuntimeDispatchSource::Executed,
            RuntimeDispatchPublication::Folded,
            'e',
        )
    }

    fn run(thread_id: &str, dispatches: Vec<ReceiptDispatch>) -> ObservedRun {
        ObservedRun {
            thread_id: thread_id.to_owned(),
            dispatches,
        }
    }

    #[test]
    fn a_recorded_node_that_never_replays_is_reported() {
        // Newest first.
        let runs = vec![
            run("T-3", vec![miss("fetch", 'c')]),
            run("T-2", vec![miss("fetch", 'b')]),
            run("T-1", vec![miss("fetch", 'a')]),
        ];
        let rows = aggregate(&runs, 3);
        assert_eq!(
            rows,
            vec![ReplayReportRow {
                graph_item_ref: GRAPH.to_owned(),
                node: "fetch".to_owned(),
                runs_observed: 3,
                misses: 3,
                last_miss_thread_id: "T-3".to_owned(),
                last_record_hash: Some("c".repeat(64)),
            }]
        );
    }

    #[test]
    fn one_replay_in_the_window_clears_the_node() {
        let runs = vec![
            run("T-3", vec![miss("fetch", 'c')]),
            run("T-2", vec![replay("fetch")]),
            run("T-1", vec![miss("fetch", 'a')]),
        ];
        assert!(aggregate(&runs, 3).is_empty());
        // A replay older than the window does not clear it.
        let runs = vec![
            run("T-4", vec![miss("fetch", 'd')]),
            run("T-3", vec![miss("fetch", 'c')]),
            run("T-2", vec![miss("fetch", 'b')]),
            run("T-1", vec![replay("fetch")]),
        ];
        assert_eq!(aggregate(&runs, 3).len(), 1);
    }

    #[test]
    fn a_fold_neither_counts_nor_clears() {
        // Two misses and a fold: the fold is not a third observed run.
        let runs = vec![
            run("T-3", vec![miss("fetch", 'c')]),
            run("T-2", vec![fold("fetch")]),
            run("T-1", vec![miss("fetch", 'a')]),
        ];
        assert!(aggregate(&runs, 3).is_empty());
        // A third miss reports the node: the fold did not clear it.
        let mut runs = runs;
        runs.push(run("T-0", vec![miss("fetch", '0')]));
        let rows = aggregate(&runs, 3);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].runs_observed, 3);
        assert_eq!(rows[0].misses, 3);
        assert_eq!(rows[0].last_miss_thread_id, "T-3");
    }

    #[test]
    fn fewer_than_n_runs_reports_nothing() {
        let runs = vec![
            run("T-2", vec![miss("fetch", 'b')]),
            run("T-1", vec![miss("fetch", 'a')]),
        ];
        assert!(aggregate(&runs, 3).is_empty());
        assert!(aggregate(&[], 2).is_empty());
    }

    #[test]
    fn a_missing_receipt_neither_reports_nor_counts_toward_n() {
        // T-2 has no receipt for `fetch` (only for another node), and T-1b
        // has no receipt at all: neither run observes `fetch`.
        let runs = vec![
            run("T-3", vec![miss("fetch", 'c')]),
            run("T-2", vec![replay("other")]),
            run("T-1b", Vec::new()),
            run("T-1", vec![miss("fetch", 'a')]),
        ];
        assert!(aggregate(&runs, 3).is_empty());
        // A third miss reports it: the unobserved runs did not break the
        // window either.
        let mut runs = runs;
        runs.push(run("T-0", vec![miss("fetch", '0')]));
        let rows = aggregate(&runs, 3);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].node, "fetch");
        assert_eq!(rows[0].runs_observed, 3);
    }

    #[test]
    fn the_scan_bound_sets_truncated() {
        let mut items = RunSelection::default();
        for index in 0..MAX_GRAPH_ITEMS {
            items.offer(&format!("T-{index}"), &format!("graph:test/g{index}"));
        }
        assert!(!items.truncated);
        items.offer("T-over", "graph:test/one-too-many");
        assert!(items.truncated);
        assert_eq!(items.thread_ids.len(), MAX_GRAPH_ITEMS);

        let mut runs = RunSelection::default();
        for index in 0..MAX_RUNS_PER_ITEM {
            runs.offer(&format!("T-{index}"), GRAPH);
        }
        assert!(!runs.truncated);
        runs.offer("T-over", GRAPH);
        assert!(runs.truncated);
        assert_eq!(runs.thread_ids.len(), MAX_RUNS_PER_ITEM);
    }

    #[test]
    fn the_threshold_outside_its_bound_is_refused_at_load() {
        let config = |runs: u64| {
            json!({
                "category": "ryeos/graph",
                "version": "1.0.0",
                "never_replayed_after_runs": runs,
            })
        };
        for refused in [0, 1, 101] {
            let error = threshold_from_config(config(refused)).unwrap_err();
            assert!(
                format!("{error:#}").contains("between 2 and 100"),
                "{error:#}"
            );
        }
        assert_eq!(threshold_from_config(config(2)).unwrap(), 2);
        assert_eq!(threshold_from_config(config(100)).unwrap(), 100);
        assert!(threshold_from_config(json!({ "category": "ryeos/graph" })).is_err());

        // The shipped item states a threshold inside the bound.
        let shipped: serde_yaml::Value = serde_yaml::from_str(include_str!(
            "../../../../bundles/graph/.ryeos/config/ryeos/graph/replay-report.yaml"
        ))
        .unwrap();
        let shipped = serde_json::to_value(shipped).unwrap();
        assert_eq!(threshold_from_config(shipped).unwrap(), 3);
    }

    #[test]
    fn a_receipt_names_its_durable_dispatch_and_skips_live_ones() {
        let evidence = |effect_class: RuntimeDispatchEffectClass| {
            serde_json::to_value(RuntimeDispatchEvidence {
                source: RuntimeDispatchSource::Executed,
                effect_class,
                action_digest: "a".repeat(64),
                effect_identity: None,
                publication: RuntimeDispatchPublication::Inserted,
                record_hash: Some("b".repeat(64)),
                replayed_from: None,
                result_projection:
                    ryeos_runtime::callback_contract::DispatchResultProjection::DispatchedSubject,
            })
            .unwrap()
        };
        let metadata = json!({
            "node": "fetch",
            "step": 2,
            "definition_ref": GRAPH,
            "graph_run_id": "gr-1",
            "dispatch": evidence(RuntimeDispatchEffectClass::Recorded),
        });
        let parsed = ReceiptDispatch::from_receipt_metadata(&metadata).unwrap();
        assert_eq!(parsed.node, "fetch");
        assert_eq!(parsed.definition_ref, GRAPH);
        assert_eq!(parsed.source, RuntimeDispatchSource::Executed);
        assert_eq!(parsed.publication, RuntimeDispatchPublication::Inserted);
        assert_eq!(parsed.record_hash, Some("b".repeat(64)));

        let mut live = metadata.clone();
        live["dispatch"] = evidence(RuntimeDispatchEffectClass::Live);
        assert!(ReceiptDispatch::from_receipt_metadata(&live).is_none());
        let mut bare = metadata;
        bare.as_object_mut().unwrap().remove("dispatch");
        assert!(ReceiptDispatch::from_receipt_metadata(&bare).is_none());
    }
}
