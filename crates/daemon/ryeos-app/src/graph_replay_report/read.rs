//! Reading the report from the node: the signed threshold, the newest graph
//! runs and their per-node receipts.
//!
//! The scan is bounded by two declared fields of the signed configuration: the
//! newest threads looked at, and the newest runs of any one graph judged. A
//! run is a graph run because it carries `graph_node_receipt` artifacts, and
//! its graph is the `definition_ref` those receipts name; no item ref prefix
//! picks it. Each scanned thread's artifacts are read through the store's
//! bounded per-thread listing. A run whose receipts are gone (thread
//! artifacts removed) is unobserved, never a miss.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use ryeos_engine::config_loading::{ConfigLoadContext, ConfigSpec, ResolveMode};
use ryeos_runtime::callback_contract::RuntimeDispatchEvidence;
use serde::Serialize;
use serde_json::Value;

use super::{NeverReplayed, ReplayReportConfig, RunObservation, judge, observe};
use crate::state::AppState;
use crate::state_store::ThreadArtifactRecord;

/// Where the signed threshold lives, under the installed config roots.
pub const CONFIG_PATH: &str = "ryeos/graph/replay-report.yaml";
/// Artifact type of a graph run's per-node receipt.
pub const RECEIPT_ARTIFACT_TYPE: &str = "graph_node_receipt";

/// One graph run's per-node observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphRun {
    pub graph_ref: String,
    pub thread_id: String,
    pub nodes: BTreeMap<String, RunObservation>,
}

/// One reported node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportedNode {
    pub graph: String,
    #[serde(flatten)]
    pub finding: NeverReplayed,
    /// The newest run that published a record for the node.
    pub last_miss_thread: String,
}

/// The report: what was read, and what it names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReplayReport {
    pub never_replayed_after_runs: usize,
    pub max_runs_per_graph: usize,
    pub max_threads_scanned: usize,
    pub threads_scanned: usize,
    pub runs_with_receipts: usize,
    /// Threads whose artifacts could not be read; their runs are unobserved.
    pub unreadable_threads: usize,
    /// Runs whose receipts name no graph; they are unobserved and not judged.
    pub runs_without_graph_name: usize,
    /// Runs whose receipts are gone are unobserved, not misses.
    pub note: &'static str,
    pub nodes: Vec<ReportedNode>,
}

const NOTE: &str = "a run counts only while its node receipts are kept; a run whose receipts were removed is unobserved, never a miss";

/// Fold a run's receipts into one observation per node. A node that ran
/// several times in one run is a replay if any visit replayed, else a miss if
/// any visit published a record, else what the last visit saw.
pub fn run_from_artifacts(thread_id: &str, artifacts: &[ThreadArtifactRecord]) -> GraphRun {
    let mut nodes: BTreeMap<String, RunObservation> = BTreeMap::new();
    let mut graph_ref = String::new();
    for artifact in artifacts {
        if artifact.artifact_type != RECEIPT_ARTIFACT_TYPE {
            continue;
        }
        let Some(metadata) = &artifact.metadata else {
            continue;
        };
        let Some(node) = metadata.get("node").and_then(Value::as_str) else {
            continue;
        };
        if graph_ref.is_empty() {
            if let Some(definition) = metadata.get("definition_ref").and_then(Value::as_str) {
                graph_ref = definition.to_string();
            }
        }
        let dispatch = metadata.get("dispatch").and_then(|value| {
            serde_json::from_value::<RuntimeDispatchEvidence>(value.clone()).ok()
        });
        let seen = observe(dispatch.as_ref());
        let entry = nodes
            .entry(node.to_string())
            .or_insert(RunObservation::Unobserved);
        *entry = combine(*entry, seen);
    }
    GraphRun {
        graph_ref,
        thread_id: thread_id.to_string(),
        nodes,
    }
}

fn combine(held: RunObservation, seen: RunObservation) -> RunObservation {
    use RunObservation::{Folded, Miss, Replay, Unobserved};
    match (held, seen) {
        (Replay, _) | (_, Replay) => Replay,
        (Miss, _) | (_, Miss) => Miss,
        (Folded, _) | (_, Folded) => Folded,
        (Unobserved, Unobserved) => Unobserved,
    }
}

/// Judge every node of every graph. `runs_newest_first` is in thread order,
/// newest first; only the newest `max_runs_per_graph` runs of a graph count.
pub fn judge_runs(
    runs_newest_first: &[GraphRun],
    config: &ReplayReportConfig,
) -> Vec<ReportedNode> {
    let mut by_graph: BTreeMap<&str, Vec<&GraphRun>> = BTreeMap::new();
    for run in runs_newest_first {
        let runs = by_graph.entry(run.graph_ref.as_str()).or_default();
        if runs.len() < config.max_runs_per_graph() {
            runs.push(run);
        }
    }
    let mut reported = Vec::new();
    for (graph, runs) in by_graph {
        let mut nodes: BTreeMap<&str, Vec<(RunObservation, &str)>> = BTreeMap::new();
        for run in &runs {
            for (node, observation) in &run.nodes {
                nodes
                    .entry(node.as_str())
                    .or_default()
                    .push((*observation, run.thread_id.as_str()));
            }
        }
        for (node, history) in nodes {
            let observations: Vec<RunObservation> = history
                .iter()
                .map(|(observation, _)| *observation)
                .collect();
            let Some(finding) = judge(node, &observations, config) else {
                continue;
            };
            let last_miss_thread = history
                .iter()
                .find(|(observation, _)| *observation == RunObservation::Miss)
                .map(|(_, thread)| (*thread).to_string())
                .unwrap_or_default();
            reported.push(ReportedNode {
                graph: graph.to_string(),
                finding,
                last_miss_thread,
            });
        }
    }
    reported
}

/// The signed threshold, refused when the item is absent, untrusted or invalid.
pub fn load_config(state: &AppState) -> Result<ReplayReportConfig> {
    let engine = &state.engine;
    let roots = engine.resolution_roots(
        None,
        ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
        ),
    );
    let context = ConfigLoadContext {
        roots: &roots,
        parsers: &engine.parser_dispatcher,
        kinds: &engine.kinds,
        trust_store: &engine.trust_store,
        project_authority: None,
    };
    let resolved = ryeos_engine::config_loading::resolve_config_spec(
        &ConfigSpec {
            path: CONFIG_PATH.to_string(),
            mode: ResolveMode::FirstMatch,
        },
        &context,
    )
    .context("resolve the replay report configuration")?;
    let layer = resolved
        .layers
        .first()
        .context("the replay report configuration is not installed")?;
    let value =
        ryeos_engine::config_loading::load_and_verify_trusted_config_file(&layer.path, &context)
            .context("the replay report configuration is untrusted")?;
    let text = serde_yaml::to_string(&value)?;
    ReplayReportConfig::from_yaml(&text).map_err(|refusal| anyhow::anyhow!("{refusal}"))
}

/// Read the report from this node's threads.
pub fn read(state: &AppState) -> Result<ReplayReport> {
    let config = load_config(state)?;
    let threads = state
        .state_store
        .list_threads_filtered(config.max_threads_scanned(), None)?;
    let mut runs = Vec::new();
    let mut unreadable_threads = 0;
    for thread in &threads {
        let Ok(artifacts) = state.state_store.list_thread_artifacts(&thread.thread_id) else {
            unreadable_threads += 1;
            continue;
        };
        let run = run_from_artifacts(&thread.thread_id, &artifacts);
        if !run.nodes.is_empty() {
            runs.push(run);
        }
    }
    Ok(build_report(
        &config,
        threads.len(),
        unreadable_threads,
        &runs,
    ))
}

/// The report for runs already read, echoing the bounds it was judged under.
pub fn build_report(
    config: &ReplayReportConfig,
    threads_scanned: usize,
    unreadable_threads: usize,
    runs: &[GraphRun],
) -> ReplayReport {
    // A run whose receipts name no graph cannot be attributed to one; it is
    // unobserved, counted, and never judged under an empty name.
    let named: Vec<GraphRun> = runs
        .iter()
        .filter(|run| !run.graph_ref.is_empty())
        .cloned()
        .collect();
    ReplayReport {
        never_replayed_after_runs: config.runs(),
        max_runs_per_graph: config.max_runs_per_graph(),
        max_threads_scanned: config.max_threads_scanned(),
        threads_scanned,
        runs_with_receipts: runs.len(),
        unreadable_threads,
        runs_without_graph_name: runs.len() - named.len(),
        note: NOTE,
        nodes: judge_runs(&named, config),
    }
}

#[cfg(test)]
mod tests;
