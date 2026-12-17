//! Which recorded graph nodes never replay.
//!
//! A recorded or sealed node whose action key carries a run-scoped value
//! publishes a new durable record on every run and so never replays. The
//! graph run's per-node receipt already carries the daemon's dispatch
//! evidence, so the report reads receipts rather than records: a record is
//! shared by every node that reaches the same behavioural identity and names
//! none of them.
//!
//! The window is bounded by how long thread artifacts are kept. A run whose
//! receipts are gone is unobserved, never a miss. The retention caps on stored
//! records are not this report's bound: a record pruned before it replays is
//! outside what it can see.

use ryeos_runtime::callback_contract::{
    RuntimeDispatchEffectClass, RuntimeDispatchEvidence, RuntimeDispatchPublication,
    RuntimeDispatchSource,
};
use serde::Deserialize;

/// Refusal code for a threshold the signed configuration does not carry.
pub const THRESHOLD_MISSING: &str = "replay_report_threshold_missing";
/// Refusal code for a threshold of fewer than two runs.
pub const THRESHOLD_BELOW_TWO: &str = "replay_report_threshold_below_two";
/// Refusal code for a scan bound the signed configuration does not carry or
/// that is zero.
pub const BOUND_MISSING: &str = "replay_report_bound_missing";
/// Refusal code for a per-graph window smaller than the threshold: the
/// threshold could never be met.
pub const WINDOW_BELOW_THRESHOLD: &str = "replay_report_window_below_threshold";
/// Refusal code for a configuration that does not parse.
pub const CONFIG_UNREADABLE: &str = "replay_report_config_unreadable";

/// A refused configuration: a stable code and a sentence for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigRefusal {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for ConfigRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

/// The signed configuration of the report. The threshold has no code default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayReportConfig {
    never_replayed_after_runs: u32,
    max_runs_per_graph: u32,
    max_threads_scanned: u32,
}

#[derive(Debug, Deserialize)]
struct RawConfig {
    #[serde(default)]
    never_replayed_after_runs: Option<u64>,
    #[serde(default)]
    max_runs_per_graph: Option<u64>,
    #[serde(default)]
    max_threads_scanned: Option<u64>,
}

impl ReplayReportConfig {
    /// Read the configuration item's text. An absent threshold is refused, and
    /// so is one below two: a single run cannot show that a node never replays.
    pub fn from_yaml(text: &str) -> Result<Self, ConfigRefusal> {
        let raw: RawConfig = serde_yaml::from_str(text).map_err(|error| ConfigRefusal {
            code: CONFIG_UNREADABLE,
            message: format!("the replay report configuration does not parse: {error}"),
        })?;
        let Some(runs) = raw.never_replayed_after_runs else {
            return Err(ConfigRefusal {
                code: THRESHOLD_MISSING,
                message: "`never_replayed_after_runs` is not set; there is no default".to_string(),
            });
        };
        if runs < 2 {
            return Err(ConfigRefusal {
                code: THRESHOLD_BELOW_TWO,
                message: format!(
                    "`never_replayed_after_runs` is {runs}; one run cannot show a node never replays, so it must be at least 2"
                ),
            });
        }
        let never_replayed_after_runs = u32::try_from(runs).map_err(|_| ConfigRefusal {
            code: CONFIG_UNREADABLE,
            message: format!("`never_replayed_after_runs` ({runs}) is too large"),
        })?;
        let bound = |name: &str, value: Option<u64>| -> Result<u32, ConfigRefusal> {
            match value {
                None | Some(0) => Err(ConfigRefusal {
                    code: BOUND_MISSING,
                    message: format!("`{name}` is not set or is zero; there is no default"),
                }),
                Some(value) => u32::try_from(value).map_err(|_| ConfigRefusal {
                    code: CONFIG_UNREADABLE,
                    message: format!("`{name}` ({value}) is too large"),
                }),
            }
        };
        let max_runs_per_graph = bound("max_runs_per_graph", raw.max_runs_per_graph)?;
        let max_threads_scanned = bound("max_threads_scanned", raw.max_threads_scanned)?;
        if max_runs_per_graph < never_replayed_after_runs {
            return Err(ConfigRefusal {
                code: WINDOW_BELOW_THRESHOLD,
                message: format!(
                    "`max_runs_per_graph` ({max_runs_per_graph}) is smaller than `never_replayed_after_runs` ({never_replayed_after_runs}), so no node could ever be reported"
                ),
            });
        }
        Ok(Self {
            never_replayed_after_runs,
            max_runs_per_graph,
            max_threads_scanned,
        })
    }

    /// The newest runs of one graph the judgement considers.
    pub fn max_runs_per_graph(&self) -> usize {
        self.max_runs_per_graph as usize
    }

    /// The newest threads the scan looks at, over every graph.
    pub fn max_threads_scanned(&self) -> usize {
        self.max_threads_scanned as usize
    }

    /// How many observed runs in a row must all have missed.
    pub fn runs(&self) -> usize {
        self.never_replayed_after_runs as usize
    }
}

/// What one run's receipt says about one node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunObservation {
    /// A new durable record was published: the key was not seen before.
    Miss,
    /// The node's result was substituted from a durable record.
    Replay,
    /// Another run published the same key first. Neither a miss nor a replay.
    Folded,
    /// No receipt, no dispatch evidence, or a live node. Never a miss.
    Unobserved,
}

/// Classify one node's dispatch evidence from a run's receipt.
pub fn observe(dispatch: Option<&RuntimeDispatchEvidence>) -> RunObservation {
    let Some(evidence) = dispatch else {
        return RunObservation::Unobserved;
    };
    if matches!(evidence.effect_class, RuntimeDispatchEffectClass::Live) {
        return RunObservation::Unobserved;
    }
    use RuntimeDispatchPublication as Publication;
    use RuntimeDispatchSource as Source;
    // Every pair is named, so a variant added to either enum fails to compile
    // until it is classified here.
    match (evidence.source, evidence.publication) {
        (Source::EffectRecord, Publication::NotApplicable)
        | (Source::EffectRecord, Publication::Inserted)
        | (Source::EffectRecord, Publication::Folded) => RunObservation::Replay,
        (Source::Executed, Publication::Inserted) => RunObservation::Miss,
        (Source::Executed, Publication::Folded) => RunObservation::Folded,
        (Source::Executed, Publication::NotApplicable)
        | (Source::ExecutionCache, Publication::NotApplicable)
        | (Source::ExecutionCache, Publication::Inserted)
        | (Source::ExecutionCache, Publication::Folded) => RunObservation::Unobserved,
    }
}

/// A node the report names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct NeverReplayed {
    pub node: String,
    pub runs_observed: usize,
    pub misses: usize,
}

/// Judge one node from its runs, newest first. Unobserved and folded runs are
/// skipped, not counted. The node is reported only when the newest `n`
/// observed runs were all misses; fewer than `n` observed runs reports
/// nothing, and any replay among them clears it.
pub fn judge(
    node: &str,
    runs_newest_first: &[RunObservation],
    config: &ReplayReportConfig,
) -> Option<NeverReplayed> {
    let window: Vec<RunObservation> = runs_newest_first
        .iter()
        .copied()
        .filter(|run| matches!(run, RunObservation::Miss | RunObservation::Replay))
        .take(config.runs())
        .collect();
    if window.len() < config.runs() || window.contains(&RunObservation::Replay) {
        return None;
    }
    Some(NeverReplayed {
        node: node.to_string(),
        runs_observed: window.len(),
        misses: window.len(),
    })
}

pub mod read;

#[cfg(test)]
mod tests;
