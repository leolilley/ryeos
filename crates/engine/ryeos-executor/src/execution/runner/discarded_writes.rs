//! Refuses a sourced run that wrote files its private root discards.
//!
//! A sourced tool on a request that only defaulted to the live project runs
//! from a daemon-private scratch root that is discarded when the process
//! ends. Its project writes never reach the live project. The root's
//! inventory is taken once every admitted input is bound and before the
//! process exists; when the whole process tree has settled the same root is
//! inventoried again, and every created, changed or deleted path is named in
//! the refusal. Deleted paths count as lost writes: the admitted file is
//! back on the next run.
//!
//! The check reads the scratch directory itself. Under enforced isolation the
//! backend hands the process that same directory, so the same inventory sees
//! its writes.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::Result;
use ryeos_app::temp_dir_guard::TempDirGuard;
use serde_json::{Value, json};

/// Terminal code of a sourced run that wrote files its root discards.
pub(crate) const SOURCED_RUN_DISCARDED_WRITES: &str = "sourced_run_discarded_writes";

/// Terminal code of a sourced run whose root could not be inventoried.
pub(crate) const SOURCED_RUN_WRITE_CHECK_UNOBSERVED: &str = "sourced_run_write_check_unobserved";

/// Paths named in one refusal; the rest are counted.
const MAX_REPORTED_PATHS: usize = 256;

/// Take the root's inventory before the process exists. A root that cannot
/// be inventoried within the bounds refuses the launch.
pub(crate) fn install_baseline(root: &TempDirGuard) -> Result<()> {
    let bounds = super::INTEGRATION_VIEW_BOUNDS;
    let baseline = root
        .owned_scratch_root()?
        .inventory_tree_bounded(bounds.budget, bounds.max_bytes)
        .map_err(|error| anyhow::anyhow!("inventory the sourced run's private root: {error:#}"))?;
    root.install_prepared_view_baseline(baseline)
}

/// The terminal code and structured failure for a completed run whose private
/// root differs from its baseline, or whose root could not be inventoried.
/// `None` when the run has no baseline, did not complete, is a candidate
/// integration (judged by its own check) or changed nothing.
pub(crate) fn scratch_writes_refusal(
    root: Option<&Arc<TempDirGuard>>,
    completed: bool,
    candidate_integration: bool,
) -> Option<(&'static str, Value)> {
    if !completed || candidate_integration {
        return None;
    }
    let root = root?;
    let baseline = root.prepared_view_baseline()?;
    let bounds = super::INTEGRATION_VIEW_BOUNDS;
    let after = root
        .owned_scratch_root()
        .and_then(|scratch| scratch.inventory_tree_bounded(bounds.budget, bounds.max_bytes));
    match after {
        Ok(after) => {
            let paths = lillux::inventory_differences(baseline, &after);
            if paths.is_empty() {
                return None;
            }
            let created: BTreeSet<&String> = paths
                .iter()
                .filter(|path| !baseline.contains_key(*path))
                .collect();
            let deleted: BTreeSet<&String> = paths
                .iter()
                .filter(|path| !after.contains_key(*path))
                .collect();
            Some((
                SOURCED_RUN_DISCARDED_WRITES,
                error_payload(&paths, &created, &deleted),
            ))
        }
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "the run's file writes could not be checked");
            Some((
                SOURCED_RUN_WRITE_CHECK_UNOBSERVED,
                json!({
                    "code": SOURCED_RUN_WRITE_CHECK_UNOBSERVED,
                    "message": "the run's file writes could not be checked",
                }),
            ))
        }
    }
}

fn error_payload(
    paths: &[String],
    created: &BTreeSet<&String>,
    deleted: &BTreeSet<&String>,
) -> Value {
    let total = paths.len();
    let listed: Vec<Value> = paths
        .iter()
        .take(MAX_REPORTED_PATHS)
        .map(|path| {
            let change = if created.contains(path) {
                "created"
            } else if deleted.contains(path) {
                "deleted"
            } else {
                "changed"
            };
            json!({ "path": path, "change": change })
        })
        .collect();
    json!({
        "code": SOURCED_RUN_DISCARDED_WRITES,
        "message": format!(
            "this run wrote {total} project path(s) that its private workspace discards; \
             keep a result through the return value, a retained project authority, \
             the item-authoring callback, the vault or bundle-event publication"
        ),
        "paths": listed,
        "omitted": total.saturating_sub(MAX_REPORTED_PATHS),
        "total": total,
        "supported_ways": [
            "return value",
            "retained or pinned project authority",
            "item-authoring callback",
            "vault",
            "bundle-event publication",
        ],
    })
}

#[cfg(test)]
mod tests;
