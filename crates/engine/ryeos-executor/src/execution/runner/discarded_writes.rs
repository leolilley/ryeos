//! Refuses a run whose file writes its discarded workspace would drop.
//!
//! A run whose project authority discards its workspace at the terminal never
//! folds anything back, so a tool that writes files under the project root
//! loses those writes without a word. This module walks the run's workspace
//! once, compares it with the project tree the run started from, and names
//! every path that was created, changed or deleted. Deleted paths count as
//! lost writes too: the starting file comes back on the next run.
//!
//! The walk only covers a workspace that the process wrote directly. Under
//! enforced isolation the process writes into the backend's own upper layer
//! and leaves the project directory as it found it, so this check cannot see
//! those writes; the caller does not run it there.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use ryeos_state::objects::{ProjectFile, ProjectSnapshotPolicy};
use serde_json::{Value, json};

/// Terminal code of a sourced run that wrote files its workspace discards.
pub(crate) const SOURCED_RUN_DISCARDED_WRITES: &str = "sourced_run_discarded_writes";

/// Terminal code of a run whose discarded-writes check could not be made.
pub(crate) const SOURCED_RUN_WRITE_CHECK_UNOBSERVED: &str = "sourced_run_write_check_unobserved";

/// Paths named in one refusal; the rest are counted.
const MAX_REPORTED_PATHS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ChangeKind {
    Created,
    Changed,
    Deleted,
}

impl ChangeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Changed => "changed",
            Self::Deleted => "deleted",
        }
    }
}

/// Every path the run changed relative to the files it started with.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DiscardedWrites {
    changes: BTreeMap<String, ChangeKind>,
}

impl DiscardedWrites {
    pub(crate) fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    pub(crate) fn paths(&self) -> impl Iterator<Item = (&str, ChangeKind)> {
        self.changes
            .iter()
            .map(|(path, kind)| (path.as_str(), *kind))
    }

    /// The structured failure recorded on the run: the code, the changed
    /// paths (capped, with the count of the rest) and the supported ways to
    /// keep a result.
    pub(crate) fn error_payload(&self) -> Value {
        let total = self.changes.len();
        let listed: Vec<Value> = self
            .paths()
            .take(MAX_REPORTED_PATHS)
            .map(|(path, kind)| json!({ "path": path, "change": kind.as_str() }))
            .collect();
        json!({
            "code": SOURCED_RUN_DISCARDED_WRITES,
            "message": format!(
                "this run wrote {total} project path(s) that its workspace discards; \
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
}

/// The payload of a run whose check could not be made.
pub(crate) fn unobserved_payload(reason: &str) -> Value {
    json!({
        "code": SOURCED_RUN_WRITE_CHECK_UNOBSERVED,
        "message": format!("the run's file writes could not be checked: {reason}"),
    })
}

/// Compare the workspace project directory with the files the run started
/// from. Entries the snapshot policy, the snapshot floor or an operational
/// input shadow leave out of every capture are left out here too.
pub(crate) fn scan_discarded_writes(
    project: &Path,
    baseline: &BTreeMap<String, ProjectFile>,
    policy: &ProjectSnapshotPolicy,
    operational_shadow_paths: &[String],
) -> Result<DiscardedWrites> {
    let matcher = policy.matcher()?;
    let skipped = |rel: &str| {
        ryeos_project_capture::is_operationally_excluded(rel, operational_shadow_paths)
            || ryeos_state::project_sync::is_project_snapshot_floor_excluded(rel)
            || matcher.is_ignored(rel)
    };
    let mut changes = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    let root = lillux::PinnedDirectory::open(project)?
        .ok_or_else(|| anyhow::anyhow!("workspace project directory is missing"))?;
    root.visit_regular_files_bounded(
        lillux::DirectoryTraversalBudget::new(
            ryeos_state::project_sync::MAX_PROJECT_TREE_ENTRIES,
            ryeos_state::project_sync::MAX_PROJECT_TREE_DEPTH,
        ),
        |relative, _is_directory| Ok(skipped(&relative_path(relative)?)),
        |relative, file| {
            let rel = relative_path(relative)?;
            let length = file.metadata()?.len();
            match baseline.get(&rel) {
                None => {
                    changes.insert(rel.clone(), ChangeKind::Created);
                }
                Some(start) if start.size != length => {
                    changes.insert(rel.clone(), ChangeKind::Changed);
                }
                Some(start) => {
                    let (hash, _metadata) =
                        lillux::secure_fs::digest_open_regular_file_stable_exact(&file, length)?;
                    if hash != start.blob_hash {
                        changes.insert(rel.clone(), ChangeKind::Changed);
                    }
                }
            }
            seen.insert(rel);
            Ok(())
        },
    )?;
    for rel in baseline.keys() {
        if !seen.contains(rel) && !skipped(rel) {
            changes.insert(rel.clone(), ChangeKind::Deleted);
        }
    }
    Ok(DiscardedWrites { changes })
}

fn relative_path(relative: &Path) -> Result<String> {
    let value = relative
        .to_str()
        .ok_or_else(|| {
            anyhow::anyhow!("workspace path '{}' is not valid UTF-8", relative.display())
        })?
        .replace('\\', "/");
    ryeos_state::project_sync::validate_safe_relative_path(&value)?;
    Ok(value)
}

/// What a finishing run is judged on.
pub(crate) struct DiscardedRunFacts<'a> {
    pub thread_id: &'a str,
    pub completed: bool,
    pub requires_foldback: bool,
    pub records_terminal_generation: bool,
    pub callback_sealed: bool,
    pub workspace_root: Option<&'a Path>,
    pub pre_tree_hash: Option<&'a str>,
    pub pre_policy_hash: Option<&'a str>,
}

/// The terminal code and structured failure for a completed run that
/// discards its workspace and wrote files there, or for such a run whose
/// writes could not be checked. `None` for every other run.
pub(crate) fn discarded_run_refusal(
    state: &ryeos_app::state::AppState,
    facts: DiscardedRunFacts<'_>,
) -> Option<(&'static str, Value)> {
    let discards =
        facts.requires_foldback && !facts.records_terminal_generation && !facts.callback_sealed;
    if !discards || !facts.completed || state.isolation.is_enforced() {
        return None;
    }
    let checked = match facts.workspace_root {
        Some(root) => check_discarded_run(
            state,
            facts.thread_id,
            root,
            facts.pre_tree_hash,
            facts.pre_policy_hash,
        ),
        None => Err(anyhow::anyhow!("the run has no workspace to walk")),
    };
    match checked {
        Ok(writes) if writes.is_empty() => None,
        Ok(writes) => Some((SOURCED_RUN_DISCARDED_WRITES, writes.error_payload())),
        Err(error) => {
            tracing::error!(
                thread_id = %facts.thread_id,
                error = format!("{error:#}"),
                "discarded-writes check could not be made"
            );
            Some((
                SOURCED_RUN_WRITE_CHECK_UNOBSERVED,
                unobserved_payload(&format!("{error:#}")),
            ))
        }
    }
}

/// Load the starting files and walk the workspace of one discarded run.
fn check_discarded_run(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
    workspace_root: &Path,
    pre_tree_hash: Option<&str>,
    pre_policy_hash: Option<&str>,
) -> Result<DiscardedWrites> {
    let (Some(pre_tree_hash), Some(pre_policy_hash)) = (pre_tree_hash, pre_policy_hash) else {
        anyhow::bail!("the run has no starting project tree to compare against");
    };
    let workspace_id = workspace_root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("execution workspace id is not valid UTF-8"))?;
    let record = state
        .state_store
        .execution_workspace(workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("execution workspace journal row is missing"))?;
    let (shadow_paths, _outputs) =
        crate::execution::admitted_workspace_capture_inputs(state, thread_id, &record)?;
    let closure = {
        let authority = crate::execution::pinned_state_authority(state)?;
        let guard = authority.acquire_shared_guard()?;
        authority.ensure_guard(&guard)?;
        let cas = authority.cas_store()?;
        ryeos_state::project_materialization::VerifiedProjectTreeClosure::load(
            &cas,
            pre_tree_hash,
            pre_policy_hash,
        )?
    };
    let layout =
        ryeos_engine::execution_workspace::WorkspaceLayout::from_root(workspace_root.to_path_buf());
    scan_discarded_writes(
        &layout.project,
        closure.files(),
        closure.policy(),
        &shadow_paths,
    )
    .context("walk the discarded workspace")
}

#[cfg(test)]
mod tests;
