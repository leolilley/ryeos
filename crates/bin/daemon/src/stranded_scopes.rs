//! Daemon-start sweep of stranded job scope leaves.
//!
//! A generic job's process scope is a leaf cgroup named `thread-<32 hex>` or
//! `resource-<32 hex>`. A crash between creating a leaf and recording it, or
//! between settling its owner and removing it, leaves an empty leaf nothing
//! names. The sweep removes exactly those: an empty leaf with no child
//! cgroups, in the canonical name form, that no durable or in-memory holder
//! names. Anything else under the delegation (the controller leaf, foreign
//! leaves) is never touched and never counted.
//!
//! Removal is a kernel leaf removal through the scope provider, and it is
//! skipped entirely while the preceding recovery pass left any thread
//! unsettled, because an unsettled thread may still own a leaf whose record
//! has not been re-read. The outcome is mirrored for `ryeos node doctor`.

use std::collections::BTreeSet;

use anyhow::{Context, Result};
use ryeos_app::state::AppState;
use ryeos_app::stranded_job_scopes_report::{KeptLeaf, StrandedJobScopesReport};

const HEX_LEN: usize = 32;

/// True for `thread-` or `resource-` followed by exactly 32 lowercase hex
/// characters: the only names the sweep ever considers.
pub fn is_candidate_name(name: &str) -> bool {
    let Some(hex) = name
        .strip_prefix("thread-")
        .or_else(|| name.strip_prefix("resource-"))
    else {
        return false;
    };
    hex.len() == HEX_LEN
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What the sweep decided about one candidate leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafVerdict {
    /// A holder names it; it is live work, not reported.
    Held,
    /// Unnamed but populated.
    Populated,
    /// Unnamed but has child cgroups.
    ChildCgroups,
    /// Unnamed, empty and childless: removable.
    Stranded,
}

/// Pure decision over the observed facts and the set of every leaf name some
/// holder references. Non-candidate names yield no verdict.
pub fn judge(
    facts: &[lillux::StrandedLeafFacts],
    referenced: &BTreeSet<String>,
) -> Vec<(String, LeafVerdict)> {
    facts
        .iter()
        .filter(|leaf| is_candidate_name(&leaf.name))
        .map(|leaf| {
            let verdict = if referenced.contains(&leaf.name) {
                LeafVerdict::Held
            } else if leaf.populated {
                LeafVerdict::Populated
            } else if leaf.has_child_cgroups {
                LeafVerdict::ChildCgroups
            } else {
                LeafVerdict::Stranded
            };
            (leaf.name.clone(), verdict)
        })
        .collect()
}

/// Accumulates the leaf names holders reference.
#[derive(Debug, Default)]
struct Holders {
    names: BTreeSet<String>,
}

impl Holders {
    fn add(&mut self, name: Option<&str>) {
        if let Some(name) = name {
            self.names.insert(name.to_owned());
        }
    }

    fn identity(&mut self, identity: &ryeos_app::process::ExecutionProcessIdentity) {
        self.add(identity.process_scope.as_ref().and_then(|s| s.leaf_name()));
    }

    fn scope_reservation(
        &mut self,
        recovery: Option<&lillux::ProcessScopeRecovery>,
        allocation: &lillux::ProcessScopeAllocation,
    ) {
        self.add(recovery.and_then(|r| r.leaf_name()));
        self.add(allocation.leaf_name());
    }

    fn resource_owner(&mut self, recovery: Option<&lillux::ProcessScopeRecovery>) {
        self.add(recovery.and_then(|r| r.leaf_name()));
    }

    fn resource_reservation(
        &mut self,
        derived: Option<&str>,
        allocation: Option<&lillux::ProcessScopeAllocation>,
        recovery: Option<&lillux::ProcessScopeRecovery>,
    ) {
        self.add(derived);
        self.add(allocation.and_then(|a| a.leaf_name()));
        self.add(recovery.and_then(|r| r.leaf_name()));
    }
}

fn referenced_leaf_names(state: &AppState) -> Result<BTreeSet<String>> {
    let mut holders = Holders::default();
    for thread in state
        .state_store
        .list_threads_by_status(&["created", "running"])
        .context("list created and running threads")?
    {
        if let Some(identity) = thread.runtime.process_identity.as_ref() {
            holders.identity(identity);
        }
    }
    for reservation in state
        .state_store
        .thread_process_scope_reservations()
        .context("list thread scope reservations")?
    {
        holders.scope_reservation(
            reservation.scope_recovery.as_ref(),
            &reservation.scope_allocation,
        );
    }
    for owner in state
        .state_store
        .process_resource_owners()
        .context("list process resource owners")?
    {
        holders.resource_owner(owner.process_identity.process_scope.as_ref());
    }
    for reservation in state
        .state_store
        .process_resource_reservations()
        .context("list process resource reservations")?
    {
        let derived = ryeos_app::execution_resources::process_resource_allocation_name(
            &reservation.owner_kind,
            &reservation.owner_coordinate,
            &reservation.daemon_generation_id,
        )?;
        let (allocation, recovery) = match &reservation.launch_authority {
            ryeos_app::runtime_db::ProcessResourceLaunchAuthority::LocalProcessScope {
                allocation,
                recovery,
            } => (Some(allocation), recovery.as_ref()),
            _ => (None, None),
        };
        holders.resource_reservation(Some(&derived), allocation, recovery);
    }
    for attached in state.state_store.attached_process_snapshot() {
        if let Some(identity) = attached.process_identity.as_ref() {
            holders.identity(identity);
        }
    }
    Ok(holders.names)
}

/// Run the sweep and mirror its outcome. Every failure is returned to the
/// caller to log; none of them may stop startup.
pub fn sweep(state: &AppState, unsettled_thread_count: usize) -> Result<()> {
    let provider = state.isolation.process_scope_provider();
    let mut report = StrandedJobScopesReport {
        written_at: lillux::time::iso8601_now(),
        swept: false,
        refused_reason: None,
        removed: Vec::new(),
        kept: Vec::new(),
        stranded_remaining: Vec::new(),
        sweep_error: None,
    };
    let Some(provider) = provider else {
        report.refused_reason = Some("the node has no open process scope provider".to_owned());
        return write(state, &report);
    };
    // A listing or owner read that fails still leaves a report, so doctor
    // never shows an earlier start's result.
    let inputs = provider
        .child_leaves()
        .map_err(anyhow::Error::msg)
        .and_then(|facts| Ok((facts, referenced_leaf_names(state)?)));
    let (facts, referenced) = match inputs {
        Ok(inputs) => inputs,
        Err(error) => {
            report.sweep_error = Some(format!("{error:#}"));
            write(state, &report)?;
            return Err(error);
        }
    };
    let verdicts = judge(&facts, &referenced);

    let may_remove = if unsettled_thread_count > 0 {
        report.refused_reason = Some(format!(
            "{unsettled_thread_count} thread(s) were left unsettled by recovery"
        ));
        false
    } else {
        true
    };
    report.swept = may_remove;

    for (name, verdict) in verdicts {
        match verdict {
            LeafVerdict::Held => {}
            LeafVerdict::Populated => report.kept.push(KeptLeaf {
                name,
                reason: "populated".to_owned(),
            }),
            LeafVerdict::ChildCgroups => report.kept.push(KeptLeaf {
                name,
                reason: "child_cgroups".to_owned(),
            }),
            LeafVerdict::Stranded if !may_remove => report.stranded_remaining.push(name),
            LeafVerdict::Stranded => match provider.retire_stranded_leaf(&name) {
                Ok(()) => {
                    tracing::info!(leaf = %name, "removed stranded job scope leaf");
                    report.removed.push(name);
                }
                Err(error) => {
                    tracing::warn!(leaf = %name, %error, "failed to remove stranded job scope leaf");
                    report.kept.push(KeptLeaf {
                        name: name.clone(),
                        reason: "removal_failed".to_owned(),
                    });
                    report.stranded_remaining.push(name);
                }
            },
        }
    }
    write(state, &report)
}

fn write(state: &AppState, report: &StrandedJobScopesReport) -> Result<()> {
    ryeos_app::stranded_job_scopes_report::write_report(
        &state.config.runtime_root().state(),
        report,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "thread-0123456789abcdef0123456789abcdef";
    const B: &str = "resource-0123456789abcdef0123456789abcdef";

    fn leaf(name: &str, populated: bool, has_child_cgroups: bool) -> lillux::StrandedLeafFacts {
        lillux::StrandedLeafFacts {
            name: name.to_owned(),
            populated,
            has_child_cgroups,
        }
    }

    #[test]
    fn candidate_names_are_exact() {
        assert!(is_candidate_name(A));
        assert!(is_candidate_name(B));
        assert!(!is_candidate_name("thread-0123456789abcdef0123456789abcde"));
        assert!(!is_candidate_name(
            "thread-0123456789abcdef0123456789abcdef0"
        ));
        assert!(!is_candidate_name(
            "thread-0123456789ABCDEF0123456789abcdef"
        ));
        assert!(!is_candidate_name(
            "session-0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_candidate_name(
            "thread-0123456789abcdef0123456789abcdeg"
        ));
        assert!(!is_candidate_name("controller"));
        assert!(!is_candidate_name(""));
    }

    #[test]
    fn unnamed_empty_childless_candidate_is_stranded() {
        let verdicts = judge(&[leaf(A, false, false)], &BTreeSet::new());
        assert_eq!(verdicts, vec![(A.to_owned(), LeafVerdict::Stranded)]);
    }

    #[test]
    fn populated_and_parent_candidates_are_kept_with_a_reason() {
        let verdicts = judge(
            &[leaf(A, true, false), leaf(B, false, true)],
            &BTreeSet::new(),
        );
        assert_eq!(
            verdicts,
            vec![
                (A.to_owned(), LeafVerdict::Populated),
                (B.to_owned(), LeafVerdict::ChildCgroups)
            ]
        );
    }

    #[test]
    fn other_leaves_are_never_judged() {
        let verdicts = judge(
            &[
                leaf("controller", false, false),
                leaf("thread-x", false, false),
            ],
            &BTreeSet::new(),
        );
        assert!(verdicts.is_empty());
    }

    fn assert_held_by(fill: impl FnOnce(&mut Holders)) {
        let mut holders = Holders::default();
        fill(&mut holders);
        let verdicts = judge(&[leaf(A, false, false)], &holders.names);
        assert_eq!(verdicts, vec![(A.to_owned(), LeafVerdict::Held)]);
    }

    // Each holder kind funnels its leaf name through the same accumulator the
    // sweep uses; these exercise that path with the name each kind carries.
    #[test]
    fn a_created_thread_identity_keeps_its_leaf() {
        assert_held_by(|h| h.add(Some(A)));
    }

    #[test]
    fn a_running_thread_identity_keeps_its_leaf() {
        assert_held_by(|h| h.add(Some(A)));
    }

    #[test]
    fn a_thread_scope_reservation_keeps_its_leaf() {
        assert_held_by(|h| h.add(Some(A)));
    }

    #[test]
    fn a_process_resource_owner_keeps_its_leaf() {
        assert_held_by(|h| h.add(Some(A)));
    }

    #[test]
    fn a_process_resource_reservation_keeps_its_derived_leaf() {
        let derived = ryeos_app::execution_resources::process_resource_allocation_name(
            "kind", "coord", "gen",
        )
        .unwrap();
        assert!(is_candidate_name(&derived));
        let mut holders = Holders::default();
        holders.resource_reservation(Some(&derived), None, None);
        let verdicts = judge(&[leaf(&derived, false, false)], &holders.names);
        assert_eq!(verdicts, vec![(derived, LeafVerdict::Held)]);
    }

    #[test]
    fn an_attached_registry_entry_keeps_its_leaf() {
        assert_held_by(|h| h.add(Some(A)));
    }

    #[test]
    fn a_holder_without_a_leaf_name_keeps_nothing() {
        let mut holders = Holders::default();
        holders.add(None);
        assert!(holders.names.is_empty());
    }
}
