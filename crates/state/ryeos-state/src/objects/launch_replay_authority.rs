//! The launch authority as a replay identity: what a stored answer may be
//! reused under. Budget identifiers name one launch's reservation owners and
//! do not change the answer, so they never take part; the accounting authority
//! that remains is the financial site, the ledger generation and whether a
//! narrower directive scope exists.
use serde::Serialize;

use super::ExecutionLaunchDriver;
use super::ExecutionLifecycleAuthority;
use super::ExecutionProjectAuthority;
use super::WorkspaceGenerationPair;
use super::admitted_launch_capsule::{
    AdmittedAccountingScope, AdmittedExecutionClosure, AdmittedLaunchArtifactIdentity,
    AdmittedLaunchAuthority, ThreadWorkloadCeiling,
};

/// The accounting authority a replay identity keeps, the one projection both
/// the product-build reuse digest and the dispatch-effect digest use.
#[derive(Serialize)]
pub(super) struct ReplayAccountingAuthority<'a> {
    budget_authority_site_id: &'a str,
    ledger_epoch: u64,
    directive_budget_scope_present: bool,
}

pub(super) fn replay_accounting_authority(
    scope: &AdmittedAccountingScope,
) -> ReplayAccountingAuthority<'_> {
    let AdmittedAccountingScope {
        budget_authority_site_id,
        ledger_epoch,
        execution_budget_id: _,
        directive_budget_id,
    } = scope;
    ReplayAccountingAuthority {
        budget_authority_site_id,
        ledger_epoch: *ledger_epoch,
        directive_budget_scope_present: directive_budget_id.is_some(),
    }
}

/// What every replay identity keeps of a launch authority, written once: the
/// program, material, project and permission fields, with the accounting
/// authority projected above. A field this leaves out is left out of both the
/// product-build reuse digest and the dispatch-effect digest.
#[derive(Serialize)]
pub(super) struct ReplayCore<'a> {
    exact_program_hash: &'a str,
    project_authority: &'a ExecutionProjectAuthority,
    lifecycle_authority: &'a ExecutionLifecycleAuthority,
    launch_driver: &'a ExecutionLaunchDriver,
    artifact_identity: &'a AdmittedLaunchArtifactIdentity,
    execution_closure: &'a AdmittedExecutionClosure,
    accounting_authority: Option<ReplayAccountingAuthority<'a>>,
    thread_ceiling: &'a ThreadWorkloadCeiling,
    effective_caps: &'a [String],
    parent_delegation_caps: &'a Option<Vec<String>>,
    runtime_ref: &'a str,
    executor_ref: &'a str,
}

impl AdmittedLaunchAuthority {
    /// The shared part of every replay identity, and the workspace input,
    /// which the two digests treat differently: the product-build digest
    /// refuses a launch that carries one, the dispatch-effect digest keeps it
    /// exact.
    pub(super) fn replay_core(&self) -> (ReplayCore<'_>, &Option<WorkspaceGenerationPair>) {
        // Exhaustive destructuring makes a new authority field a compile-time
        // review requirement instead of a silent omission from replay.
        let Self {
            exact_program_hash,
            project_authority,
            lifecycle_authority,
            launch_driver,
            artifact_identity,
            execution_closure,
            accounting_scope,
            thread_ceiling,
            workspace_input,
            // Lineage: which run evaluated this launch. It is ancestry, not
            // authority; who asked stays in the key through the caller
            // authority, so a recorded answer is reused across it only for the
            // same caller.
            evaluator_origin_chain: _,
            effective_caps,
            parent_delegation_caps,
            runtime_ref,
            executor_ref,
        } = self;
        (
            ReplayCore {
                exact_program_hash,
                project_authority,
                lifecycle_authority,
                launch_driver,
                artifact_identity,
                execution_closure,
                accounting_authority: accounting_scope.as_ref().map(replay_accounting_authority),
                thread_ceiling,
                effective_caps,
                parent_delegation_caps,
                runtime_ref,
                executor_ref,
            },
            workspace_input,
        )
    }

    /// The digest a dispatch effect's subject carries. It differs from
    /// `digest()` in the accounting authority and in leaving out the
    /// evaluator's lineage; every other field, workspace input included, stays
    /// exact. Never a substitute for `digest()` in recovery or payment
    /// settlement.
    pub fn replay_digest(&self) -> anyhow::Result<String> {
        self.validate()?;
        #[derive(Serialize)]
        struct Replay<'a> {
            schema: &'static str,
            #[serde(flatten)]
            core: ReplayCore<'a>,
            workspace_input: &'a Option<WorkspaceGenerationPair>,
        }
        let (core, workspace_input) = self.replay_core();
        super::canonical_value_digest(&serde_json::to_value(Replay {
            schema: "ryeos.dispatch_effect.launch_authority_replay.v1",
            core,
            workspace_input,
        })?)
    }
}
