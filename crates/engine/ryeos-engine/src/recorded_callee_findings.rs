//! Compile-time findings about the callees of recorded graph nodes.
//!
//! A recorded node replays its stored result and executes nothing, so a callee
//! that declares writes beyond its result is refused at dispatch. This reads
//! each directly named callee's own declaration earlier, as advice only: the
//! dispatch refusal stays the decision.

use ryeos_handler_protocol::RecordedCallee;

use crate::canonical_ref::CanonicalRef;
use crate::effective_program::EffectiveValidationSuccess;
use crate::engine::Engine;
use crate::item_resolution::ResolutionRoots;
use crate::kind_registry::{ProjectedWorkspaceAccess, WorkspaceAccess};

/// Code of a finding for a callee that declares a shared, writable workspace.
pub const RECORDED_NODE_CALLEE_DECLARES_WRITES: &str = "recorded_node_callee_declares_writes";
/// Code of a finding for a callee that could not be read at compile time.
pub const RECORDED_NODE_CALLEE_UNRESOLVED: &str = "recorded_node_callee_unresolved";

/// One advisory finding. It never changes a validation digest or the
/// authorizations a program carries.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EffectiveFinding {
    pub code: String,
    pub node: String,
    pub callee_ref: String,
    pub detail: String,
}

impl Engine {
    /// Findings for the callees a validator named for recorded nodes. Reads
    /// only each direct callee's own declaration, through its kind's
    /// projection; a callee is never walked into.
    pub fn recorded_callee_findings(
        &self,
        roots: &ResolutionRoots,
        validation: &EffectiveValidationSuccess,
    ) -> Vec<EffectiveFinding> {
        validation
            .recorded_callees()
            .iter()
            .filter_map(|callee| self.recorded_callee_finding(roots, callee))
            .collect()
    }

    fn recorded_callee_finding(
        &self,
        roots: &ResolutionRoots,
        callee: &RecordedCallee,
    ) -> Option<EffectiveFinding> {
        let finding = |code: &str, detail: String| EffectiveFinding {
            code: code.to_string(),
            node: callee.node.clone(),
            callee_ref: callee.callee_ref.clone(),
            detail,
        };
        let canonical = match CanonicalRef::parse(&callee.callee_ref) {
            Ok(canonical) => canonical,
            Err(error) => {
                return Some(finding(
                    RECORDED_NODE_CALLEE_UNRESOLVED,
                    format!("the callee ref could not be read at compile time: {error}"),
                ));
            }
        };
        let resolved = match crate::resolution::run_resolution_pipeline(
            &canonical,
            &self.kinds,
            &self.parser_dispatcher,
            roots,
            &self.trust_store,
            &self.composers,
        ) {
            Ok(resolved) => resolved,
            Err(error) => {
                return Some(finding(
                    RECORDED_NODE_CALLEE_UNRESOLVED,
                    format!(
                        "the callee could not be resolved at compile time ({error}); the node may still run if the item exists when it dispatches"
                    ),
                ));
            }
        };
        let execution = self
            .kinds
            .get(&canonical.kind)
            .and_then(|schema| schema.execution.as_ref())?;
        match execution.project_workspace_access(&resolved.composed.composed) {
            Ok(ProjectedWorkspaceAccess::Access(WorkspaceAccess::SharedExclusive)) => Some(finding(
                RECORDED_NODE_CALLEE_DECLARES_WRITES,
                "the callee declares a shared writable workspace, so a recorded node's dispatch may refuse it as `durable_node_callee_writes_beyond_result`; this is a compile-time reading of the callee's own declaration only, and the dispatch refusal decides".to_string(),
            )),
            _ => None,
        }
    }
}
