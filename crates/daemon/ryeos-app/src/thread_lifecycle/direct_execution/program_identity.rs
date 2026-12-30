//! The program a prepared plan runs, for admission checks that read it.

use std::collections::HashMap;
use std::path::Path;

use super::PreparedItemPlan;

/// The program the plan's first subprocess node runs, with that node's
/// environment.
pub struct PlanProgram<'a> {
    /// The verified bundle or captured file the plan executes.
    pub source_path: &'a Path,
    pub args: &'a [ryeos_engine::contracts::PlanArgument],
    pub env: &'a HashMap<String, String>,
}

impl PreparedItemPlan {
    /// The verified program of the plan's first subprocess node; `None` when
    /// that node runs a system executable or the plan has no subprocess.
    pub fn verified_program(&self) -> Option<PlanProgram<'_>> {
        match self.plan.nodes.first()? {
            ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } => {
                let command = spec.verified_command.as_ref()?;
                Some(PlanProgram {
                    source_path: &command.code().source_path,
                    args: &spec.args,
                    env: &spec.env,
                })
            }
            ryeos_engine::contracts::PlanNode::Complete { .. } => None,
        }
    }
}
