//! How a job's process scope is written: what the kernel does when a job
//! runs out of memory, how much swap it may use, and how long a launch that
//! cannot get capacity waits.
//!
//! A launch waiting for capacity holds a thread while it waits;
//! `capacity_waiters_max` bounds how many may wait.
//!
//! The section is required. Lillux keeps no default for any field: the
//! values here are what it writes into a job's scope, and a policy missing
//! one refuses to load.

use std::sync::Arc;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "process_scopes";
pub const POLICY_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessScopesPolicy {
    pub schema: u32,
    /// When a job's scope reaches its memory ceiling, the kernel kills the
    /// whole scope (`true`) or only the task that allocated, normally the
    /// compiler and not the worker that started it (`false`).
    pub oom_group_kill: bool,
    /// The swap a job's scope may use, in bytes; 0 allows none.
    pub swap_bytes: u64,
    /// How long, in seconds, a launch that cannot get capacity waits before
    /// it is refused: 0 never waits, `null` waits without end.
    #[serde(deserialize_with = "Option::deserialize")]
    pub capacity_wait_seconds: Option<u64>,
    /// The most launches that may wait for capacity at once (at least 1). A
    /// waiting launch holds a thread while it waits, so this bounds the
    /// threads capacity waits can hold; one that finds the queue full is
    /// refused.
    pub capacity_waiters_max: u64,
}

impl ProcessScopesPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.schema == POLICY_SCHEMA,
            "node process_scopes policy schema is not current"
        );
        anyhow::ensure!(
            self.capacity_waiters_max >= 1,
            "node process_scopes capacity_waiters_max must be at least 1"
        );
        Ok(())
    }
}

impl TypedNodePolicy for ProcessScopesPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct ProcessScopesPolicySection;

impl NodePolicySection for ProcessScopesPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[POLICY_SCHEMA]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: ProcessScopesPolicy =
            serde_json::from_value(body.clone()).context("parse node process_scopes policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

#[cfg(test)]
#[path = "process_scopes_tests.rs"]
mod tests;
