//! The four host numbers `ryeos node host setup` provisioned the node's host
//! service with, and where each came from.
//!
//! Host setup measures the machine, applies the node profile's `host_setup`
//! rules (or takes a flag in a rule's place), and records the result here
//! through the signed `node.policy-apply` operation before it provisions
//! anything, so the numbers are the node's own data and change later like
//! any policy. Every profile ships the section with nothing recorded; a node
//! whose generation carries no member reads the same.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::host_setup_rules::{Derivation, DerivedHostSetup};
use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "host_resources";
pub const POLICY_SCHEMA: u32 = 1;
/// Longest profile field name a derivation may cite.
const MAX_FIELD_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostResourcesPolicy {
    pub schema: u32,
    /// The numbers host setup last recorded; none before it has run.
    pub recorded: Option<RecordedHostResources>,
}

/// The four numbers, each with where it came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedHostResources {
    pub node_memory_bytes: HostNumber<u64>,
    pub node_processes: HostNumber<u32>,
    pub controller_reserve_bytes: HostNumber<u64>,
    pub controller_oom_score_adj: HostNumber<i16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostNumber<T> {
    pub value: T,
    pub derived_from: DerivedFrom,
}

/// Where one number came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DerivedFrom {
    /// A flag host setup was given.
    Flag,
    /// The profile's `host_setup.<field>` rule, over the measured value when
    /// the rule is a share of the machine.
    ProfileRule {
        field: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        measured: Option<u64>,
    },
    /// The profile's `host_setup.<field>` rule, a share of the node memory
    /// ceiling recorded beside it.
    ProfileShareOfNodeMemory {
        field: String,
        node_memory_bytes: u64,
    },
}

impl DerivedFrom {
    fn from_derivation(derivation: &Derivation) -> Self {
        match derivation {
            Derivation::Flag => Self::Flag,
            Derivation::Rule { field, measured } => Self::ProfileRule {
                field: (*field).to_owned(),
                measured: *measured,
            },
            Derivation::OfNodeMemory { field, ceiling } => Self::ProfileShareOfNodeMemory {
                field: (*field).to_owned(),
                node_memory_bytes: *ceiling,
            },
        }
    }

    fn validate(&self, number: &str) -> anyhow::Result<()> {
        let field = match self {
            Self::Flag => return Ok(()),
            Self::ProfileRule { field, .. } | Self::ProfileShareOfNodeMemory { field, .. } => field,
        };
        if field.is_empty()
            || field.len() > MAX_FIELD_BYTES
            || !field
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        {
            bail!("node host_resources `{number}` cites an invalid profile field `{field}`");
        }
        Ok(())
    }
}

impl RecordedHostResources {
    /// The numbers host setup derived, as they are recorded.
    pub fn from_derived(derived: &DerivedHostSetup) -> Self {
        fn number<T: Copy>((value, derivation): &(T, Derivation)) -> HostNumber<T> {
            HostNumber {
                value: *value,
                derived_from: DerivedFrom::from_derivation(derivation),
            }
        }
        Self {
            node_memory_bytes: number(&derived.node_memory_bytes),
            node_processes: number(&derived.node_processes),
            controller_reserve_bytes: number(&derived.controller_reserve_bytes),
            controller_oom_score_adj: number(&derived.controller_oom_score_adj),
        }
    }

    /// The numbers as the host service takes them.
    pub fn node_host_resources(&self) -> lillux::NodeHostResources {
        lillux::NodeHostResources {
            maximum_memory_bytes: self.node_memory_bytes.value,
            maximum_processes: self.node_processes.value,
            controller_reserve_bytes: self.controller_reserve_bytes.value,
            controller_oom_score_adj: self.controller_oom_score_adj.value,
        }
    }
}

impl HostResourcesPolicy {
    /// The section with these numbers recorded.
    pub fn recording(recorded: RecordedHostResources) -> Self {
        Self {
            schema: POLICY_SCHEMA,
            recorded: Some(recorded),
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != POLICY_SCHEMA {
            bail!("node host_resources policy schema is not current");
        }
        let Some(recorded) = &self.recorded else {
            return Ok(());
        };
        recorded
            .node_memory_bytes
            .derived_from
            .validate("node_memory_bytes")?;
        recorded
            .node_processes
            .derived_from
            .validate("node_processes")?;
        recorded
            .controller_reserve_bytes
            .derived_from
            .validate("controller_reserve_bytes")?;
        recorded
            .controller_oom_score_adj
            .derived_from
            .validate("controller_oom_score_adj")?;
        recorded
            .node_host_resources()
            .validate()
            .map_err(|refusal| {
                anyhow::anyhow!("node host_resources: {}: {refusal}", refusal.code())
            })
    }
}

impl TypedNodePolicy for HostResourcesPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct HostResourcesPolicySection;

impl NodePolicySection for HostResourcesPolicySection {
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
        let record: HostResourcesPolicy =
            serde_json::from_value(body.clone()).context("parse node host_resources policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }

    fn when_absent(&self) -> Option<Arc<dyn ErasedNodePolicy>> {
        Some(Arc::new(HostResourcesPolicy {
            schema: POLICY_SCHEMA,
            recorded: None,
        }))
    }
}

#[cfg(test)]
#[path = "host_resources_tests.rs"]
mod tests;
