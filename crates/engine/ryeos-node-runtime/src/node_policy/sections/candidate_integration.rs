//! Node-owned ceiling on the capabilities an integration wrapper item may hold.
//!
//! Integrating a worker's candidate runs a wrapper item. This policy lets the
//! node operator cap what such a wrapper may hold, and only ever narrow it: a
//! wrapper holding any capability not listed in `wrapper_ceiling` is not
//! admitted, whatever else would allow it. Shipped profiles list none, so the
//! shipped default admits no wrapper that holds any capability.
//!
//! The section has no daemon fallback: registration makes it a required member
//! of every complete node-policy generation.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "candidate_integration";

/// Most capabilities one policy may list.
pub const MAX_WRAPPER_CEILING_ENTRIES: usize = 128;
/// Longest capability string one entry may carry.
pub const MAX_WRAPPER_CAPABILITY_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateIntegrationPolicy {
    pub schema: u32,
    /// The capability strings an integration wrapper item may hold at most.
    pub wrapper_ceiling: Vec<String>,
}

impl CandidateIntegrationPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != 1 {
            bail!("node candidate_integration policy schema is not current");
        }
        if self.wrapper_ceiling.len() > MAX_WRAPPER_CEILING_ENTRIES {
            bail!(
                "node candidate_integration wrapper_ceiling lists more than \
                 {MAX_WRAPPER_CEILING_ENTRIES} capabilities"
            );
        }
        let mut seen = BTreeSet::new();
        for capability in &self.wrapper_ceiling {
            if capability.is_empty()
                || capability.len() > MAX_WRAPPER_CAPABILITY_BYTES
                || capability.chars().any(char::is_control)
            {
                bail!(
                    "node candidate_integration wrapper_ceiling names an invalid capability \
                     `{capability}`"
                );
            }
            if !seen.insert(capability.as_str()) {
                bail!(
                    "node candidate_integration wrapper_ceiling lists capability \
                     `{capability}` more than once"
                );
            }
        }
        Ok(())
    }

    /// Whether this node's ceiling lists `capability`. A wrapper is within the
    /// ceiling only when every capability it holds is listed.
    pub fn permits(&self, capability: &str) -> bool {
        self.wrapper_ceiling
            .iter()
            .any(|listed| listed == capability)
    }

    /// The policy every shipped init profile carries: no capability listed, so
    /// no wrapper holding a capability is admitted. Builds exact test snapshots
    /// only; a node's policy always comes from its signed generation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn as_shipped() -> Self {
        Self {
            schema: 1,
            wrapper_ceiling: Vec::new(),
        }
    }
}

impl TypedNodePolicy for CandidateIntegrationPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct CandidateIntegrationPolicySection;

impl NodePolicySection for CandidateIntegrationPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[1]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: CandidateIntegrationPolicy = serde_json::from_value(body.clone())
            .context("parse node candidate_integration policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn context() -> NodePolicyContext {
        NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: "/node/policies/candidate_integration.yaml".into(),
            signer_fingerprint: "ab".repeat(32),
        }
    }

    fn parse(body: Value) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        CandidateIntegrationPolicySection.parse(&context(), &body)
    }

    fn typed(record: &Arc<dyn ErasedNodePolicy>) -> &CandidateIntegrationPolicy {
        record
            .as_any()
            .downcast_ref::<CandidateIntegrationPolicy>()
            .unwrap()
    }

    #[test]
    fn the_empty_shipped_body_is_accepted_and_permits_nothing() {
        let parsed = parse(json!({"schema": 1, "wrapper_ceiling": []})).unwrap();
        let policy = typed(&parsed);
        assert_eq!(policy, &CandidateIntegrationPolicy::as_shipped());
        assert!(!policy.permits("ryeos.execute.tool.example"));
    }

    #[test]
    fn a_listed_capability_is_permitted_and_an_unlisted_one_is_not() {
        let parsed = parse(json!({
            "schema": 1,
            "wrapper_ceiling": ["ryeos.execute.tool.example"],
        }))
        .unwrap();
        let policy = typed(&parsed);
        assert!(policy.permits("ryeos.execute.tool.example"));
        assert!(!policy.permits("ryeos.execute.tool.other"));
    }

    #[test]
    fn absent_stale_and_unknown_bodies_are_refused() {
        for body in [
            json!({"wrapper_ceiling": []}),
            json!({"schema": 1}),
            json!({"schema": 2, "wrapper_ceiling": []}),
            json!({"schema": 1, "wrapper_ceiling": [], "default_widening": "auto"}),
            json!({"schema": 1, "wrapper_ceiling": {}}),
        ] {
            assert!(parse(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn out_of_bounds_entries_are_refused() {
        for body in [
            json!({"schema": 1, "wrapper_ceiling": [""]}),
            json!({"schema": 1, "wrapper_ceiling": ["x".repeat(MAX_WRAPPER_CAPABILITY_BYTES + 1)]}),
            json!({"schema": 1, "wrapper_ceiling": ["line\nbreak"]}),
        ] {
            assert!(parse(body.clone()).is_err(), "{body}");
        }
        assert!(
            parse(json!({
                "schema": 1,
                "wrapper_ceiling": ["x".repeat(MAX_WRAPPER_CAPABILITY_BYTES)],
            }))
            .is_ok()
        );
        let too_many: Vec<Value> = (0..=MAX_WRAPPER_CEILING_ENTRIES)
            .map(|index| json!(format!("capability_{index}")))
            .collect();
        assert!(parse(json!({"schema": 1, "wrapper_ceiling": too_many})).is_err());
        let at_most: Vec<Value> = (0..MAX_WRAPPER_CEILING_ENTRIES)
            .map(|index| json!(format!("capability_{index}")))
            .collect();
        assert!(parse(json!({"schema": 1, "wrapper_ceiling": at_most})).is_ok());
    }

    #[test]
    fn a_duplicate_capability_is_refused() {
        let body = json!({
            "schema": 1,
            "wrapper_ceiling": ["ryeos.execute.tool.example", "ryeos.execute.tool.example"],
        });
        assert!(parse(body).is_err());
    }
}
