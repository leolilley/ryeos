//! Node-owned bound on the bundles people install into their own space.
//!
//! One person's count and bytes are fields of the role that gives the
//! install; this section names only what the node as a whole holds across
//! every person. It is a required member of every complete node-policy
//! generation: there is no daemon fallback, and an absent section means an
//! incomplete generation, not an unbounded area.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "own_bundles";

/// The only schema this section is read under.
pub const CURRENT_SCHEMA: u32 = 1;

/// The bytes every person's own bundles together may hold on this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnBundlesPolicy {
    pub schema: u32,
    /// Most bytes all own bundles together may hold. Zero means none.
    pub max_node_bytes: u64,
}

impl TypedNodePolicy for OwnBundlesPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct OwnBundlesPolicySection;

impl NodePolicySection for OwnBundlesPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[CURRENT_SCHEMA]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let policy: OwnBundlesPolicy = serde_json::from_value(body.clone())
            .map_err(|error| anyhow::anyhow!("parse own bundles node policy: {error}"))?;
        if policy.schema != CURRENT_SCHEMA {
            anyhow::bail!(
                "own bundles node policy schema {} is not the current schema {CURRENT_SCHEMA}",
                policy.schema
            );
        }
        Ok(Arc::new(policy))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn context() -> NodePolicyContext {
        NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: "/node/policies/own_bundles.yaml".into(),
            signer_fingerprint: "ab".repeat(32),
        }
    }

    fn parse(value: Value) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        OwnBundlesPolicySection.parse(&context(), &value)
    }

    #[test]
    fn parses_the_shipped_value_and_zero_means_zero() {
        let parsed = parse(json!({"schema": 1, "max_node_bytes": 4294967296_u64})).unwrap();
        let policy = parsed.as_any().downcast_ref::<OwnBundlesPolicy>().unwrap();
        assert_eq!(policy.max_node_bytes, 4 << 30);
        let zero = parse(json!({"schema": 1, "max_node_bytes": 0})).unwrap();
        assert_eq!(
            zero.as_any()
                .downcast_ref::<OwnBundlesPolicy>()
                .unwrap()
                .max_node_bytes,
            0
        );
    }

    #[test]
    fn refuses_another_schema_an_absent_field_and_an_unknown_one() {
        assert!(parse(json!({"schema": 2, "max_node_bytes": 1})).is_err());
        assert!(parse(json!({"schema": 1})).is_err());
        assert!(parse(json!({"schema": 1, "max_node_bytes": 1, "fallback": 1})).is_err());
    }
}
