//! Node-owned warning lead for grants about to lapse.
//!
//! Every node-signed grant carries an expiry, and how long a grant may live
//! is the issuing role's own named limit (`issued_grant_lifetime_secs`), not
//! a table here. This section states how early the doctor should warn that a
//! grant is about to lapse. There is no daemon fallback, so registration
//! makes the section a required member of every generation.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "authorization";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeAuthorizationPolicy {
    pub schema: u32,
    /// How long before expiry the doctor starts reporting a grant as expiring.
    pub warn_before_secs: u64,
}

/// The one schema this section is read at.
const SCHEMA: u32 = 4;

impl NodeAuthorizationPolicy {
    /// The shipped standard policy, for exact test snapshots.
    pub fn standard() -> Self {
        Self {
            schema: SCHEMA,
            warn_before_secs: 14 * 24 * 60 * 60,
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != SCHEMA {
            bail!("node authorization policy schema is not current");
        }
        if self.warn_before_secs == 0 {
            bail!("node authorization policy warn_before_secs must be non-zero");
        }
        Ok(())
    }

    /// Read and verify the `authorization` member of a stopped node's signed
    /// policy generation.
    pub fn load_offline(
        app_root: &std::path::Path,
        node: &crate::identity::NodeIdentity,
    ) -> anyhow::Result<Self> {
        let body = crate::node_policy::generation::load_signed_policy_member(
            app_root,
            node,
            SECTION_NAME,
        )?;
        let record: Self =
            serde_json::from_value(body).context("parse node authorization policy")?;
        record.validate()?;
        Ok(record)
    }
}

impl TypedNodePolicy for NodeAuthorizationPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct NodeAuthorizationPolicySection;

impl NodePolicySection for NodeAuthorizationPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[SCHEMA]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: NodeAuthorizationPolicy =
            serde_json::from_value(body.clone()).context("parse node authorization policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: Value) -> anyhow::Result<NodeAuthorizationPolicy> {
        let record: NodeAuthorizationPolicy = serde_json::from_value(body)?;
        record.validate()?;
        Ok(record)
    }

    fn body() -> Value {
        serde_json::json!({
            "schema": 4,
            "warn_before_secs": 1209600,
        })
    }

    #[test]
    fn section_shape_is_the_standard_policy() {
        assert_eq!(parse(body()).unwrap(), NodeAuthorizationPolicy::standard());
    }

    #[test]
    fn malformed_shapes_are_refused() {
        let mut wrong_schema = body();
        wrong_schema["schema"] = serde_json::json!(1);
        assert!(parse(wrong_schema).is_err());
        let mut old_table = body();
        old_table["max_lifetime_secs"] = serde_json::json!({
            "local_client": 31536000,
            "remote_node": 7776000,
            "remote_principal": 2592000,
        });
        assert!(parse(old_table).is_err());
        let mut extra = body();
        extra["extra"] = serde_json::json!(true);
        assert!(parse(extra).is_err());
        let mut no_warning = body();
        no_warning["warn_before_secs"] = serde_json::json!(0);
        assert!(parse(no_warning).is_err());
    }

    /// Schema 2 carried a ceiling on single-use grants, which no longer
    /// exist. A schema-2 body, or a body that still states the ceiling, is
    /// refused.
    #[test]
    fn a_schema_2_body_and_the_retired_single_use_ceiling_are_refused() {
        let mut old = body();
        old["schema"] = serde_json::json!(2);
        old["single_use_grant_max_lifetime_secs"] = serde_json::json!(86400);
        assert!(parse(old).is_err());
        let mut stated = body();
        stated["single_use_grant_max_lifetime_secs"] = serde_json::json!(86400);
        assert!(parse(stated).is_err());
    }
}
