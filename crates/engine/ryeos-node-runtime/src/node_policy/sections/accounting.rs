//! Node-owned accounting/provider-contact timing authority.

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "accounting";
pub const MAX_ISSUE_ACCEPTANCE_WINDOW_MS: u64 = 60 * 60 * 1_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeAccountingPolicy {
    pub schema: u32,
    pub issue_acceptance_window_ms: u64,
    /// The most one session may spend through the ledger, in USD nanos, as
    /// signed node data. `None` is unbounded and must be written explicitly:
    /// the key is required, so a profile cannot inherit unbounded by omission.
    /// A session may ask for less, never more. This bounds what RyeOS itself
    /// reserves; it never caps what a hosted worker spends with its own
    /// provider.
    pub session_spend_cap_usd_nanos: Option<u64>,
}

/// The current section schema: 3 adds the required session spend cap.
pub const ACCOUNTING_POLICY_SCHEMA: u32 = 3;
/// The key every profile must state, bounded or not.
pub const SESSION_SPEND_CAP_FIELD: &str = "session_spend_cap_usd_nanos";

impl NodeAccountingPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        // Schema 3 adds the session spend cap. An earlier profile cannot
        // authorize session budgets by omission, so it is not current.
        if self.schema != ACCOUNTING_POLICY_SCHEMA {
            bail!("node accounting policy schema is not current");
        }
        if self.session_spend_cap_usd_nanos == Some(0) {
            bail!(
                "node accounting {SESSION_SPEND_CAP_FIELD} must be positive or null (unbounded); \
                 0 would refuse every session"
            );
        }
        if self.issue_acceptance_window_ms == 0
            || self.issue_acceptance_window_ms > MAX_ISSUE_ACCEPTANCE_WINDOW_MS
        {
            bail!(
                "node accounting issue_acceptance_window_ms must be in 1..={MAX_ISSUE_ACCEPTANCE_WINDOW_MS}"
            );
        }
        Ok(())
    }
}

impl TypedNodePolicy for NodeAccountingPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct NodeAccountingPolicySection;

impl NodePolicySection for NodeAccountingPolicySection {
    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        if body.get(SESSION_SPEND_CAP_FIELD).is_none() {
            bail!(
                "node accounting policy must state {SESSION_SPEND_CAP_FIELD} (null for unbounded)"
            );
        }
        let record: NodeAccountingPolicy =
            serde_json::from_value(body.clone()).context("parse node accounting policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}
use std::sync::Arc;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(body: Value) -> anyhow::Result<NodeAccountingPolicy> {
        if body.get(SESSION_SPEND_CAP_FIELD).is_none() {
            bail!("missing {SESSION_SPEND_CAP_FIELD}");
        }
        let record: NodeAccountingPolicy = serde_json::from_value(body)?;
        record.validate()?;
        Ok(record)
    }

    #[test]
    fn the_session_spend_cap_must_be_stated_and_positive_or_null() {
        let bounded = parse(json!({
            "schema": 3, "issue_acceptance_window_ms": 60000,
            "session_spend_cap_usd_nanos": 1_000_000_000u64,
        }))
        .unwrap();
        assert_eq!(bounded.session_spend_cap_usd_nanos, Some(1_000_000_000));
        let unbounded = parse(json!({
            "schema": 3, "issue_acceptance_window_ms": 60000,
            "session_spend_cap_usd_nanos": null,
        }))
        .unwrap();
        assert_eq!(unbounded.session_spend_cap_usd_nanos, None);
        assert!(
            parse(json!({"schema": 3, "issue_acceptance_window_ms": 60000})).is_err(),
            "an absent cap is refused, never read as unbounded"
        );
        assert!(
            parse(json!({
                "schema": 3, "issue_acceptance_window_ms": 60000,
                "session_spend_cap_usd_nanos": 0,
            }))
            .is_err()
        );
        assert!(
            parse(json!({
                "schema": 2, "issue_acceptance_window_ms": 60000,
                "session_spend_cap_usd_nanos": null,
            }))
            .is_err(),
            "schema 2 is not current"
        );
    }

    #[test]
    fn the_section_parser_refuses_an_absent_cap() {
        let section = NodeAccountingPolicySection;
        let body = json!({"schema": 3, "issue_acceptance_window_ms": 60000});
        let context = NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: std::path::PathBuf::from("accounting.yaml"),
            signer_fingerprint: "a".repeat(64),
        };
        let error = section.parse(&context, &body).err().expect("refused");
        assert!(
            format!("{error:#}").contains(SESSION_SPEND_CAP_FIELD),
            "{error:#}"
        );
    }
}
