//! Retention and size of the node's authority log. The section is mandatory:
//! a policy generation without it is refused, so every node declares how
//! long its log keeps bodies and envelopes and how large it may grow.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::authority_log::trim::Retention;
use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "authority_log";

const CURRENT_SCHEMA: u32 = 1;
const DAY_SECS: u64 = 24 * 60 * 60;
/// The smallest size bound a node may declare.
const MIN_MAX_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityLogPolicy {
    pub schema: u32,
    /// Days a body is kept; its envelope outlives it.
    pub body_retention_days: u64,
    /// Days an envelope is kept; at least the body window.
    pub envelope_retention_days: u64,
    /// The size past which the node reports the log, never drops from it.
    pub max_bytes: u64,
}

impl TypedNodePolicy for AuthorityLogPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

impl AuthorityLogPolicy {
    /// Read the section from the node's signed policy generation on a
    /// stopped node.
    pub fn load_offline(
        app_root: &std::path::Path,
        node: &crate::identity::NodeIdentity,
    ) -> anyhow::Result<Self> {
        let body = crate::node_policy::generation::load_signed_policy_member(
            app_root,
            node,
            SECTION_NAME,
        )?;
        Self::from_value(&body)
    }

    pub fn from_value(body: &Value) -> anyhow::Result<Self> {
        let policy: Self =
            serde_json::from_value(body.clone()).context("parse the authority log policy")?;
        if policy.schema != CURRENT_SCHEMA {
            bail!("authority log policy schema {} is not read", policy.schema);
        }
        if policy.body_retention_days == 0 {
            bail!("authority_log.body_retention_days must be at least 1");
        }
        if policy.envelope_retention_days < policy.body_retention_days {
            bail!("authority_log.envelope_retention_days must be at least body_retention_days");
        }
        if policy.max_bytes < MIN_MAX_BYTES {
            bail!("authority_log.max_bytes must be at least {MIN_MAX_BYTES}");
        }
        Ok(policy)
    }

    pub fn retention(&self) -> Retention {
        Retention {
            body_retention_secs: self.body_retention_days.saturating_mul(DAY_SECS),
            envelope_retention_secs: self.envelope_retention_days.saturating_mul(DAY_SECS),
            max_bytes: self.max_bytes,
        }
    }
}

pub struct AuthorityLogPolicySection;

impl NodePolicySection for AuthorityLogPolicySection {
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
        Ok(Arc::new(AuthorityLogPolicy::from_value(body)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(body_days: u64, envelope_days: u64, max_bytes: u64) -> Value {
        serde_json::json!({
            "schema": 1,
            "body_retention_days": body_days,
            "envelope_retention_days": envelope_days,
            "max_bytes": max_bytes,
        })
    }

    #[test]
    fn a_policy_reads_its_windows_in_seconds() {
        let policy = AuthorityLogPolicy::from_value(&body(30, 365, 64 << 20)).unwrap();
        assert_eq!(
            policy.retention(),
            Retention {
                body_retention_secs: 30 * DAY_SECS,
                envelope_retention_secs: 365 * DAY_SECS,
                max_bytes: 64 << 20,
            }
        );
    }

    #[test]
    fn an_envelope_window_shorter_than_the_body_window_is_refused() {
        assert!(AuthorityLogPolicy::from_value(&body(30, 10, 64 << 20)).is_err());
        assert!(AuthorityLogPolicy::from_value(&body(0, 10, 64 << 20)).is_err());
        assert!(AuthorityLogPolicy::from_value(&body(1, 1, 1024)).is_err());
    }

    #[test]
    fn the_section_is_mandatory() {
        assert!(AuthorityLogPolicySection.when_absent().is_none());
    }

    #[test]
    fn every_shipped_profile_declares_the_section() {
        let profiles = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/.ryeos/node/init/profiles");
        let mut checked = 0;
        for entry in std::fs::read_dir(&profiles).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
                continue;
            }
            let profile: Value =
                serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let section = profile
                .pointer("/policies/authority_log")
                .unwrap_or_else(|| panic!("{}: no authority_log section", path.display()));
            AuthorityLogPolicy::from_value(section)
                .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
            checked += 1;
        }
        assert_eq!(checked, 16);
    }
}
