//! Node-owned ceiling on which classes of worker approval request an owner may
//! accept, keyed by the host class a run was recorded under.
//!
//! The admitted, frozen profile decides what a class of request can be
//! (`deny_only` or not). This policy lets the node operator cap it further,
//! per host class and `operation_class`, and only ever narrow it: `refuse` is
//! final and `allow` still needs the profile to allow it. One init profile can
//! serve several host classes, some enclosed and some not, so the ceiling is
//! read for the host class and isolation mode the run itself recorded at its
//! launch. A host class the policy does not list refuses every class, a class
//! not listed under its host class is refused, and a run whose recorded
//! isolation mode is not `enforce` is refused whatever the policy lists.
//! Shipped profiles list allow only under host classes whose isolation mode is
//! `enforce`.
//!
//! The same section caps how long a worker approval nobody decided in time
//! may stay durably paused for a later decision: a profile whose rule
//! declares a longer pause lifetime is refused at admission, and 0 admits no
//! pausing rule at all.
//!
//! The section has no daemon fallback: registration makes it a required member
//! of every complete node-policy generation, read at accept time.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use ryeos_engine::isolation::IsolationMode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "approval_ceiling";
pub const POLICY_SCHEMA: u32 = 2;

/// Most host classes one policy may list.
pub const MAX_APPROVAL_CEILING_HOST_CLASSES: usize = 32;
/// Most classes one host class may list.
pub const MAX_APPROVAL_CEILING_CLASSES: usize = 128;
/// Longest operation class name, the same bound a worker's request carries.
pub const MAX_OPERATION_CLASS_BYTES: usize = 256;
/// Longest pause ceiling a node may set, the same bound the profile compiler
/// puts on a rule's declared pause lifetime.
pub const MAX_PAUSE_LIFETIME_CEILING_SECONDS: u64 =
    ryeos_engine::structured_session_profile::MAX_PAUSE_LIFETIME_SECONDS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalClassRule {
    /// The class may be accepted, if the admitted profile also allows it.
    Allow,
    /// The class is never accepted under this host class.
    Refuse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalCeilingPolicy {
    pub schema: u32,
    /// Host class to `operation_class` (the profile's own strings) to what
    /// this node allows for a run recorded under that host class.
    pub host_classes: BTreeMap<String, BTreeMap<String, ApprovalClassRule>>,
    /// Longest pause lifetime, in seconds, a worker profile's rule may
    /// declare for an approval that expires undecided. 0 admits no pause.
    pub max_pause_lifetime_seconds: u64,
}

impl ApprovalCeilingPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != POLICY_SCHEMA {
            bail!("node approval_ceiling policy schema is not current");
        }
        if self.max_pause_lifetime_seconds > MAX_PAUSE_LIFETIME_CEILING_SECONDS {
            bail!(
                "node approval_ceiling max_pause_lifetime_seconds exceeds \
                 {MAX_PAUSE_LIFETIME_CEILING_SECONDS}"
            );
        }
        if self.host_classes.len() > MAX_APPROVAL_CEILING_HOST_CLASSES {
            bail!(
                "node approval_ceiling lists more than {MAX_APPROVAL_CEILING_HOST_CLASSES} host classes"
            );
        }
        for (host_class, classes) in &self.host_classes {
            if !ryeos_engine::isolation::valid_host_class_name(host_class) {
                bail!("node approval_ceiling names an invalid host class `{host_class}`");
            }
            if classes.len() > MAX_APPROVAL_CEILING_CLASSES {
                bail!(
                    "node approval_ceiling lists more than {MAX_APPROVAL_CEILING_CLASSES} classes \
                     under host class `{host_class}`"
                );
            }
            for class in classes.keys() {
                if class.is_empty()
                    || class.len() > MAX_OPERATION_CLASS_BYTES
                    || class.chars().any(char::is_control)
                {
                    bail!(
                        "node approval_ceiling names an invalid operation class `{class}` under \
                         host class `{host_class}`"
                    );
                }
            }
        }
        Ok(())
    }

    /// Whether this node lets a request of `operation_class` be accepted for a
    /// run recorded under `host_class` with `isolation_mode`. Only a run whose
    /// recorded mode is `enforce`, under a host class that lists the class
    /// `allow`, passes; the admitted profile's own rule is a separate
    /// condition.
    pub fn allows(
        &self,
        host_class: &str,
        isolation_mode: IsolationMode,
        operation_class: &str,
    ) -> bool {
        isolation_mode == IsolationMode::Enforce
            && self
                .host_classes
                .get(host_class)
                .and_then(|classes| classes.get(operation_class))
                == Some(&ApprovalClassRule::Allow)
    }

    /// A policy that lists no host class and admits no pause, so no accept is
    /// allowed and nothing pauses. Builds
    /// exact test snapshots only; a node's policy always comes from its signed
    /// generation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn as_shipped() -> Self {
        Self {
            schema: POLICY_SCHEMA,
            host_classes: BTreeMap::new(),
            max_pause_lifetime_seconds: 0,
        }
    }
}

impl TypedNodePolicy for ApprovalCeilingPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct ApprovalCeilingPolicySection;

impl NodePolicySection for ApprovalCeilingPolicySection {
    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: ApprovalCeilingPolicy =
            serde_json::from_value(body.clone()).context("parse node approval_ceiling policy")?;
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
            source_file: "/node/policies/approval_ceiling.yaml".into(),
            signer_fingerprint: "ab".repeat(32),
        }
    }

    fn parse(body: Value) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        ApprovalCeilingPolicySection.parse(&context(), &body)
    }

    fn policy(body: Value) -> ApprovalCeilingPolicy {
        parse(body)
            .unwrap()
            .as_any()
            .downcast_ref::<ApprovalCeilingPolicy>()
            .unwrap()
            .clone()
    }

    #[test]
    fn a_body_listing_no_host_class_allows_nothing() {
        let policy =
            policy(json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {}}));
        assert_eq!(policy, ApprovalCeilingPolicy::as_shipped());
        for class in ["file_change", "command_execution"] {
            assert!(!policy.allows("local", IsolationMode::Enforce, class));
        }
    }

    #[test]
    fn each_host_class_narrows_on_its_own() {
        let policy = policy(
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {
                "local": {"file_change": "allow", "command_execution": "refuse"},
                "local_unconfined": {"command_execution": "allow"},
            }}),
        );
        assert!(policy.allows("local", IsolationMode::Enforce, "file_change"));
        assert!(
            !policy.allows("local", IsolationMode::Enforce, "command_execution"),
            "refuse is final"
        );
        assert!(
            !policy.allows("local", IsolationMode::Enforce, "unlisted_class"),
            "a class not listed under its host class is refused"
        );
        assert!(
            !policy.allows("local_unconfined", IsolationMode::Enforce, "file_change"),
            "one host class's allow does not reach another"
        );
        assert!(policy.allows(
            "local_unconfined",
            IsolationMode::Enforce,
            "command_execution"
        ));
    }

    #[test]
    fn an_unlisted_host_class_refuses_every_class() {
        let policy = policy(
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {
                "local": {"file_change": "allow", "command_execution": "allow"},
            }}),
        );
        for class in ["file_change", "command_execution", "additional_permissions"] {
            assert!(!policy.allows("hosted", IsolationMode::Enforce, class));
        }
    }

    #[test]
    fn a_run_whose_isolation_mode_is_not_enforce_is_refused_even_where_allowed() {
        let policy = policy(
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {
                "local": {"file_change": "allow", "command_execution": "allow"},
            }}),
        );
        for class in ["file_change", "command_execution"] {
            assert!(policy.allows("local", IsolationMode::Enforce, class));
            assert!(!policy.allows("local", IsolationMode::Disabled, class));
        }
    }

    #[test]
    fn the_replaced_schema_is_refused() {
        for body in [
            json!({"schema": 1, "classes": {}}),
            json!({"schema": 1, "host_classes": {}}),
            json!({"schema": 2, "classes": {}}),
        ] {
            assert!(parse(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn absent_unknown_and_malformed_bodies_are_refused() {
        for body in [
            json!({"host_classes": {}}),
            json!({"schema": 2}),
            json!({"schema": 3, "host_classes": {}}),
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {}, "default_widening": "auto"}),
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {"local": {"file_change": "sometimes"}}}),
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {"local": ["file_change"]}}),
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {"local": {"": "allow"}}}),
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {"local": {"x".repeat(257): "allow"}}}),
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {"local": {"file\nchange": "allow"}}}),
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {"": {"file_change": "allow"}}}),
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {"Local": {"file_change": "allow"}}}),
            json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {"local class": {}}}),
        ] {
            assert!(parse(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn the_pause_ceiling_is_required_and_bounded() {
        let policy = policy(json!({"schema": 2, "max_pause_lifetime_seconds": 86400,
            "host_classes": {}}));
        assert_eq!(policy.max_pause_lifetime_seconds, 86400);
        for body in [
            json!({"schema": 2, "host_classes": {}}),
            json!({"schema": 2, "max_pause_lifetime_seconds": -1, "host_classes": {}}),
            json!({"schema": 2, "max_pause_lifetime_seconds": "1d", "host_classes": {}}),
            json!({"schema": 2, "host_classes": {},
                "max_pause_lifetime_seconds": MAX_PAUSE_LIFETIME_CEILING_SECONDS + 1}),
        ] {
            assert!(parse(body.clone()).is_err(), "{body}");
        }
        assert!(
            parse(json!({"schema": 2, "host_classes": {},
                "max_pause_lifetime_seconds": MAX_PAUSE_LIFETIME_CEILING_SECONDS}))
            .is_ok()
        );
    }

    #[test]
    fn the_bounds_are_enforced() {
        let too_many_classes: serde_json::Map<String, Value> = (0..=MAX_APPROVAL_CEILING_CLASSES)
            .map(|index| (format!("class_{index}"), json!("refuse")))
            .collect();
        assert!(parse(json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {"local": too_many_classes}})).is_err());
        let at_limit: serde_json::Map<String, Value> = (0..MAX_APPROVAL_CEILING_CLASSES)
            .map(|index| (format!("class_{index}"), json!("refuse")))
            .collect();
        assert!(parse(json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": {"local": at_limit}})).is_ok());
        let too_many_hosts: serde_json::Map<String, Value> = (0
            ..=MAX_APPROVAL_CEILING_HOST_CLASSES)
            .map(|index| (format!("host{index}"), json!({})))
            .collect();
        assert!(parse(json!({"schema": 2, "max_pause_lifetime_seconds": 0, "host_classes": too_many_hosts})).is_err());
    }
}
