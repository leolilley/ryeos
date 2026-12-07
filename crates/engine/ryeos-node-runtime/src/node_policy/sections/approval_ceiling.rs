//! Node-owned ceiling on which classes of worker approval request an owner may
//! accept.
//!
//! The admitted, frozen profile decides what a class of request can be
//! (`deny_only` or not). This policy lets the node operator cap it further, per
//! `operation_class`, and only ever narrow it: `refuse` is final and `allow`
//! still needs the profile to allow. A placement records no measured enclosure
//! fact today, so every placement counts as unmeasured: a class the policy does
//! not list is refused, and only a class listed `allow` can be accepted.
//! Shipped profiles list none, so the shipped default accepts nothing.
//!
//! The policy also declares how long a pending approval request stays open,
//! `request_ttl_ms`. It is required: there is no daemon default, and a policy
//! that does not declare it (absent or null) is refused with the structured
//! code `approval_ttl_undeclared`. A declared `0` is allowed and means a
//! request expires at the moment it is accepted, so approvals are effectively
//! refused on that node.
//!
//! The section has no daemon fallback: registration makes it a required member
//! of every complete node-policy generation, read at accept time.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "approval_ceiling";

/// The schema this section is read at.
pub const SCHEMA: u32 = 2;

/// The structured code of a refusal because no approval request lifetime is
/// declared.
pub const APPROVAL_TTL_UNDECLARED: &str = "approval_ttl_undeclared";

/// Longest declared approval request lifetime: seven days. A pending approval
/// is open authority; the bound keeps a mistaken declaration from leaving one
/// open for years and keeps expiry arithmetic far from timestamp overflow.
pub const MAX_APPROVAL_REQUEST_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// No approval request lifetime is declared: the section is absent from the
/// compiled policy, or its body has no `request_ttl_ms` (or carries null).
/// The code is a structured field; callers match on it, never on the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalTtlUndeclared {
    pub code: &'static str,
    pub detail: &'static str,
}

impl ApprovalTtlUndeclared {
    pub fn new(detail: &'static str) -> Self {
        Self {
            code: APPROVAL_TTL_UNDECLARED,
            detail,
        }
    }
}

impl std::fmt::Display for ApprovalTtlUndeclared {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "no approval request lifetime is declared: {}",
            self.detail
        )
    }
}

impl std::error::Error for ApprovalTtlUndeclared {}

/// The structured refusal code an error carries, if it is an undeclared
/// approval request lifetime.
pub fn approval_ttl_refusal_code(error: &anyhow::Error) -> Option<&'static str> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ApprovalTtlUndeclared>())
        .map(|refusal| refusal.code)
}

/// Most classes one policy may list.
pub const MAX_APPROVAL_CEILING_CLASSES: usize = 128;
/// Longest operation class name, the same bound a worker's request carries.
pub const MAX_OPERATION_CLASS_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalClassRule {
    /// The class may be accepted, if the admitted profile also allows it.
    Allow,
    /// The class is never accepted on this node.
    Refuse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalCeilingPolicy {
    pub schema: u32,
    /// How long a pending approval request stays open, in milliseconds,
    /// counted from the daemon's acceptance of the worker's request. Required
    /// and never defaulted; an `i64`, so null is refused. `0` is allowed and
    /// means every request expires on acceptance, so approvals are effectively
    /// refused; at most `MAX_APPROVAL_REQUEST_TTL_MS`.
    pub request_ttl_ms: i64,
    /// `operation_class` (the profile's own strings) to what this node allows.
    pub classes: BTreeMap<String, ApprovalClassRule>,
}

impl ApprovalCeilingPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != SCHEMA {
            bail!("node approval_ceiling policy schema is not current");
        }
        if !(0..=MAX_APPROVAL_REQUEST_TTL_MS).contains(&self.request_ttl_ms) {
            bail!(
                "node approval_ceiling request_ttl_ms must be between 0 and \
                 {MAX_APPROVAL_REQUEST_TTL_MS}"
            );
        }
        if self.classes.len() > MAX_APPROVAL_CEILING_CLASSES {
            bail!("node approval_ceiling lists more than {MAX_APPROVAL_CEILING_CLASSES} classes");
        }
        for class in self.classes.keys() {
            if class.is_empty()
                || class.len() > MAX_OPERATION_CLASS_BYTES
                || class.chars().any(char::is_control)
            {
                bail!("node approval_ceiling names an invalid operation class `{class}`");
            }
        }
        Ok(())
    }

    /// Whether this node lets a request of `operation_class` be accepted.
    /// Every placement is unmeasured today, so only a listed `allow` passes;
    /// the admitted profile's own rule is a separate condition.
    pub fn allows(&self, operation_class: &str) -> bool {
        self.classes.get(operation_class) == Some(&ApprovalClassRule::Allow)
    }

    /// The policy every shipped init profile carries: no class listed, so no
    /// accept is allowed. Builds exact test snapshots only; a node's policy
    /// always comes from its signed generation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn as_shipped() -> Self {
        Self {
            schema: SCHEMA,
            request_ttl_ms: 15 * 60 * 1000,
            classes: BTreeMap::new(),
        }
    }
}

impl TypedNodePolicy for ApprovalCeilingPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct ApprovalCeilingPolicySection;

impl NodePolicySection for ApprovalCeilingPolicySection {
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
        if body.get("request_ttl_ms").is_none_or(Value::is_null) {
            return Err(ApprovalTtlUndeclared::new(
                "the approval_ceiling policy has no request_ttl_ms",
            )
            .into());
        }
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

    #[test]
    fn the_shipped_body_lists_no_class_and_so_allows_none() {
        let parsed = parse(json!({"schema": 2, "request_ttl_ms": 900000, "classes": {}})).unwrap();
        let policy = parsed
            .as_any()
            .downcast_ref::<ApprovalCeilingPolicy>()
            .unwrap();
        assert_eq!(policy, &ApprovalCeilingPolicy::as_shipped());
        assert!(!policy.allows("file_change"));
        assert!(!policy.allows("command_execution"));
    }

    #[test]
    fn only_a_class_listed_allow_passes() {
        let parsed = parse(json!({"schema": 2, "request_ttl_ms": 900000, "classes": {
            "file_change": "allow",
            "command_execution": "refuse",
        }}))
        .unwrap();
        let policy = parsed
            .as_any()
            .downcast_ref::<ApprovalCeilingPolicy>()
            .unwrap();
        assert!(policy.allows("file_change"));
        assert!(!policy.allows("command_execution"), "refuse is final");
        assert!(!policy.allows("unlisted_class"), "unlisted is refused");
    }

    #[test]
    fn absent_stale_unknown_and_malformed_bodies_are_refused() {
        for body in [
            json!({"request_ttl_ms": 900000, "classes": {}}),
            json!({"schema": 2, "request_ttl_ms": 900000}),
            json!({"schema": 3, "request_ttl_ms": 900000, "classes": {}}),
            json!({"schema": 2, "request_ttl_ms": 900000, "classes": {}, "default_widening": "auto"}),
            json!({"schema": 2, "request_ttl_ms": 900000, "classes": {"file_change": "sometimes"}}),
            json!({"schema": 2, "request_ttl_ms": 900000, "classes": {"": "allow"}}),
            json!({"schema": 2, "request_ttl_ms": 900000, "classes": {"x".repeat(257): "allow"}}),
        ] {
            assert!(parse(body.clone()).is_err(), "{body}");
        }
        let too_many: serde_json::Map<String, Value> = (0..=MAX_APPROVAL_CEILING_CLASSES)
            .map(|index| (format!("class_{index}"), json!("refuse")))
            .collect();
        assert!(
            parse(json!({"schema": 2, "request_ttl_ms": 900000, "classes": too_many})).is_err()
        );
    }

    fn ttl_of(body: Value) -> i64 {
        parse(body)
            .unwrap()
            .as_any()
            .downcast_ref::<ApprovalCeilingPolicy>()
            .unwrap()
            .request_ttl_ms
    }

    #[test]
    fn an_absent_or_null_lifetime_is_refused_with_the_structured_code() {
        for body in [
            json!({"schema": 2, "classes": {}}),
            json!({"schema": 2, "request_ttl_ms": null, "classes": {}}),
        ] {
            let error = parse(body.clone()).err().expect("refused");
            assert_eq!(
                approval_ttl_refusal_code(&error),
                Some(APPROVAL_TTL_UNDECLARED),
                "{body}"
            );
        }
    }

    #[test]
    fn a_declared_lifetime_is_read_as_declared_and_bounded() {
        assert_eq!(
            ttl_of(json!({"schema": 2, "request_ttl_ms": 900000, "classes": {}})),
            900_000
        );
        assert_eq!(
            ttl_of(json!({"schema": 2, "request_ttl_ms": 1234, "classes": {}})),
            1234
        );
        assert_eq!(
            ttl_of(json!({"schema": 2, "request_ttl_ms": 0, "classes": {}})),
            0,
            "zero is a legal declaration: approvals are effectively refused"
        );
        for bad in [
            json!(-1),
            json!(MAX_APPROVAL_REQUEST_TTL_MS + 1),
            json!("900000"),
        ] {
            let body = json!({"schema": 2, "request_ttl_ms": bad, "classes": {}});
            let error = parse(body.clone()).err().expect("refused");
            assert_eq!(approval_ttl_refusal_code(&error), None, "{body}");
        }
    }

    #[test]
    fn a_schema_one_body_is_refused_by_number() {
        let body = json!({"schema": 1, "classes": {}});
        let error = crate::node_policy::generation::check_section_schema(
            SECTION_NAME,
            ApprovalCeilingPolicySection.accepted_schemas(),
            &body,
        )
        .err()
        .expect("schema 1 is refused");
        let stale = error
            .chain()
            .find_map(|cause| {
                cause.downcast_ref::<crate::node_policy::generation::SectionSchemaStale>()
            })
            .expect("a typed stale-schema refusal");
        assert_eq!(stale.section, SECTION_NAME);
        assert_eq!((stale.stored, stale.required), (1, 2));
    }
}
