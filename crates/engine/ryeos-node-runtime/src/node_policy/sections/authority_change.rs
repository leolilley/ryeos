//! Node-owned statement of what happens when authority changes: to a run in
//! progress whose owner's grant narrows, to an act that would leave nobody
//! able to issue grants or change roles, and to a high-impact change made with
//! one key.
//!
//! Each field is stated by the profile the node starts from and changed by the
//! node's owner as data. There is no code default: a body that omits a field is
//! refused with `authority_change_field_missing` naming it, and a value that is
//! not one of the field's values is refused with `authority_change_field_invalid`.
//! Zero is a value: `one_key_change_delay_secs: 0` means no delay.
//!
//! - `run_on_grant_narrowing`: `next_step` stops the run at the next step that
//!   needs a capability its owner no longer holds; `at_once` stops it as soon
//!   as the grant narrows.
//! - `node_may_be_sealed`: whether an act that would leave no grant able to
//!   issue grants or change roles is allowed.
//! - `one_key_change_delay_secs`: seconds a high-impact change signed by one key
//!   waits before it takes effect.

use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "authority_change";

/// The only schema this section is read at.
pub const CURRENT_SCHEMA: u32 = 1;

/// The refusal code of a body that omits a field.
pub const FIELD_MISSING_CODE: &str = "authority_change_field_missing";
/// The refusal code of a body whose field holds a value the field does not take.
pub const FIELD_INVALID_CODE: &str = "authority_change_field_invalid";

const FIELDS: [&str; 3] = [
    "run_on_grant_narrowing",
    "node_may_be_sealed",
    "one_key_change_delay_secs",
];

/// What happens to a run in progress when its owner's grant narrows or goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunOnGrantNarrowing {
    /// The step in progress finishes; the run stops at the next step that
    /// needs a capability its owner no longer holds.
    NextStep,
    /// The run stops as soon as the grant narrows.
    AtOnce,
}

impl RunOnGrantNarrowing {
    pub fn as_str(self) -> &'static str {
        match self {
            RunOnGrantNarrowing::NextStep => "next_step",
            RunOnGrantNarrowing::AtOnce => "at_once",
        }
    }
}

/// The compiled section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AuthorityChangePolicy {
    pub run_on_grant_narrowing: RunOnGrantNarrowing,
    pub node_may_be_sealed: bool,
    pub one_key_change_delay_secs: u64,
}

impl AuthorityChangePolicy {
    /// The section as the node's signed policy member states it now, read
    /// from disk the same way on a running and a stopped node.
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

    /// Read a section body. Every field is required; an unknown key is refused.
    pub fn from_value(body: &Value) -> anyhow::Result<Self> {
        let map = body
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("authority_change policy must be a mapping"))?;
        for key in map.keys() {
            if key != "schema" && !FIELDS.contains(&key.as_str()) {
                anyhow::bail!("{FIELD_INVALID_CODE}: {key}: no such field");
            }
        }
        let field = |name: &str| {
            map.get(name)
                .ok_or_else(|| anyhow::anyhow!("{FIELD_MISSING_CODE}: {name}"))
        };
        let run_on_grant_narrowing = match field("run_on_grant_narrowing")?.as_str() {
            Some("next_step") => RunOnGrantNarrowing::NextStep,
            Some("at_once") => RunOnGrantNarrowing::AtOnce,
            _ => anyhow::bail!(
                "{FIELD_INVALID_CODE}: run_on_grant_narrowing: expected `next_step` or `at_once`"
            ),
        };
        let node_may_be_sealed = field("node_may_be_sealed")?.as_bool().ok_or_else(|| {
            anyhow::anyhow!("{FIELD_INVALID_CODE}: node_may_be_sealed: expected true or false")
        })?;
        let one_key_change_delay_secs =
            field("one_key_change_delay_secs")?.as_u64().ok_or_else(|| {
                anyhow::anyhow!(
                    "{FIELD_INVALID_CODE}: one_key_change_delay_secs: expected a whole number of seconds, 0 allowed"
                )
            })?;
        Ok(Self {
            run_on_grant_narrowing,
            node_may_be_sealed,
            one_key_change_delay_secs,
        })
    }
}

impl TypedNodePolicy for AuthorityChangePolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct AuthorityChangePolicySection;

impl NodePolicySection for AuthorityChangePolicySection {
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
        Ok(Arc::new(AuthorityChangePolicy::from_value(body)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn body() -> Value {
        json!({
            "schema": 1,
            "run_on_grant_narrowing": "at_once",
            "node_may_be_sealed": false,
            "one_key_change_delay_secs": 0
        })
    }

    fn code(body: &Value) -> String {
        AuthorityChangePolicy::from_value(body)
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn a_complete_body_compiles_and_zero_is_a_value() {
        let policy = AuthorityChangePolicy::from_value(&body()).unwrap();
        assert_eq!(policy.run_on_grant_narrowing, RunOnGrantNarrowing::AtOnce);
        assert!(!policy.node_may_be_sealed);
        assert_eq!(policy.one_key_change_delay_secs, 0);
    }

    #[test]
    fn each_field_both_ways() {
        let mut next = body();
        next["run_on_grant_narrowing"] = json!("next_step");
        next["node_may_be_sealed"] = json!(true);
        next["one_key_change_delay_secs"] = json!(3600);
        let policy = AuthorityChangePolicy::from_value(&next).unwrap();
        assert_eq!(policy.run_on_grant_narrowing, RunOnGrantNarrowing::NextStep);
        assert!(policy.node_may_be_sealed);
        assert_eq!(policy.one_key_change_delay_secs, 3600);
    }

    #[test]
    fn an_omitted_field_is_refused_naming_it() {
        for name in FIELDS {
            let mut partial = body();
            partial.as_object_mut().unwrap().remove(name);
            assert_eq!(code(&partial), format!("{FIELD_MISSING_CODE}: {name}"));
        }
    }

    #[test]
    fn a_wrong_value_or_an_unknown_field_is_refused_typed() {
        let mut bad = body();
        bad["run_on_grant_narrowing"] = json!("later");
        assert!(code(&bad).starts_with(FIELD_INVALID_CODE));
        let mut bad = body();
        bad["node_may_be_sealed"] = json!("yes");
        assert!(code(&bad).starts_with(FIELD_INVALID_CODE));
        let mut bad = body();
        bad["one_key_change_delay_secs"] = json!(-1);
        assert!(code(&bad).starts_with(FIELD_INVALID_CODE));
        let mut bad = body();
        bad["extra"] = json!(1);
        assert!(code(&bad).starts_with(FIELD_INVALID_CODE));
    }

    #[test]
    fn the_section_refuses_a_body_without_a_current_schema() {
        let table = crate::node_policy::NodePolicyTable::new();
        let section = table.get(SECTION_NAME).unwrap();
        let context = NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: "authority_change.yaml".into(),
            signer_fingerprint: String::new(),
        };
        let mut no_schema = body();
        no_schema.as_object_mut().unwrap().remove("schema");
        assert!(section.parse_record(&context, &no_schema).is_err());
        assert!(section.parse_record(&context, &body()).is_ok());
    }
}
