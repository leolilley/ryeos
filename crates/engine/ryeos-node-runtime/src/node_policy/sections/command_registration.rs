use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "command_registration";

#[derive(Debug, Clone)]
pub struct CommandRegistrationAuthority {
    pub claim_rules: Vec<ryeos_runtime::CommandRegistrationRule>,
    pub system_source_caps: Vec<String>,
}

impl CommandRegistrationAuthority {
    /// Read the section from the node's signed policy generation on a
    /// stopped node.
    pub fn load_offline(
        app_root: &std::path::Path,
        node: &crate::identity::NodeIdentity,
    ) -> Result<Self> {
        let body = crate::node_policy::generation::load_signed_policy_member(
            app_root,
            node,
            SECTION_NAME,
        )?;
        Self::from_value(&body)
    }

    /// Parse and validate a policy body of the current schema.
    pub fn from_value(body: &Value) -> Result<Self> {
        let raw: CommandRegistrationPolicyDocument = serde_json::from_value(body.clone())
            .context("failed to parse command registration policy record")?;
        anyhow::ensure!(
            raw.schema == 2,
            "command registration policy schema is not current"
        );
        let canonical_system_caps = raw
            .system_source_caps
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        anyhow::ensure!(
            canonical_system_caps == raw.system_source_caps,
            "command registration system_source_caps must be sorted and unique"
        );
        Ok(CommandRegistrationAuthority {
            claim_rules: raw.claim_rules,
            system_source_caps: raw.system_source_caps,
        })
    }

    pub fn runtime_policy(&self) -> ryeos_runtime::CommandRegistrationPolicy {
        ryeos_runtime::CommandRegistrationPolicy {
            claim_rules: self.claim_rules.clone(),
            system_source_caps: self.system_source_caps.clone(),
        }
    }
}

impl TypedNodePolicy for CommandRegistrationAuthority {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandRegistrationPolicyDocument {
    schema: u32,
    claim_rules: Vec<ryeos_runtime::CommandRegistrationRule>,
    system_source_caps: Vec<String>,
}

pub struct CommandRegistrationPolicySection;

impl NodePolicySection for CommandRegistrationPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[2]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn after_reset(&self) -> Option<&'static str> {
        Some(
            "run `ryeos init` (or `ryeos node upgrade`, which plans both): no installed bundle's commands register until an init admits them",
        )
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> Result<Arc<dyn ErasedNodePolicy>> {
        Ok(Arc::new(CommandRegistrationAuthority::from_value(body)?))
    }
}

/// Whether `node` carries a grant that `shipped` does not: a claim rule or a
/// system-source capability. A body that does not read as the current schema of
/// this section is judged wider.
pub fn widens(shipped: &Value, node: &Value) -> bool {
    let (Some(shipped), Some(node)) = (read_current(shipped), read_current(node)) else {
        return true;
    };
    // Every field is named, so a field added to the document is a compile
    // error here until it is given a rule or stated to grant nothing.
    let CommandRegistrationPolicyDocument {
        // Checked on reading; grants nothing.
        schema: _,
        claim_rules: shipped_rules,
        system_source_caps: shipped_system,
    } = &shipped;
    let CommandRegistrationPolicyDocument {
        schema: _,
        claim_rules,
        system_source_caps,
    } = &node;
    claim_rules.iter().any(|rule| !shipped_rules.contains(rule))
        || system_source_caps
            .iter()
            .any(|cap| !shipped_system.contains(cap))
}

/// The body as the section's own document at a schema it accepts, or `None`.
fn read_current(body: &Value) -> Option<CommandRegistrationPolicyDocument> {
    serde_json::from_value::<CommandRegistrationPolicyDocument>(body.clone())
        .ok()
        .filter(|document| {
            CommandRegistrationPolicySection
                .accepted_schemas()
                .contains(&document.schema)
        })
}

/// Whether `body` is the current schema of this section with the grant lists
/// the judge compares.
pub fn parses(body: &Value) -> bool {
    read_current(body).is_some()
}

/// The body of a section that grants no registration authority.
pub fn grants_nothing() -> Value {
    serde_json::json!({
        "schema": 2,
        "claim_rules": [],
        "system_source_caps": []
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    fn body(system: &[&str]) -> serde_json::Value {
        json!({
            "schema": 2,
            "claim_rules": [],
            "system_source_caps": system,
        })
    }

    #[test]
    fn widening_is_an_added_grant() {
        let shipped = body(&["a"]);
        assert!(super::widens(&shipped, &body(&["a", "b"])));
        assert!(!super::widens(&shipped, &body(&[])));
        assert!(!super::widens(&shipped, &shipped));
        assert!(super::widens(&shipped, &json!({"schema": 2})));
    }

    #[test]
    fn an_added_claim_rule_is_wider() {
        let base = super::grants_nothing();
        let mut gained = super::grants_nothing();
        gained["claim_rules"] = json!([{"claim": {"kind": "bundle", "value": "core"}}]);
        assert!(super::widens(&base, &gained));
        assert!(!super::widens(&gained, &base));
    }

    #[test]
    fn a_body_of_another_schema_does_not_parse() {
        let mut other = super::grants_nothing();
        other["schema"] = json!(1);
        assert!(!super::parses(&other));
        assert!(super::widens(&super::grants_nothing(), &other));
    }

    #[test]
    fn the_grants_nothing_body_parses_and_a_bare_schema_does_not() {
        assert!(super::parses(&super::grants_nothing()));
        assert!(!super::parses(&json!({"schema": 2})));
        assert!(!super::widens(
            &super::grants_nothing(),
            &super::grants_nothing()
        ));
    }
}
