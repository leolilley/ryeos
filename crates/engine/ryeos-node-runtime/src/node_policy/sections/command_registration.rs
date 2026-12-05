use std::collections::{BTreeMap, BTreeSet};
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
    pub bundle_source_caps: BTreeMap<String, Vec<String>>,
}

impl CommandRegistrationAuthority {
    /// Every bundle selected for initialization must have an explicit entry,
    /// even when that bundle receives no command-registration capabilities.
    pub fn require_bundle_sources<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        for name in names {
            if !self.bundle_source_caps.contains_key(name) {
                anyhow::bail!(
                    "command registration policy has no explicit authority for active bundle `{name}`"
                );
            }
        }
        Ok(())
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
    bundle_source_caps: BTreeMap<String, Vec<String>>,
}

pub struct CommandRegistrationPolicySection;

impl NodePolicySection for CommandRegistrationPolicySection {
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
    ) -> Result<Arc<dyn ErasedNodePolicy>> {
        let raw: CommandRegistrationPolicyDocument = serde_json::from_value(body.clone())
            .context("failed to parse command registration policy record")?;
        anyhow::ensure!(
            raw.schema == 1,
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
        for (bundle, caps) in &raw.bundle_source_caps {
            crate::node_policy::generation::validate_policy_name("bundle policy", bundle)?;
            let canonical = caps
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            anyhow::ensure!(
                &canonical == caps,
                "command registration caps for bundle `{bundle}` must be sorted and unique"
            );
        }

        Ok(Arc::new(CommandRegistrationAuthority {
            claim_rules: raw.claim_rules,
            system_source_caps: raw.system_source_caps,
            bundle_source_caps: raw.bundle_source_caps,
        }))
    }
}

/// Whether `node` carries a grant that `shipped` does not: a claim rule, a
/// system-source capability, a bundle entry absent from the shipped body
/// (whatever its capabilities: the entry itself lets that bundle register
/// commands that need no capability), or a bundle-source capability the
/// shipped entry lacks. A body that does not read as the current schema of
/// this section is judged wider.
pub fn widens(shipped: &Value, node: &Value) -> bool {
    let (Some(shipped), Some(node)) = (read_grants(shipped), read_grants(node)) else {
        return true;
    };
    if node.rules.iter().any(|rule| !shipped.rules.contains(rule))
        || node.system.iter().any(|cap| !shipped.system.contains(cap))
    {
        return true;
    }
    node.bundles.iter().any(|(name, caps)| {
        let Some(caps) = caps.as_array() else {
            return true;
        };
        let Some(known) = shipped.bundles.get(name).and_then(Value::as_array) else {
            return true;
        };
        caps.iter().any(|cap| !known.contains(cap))
    })
}

/// The three grant lists of a body, as the judge compares them.
struct Grants<'a> {
    rules: &'a Vec<Value>,
    system: &'a Vec<Value>,
    bundles: &'a serde_json::Map<String, Value>,
}

fn read_grants(body: &Value) -> Option<Grants<'_>> {
    let schema = u32::try_from(body.get("schema")?.as_u64()?).ok()?;
    if !CommandRegistrationPolicySection
        .accepted_schemas()
        .contains(&schema)
    {
        return None;
    }
    Some(Grants {
        rules: body.get("claim_rules")?.as_array()?,
        system: body.get("system_source_caps")?.as_array()?,
        bundles: body.get("bundle_source_caps")?.as_object()?,
    })
}

/// Whether `body` is the current schema of this section with the three grant
/// lists the judge compares.
pub fn parses(body: &Value) -> bool {
    read_grants(body).is_some()
}

/// The body of a section that grants no registration authority.
pub fn grants_nothing() -> Value {
    serde_json::json!({
        "schema": 1,
        "claim_rules": [],
        "system_source_caps": [],
        "bundle_source_caps": {}
    })
}

#[cfg(test)]
mod tests {
    use super::CommandRegistrationAuthority;
    use serde_json::json;

    fn body(system: &[&str], bundle_caps: &[(&str, &[&str])]) -> serde_json::Value {
        json!({
            "schema": 1,
            "claim_rules": [],
            "system_source_caps": system,
            "bundle_source_caps": bundle_caps
                .iter()
                .map(|(name, caps)| ((*name).to_owned(), json!(caps)))
                .collect::<serde_json::Map<_, _>>(),
        })
    }

    #[test]
    fn widening_is_an_added_grant() {
        let shipped = body(&["a"], &[("core", &["x"])]);
        assert!(super::widens(
            &shipped,
            &body(&["a", "b"], &[("core", &["x"])])
        ));
        assert!(super::widens(
            &shipped,
            &body(&["a"], &[("core", &["x", "y"])])
        ));
        assert!(super::widens(
            &shipped,
            &body(&["a"], &[("core", &["x"]), ("web", &[])])
        ));
        assert!(!super::widens(&shipped, &body(&[], &[("core", &[])])));
        assert!(!super::widens(&shipped, &shipped));
        assert!(super::widens(&shipped, &json!({"schema": 1})));
    }

    #[test]
    fn a_bundle_entry_the_base_lacks_is_wider_even_with_no_capabilities() {
        let base = body(&[], &[]);
        let gained = body(&[], &[("x", &[])]);
        assert!(super::widens(&base, &gained));
        assert!(super::widens(
            &super::grants_nothing(),
            &json!({"schema": 1, "claim_rules": [], "system_source_caps": [], "bundle_source_caps": {"core": []}})
        ));
        assert!(!super::widens(&gained, &base));
    }

    #[test]
    fn an_added_claim_rule_is_wider() {
        let base = super::grants_nothing();
        let mut gained = super::grants_nothing();
        gained["claim_rules"] = json!([{"bundle": "core", "claim": "x"}]);
        assert!(super::widens(&base, &gained));
        assert!(!super::widens(&gained, &base));
    }

    #[test]
    fn a_body_of_another_schema_does_not_parse() {
        let mut other = super::grants_nothing();
        other["schema"] = json!(2);
        assert!(!super::parses(&other));
        assert!(super::widens(&super::grants_nothing(), &other));
    }

    #[test]
    fn the_grants_nothing_body_parses_and_a_bare_schema_does_not() {
        assert!(super::parses(&super::grants_nothing()));
        assert!(!super::parses(&json!({"schema": 1})));
        assert!(!super::widens(
            &super::grants_nothing(),
            &super::grants_nothing()
        ));
    }

    #[test]
    fn selected_bundle_requires_explicit_entry_even_when_caps_are_empty() {
        let authority = CommandRegistrationAuthority {
            claim_rules: Vec::new(),
            system_source_caps: Vec::new(),
            bundle_source_caps: [("core".to_owned(), Vec::new())].into(),
        };
        authority.require_bundle_sources(["core"]).unwrap();
        let error = authority
            .require_bundle_sources(["core", "test-bundle"])
            .unwrap_err();
        assert!(
            error.to_string().contains("active bundle `test-bundle`"),
            "{error:#}"
        );
    }
}
