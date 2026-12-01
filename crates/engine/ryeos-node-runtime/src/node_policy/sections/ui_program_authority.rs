//! Which publishers' UI keeps node authority, and what other UI may read.
//!
//! A view or Surface keeps node authority only when every member of its
//! extends chain was verified under a signature whose fingerprint this
//! section lists. Any other bundle's UI is a program: it reads its own
//! bundle's services plus the read services listed here, and acts only
//! through its own bundle's services. The lists are node-signed policy, so no
//! installed bundle can add itself to either, and there is no daemon default:
//! registration makes the section a required member of every complete
//! node-policy generation. An empty publisher list gives no publisher node
//! authority.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "ui_program_authority";

/// The capability prefix every listed read service carries.
pub const SERVICE_CAPABILITY_PREFIX: &str = "ryeos.execute.service.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiProgramAuthorityPolicy {
    pub schema: u32,
    /// Signer fingerprints (64 lowercase hex characters) whose bundles' UI
    /// keeps node authority. Matched against the fingerprint of the verified
    /// signature, never against a name a bundle states.
    pub first_party_publishers: Vec<String>,
    /// Read services a program's UI may bind beyond its own bundle's, each
    /// named exactly by its execute capability.
    pub program_sources: Vec<String>,
}

impl UiProgramAuthorityPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != 1 {
            bail!("UI program authority node policy schema is not current");
        }
        let mut seen = BTreeSet::new();
        for fingerprint in &self.first_party_publishers {
            if fingerprint.len() != 64
                || !fingerprint
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                bail!(
                    "UI program authority first_party_publishers entry `{fingerprint}` is not a 64-character lowercase hex fingerprint"
                );
            }
            if !seen.insert(fingerprint) {
                bail!("UI program authority lists publisher `{fingerprint}` twice");
            }
        }
        let mut seen = BTreeSet::new();
        for source in &self.program_sources {
            let Some(service) = source.strip_prefix(SERVICE_CAPABILITY_PREFIX) else {
                bail!(
                    "UI program authority program_sources entry `{source}` is not a service capability ({SERVICE_CAPABILITY_PREFIX}<service>)"
                );
            };
            if service.is_empty()
                || source.contains('*')
                || source
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
            {
                bail!(
                    "UI program authority program_sources entry `{source}` must name one service exactly"
                );
            }
            if !seen.insert(source) {
                bail!("UI program authority lists source `{source}` twice");
            }
        }
        Ok(())
    }

    /// Read and verify the `ui_program_authority` member of a stopped node's
    /// signed policy generation, without compiling the other sections.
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
            serde_json::from_value(body).context("parse UI program authority node policy")?;
        record.validate()?;
        Ok(record)
    }

    /// Whether UI verified under `fingerprint` keeps node authority.
    pub fn is_first_party(&self, fingerprint: &str) -> bool {
        self.first_party_publishers
            .iter()
            .any(|listed| listed == fingerprint)
    }
}

impl TypedNodePolicy for UiProgramAuthorityPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct UiProgramAuthorityPolicySection;

impl NodePolicySection for UiProgramAuthorityPolicySection {
    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: UiProgramAuthorityPolicy = serde_json::from_value(body.clone())
            .context("parse UI program authority node policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> NodePolicyContext {
        NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: "/node/policies/ui_program_authority.yaml".into(),
            signer_fingerprint: "ab".repeat(32),
        }
    }

    fn current_body() -> Value {
        serde_json::json!({
            "schema": 1,
            "first_party_publishers": ["0f".repeat(32)],
            "program_sources": ["ryeos.execute.service.ui/ryeos-ui/field/project"]
        })
    }

    fn parse(body: &Value) -> anyhow::Result<UiProgramAuthorityPolicy> {
        let parsed = UiProgramAuthorityPolicySection.parse(&context(), body)?;
        Ok(parsed
            .as_any()
            .downcast_ref::<UiProgramAuthorityPolicy>()
            .unwrap()
            .clone())
    }

    #[test]
    fn parses_the_current_lists() {
        let policy = parse(&current_body()).unwrap();
        assert!(policy.is_first_party(&"0f".repeat(32)));
        assert!(!policy.is_first_party(&"0e".repeat(32)));
        assert_eq!(
            policy.program_sources,
            ["ryeos.execute.service.ui/ryeos-ui/field/project"]
        );
    }

    #[test]
    fn an_empty_publisher_list_parses_and_lists_no_one() {
        let mut body = current_body();
        body["first_party_publishers"] = serde_json::json!([]);
        let policy = parse(&body).unwrap();
        assert!(!policy.is_first_party(&"0f".repeat(32)));
    }

    #[test]
    fn rejects_absent_stale_unknown_malformed_and_duplicate_entries() {
        let original = current_body();
        let mut bad = Vec::new();
        for name in ["schema", "first_party_publishers", "program_sources"] {
            let mut missing = original.clone();
            missing.as_object_mut().unwrap().remove(name);
            bad.push(missing);
        }
        for schema in [0, 2] {
            let mut stale = original.clone();
            stale["schema"] = serde_json::json!(schema);
            bad.push(stale);
        }
        let mut unknown = original.clone();
        unknown["default_publishers"] = serde_json::json!([]);
        bad.push(unknown);
        for fingerprint in [
            "0F".repeat(32),
            "0f".repeat(31),
            "zz".repeat(32),
            String::new(),
        ] {
            let mut body = original.clone();
            body["first_party_publishers"] = serde_json::json!([fingerprint]);
            bad.push(body);
        }
        let mut twice = original.clone();
        twice["first_party_publishers"] = serde_json::json!(["0f".repeat(32), "0f".repeat(32)]);
        bad.push(twice);
        for source in [
            "ryeos.execute.service.ui/*",
            "ryeos.execute.service.",
            "ryeos.execute.tool.ryeos/core/fetch",
            "ui/ryeos-ui/field/project",
            "ryeos.execute.service.ui/ryeos-ui/field project",
        ] {
            let mut body = original.clone();
            body["program_sources"] = serde_json::json!([source]);
            bad.push(body);
        }
        let mut twice = original;
        twice["program_sources"] = serde_json::json!([
            "ryeos.execute.service.ui/ryeos-ui/field/project",
            "ryeos.execute.service.ui/ryeos-ui/field/project"
        ]);
        bad.push(twice);
        for body in bad {
            assert!(parse(&body).is_err(), "{body}");
        }
    }
}
