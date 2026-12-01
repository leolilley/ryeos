//! Node-owned naming of the remote-qualified runtime products a node admits
//! on its signed profile's word.
//!
//! Each entry names one bundle runtime product slot and the one product the
//! node may admit for it without an operator step: the attester that testifies
//! to it, the exact witness and qualification it carries, and the acceptance
//! and qualification policies it must have been judged under. A testimony
//! admits the product only when it matches every field exactly. A slot with no
//! entry admits nothing on the profile's word.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_state::external_content::products::qualification_testimony::RemoteQualificationTrustedAttester;
use ryeos_state::external_content::products::{validate_canonical_unsuffixed_ref, validate_name};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::bundle_publication::validate_hash;
use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "runtime_products";

/// Most runtime product entries one policy may name.
pub const MAX_ENTRIES: usize = 16;

/// The item kind a runtime product's runtime must have.
const RUNTIME_ITEM_KIND: &str = "tool";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProductsPolicy {
    pub schema: u32,
    pub entries: Vec<RuntimeProductEntry>,
}

/// One bundle runtime product slot and the exact remote-qualified product the
/// node admits for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProductEntry {
    /// Canonical unsuffixed ref of the runtime that declares the slot.
    pub runtime_item_ref: String,
    /// The runtime's product slot id.
    pub slot_id: String,
    /// The release node operator whose testimony is accepted, and the origin
    /// site that testimony must come from.
    pub attester: RemoteQualificationTrustedAttester,
    pub product: RuntimeProductIdentity,
    pub acceptance_policy_ref: String,
    pub acceptance_policy_digest: String,
    pub qualification_policy_ref: String,
    pub qualification_policy_digest: String,
}

/// The exact qualified product a testimony must carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProductIdentity {
    pub witness_hash: String,
    pub qualification_hash: String,
    pub relationship: String,
    pub qualification_policy: String,
}

impl RuntimeProductsPolicy {
    /// A policy naming no runtime products: nothing is admitted on the
    /// profile's word.
    pub fn admitting_nothing() -> Self {
        Self {
            schema: 1,
            entries: Vec::new(),
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != 1 {
            bail!("node runtime_products policy schema is not current");
        }
        if self.entries.len() > MAX_ENTRIES {
            bail!("node runtime_products policy names more than {MAX_ENTRIES} entries");
        }
        let mut slots = BTreeSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !slots.insert((entry.runtime_item_ref.as_str(), entry.slot_id.as_str())) {
                bail!(
                    "node runtime_products policy names slot `{}` of `{}` twice",
                    entry.slot_id,
                    entry.runtime_item_ref
                );
            }
        }
        Ok(())
    }

    /// The entry for one runtime's product slot, if the policy names it.
    pub fn entry_for(&self, runtime_item_ref: &str, slot_id: &str) -> Option<&RuntimeProductEntry> {
        self.entries
            .iter()
            .find(|entry| entry.runtime_item_ref == runtime_item_ref && entry.slot_id == slot_id)
    }
}

impl RuntimeProductEntry {
    fn validate(&self) -> anyhow::Result<()> {
        validate_canonical_unsuffixed_ref("runtime product runtime", &self.runtime_item_ref)?;
        let runtime = CanonicalRef::parse(&self.runtime_item_ref)
            .context("runtime product runtime ref does not parse")?;
        if runtime.kind != RUNTIME_ITEM_KIND {
            bail!(
                "runtime product runtime `{}` must be a `{RUNTIME_ITEM_KIND}` item",
                self.runtime_item_ref
            );
        }
        validate_name(&self.slot_id).context("runtime product slot id")?;
        let attester = self
            .attester
            .principal
            .strip_prefix("fp:")
            .context("runtime product attester must be an exact fingerprint principal")?;
        validate_hash(attester, "runtime product attester fingerprint")?;
        crate::identity::validate_canonical_site_id(&self.attester.origin_site_id)
            .context("runtime product attester origin site")?;
        validate_hash(&self.product.witness_hash, "runtime product witness hash")?;
        validate_hash(
            &self.product.qualification_hash,
            "runtime product qualification hash",
        )?;
        validate_name(&self.product.relationship).context("runtime product relationship")?;
        validate_name(&self.product.qualification_policy)
            .context("runtime product qualification policy")?;
        validate_config_ref(
            "runtime product acceptance policy",
            &self.acceptance_policy_ref,
        )?;
        validate_hash(
            &self.acceptance_policy_digest,
            "runtime product acceptance policy digest",
        )?;
        validate_config_ref(
            "runtime product qualification policy",
            &self.qualification_policy_ref,
        )?;
        validate_hash(
            &self.qualification_policy_digest,
            "runtime product qualification policy digest",
        )?;
        Ok(())
    }
}

fn validate_config_ref(label: &str, value: &str) -> anyhow::Result<()> {
    validate_canonical_unsuffixed_ref(label, value)?;
    if !value.starts_with("config:") {
        bail!("{label} must be an exact config ref");
    }
    Ok(())
}

impl TypedNodePolicy for RuntimeProductsPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct RuntimeProductsPolicySection;

impl NodePolicySection for RuntimeProductsPolicySection {
    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: RuntimeProductsPolicy =
            serde_json::from_value(body.clone()).context("parse node runtime_products policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: Value) -> anyhow::Result<RuntimeProductsPolicy> {
        let context = NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: format!("{SECTION_NAME}.yaml").into(),
            signer_fingerprint: String::new(),
        };
        let record = RuntimeProductsPolicySection.parse(&context, &body)?;
        Ok(record
            .as_any()
            .downcast_ref::<RuntimeProductsPolicy>()
            .expect("runtime_products compiler returns its typed record")
            .clone())
    }

    fn entry(slot_id: &str) -> Value {
        serde_json::json!({
            "runtime_item_ref": "tool:ryeos/core/runtimes/python/function",
            "slot_id": slot_id,
            "attester": {
                "principal": format!("fp:{}", "a".repeat(64)),
                "origin_site_id": "site:release",
            },
            "product": {
                "witness_hash": "b".repeat(64),
                "qualification_hash": "c".repeat(64),
                "relationship": "runtime_to_qualified_runtime",
                "qualification_policy": "gnu-python",
            },
            "acceptance_policy_ref": "config:ryeos/core/acceptance/python",
            "acceptance_policy_digest": "d".repeat(64),
            "qualification_policy_ref": "config:ryeos/core/qualification/python",
            "qualification_policy_digest": "e".repeat(64),
        })
    }

    fn policy(entries: Vec<Value>) -> Value {
        serde_json::json!({"schema": 1, "entries": entries})
    }

    #[test]
    fn a_valid_entry_compiles() {
        let compiled = parse(policy(vec![entry("python")])).unwrap();
        let found = compiled
            .entry_for("tool:ryeos/core/runtimes/python/function", "python")
            .unwrap();
        assert_eq!(found.product.qualification_policy, "gnu-python");
        assert!(
            compiled
                .entry_for("tool:ryeos/core/runtimes/python/function", "other")
                .is_none()
        );
    }

    #[test]
    fn an_empty_policy_compiles_to_no_entries() {
        let compiled = parse(policy(Vec::new())).unwrap();
        assert_eq!(compiled, RuntimeProductsPolicy::admitting_nothing());
        assert!(compiled.entries.is_empty());
        // There is no code default: the body must state its entries.
        assert!(parse(serde_json::json!({"schema": 1})).is_err());
    }

    #[test]
    fn a_duplicate_runtime_slot_is_refused() {
        assert!(parse(policy(vec![entry("python"), entry("python")])).is_err());
        parse(policy(vec![entry("python"), entry("python-extra")])).unwrap();
    }

    #[test]
    fn a_bad_hash_is_refused() {
        for (path, value) in [
            ("/product/witness_hash", "B".repeat(64)),
            ("/product/qualification_hash", "c".repeat(63)),
            ("/acceptance_policy_digest", "z".repeat(64)),
            ("/qualification_policy_digest", String::new()),
            ("/attester/principal", "a".repeat(64)),
            ("/attester/principal", format!("fp:{}", "A".repeat(64))),
        ] {
            let mut bad = entry("python");
            *bad.pointer_mut(path).unwrap() = Value::String(value);
            assert!(parse(policy(vec![bad])).is_err(), "{path}");
        }
    }

    #[test]
    fn a_non_bundle_or_non_tool_runtime_ref_is_refused() {
        for runtime in [
            "directive:ryeos/core/runtimes/python/function",
            "config:ryeos/core/runtimes/python/function",
            "ryeos/core/runtimes/python/function",
            "tool:ryeos/core/runtimes/python/function@t:2026-01-01T00:00:00Z",
            "tool:../project/runtime",
            "tool:/abs/runtime",
        ] {
            let mut bad = entry("python");
            bad["runtime_item_ref"] = Value::String(runtime.to_owned());
            assert!(parse(policy(vec![bad])).is_err(), "{runtime}");
        }
    }

    #[test]
    fn non_config_policy_refs_and_bad_tokens_are_refused() {
        for (path, value) in [
            (
                "/acceptance_policy_ref",
                "tool:ryeos/core/acceptance/python",
            ),
            ("/qualification_policy_ref", "config:"),
            ("/product/relationship", ""),
            ("/product/qualification_policy", "GNU Python"),
            ("/slot_id", "Python"),
            ("/attester/origin_site_id", "release"),
        ] {
            let mut bad = entry("python");
            *bad.pointer_mut(path).unwrap() = Value::String(value.to_owned());
            assert!(parse(policy(vec![bad])).is_err(), "{path}");
        }
    }

    #[test]
    fn unknown_fields_and_other_schemas_are_refused() {
        let mut extra = entry("python");
        extra["extra"] = Value::Bool(true);
        assert!(parse(policy(vec![extra])).is_err());
        let mut nested = entry("python");
        nested["product"]["extra"] = Value::Bool(true);
        assert!(parse(policy(vec![nested])).is_err());
        let mut attester = entry("python");
        attester["attester"]["extra"] = Value::Bool(true);
        assert!(parse(policy(vec![attester])).is_err());
        assert!(parse(serde_json::json!({"schema": 1, "entries": [], "extra": 1})).is_err());
        assert!(parse(serde_json::json!({"schema": 2, "entries": []})).is_err());
    }

    #[test]
    fn the_seventeenth_entry_is_refused() {
        let entries = |count: usize| {
            (0..count)
                .map(|index| entry(&format!("slot-{index}")))
                .collect::<Vec<_>>()
        };
        parse(policy(entries(MAX_ENTRIES))).unwrap();
        assert!(parse(policy(entries(MAX_ENTRIES + 1))).is_err());
    }
}
