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
    /// Slots filled by an exact remote-qualified product.
    pub entries: Vec<RuntimeProductEntry>,
    /// Slots the profile explicitly leaves to the host's own interpreter.
    pub host_interpreters: Vec<HostInterpreterLine>,
}

/// A runtime slot the signed profile leaves to the host interpreter. This is
/// a capability the operator signed, not a fallback: it is unpinned, shown as
/// such, and the interpreter resolves exactly as the runtime's own
/// configuration names it, with no new path from the environment or the
/// project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInterpreterLine {
    /// Canonical unsuffixed ref of the runtime that declares the slot.
    pub runtime_item_ref: String,
    /// The runtime's product slot id.
    pub slot_id: String,
}

/// Where a runtime slot's interpreter comes from, as the profile states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotSource<'a> {
    /// An exact remote-qualified product.
    Entry(&'a RuntimeProductEntry),
    /// The host's own interpreter, by the profile's explicit line.
    HostInterpreter,
    /// The profile states neither; a launch of the runtime refuses.
    Unstated,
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
    /// The attester's ed25519 public key. It is the only key the testimony
    /// signature is checked against; its fingerprint is the attester
    /// principal.
    pub attester_verifying_key: [u8; 32],
    /// The origin node's ed25519 public key. It is the only key the embedded
    /// qualification is checked against; the origin site is derived from it.
    pub origin_node_verifying_key: [u8; 32],
    pub product: RuntimeProductIdentity,
    pub acceptance_policy_ref: String,
    pub acceptance_policy_digest: String,
    pub qualification_policy_ref: String,
    pub qualification_policy_digest: String,
}

/// The exact qualified product a testimony must carry. The qualification
/// policy it was judged under is pinned by the entry's
/// `qualification_policy_ref` and digest; `relationship` is the product
/// relationship the runtime's slot must declare to be filled by it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProductIdentity {
    pub witness_hash: String,
    pub qualification_hash: String,
    pub relationship: String,
}

impl RuntimeProductsPolicy {
    /// A policy naming no runtime products: nothing is admitted on the
    /// profile's word.
    pub fn admitting_nothing() -> Self {
        Self {
            schema: 1,
            entries: Vec::new(),
            host_interpreters: Vec::new(),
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
        if self.host_interpreters.len() > MAX_ENTRIES {
            bail!("node runtime_products policy names more than {MAX_ENTRIES} host interpreters");
        }
        let mut host = BTreeSet::new();
        for line in &self.host_interpreters {
            validate_runtime_slot(&line.runtime_item_ref, &line.slot_id)?;
            let key = (line.runtime_item_ref.as_str(), line.slot_id.as_str());
            if !host.insert(key) {
                bail!(
                    "node runtime_products policy names host interpreter `{}` of `{}` twice",
                    line.slot_id,
                    line.runtime_item_ref
                );
            }
            // Each slot states exactly one source.
            if slots.contains(&key) {
                bail!(
                    "node runtime_products policy states both an entry and a host interpreter \
                     for slot `{}` of `{}`",
                    line.slot_id,
                    line.runtime_item_ref
                );
            }
        }
        Ok(())
    }

    /// The source this profile states for one runtime's slot.
    pub fn slot_source(&self, runtime_item_ref: &str, slot_id: &str) -> SlotSource<'_> {
        if let Some(entry) = self.entry_for(runtime_item_ref, slot_id) {
            return SlotSource::Entry(entry);
        }
        if self
            .host_interpreters
            .iter()
            .any(|line| line.runtime_item_ref == runtime_item_ref && line.slot_id == slot_id)
        {
            return SlotSource::HostInterpreter;
        }
        SlotSource::Unstated
    }

    /// The entry for one runtime's product slot, if the policy names it.
    pub fn entry_for(&self, runtime_item_ref: &str, slot_id: &str) -> Option<&RuntimeProductEntry> {
        self.entries
            .iter()
            .find(|entry| entry.runtime_item_ref == runtime_item_ref && entry.slot_id == slot_id)
    }
}

impl RuntimeProductEntry {
    pub fn attester_key(&self) -> anyhow::Result<lillux::crypto::VerifyingKey> {
        lillux::crypto::VerifyingKey::from_bytes(&self.attester_verifying_key)
            .context("runtime product attester key is not an ed25519 public key")
    }

    pub fn origin_node_key(&self) -> anyhow::Result<lillux::crypto::VerifyingKey> {
        lillux::crypto::VerifyingKey::from_bytes(&self.origin_node_verifying_key)
            .context("runtime product origin node key is not an ed25519 public key")
    }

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
        let attester_key = self.attester_key()?;
        if lillux::crypto::fingerprint(&attester_key) != attester {
            bail!("runtime product attester key is not the attester principal's key");
        }
        crate::identity::validate_canonical_site_id(&self.attester.origin_site_id)
            .context("runtime product attester origin site")?;
        let origin_node_key = self.origin_node_key()?;
        if crate::identity::site_id_for_key(&origin_node_key) != self.attester.origin_site_id {
            bail!("runtime product origin node key is not the origin site's node key");
        }
        validate_hash(&self.product.witness_hash, "runtime product witness hash")?;
        validate_hash(
            &self.product.qualification_hash,
            "runtime product qualification hash",
        )?;
        validate_name(&self.product.relationship).context("runtime product relationship")?;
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

fn validate_runtime_slot(runtime_item_ref: &str, slot_id: &str) -> anyhow::Result<()> {
    validate_canonical_unsuffixed_ref("runtime product runtime", runtime_item_ref)?;
    let runtime = CanonicalRef::parse(runtime_item_ref)
        .context("runtime product runtime ref does not parse")?;
    if runtime.kind != RUNTIME_ITEM_KIND {
        bail!("runtime product runtime `{runtime_item_ref}` must be a `{RUNTIME_ITEM_KIND}` item");
    }
    validate_name(slot_id).context("runtime product slot id")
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

    fn key(seed: u8) -> lillux::crypto::VerifyingKey {
        lillux::crypto::SigningKey::from_bytes(&[seed; 32]).verifying_key()
    }

    fn entry(slot_id: &str) -> Value {
        let attester = key(7);
        let origin_node = key(9);
        serde_json::json!({
            "runtime_item_ref": "tool:ryeos/core/runtimes/python/function",
            "slot_id": slot_id,
            "attester": {
                "principal": format!("fp:{}", lillux::crypto::fingerprint(&attester)),
                "origin_site_id": crate::identity::site_id_for_key(&origin_node),
            },
            "attester_verifying_key": attester.to_bytes(),
            "origin_node_verifying_key": origin_node.to_bytes(),
            "product": {
                "witness_hash": "b".repeat(64),
                "qualification_hash": "c".repeat(64),
                "relationship": "runtime_to_qualified_runtime",
            },
            "acceptance_policy_ref": "config:ryeos/core/acceptance/python",
            "acceptance_policy_digest": "d".repeat(64),
            "qualification_policy_ref": "config:ryeos/core/qualification/python",
            "qualification_policy_digest": "e".repeat(64),
        })
    }

    fn policy(entries: Vec<Value>) -> Value {
        serde_json::json!({"schema": 1, "entries": entries, "host_interpreters": []})
    }

    fn host_line(runtime: &str, slot: &str) -> Value {
        serde_json::json!({"runtime_item_ref": runtime, "slot_id": slot})
    }

    #[test]
    fn a_valid_entry_compiles() {
        let compiled = parse(policy(vec![entry("python")])).unwrap();
        let found = compiled
            .entry_for("tool:ryeos/core/runtimes/python/function", "python")
            .unwrap();
        assert_eq!(found.product.relationship, "runtime_to_qualified_runtime");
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
    fn the_pinned_keys_must_be_the_attester_and_the_origin_site() {
        let good = entry("python");
        let compiled = parse(policy(vec![good.clone()])).unwrap();
        let found = &compiled.entries[0];
        assert_eq!(found.attester_key().unwrap(), key(7));
        assert_eq!(found.origin_node_key().unwrap(), key(9));

        // Another valid key for the attester or the origin node is refused.
        let mut other_attester = good.clone();
        other_attester["attester_verifying_key"] = serde_json::json!(key(8).to_bytes());
        assert!(parse(policy(vec![other_attester])).is_err());
        let mut other_origin = good.clone();
        other_origin["origin_node_verifying_key"] = serde_json::json!(key(8).to_bytes());
        assert!(parse(policy(vec![other_origin])).is_err());
        // A site that is not derived from the origin node key is refused.
        let mut named_site = good.clone();
        named_site["attester"]["origin_site_id"] = Value::String("site:release".into());
        assert!(parse(policy(vec![named_site])).is_err());
        // Keys are exactly 32 bytes and required.
        let mut short = good.clone();
        short["attester_verifying_key"] = serde_json::json!(vec![1u8; 31]);
        assert!(parse(policy(vec![short])).is_err());
        for field in ["attester_verifying_key", "origin_node_verifying_key"] {
            let mut missing = good.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(parse(policy(vec![missing])).is_err(), "{field}");
        }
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
    fn each_slot_states_exactly_one_source() {
        let runtime = "tool:ryeos/core/runtimes/python/function";
        // A host line alone is a stated source.
        let mut body = policy(Vec::new());
        body["host_interpreters"] = serde_json::json!([host_line(runtime, "python")]);
        let compiled = parse(body).unwrap();
        assert_eq!(
            compiled.slot_source(runtime, "python"),
            SlotSource::HostInterpreter
        );
        // An unstated slot is reported, never defaulted.
        assert_eq!(compiled.slot_source(runtime, "other"), SlotSource::Unstated);
        // An entry alone is a stated source.
        let compiled = parse(policy(vec![entry("python")])).unwrap();
        assert!(matches!(
            compiled.slot_source(runtime, "python"),
            SlotSource::Entry(_)
        ));
        // Both for one slot is refused.
        let mut both = policy(vec![entry("python")]);
        both["host_interpreters"] = serde_json::json!([host_line(runtime, "python")]);
        assert!(parse(both).is_err());
        // The same host line twice, a non-tool runtime and a missing field are refused.
        let mut twice = policy(Vec::new());
        twice["host_interpreters"] =
            serde_json::json!([host_line(runtime, "python"), host_line(runtime, "python")]);
        assert!(parse(twice).is_err());
        let mut bad = policy(Vec::new());
        bad["host_interpreters"] = serde_json::json!([host_line(
            "config:ryeos/core/runtimes/python/function",
            "python"
        )]);
        assert!(parse(bad).is_err());
        assert!(parse(serde_json::json!({"schema": 1, "entries": []})).is_err());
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
