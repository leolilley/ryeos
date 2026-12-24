//! `ui.ryeos.node.capabilities.wording` — the signed words for the codes a
//! client shows about a node's capabilities.
//!
//! The sentence and tone for each code come from the signed config
//! `config:ryeos/ui/node-capability-wording`. A client resolves a code against
//! that config and falls back to the config's own fallback for a code it does
//! not list, so a new host class, proof name or grant needs a config edit and
//! no code change.
//!
//! This module decides no meaning. The wording handler verifies the config,
//! refuses an unknown field, an empty sentence or a tone outside the closed
//! list, and returns the tables as the config wrote them.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_client_base::signature_wording::{SIGNATURE_WORDING_CONTRACT, SignatureWording};
use ryeos_executor::executor::ServiceAvailability;

pub const WORDING_CONTRACT: &str = "ryeos.ui.node_capability_wording.v1";
pub const CONFIG_REF: &str = "config:ryeos/ui/node-capability-wording";
const CONFIG_PATH: &str = "ryeos/ui/node-capability-wording.yaml";
pub const SIGNATURE_CONFIG_REF: &str = "config:ryeos/ui/signature-wording";
const SIGNATURE_CONFIG_PATH: &str = "ryeos/ui/signature-wording.yaml";

/// The tones a wording entry may name.
pub const TONES: [&str; 5] = ["none", "good", "warn", "danger", "accent"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesRequest {}

/// One sentence, the tone it is drawn in, and optionally a longer line that
/// says what it means.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub label: String,
    pub tone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The signed words, keyed on the facts' codes. A code a table does not list
/// reads as `fallback`; `guarantees` and `grants` are open by design, and only
/// the names they list are worded.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wording {
    pub fallback: Entry,
    pub report_states: BTreeMap<String, Entry>,
    pub isolation_modes: BTreeMap<String, Entry>,
    pub host_classes: BTreeMap<String, Entry>,
    pub proof_states: BTreeMap<String, Entry>,
    pub grades: BTreeMap<String, Entry>,
    pub guarantees: BTreeMap<String, Entry>,
    pub grants: BTreeMap<String, Entry>,
    /// The coverage word of each collection of a record read.
    pub coverage_states: BTreeMap<String, Entry>,
    /// The verification status of a record read.
    pub verify_states: BTreeMap<String, Entry>,
    /// The reason code of a record that failed or is stale.
    pub verify_reasons: BTreeMap<String, Entry>,
}

impl Wording {
    fn entries(&self) -> impl Iterator<Item = &Entry> {
        std::iter::once(&self.fallback).chain(
            [
                &self.report_states,
                &self.isolation_modes,
                &self.host_classes,
                &self.proof_states,
                &self.grades,
                &self.guarantees,
                &self.grants,
                &self.coverage_states,
                &self.verify_states,
                &self.verify_reasons,
            ]
            .into_iter()
            .flat_map(BTreeMap::values),
        )
    }
}

/// Parse a verified config body into the response clients read. The envelope
/// fields are dropped first; any other unknown field is refused, an empty
/// sentence is refused and a tone outside the closed list is refused.
pub fn response_from_config(value: Value) -> Result<Value, String> {
    let wording = wording_from_config(value)?;
    let mut response = serde_json::to_value(&wording).map_err(|error| error.to_string())?;
    if let Some(object) = response.as_object_mut() {
        object.insert("schema_version".into(), json!(WORDING_CONTRACT));
    }
    Ok(response)
}

/// Parse and check a verified config body.
pub fn wording_from_config(mut value: Value) -> Result<Wording, String> {
    let Some(object) = value.as_object_mut() else {
        return Err("node capability wording is not a mapping".into());
    };
    for envelope in ["category", "version", "description"] {
        object.remove(envelope);
    }
    let wording: Wording = serde_json::from_value(value)
        .map_err(|error| format!("node capability wording: {error}"))?;
    for entry in wording.entries() {
        if entry.label.trim().is_empty()
            || entry.detail.as_deref().is_some_and(|d| d.trim().is_empty())
        {
            return Err("node capability wording has an empty sentence".into());
        }
        if !TONES.contains(&entry.tone.as_str()) {
            return Err(format!(
                "node capability wording has an unknown tone {}",
                entry.tone
            ));
        }
    }
    Ok(wording)
}

/// Add the signed signature entry to the response under `signature`, checked
/// and stamped with its own contract.
pub fn attach_signature_wording(response: &mut Value, config: Value) -> Result<(), String> {
    let wording = SignatureWording::from_config(config)?;
    let mut signature = serde_json::to_value(&wording).map_err(|error| error.to_string())?;
    if let Some(object) = signature.as_object_mut() {
        object.insert("schema_version".into(), json!(SIGNATURE_WORDING_CONTRACT));
    }
    if let Some(object) = response.as_object_mut() {
        object.insert("signature".into(), signature);
    }
    Ok(())
}

/// Resolve and verify the signed wording.
pub fn load_wording(state: &AppState) -> Result<Value> {
    let value = super::ui_attention::load_signed_config(state, CONFIG_PATH, CONFIG_REF)?;
    let mut response = response_from_config(value).map_err(HandlerError::Internal)?;
    let signature = super::ui_attention::load_signed_config(
        state,
        SIGNATURE_CONFIG_PATH,
        SIGNATURE_CONFIG_REF,
    )?;
    attach_signature_wording(&mut response, signature).map_err(HandlerError::Internal)?;
    Ok(response)
}

pub async fn handle_wording(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let _request: CapabilitiesRequest = serde_json::from_value(params)
        .map_err(|error| HandlerError::BadRequest(format!("invalid request: {error}")))?;
    load_wording(&state)
}

pub const WORDING_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/ryeos-ui/node/capabilities/wording",
    endpoint: "ui.ryeos.node.capabilities.wording",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move { handle_wording(params, ctx, state).await })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped() -> Value {
        let path = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/config/ryeos/ui/node-capability-wording.yaml");
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn the_shipped_wording_is_a_readable_response() {
        let response = response_from_config(shipped()).unwrap();
        assert_eq!(response["schema_version"], WORDING_CONTRACT);
        assert_eq!(
            response["isolation_modes"]["disabled"]["label"],
            "Trusted, not contained"
        );
    }

    #[test]
    fn the_signature_entry_is_served_as_read_and_a_changed_entry_changes_it() {
        let path = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/config/ryeos/ui/signature-wording.yaml");
        let config: Value = serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut response = response_from_config(shipped()).unwrap();
        attach_signature_wording(&mut response, config.clone()).unwrap();
        assert_eq!(
            response["signature"]["schema_version"],
            SIGNATURE_WORDING_CONTRACT
        );
        assert_eq!(
            response["signature"]["signed_by_key"]["label"],
            config["signed_by_key"]["label"]
        );
        let mut changed = config;
        changed["signed_by_key"]["label"] = json!("signed with key {fingerprint}");
        let mut again = response_from_config(shipped()).unwrap();
        attach_signature_wording(&mut again, changed).unwrap();
        assert_eq!(
            again["signature"]["signed_by_key"]["label"],
            "signed with key {fingerprint}"
        );
    }

    #[test]
    fn a_bad_tone_an_empty_sentence_a_missing_table_or_a_stray_field_is_refused() {
        let mut bad_tone = shipped();
        bad_tone["isolation_modes"]["disabled"]["tone"] = json!("loud");
        assert!(response_from_config(bad_tone).is_err());
        let mut empty = shipped();
        empty["host_classes"]["hosted"]["label"] = json!("  ");
        assert!(response_from_config(empty).is_err());
        let mut empty_detail = shipped();
        empty_detail["isolation_modes"]["enforce"]["detail"] = json!("");
        assert!(response_from_config(empty_detail).is_err());
        let mut stray = shipped();
        stray["extra"] = json!(true);
        assert!(response_from_config(stray).is_err());
        let mut stray_entry = shipped();
        stray_entry["fallback"]["colour"] = json!("red");
        assert!(response_from_config(stray_entry).is_err());
        let mut missing_table = shipped();
        missing_table.as_object_mut().unwrap().remove("grades");
        assert!(response_from_config(missing_table).is_err());
        assert!(response_from_config(json!([])).is_err());
    }

    /// Words that say a job is kept apart from the node or from other jobs.
    const KEPT_APART: [&str; 4] = [
        "kept apart",
        "keeps jobs apart",
        "each job gets",
        "runs on its own",
    ];

    fn says_kept_apart(entry: &Entry) -> bool {
        let text = format!(
            "{} {}",
            entry.label,
            entry.detail.as_deref().unwrap_or_default()
        )
        .to_lowercase();
        KEPT_APART.iter().any(|phrase| text.contains(phrase))
    }

    /// The lines the node page shows for a report: the isolation mode the
    /// report's `isolation:enforced` decision selects, then the wording of each
    /// proof the report provides that the wording lists.
    fn page_lines<'a>(wording: &'a Wording, enforced: bool, provided: &[&str]) -> Vec<&'a Entry> {
        let mode = if enforced { "enforce" } else { "disabled" };
        std::iter::once(&wording.isolation_modes[mode])
            .chain(
                provided
                    .iter()
                    .filter_map(|name| wording.guarantees.get(*name)),
            )
            .collect()
    }

    #[test]
    fn no_shipped_sentence_says_jobs_are_kept_apart_on_a_node_that_does_not_keep_them_apart() {
        let wording = wording_from_config(shipped()).unwrap();
        // What the machine can do is not what the node does.
        let namespaces = &wording.guarantees["isolation:namespaces"];
        assert!(!says_kept_apart(namespaces), "{namespaces:?}");
        // A node that does not keep jobs apart says so, and not that the host cannot.
        let disabled = &wording.isolation_modes["disabled"];
        let disabled_detail = disabled.detail.as_deref().unwrap_or_default();
        assert!(
            disabled_detail.contains("does not keep jobs apart"),
            "{disabled:?}"
        );
        assert!(
            !disabled_detail.to_lowercase().contains("cannot"),
            "{disabled:?}"
        );
        // Only the contained mode says it, and any `isolation:enforced`
        // guarantee entry would be the other place.
        for (name, entry) in &wording.guarantees {
            assert!(
                !says_kept_apart(entry) || name == "isolation:enforced",
                "{name}: {entry:?}"
            );
        }
        // A host class is the owner's policy choice, not proof of what the
        // machine can do, so it says neither that jobs are kept apart nor that
        // the host cannot keep them apart.
        for (name, entry) in &wording.host_classes {
            let text = format!(
                "{} {}",
                entry.label,
                entry.detail.as_deref().unwrap_or_default()
            )
            .to_lowercase();
            assert!(
                !says_kept_apart(entry) && !text.contains("cannot keep"),
                "{name}: {entry:?}"
            );
        }
        for (name, entry) in &wording.isolation_modes {
            assert_eq!(
                says_kept_apart(entry),
                name == "enforce",
                "{name}: {entry:?}"
            );
        }
    }

    #[test]
    fn a_page_says_jobs_are_kept_apart_only_on_a_node_that_enforces_it() {
        let wording = wording_from_config(shipped()).unwrap();
        let reported = ["isolation:namespaces", "limits:scope"];
        let machine_can = page_lines(&wording, false, &reported);
        assert_eq!(
            machine_can
                .iter()
                .filter(|entry| says_kept_apart(entry))
                .count(),
            0,
            "{machine_can:?}"
        );
        let node_does = page_lines(&wording, true, &reported);
        assert_eq!(
            node_does
                .iter()
                .filter(|entry| says_kept_apart(entry))
                .count(),
            1,
            "{node_does:?}"
        );
    }

    /// Every table entry of the shipped wording has a tone from the closed
    /// list, and the config reads as a response.
    #[test]
    fn the_shipped_wording_tones_are_all_closed_codes() {
        let wording = wording_from_config(shipped()).unwrap();
        assert!(response_from_config(shipped()).is_ok());
        for entry in wording.entries() {
            assert!(TONES.contains(&entry.tone.as_str()), "{}", entry.tone);
        }
        // The host classes the shipped isolation profiles declare.
        for class in ["hosted", "local", "local_unconfined"] {
            assert!(wording.host_classes.contains_key(class), "{class}");
        }
        // The guarantees a hosted node and a contained node both report on.
        for name in [
            "isolation:namespaces",
            "limits:scope",
            "accounting",
            "residency:locked",
            "residency:swap_limit",
            "residency:swap_absent",
            "storage:durable_root",
            "credential:private_home",
        ] {
            assert!(wording.guarantees.contains_key(name), "{name}");
        }
    }

    #[test]
    fn the_shipped_wording_covers_every_coverage_word_and_verify_code_and_a_missing_one_reads_not_known()
     {
        let wording = wording_from_config(shipped()).unwrap();
        for word in [
            "present",
            "not_reported",
            "not_a_map",
            "key_field_collision",
        ] {
            assert!(wording.coverage_states.contains_key(word), "{word}");
        }
        for status in ["verified", "failed", "unverified_kind"] {
            assert!(wording.verify_states.contains_key(status), "{status}");
        }
        for reason in [
            "absent",
            "unreadable",
            "oversized",
            "stale_format",
            "digest_mismatch",
            "wrong_signer",
            "bad_signature",
            "host_restarted",
            "policy_generation_changed",
            "policy_generation_unreadable",
            "stale",
        ] {
            assert!(wording.verify_reasons.contains_key(reason), "{reason}");
        }
        // A code no table lists reads as the fallback, which says "not known".
        assert!(
            wording.fallback.label.to_lowercase().contains("not known"),
            "{}",
            wording.fallback.label
        );
    }
}
