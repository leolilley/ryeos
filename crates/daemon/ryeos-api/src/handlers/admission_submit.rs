//! `admission/submit` — admit a local CAS root under a node policy.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

pub(crate) use ryeos_state::admission::LOCAL_ADMISSION_POLICY;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub subject_hash: String,
    pub policy: String,
    #[serde(default = "default_claim")]
    pub claim: String,
    #[serde(default)]
    pub max_objects: Option<usize>,
    #[serde(default)]
    pub max_blobs: Option<usize>,
    #[serde(default)]
    pub max_object_bytes: Option<u64>,
    #[serde(default)]
    pub max_total_object_bytes: Option<u64>,
    #[serde(default)]
    pub max_blob_bytes: Option<u64>,
    #[serde(default)]
    pub max_total_blob_bytes: Option<u64>,
    #[serde(default)]
    pub max_links_per_object: Option<usize>,
}

fn default_claim() -> String {
    "accepted".to_string()
}

pub async fn handle(req: Request, state: Arc<AppState>) -> Result<Value> {
    if !is_canonical_hash(&req.subject_hash) {
        return Err(typed_refusal(
            "invalid_admission_subject_hash",
            400,
            format!("invalid admission subject hash: {}", req.subject_hash),
        )
        .into());
    }
    if req.policy != LOCAL_ADMISSION_POLICY {
        return Err(typed_refusal(
            "unsupported_admission_policy",
            400,
            format!("unsupported admission policy: {}", req.policy),
        )
        .into());
    }
    if req.claim != "accepted" {
        return Err(typed_refusal(
            "unsupported_admission_claim",
            400,
            format!("unsupported admission claim: {}", req.claim),
        )
        .into());
    }
    let policy = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy>(
    )?;
    let limits = policy.admit(
        ryeos_node_runtime::node_policy::sections::object_closure::RequestedObjectTransferLimits {
            max_objects: req.max_objects,
            max_blobs: req.max_blobs,
            max_object_bytes: req.max_object_bytes,
            max_total_object_bytes: req.max_total_object_bytes,
            max_blob_bytes: req.max_blob_bytes,
            max_total_blob_bytes: req.max_total_blob_bytes,
            max_response_bytes: None,
            max_links_per_object: req.max_links_per_object,
        },
    )?;

    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    let request = ryeos_state::AdmissionRequest {
        subject_hash: req.subject_hash,
        policy: req.policy,
        claim: req.claim,
        limits: ryeos_state::object_closure::ObjectClosureLimits {
            max_objects: limits.max_objects,
            max_blobs: limits.max_blobs,
            max_object_bytes: limits.max_object_bytes,
            max_total_object_bytes: limits.max_total_object_bytes,
            max_blob_bytes: limits.max_blob_bytes,
            max_total_blob_bytes: limits.max_total_blob_bytes,
            max_links_per_object: limits.max_links_per_object,
        },
    };

    let authority = state
        .state_store
        .with_state_db(|db| db.pinned_authority())?;
    let _cas_guard = authority.acquire_shared_guard()?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|e| anyhow::anyhow!("cannot acquire CAS write permit: {e:#}"))?;
    let result = state.state_store.with_state_db(|db| {
        ryeos_state::admit_root(
            db,
            &request,
            &signer,
            state.identity.verifying_key(),
            &_cas_guard,
        )
    })?;

    Ok(serde_json::json!({
        "subject_hash": result.subject_hash,
        "policy": result.policy,
        "claim": result.claim,
        "attestation_hash": result.attestation_hash,
        "reused_existing": result.reused_existing,
    }))
}

fn is_canonical_hash(hash: &str) -> bool {
    lillux::valid_hash(hash) && !hash.bytes().any(|b| b.is_ascii_uppercase())
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:admission/submit",
    endpoint: "admission.submit",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.admission/submit"],
    handler: |params, _ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, state).await
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    /// `ryeos admission submit <subject>` defaults to exactly the policy and
    /// claim this service admits, so the command cannot drift from it.
    #[test]
    fn the_admission_submit_command_defaults_to_the_local_policy() {
        let command: serde_json::Value = serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/node/commands/admission-submit.yaml"
        )))
        .unwrap();
        assert_eq!(command["defaults"]["policy"], LOCAL_ADMISSION_POLICY);
        assert_eq!(command["defaults"]["claim"], default_claim());
        assert_eq!(command["dispatch"]["execute"], DESCRIPTOR.service_ref);
        assert_eq!(
            command["tokens"],
            serde_json::json!(["admission", "submit"])
        );
    }
}
