//! A started workflow planted straight into the state store, so a test can
//! judge it through the service gate without driving a remote.

use super::*;
use base64::Engine as _;

#[cfg(test)]
pub(super) fn operation_fixture() -> Operation {
    operation_for("svc-1789074790258-1427d4e2")
}

/// The fixture operation for the service invocation `source_invocation_id`,
/// from which its source work id is derived.
fn operation_for(source_invocation_id: &str) -> Operation {
    let target_key = lillux::crypto::Ed25519SigningKey::from_seed(&[29_u8; 32]).public_key();
    let request = serde_json::json!({
        "workflow_ref": "config:development/remote-worker",
        "credential_profile_id": "personal",
        "task": {"objective": "edit"},
        "target_product_selections": [],
    });
    let source_invocation_id = source_invocation_id.to_owned();
    let source_work_id = derive_source_work_id(&source_invocation_id).unwrap();
    Operation {
        operation_type: OPERATION_TYPE.into(),
        schema: OPERATION_SCHEMA.into(),
        source_work_id: source_work_id.clone(),
        source_invocation_id,
        source_site_id: "site:source".into(),
        admitted_start_request_digest: ryeos_state::objects::canonical_value_digest(&request)
            .unwrap(),
        admitted_start_request: request,
        operator_fingerprint: "a".repeat(64),
        delegation_digest: "b".repeat(64),
        remote: "default".into(),
        remote_url: "https://example.invalid".into(),
        target_site_id: "site:target".into(),
        target_principal_id: format!("fp:{}", lillux::crypto::fingerprint(&target_key)),
        target_signing_key: format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(target_key.raw_bytes())
        ),
        local_project_path: "/source".into(),
        target_project_path: "/target".into(),
        project_name: ryeos_state::project_identity::ProjectName::new("demo").unwrap(),
        remote_owner: format!("pid:v1:{}", "c".repeat(64)).parse().unwrap(),
        admitted_source_snapshot_hash: "d".repeat(64),
        source_snapshot_hash: "d".repeat(64),
        workflow_ref: "config:development/remote-worker".into(),
        credential_profile_id: "personal".into(),
        task_digest: ryeos_state::objects::canonical_value_digest(
            &serde_json::json!({"objective":"edit"}),
        )
        .unwrap(),
        task: serde_json::json!({"objective":"edit"}),
        target_product_selections: Vec::new(),
        target_product_selections_digest: target_product_selections_digest(&Vec::new()).unwrap(),
        target_launch_id: derive_target_launch_id(&source_work_id).unwrap(),
    }
}

/// Plant a running workflow started by the key `operator_fingerprint` and
/// return its source work id.
pub fn plant_workflow(state: &AppState, operator_fingerprint: &str) -> String {
    plant_numbered_workflow(state, operator_fingerprint, 0)
}

/// [`plant_workflow`] for the `n`th of several workflows on one node, each
/// under its own source work id.
pub fn plant_numbered_workflow(state: &AppState, operator_fingerprint: &str, n: u8) -> String {
    let mut operation = operation_for(&format!("svc-1789074790258-1427d4{n:02x}"));
    operation.operator_fingerprint = operator_fingerprint.to_owned();
    let source_work_id = operation.source_work_id.clone();
    state
        .state_store
        .with_state_db(|db| {
            db.create_sync_job_with_initial_progress(
                &NewSyncJob {
                    project_identity: None,
                    job_id: job_id(&source_work_id),
                    operation_type: OPERATION_TYPE.into(),
                    operation: serde_json::to_value(&operation).unwrap(),
                    peer: Some("default".into()),
                    roots: vec!["d".repeat(64)],
                    heads: Vec::new(),
                    max_attempts: ryeos_state::SYNC_JOB_UNBOUNDED_ATTEMPTS,
                },
                SyncJobState::Running,
                "reserved",
                Some(&serde_json::to_value(Progress::new()).unwrap()),
            )
        })
        .unwrap();
    source_work_id
}
