use super::ExecuteRequest;

/// The request body the host-service proof sends to `/execute/stream`, with
/// its project path filled in the way the workflow step fills it.
const PROOF_BODY: &str =
    include_str!("../../../../../../tests/e2e/execute-stream/workload-proof-body.json");

#[test]
fn the_host_service_proof_body_is_a_valid_execute_request() {
    let body = PROOF_BODY.replace("@PROJECT@", "/mnt/ryeos-tmp/proof-project");
    let request: ExecuteRequest = serde_json::from_str(&body)
        .expect("the proof's request body deserializes as the daemon's own type");
    assert_eq!(request.item_ref, "tool:proof/stacked");
    assert_eq!(
        request.project_path.as_deref(),
        Some("/mnt/ryeos-tmp/proof-project")
    );
}

#[test]
fn the_proof_body_names_no_field_the_request_type_refuses() {
    let value: serde_json::Value = serde_json::from_str(PROOF_BODY).unwrap();
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "execution_policy",
            "item_ref",
            "parameters",
            "project_path",
            "ref_bindings"
        ]
    );
}
