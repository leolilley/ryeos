//! Every act a run could try on its own is refused as `fresh_request_required`.
//!
//! One graph per case, each a single step that calls a service marked
//! `requires_fresh_act`, started by the operator's own signed request. The
//! step reaches the service through the run's callback, which is no request
//! of the operator's, so the service is refused before it acts. Each case
//! also checks that nothing was written.

use base64::Engine;
use serde_json::{Value, json};

use super::fresh_act_execute_e2e::{
    execute_as, fingerprint, projectless, revoked_by_graph, revoked_by_request, run_text,
    start_node, still_authorized,
};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use std::path::Path;

const REFUSAL: &str = "fresh_request_required";

/// A key the `identity/authorize-key` cases try to issue.
fn issued_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x61_u8; 32])
}

/// One act: the service, what its step passes, and what to check after.
struct Case {
    name: &'static str,
    service: &'static str,
    parameters: Value,
}

fn cases() -> Vec<Case> {
    let public_key = format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(issued_key().public_key().raw_bytes())
    );
    vec![
        Case {
            name: "issue_inside_the_runs_capabilities",
            service: "identity/authorize-key",
            parameters: json!({
                "public_key": public_key,
                "label": "issued by a run",
                "scopes": ["ryeos.execute.service.threads/get"],
            }),
        },
        Case {
            name: "issue_wider_than_the_runs_capabilities",
            service: "identity/authorize-key",
            parameters: json!({
                "public_key": public_key,
                "label": "issued wider by a run",
                "scopes": ["*"],
            }),
        },
        Case {
            name: "renew",
            service: "identity/renew-key",
            parameters: json!({ "fingerprint": fingerprint(&revoked_by_request()) }),
        },
        Case {
            name: "end",
            service: "identity/end-grant",
            parameters: json!({
                "fingerprint": fingerprint(&revoked_by_graph()),
                "ends_at": "2099-01-01T00:00:00Z",
            }),
        },
        Case {
            name: "revoke",
            service: "identity/revoke-key",
            parameters: json!({
                "fingerprint": fingerprint(&revoked_by_graph()),
                "reason": "a run's own step",
            }),
        },
        Case {
            name: "remote_act",
            service: "remote/pin",
            parameters: json!({ "remote": "probe", "descriptor": "{}" }),
        },
        Case {
            name: "endorsement_act",
            service: "endorsements/record",
            parameters: json!({}),
        },
    ]
}

/// A graph whose one step calls the case's service.
fn plant_graph(project_dir: &Path, signer: &Ed25519SigningKey, case: &Case) {
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir).expect("graphs dir");
    let cap = format!("ryeos.execute.service.{}", case.service);
    let params = case.parameters.to_string();
    let body = format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - {cap}
config:
  start: act
  nodes:
    act:
      action:
        item_id: "service:{service}"
        ref_bindings: {{}}
        params: {params}
      next:
        type: unconditional
        to: done
    done:
      node_type: return
"#,
        service = case.service,
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(graphs_dir.join(format!("{}.yaml", case.name)), signed).expect("write graph");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_cannot_perform_any_fresh_act() {
    let (h, fixture) = start_node().await;
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let project = tempfile::tempdir().expect("project tempdir");
    for case in cases() {
        plant_graph(project.path(), &fixture.publisher, &case);
    }
    for case in cases() {
        let (status, body) = execute_as(
            &h,
            &operator,
            json!({
                "item_ref": format!("graph:{}", case.name),
                "ref_bindings": {},
                "project_path": project.path().to_str().unwrap(),
                "parameters": {},
                "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
            }),
        )
        .await;
        let text = run_text(&h, &body).await;
        assert_ne!(
            body.pointer("/result/success").and_then(Value::as_bool),
            Some(true),
            "{}: the run's step must not act: {status} {text}",
            case.name
        );
        assert!(
            text.contains(REFUSAL),
            "{}: the step is refused for want of the person's own request: {status} {text}",
            case.name
        );
    }
    // Nothing was written by any case.
    assert!(
        still_authorized(&h, &revoked_by_graph()).await,
        "no case revoked or ended the key"
    );
    assert!(
        still_authorized(&h, &revoked_by_request()).await,
        "no case changed the other key"
    );
    let (status, _) = execute_as(
        &h,
        &issued_key(),
        projectless("service:threads/get", json!({ "thread_id": "T-none" })),
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "no case issued the key"
    );
}
