//! Every act a run could try on its own is refused as `fresh_request_required`.
//!
//! One graph per case, each a single step that calls a service marked
//! `requires_fresh_act`, started by the operator's own signed request. The
//! step reaches the service through the run's callback, which is no request
//! of the operator's, so the service is refused before it acts. A control
//! graph shows the same callback path carries a service that needs no fresh
//! act, and the node's records read the same after every case as before.

use base64::Engine;
use serde_json::{Value, json};

use super::fresh_act_execute_e2e::{
    execute_as, fingerprint, projectless, revoked_by_graph, revoked_by_request, run_text,
    start_node, still_authorized,
};
use common::DaemonHarness;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeosd::test_support as common;
use std::collections::BTreeMap;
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
        Case {
            name: "delegation_issue",
            service: "remote/delegate",
            parameters: json!({ "remote": "probe" }),
        },
        Case {
            name: "delegation_revoke_by_digest",
            service: "identity/revoke-delegation",
            parameters: json!({
                "delegator": fingerprint(&revoked_by_request()),
                "delegation_digest": format!("sha256:{}", "00".repeat(32)),
            }),
        },
        Case {
            name: "delegation_revoke_for_a_remote",
            service: "remote/delegation-revoke",
            parameters: json!({ "remote": "probe", "local_only": true }),
        },
        Case {
            name: "scheduler_resume",
            service: "scheduler/resume",
            parameters: json!({ "schedule_id": "no-such-schedule" }),
        },
        Case {
            name: "scheduler_reauthorize",
            service: "scheduler/reauthorize",
            parameters: json!({ "schedule_id": "no-such-schedule" }),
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

/// The `/result` of a read without the clocks it carries, each removed by its
/// exact path: the envelope's `as_of` (every read) and the `now` of the
/// delegation list. Everything else, the list's `revision` included, stays.
fn result_without_clocks(body: &Value, extra_clock: Option<&str>) -> Value {
    let mut result = body.get("result").cloned().expect("a read has a result");
    if let Some(map) = result.as_object_mut() {
        map.remove("as_of");
        if let Some(clock) = extra_clock {
            map.remove(clock);
        }
    }
    result
}

/// What the node holds that an act could change: every grant, the pinned
/// remotes, the delegations and the endorsements, each read
/// as the operator.
async fn node_records(h: &DaemonHarness) -> Vec<(&'static str, Value)> {
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let mut records = Vec::new();
    for (name, service, clock) in [
        ("grants", "service:identity/grants/list", None),
        ("remotes", "service:remote/list", None),
        ("delegations", "service:remote/delegation-list", Some("now")),
        ("endorsements", "service:endorsements/list", None),
    ] {
        let (status, body) = execute_as(h, &operator, projectless(service, json!({}))).await;
        assert!(
            status.is_success(),
            "{name} is readable as the operator: {status} {body:#}"
        );
        records.push((name, result_without_clocks(&body, clock)));
    }
    records
}

/// Every file of the node's authority log with its bytes. The log is read as
/// files, so an entry written by any path shows.
fn authority_log_files(h: &DaemonHarness) -> BTreeMap<String, Vec<u8>> {
    fn walk(dir: &Path, root: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, root, out);
            } else if let Ok(bytes) = std::fs::read(&path) {
                let name = path.strip_prefix(root).unwrap_or(&path);
                out.insert(name.to_string_lossy().into_owned(), bytes);
            }
        }
    }
    let root = ryeos_node_runtime::authority_log::authority_log_dir(&h.state_path);
    let mut files = BTreeMap::new();
    walk(&root, &root, &mut files);
    files
}

/// A graph whose one step calls a service that needs no fresh act.
fn plant_control_graph(project_dir: &Path, signer: &Ed25519SigningKey) {
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir).expect("graphs dir");
    let body = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.service.remote/list
config:
  start: read
  nodes:
    read:
      action:
        item_id: "service:remote/list"
        ref_bindings: {}
        params: {}
      next:
        type: unconditional
        to: done
    done:
      node_type: return
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(graphs_dir.join("callback_control.yaml"), signed).expect("write graph");
}

/// The refusal's own code, in the place a run's failure carries it: the step's
/// error reads `dispatch failed: <code>: <message>`.
fn names_refusal_code(text: &str) -> bool {
    text.contains(&format!("dispatch failed: {REFUSAL}: "))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_cannot_perform_any_fresh_act() {
    let (h, fixture) = start_node().await;
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let project = tempfile::tempdir().expect("project tempdir");
    for case in cases() {
        plant_graph(project.path(), &fixture.publisher, &case);
    }
    plant_control_graph(project.path(), &fixture.publisher);
    let before = node_records(&h).await;
    let log_before = authority_log_files(&h);
    // The fast fixture's log has no file until an act is logged, so an empty
    // listing before and after shows that no case appended an entry.

    // The control: the same callback path carries a service that needs no
    // fresh act, so the refusals below are the fresh-act check and not a
    // broken callback.
    let (status, body) = execute_as(
        &h,
        &operator,
        json!({
            "item_ref": "graph:callback_control",
            "ref_bindings": {},
            "project_path": project.path().to_str().unwrap(),
            "parameters": {},
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await;
    let text = run_text(&h, &body).await;
    assert_eq!(
        body.pointer("/result/success").and_then(Value::as_bool),
        Some(true),
        "a run's callback to a service that needs no fresh act succeeds: {status} {text}"
    );
    assert!(
        !text.contains(REFUSAL),
        "the control is not refused: {status} {text}"
    );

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
            names_refusal_code(&text),
            "{}: the step's refusal carries the code {REFUSAL}: {status} {text}",
            case.name
        );
    }
    assert_eq!(
        log_before,
        authority_log_files(&h),
        "no case wrote an authority log entry"
    );
    let after = node_records(&h).await;
    assert_eq!(
        before, after,
        "no case wrote a grant, a remote, a delegation or an endorsement"
    );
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

    // The control for the log comparison: the operator's own signed request
    // makes the same issue act, and the log then has a file, so an empty
    // listing above was a real answer and not a listing that cannot show.
    let public_key = format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(issued_key().public_key().raw_bytes())
    );
    let (status, body) = execute_as(
        &h,
        &operator,
        projectless(
            "service:identity/authorize-key",
            json!({
                "public_key": public_key,
                "label": "issued by the operator's own request",
                "scopes": ["ryeos.execute.service.threads/get"],
                "custody": "file",
            }),
        ),
    )
    .await;
    assert!(
        status.is_success(),
        "the operator's own request issues the key: {status} {body:#}"
    );
    assert!(
        !authority_log_files(&h).is_empty(),
        "a logged act leaves a file in the authority log, so the empty listing meant nothing was logged"
    );
}
