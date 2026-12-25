//! `sync/jobs/list` through the real `/execute` route: a project is named by
//! its whole identity, and the list is judged at that project's owner. A
//! caller at scope own reads the moves of a project it owns, is answered not
//! found for another identity's project (never an empty list), and is
//! refused a call that names no project; a caller at scope any reads either.

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, request_body, send};
use shapes::{Planted, fingerprint, key, operator_grant, planted_node, scoped_grant_until};

const STACK_BYTES: usize = 64 << 20;
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);
const LIST: &str = "ryeos.execute.service.sync/jobs/list";

struct Node {
    api: ApiState,
    own: Ed25519SigningKey,
    other: Ed25519SigningKey,
    any: Ed25519SigningKey,
    bare: Ed25519SigningKey,
    operator: Ed25519SigningKey,
    project: String,
    job_id: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Node {
    let Planted {
        _tmp,
        _owner,
        state,
        keys,
        ..
    } = planted_node();
    let (own, other, any, bare) = (key(0xe1), key(0xe2), key(0xe3), key(0xe4));
    operator_grant(&state, &keys.operator);
    let caps = [LIST.to_owned()];
    scoped_grant_until(&state, &own, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &other, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &any, &caps, GrantScope::Any, UNTIL);
    scoped_grant_until(
        &state,
        &bare,
        &["ryeos.execute.service.no/such/service".to_owned()],
        GrantScope::Own,
        UNTIL,
    );
    // A move the node recorded under the first key's identity.
    let owner = state
        .engine
        .trust_store
        .owner_for(&fingerprint(&own))
        .expect("the key's identity")
        .principal;
    let project = ryeos_state::project_identity::ProjectIdentity::new(
        owner,
        ryeos_state::project_identity::ProjectName::new("alpha").unwrap(),
    )
    .to_string();
    let job_id = "0000000000000000001:remote_project_push:planted".to_owned();
    state
        .state_store
        .with_state_db(|db| {
            db.create_sync_job(&ryeos_state::NewSyncJob {
                job_id: job_id.clone(),
                operation_type: "remote_project_push".to_owned(),
                operation: json!({
                    "schema": 1,
                    "operation_type": "remote_project_push",
                    "remote": "origin",
                    "project_name": "alpha",
                }),
                peer: Some("origin".to_owned()),
                project_identity: Some(project.clone()),
                roots: Vec::new(),
                heads: Vec::new(),
                max_attempts: 1,
            })?;
            // The move failed, with a text that could carry a path.
            db.update_sync_job(
                &job_id,
                &ryeos_state::SyncJobUpdate {
                    state: ryeos_state::SyncJobState::Failed,
                    phase: "failed".to_owned(),
                    roots: None,
                    heads: None,
                    uploaded_hashes: Vec::new(),
                    fetched_hashes: Vec::new(),
                    last_error: Some("peer refused at /srv/private/path".to_owned()),
                    result: Some(json!({"error_code": "remote_refused"})),
                },
            )?;
            // A move of an unregistered checkout: recorded with no project.
            db.create_sync_job(&ryeos_state::NewSyncJob {
                job_id: "0000000000000000002:remote_project_push:unowned".to_owned(),
                operation_type: "remote_project_push".to_owned(),
                operation: json!({
                    "schema": 1,
                    "operation_type": "remote_project_push",
                    "remote": "origin",
                    "project_name": "alpha",
                }),
                peer: Some("origin".to_owned()),
                project_identity: None,
                roots: Vec::new(),
                heads: Vec::new(),
                max_attempts: 1,
            })?;
            Ok(())
        })
        .expect("plant the jobs");
    Node {
        api: api_state(state),
        own,
        other,
        any,
        bare,
        operator: keys.operator,
        project,
        job_id,
        _owner,
        _tmp,
    }
}

async fn ask(node: &Node, signer: &Ed25519SigningKey, params: Value) -> (u16, Value) {
    let body = request_body("sync/jobs/list", params, None);
    let (status, body) = send(&node.api, Some(signer), None, &body)
        .await
        .expect("an answer");
    (status.as_u16(), body)
}

fn job_ids(body: &Value) -> Vec<String> {
    body["result"]["jobs"]
        .as_array()
        .map(|jobs| {
            jobs.iter()
                .filter_map(|job| job["job_id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn code(body: &Value) -> String {
    ["code", "error_code"]
        .iter()
        .find_map(|name| body.get(*name).and_then(Value::as_str))
        .or_else(|| body["error"]["code"].as_str())
        .unwrap_or_default()
        .to_owned()
}

async fn run() {
    let node = plant();
    // The project's owner at scope own reads its moves, and only the one the
    // node recorded under that identity.
    let (status, body) = ask(&node, &node.own, json!({"project": node.project})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(job_ids(&body), std::slice::from_ref(&node.job_id), "{body}");

    // The failure's code is disclosed to the owner; its text, which can carry a
    // path, is not, while the operator reads the whole job.
    let job = &body["result"]["jobs"][0];
    assert_eq!(job["error_code"], "remote_refused", "{body}");
    assert!(job.get("last_error").is_none(), "{body}");
    assert!(
        job.get("roots").is_none() && job.get("result").is_none(),
        "{body}"
    );
    let (status, full) = ask(&node, &node.operator, json!({"project": node.project})).await;
    assert_eq!(status, 200, "{full}");
    assert_eq!(
        full["result"]["jobs"][0]["last_error"], "peer refused at /srv/private/path",
        "{full}"
    );

    // Another identity at scope own naming that project: not found, never an
    // empty list.
    let (status, body) = ask(&node, &node.other, json!({"project": node.project})).await;
    assert_eq!(status, 404, "{body}");
    assert!(body["result"]["jobs"].is_null(), "{body}");

    // A holder at scope any reads the same moves, and a node-wide call.
    let (status, body) = ask(&node, &node.any, json!({"project": node.project})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(job_ids(&body), std::slice::from_ref(&node.job_id), "{body}");
    let (status, body) = ask(&node, &node.any, json!({})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        job_ids(&body).len(),
        2,
        "a job with no project is listed at scope any"
    );

    // A call naming no project is node-wide: scope own is refused.
    let (status, body) = ask(&node, &node.own, json!({})).await;
    assert_ne!(status, 200, "{body}");
    assert!(body["result"]["jobs"].is_null(), "{body}");

    // A value that is not an identity names no record: scope own is answered
    // not found, scope any reaches the handler's own typed refusal, and a bare
    // name matches nothing.
    for bad in ["alpha", "pid:v1:short/alpha"] {
        let (status, body) = ask(&node, &node.own, json!({"project": bad})).await;
        assert_eq!(status, 404, "{bad}: {body}");
        let (status, body) = ask(&node, &node.any, json!({"project": bad})).await;
        assert_eq!(status, 400, "{bad}: {body}");
        assert_eq!(code(&body), "project_identity_invalid", "{bad}: {body}");
    }

    // An empty value is refused by the gate itself, at either scope.
    for caller in [&node.own, &node.any] {
        let (status, body) = ask(&node, caller, json!({"project": ""})).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(code(&body), "request_field_invalid", "{body}");
    }

    // No capability: the gate's typed refusal.
    let (status, body) = ask(&node, &node.bare, json!({"project": node.project})).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(code(&body), "missing_required_capability", "{body}");
}

#[test]
fn the_list_is_judged_at_the_projects_owner() {
    ryeos_engine::skip_without_live_bundles!();
    std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(run())
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}
