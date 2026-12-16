//! End to end: one service, judged by the gate alone, answers three callers on
//! a real node.
//!
//! Identity A and identity B each hold the schedule services at scope own;
//! identity C holds them at scope any. Each of A and B registers a schedule.
//! `scheduler/pause` and `scheduler/resume` check nothing of their own: the
//! item declares the owner of the schedule it names, so the gate's one check
//! is the whole answer. On a real daemon:
//!
//! 1. A pauses and resumes A's schedule;
//! 2. A is refused B's schedule with the refusal the item records for a
//!    caller outside the owner's scope, byte-identical to the answer for a
//!    schedule that does not exist;
//! 3. C, at scope any, pauses and resumes both.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{FastFixture, write_authorized_key_with_capabilities};
use lillux::crypto::SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_node_runtime::grant_body::{GrantCapability, GrantScope};
use serde_json::{Value, json};

const A_SCHEDULE: &str = "two-identities-a";
const B_SCHEDULE: &str = "two-identities-b";
const ABSENT: &str = "two-identities-absent";

fn key_of(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

struct World {
    h: DaemonHarness,
    a: SigningKey,
    b: SigningKey,
    c: SigningKey,
}

async fn start() -> World {
    let (a, b, c) = (key_of(0x81), key_of(0x82), key_of(0x83));
    let planted = [
        (a.clone(), GrantScope::Own),
        (b.clone(), GrantScope::Own),
        (c.clone(), GrantScope::Any),
    ];
    let plant = move |state_path: &Path,
                      _user: &Path,
                      fixture: &FastFixture|
          -> anyhow::Result<()> {
        for (key, scope) in &planted {
            let capabilities = [
                "ryeos.execute.service.scheduler/register",
                "ryeos.execute.service.scheduler/pause",
                "ryeos.execute.service.scheduler/resume",
                "ryeos.execute.directive.test/*",
            ]
            .map(|name| GrantCapability {
                scope: scope.clone(),
                ..GrantCapability::any(name)
            });
            write_authorized_key_with_capabilities(state_path, key, &fixture.node, &capabilities)?;
        }
        Ok(())
    };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start a daemon with three identities");
    World { h, a, b, c }
}

async fn call(w: &World, key: &SigningKey, service: &str, params: Value) -> (StatusCode, Value) {
    let body = json!({
        "item_ref": service,
        "ref_bindings": {},
        "project_path": null,
        "parameters": params,
        "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
    });
    let bytes = serde_json::to_vec(&body).expect("encode the request");
    let node_key = w.h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", w.h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

fn registration(schedule_id: &str) -> Value {
    json!({
        "schedule_id": schedule_id,
        "item_ref": "directive:test/hello",
        "ref_bindings": {"model": "directive:test/hello"},
        "schedule_type": "interval",
        "expression": "86400",
        "params": {},
        "timezone": "UTC",
        "misfire_policy": "skip",
        "overlap_policy": "skip",
        "lateness_grace_secs": 60,
        "enabled": true,
        "capabilities": ["ryeos.execute.directive.test/*"],
        "execution_policy": {
            "schema_version": 2,
            "ownership": "daemon_owned",
            "recovery": "restart_recoverable",
            "response": "accepted",
            "target": {"kind": "here"},
            "environment": {"kind": "none"},
            "project": {"kind": "projectless"}
        },
    })
}

fn result(status: StatusCode, body: &Value, what: &str) -> Value {
    assert_eq!(status, StatusCode::OK, "{what}: {body:#}");
    body.get("result")
        .cloned()
        .unwrap_or_else(|| panic!("{what}: the answer has no result: {body:#}"))
}

/// The refusal the pause item records for a caller its owner scope does not
/// reach, read from the shipped item and never written here.
fn recorded_non_owner_refusal() -> String {
    let item = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/scheduling/.ryeos/services/scheduler/pause.yaml"),
    )
    .expect("the shipped pause item");
    let item: serde_yaml::Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&item))
            .expect("the pause item parses");
    item["non_owner_refusal"]
        .as_str()
        .expect("the pause item records a non-owner refusal")
        .to_owned()
}

fn status_of_refusal(code: &str) -> StatusCode {
    match code {
        "not_found" => StatusCode::NOT_FOUND,
        other => panic!("the test knows no status for the recorded refusal `{other}`"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_scope_own_identities_and_one_scope_any_identity_get_three_answers_from_one_gate() {
    let w = start().await;
    for (key, id) in [(&w.a, A_SCHEDULE), (&w.b, B_SCHEDULE)] {
        let (status, body) = call(&w, key, "service:scheduler/register", registration(id)).await;
        assert_eq!(
            result(status, &body, "scheduler.register as its owner")["created"],
            true
        );
    }

    // A holds the service at scope own: A's schedule answers, B's does not.
    let (status, body) = call(
        &w,
        &w.a,
        "service:scheduler/pause",
        json!({"schedule_id": A_SCHEDULE}),
    )
    .await;
    assert_eq!(
        result(status, &body, "scheduler.pause of A's schedule as A")["enabled"],
        false
    );
    let (status, body) = call(
        &w,
        &w.a,
        "service:scheduler/resume",
        json!({"schedule_id": A_SCHEDULE}),
    )
    .await;
    assert_eq!(
        result(status, &body, "scheduler.resume of A's schedule as A")["enabled"],
        true
    );

    let want = status_of_refusal(&recorded_non_owner_refusal());
    for service in ["service:scheduler/pause", "service:scheduler/resume"] {
        let (status, body) = call(&w, &w.a, service, json!({"schedule_id": B_SCHEDULE})).await;
        let (absent_status, absent_body) =
            call(&w, &w.a, service, json!({"schedule_id": ABSENT})).await;
        assert_eq!(status, want, "{service} of B's schedule as A: {body:#}");
        assert_eq!(
            (status, body.to_string().replace(B_SCHEDULE, ABSENT)),
            (absent_status, absent_body.to_string()),
            "{service} as A answers on B's schedule as on one that does not exist"
        );
        let (status, body) = call(&w, &w.b, service, json!({"schedule_id": A_SCHEDULE})).await;
        assert_eq!(status, want, "{service} of A's schedule as B: {body:#}");
    }

    // C holds the service at scope any: both schedules answer.
    for id in [A_SCHEDULE, B_SCHEDULE] {
        let (status, body) = call(
            &w,
            &w.c,
            "service:scheduler/pause",
            json!({"schedule_id": id}),
        )
        .await;
        assert_eq!(
            result(status, &body, &format!("scheduler.pause of {id} as C"))["enabled"],
            false
        );
        let (status, body) = call(
            &w,
            &w.c,
            "service:scheduler/resume",
            json!({"schedule_id": id}),
        )
        .await;
        assert_eq!(
            result(status, &body, &format!("scheduler.resume of {id} as C"))["enabled"],
            true
        );
    }
}
