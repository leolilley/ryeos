//! End to end: a schedule is owned by the identity that registered it, not by
//! the key that signed the registration.
//!
//! The node runs three keys: P1 (the operator), P2 (a second key that P1's
//! pinned principal record adds, so it acts for the same identity) and Q (a
//! key of another identity). P1 registers a schedule. On a real daemon:
//!
//! 1. P2 lists it, reads its fires, pauses and resumes it and finally
//!    deregisters it;
//! 2. Q does not see it in its list, and every call Q makes on it (fires,
//!    pause, resume, deregister, and a registration under the same id)
//!    answers exactly as for a schedule id that does not exist.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{FastFixture, write_authorized_key_with_scopes};
use lillux::crypto::SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const SCHEDULE_ID: &str = "owner-identity";
const ABSENT_ID: &str = "owner-identity-absent";

/// P2: a second key of the operator's identity, added by its pinned record.
fn second_key_of_p() -> SigningKey {
    SigningKey::from_bytes(&[0x71_u8; 32])
}

/// Q: a key of another identity.
fn other_identity() -> SigningKey {
    SigningKey::from_bytes(&[0x72_u8; 32])
}

struct World {
    h: DaemonHarness,
    p1: SigningKey,
    p2: SigningKey,
    q: SigningKey,
}

async fn start() -> World {
    let (p2, q) = (second_key_of_p(), other_identity());
    let (p2_plant, q_plant) = (p2.clone(), q.clone());
    let plant = move |state_path: &Path,
                      _user: &Path,
                      fixture: &FastFixture|
          -> anyhow::Result<()> {
        for key in [&p2_plant, &q_plant] {
            write_authorized_key_with_scopes(state_path, key, &fixture.node, &["ryeos.execute.*"])?;
        }
        ryeos_engine::trust::pin_principal_record_for_tests(
            state_path,
            &fixture.node,
            &fixture.user,
            &[&p2_plant],
        )
        .map_err(|error| anyhow::anyhow!("pin the record that adds the key: {error}"))?;
        Ok(())
    };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start a daemon with a second key of the operator's record and another identity");
    let p1 = h.user_key.clone().expect("fast fixture operator key");
    World { h, p1, p2, q }
}

/// Call `service` with `params` through a signed `/execute` as `key`.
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

/// A projectless interval schedule that does not fire during the test.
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

async fn listed(w: &World, key: &SigningKey) -> Vec<String> {
    let (status, body) = call(w, key, "service:scheduler/list", json!({})).await;
    result(status, &body, "scheduler.list")["schedules"]
        .as_array()
        .unwrap_or_else(|| panic!("scheduler.list names no schedules: {body:#}"))
        .iter()
        .filter_map(|schedule| schedule["schedule_id"].as_str().map(str::to_owned))
        .collect()
}

/// Q's call on the registered schedule answers exactly as the same call on a
/// schedule id that does not exist.
async fn assert_hidden_from_q(w: &World, service: &str) {
    let (status, body) = call(w, &w.q, service, json!({"schedule_id": SCHEDULE_ID})).await;
    let (absent_status, absent_body) =
        call(w, &w.q, service, json!({"schedule_id": ABSENT_ID})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{service} as Q: {body:#}");
    assert_eq!(
        (status, body.to_string().replace(SCHEDULE_ID, ABSENT_ID)),
        (absent_status, absent_body.to_string()),
        "{service} as Q answers on another identity's schedule as on one that does not exist"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_schedule_is_managed_by_every_key_of_its_owner_and_by_no_other_identity() {
    let w = start().await;
    let (status, body) = call(
        &w,
        &w.p1,
        "service:scheduler/register",
        registration(SCHEDULE_ID),
    )
    .await;
    assert_eq!(
        result(status, &body, "scheduler.register as P1")["created"],
        true
    );

    // Another identity sees nothing of it and cannot act on it.
    assert!(
        !listed(&w, &w.q).await.contains(&SCHEDULE_ID.to_owned()),
        "Q's list leaves out P's schedule"
    );
    for service in [
        "service:scheduler/show_fires",
        "service:scheduler/pause",
        "service:scheduler/resume",
        "service:scheduler/deregister",
    ] {
        assert_hidden_from_q(&w, service).await;
    }
    let (status, body) = call(
        &w,
        &w.q,
        "service:scheduler/register",
        registration(SCHEDULE_ID),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "Q may not register over P's schedule: {body:#}"
    );

    // The second key of the registering identity manages it.
    assert!(
        listed(&w, &w.p2).await.contains(&SCHEDULE_ID.to_owned()),
        "P2's list holds the schedule P1 registered"
    );
    let (status, body) = call(
        &w,
        &w.p2,
        "service:scheduler/show_fires",
        json!({"schedule_id": SCHEDULE_ID}),
    )
    .await;
    result(status, &body, "scheduler.show_fires as P2");
    let (status, body) = call(
        &w,
        &w.p2,
        "service:scheduler/pause",
        json!({"schedule_id": SCHEDULE_ID}),
    )
    .await;
    assert_eq!(
        result(status, &body, "scheduler.pause as P2")["enabled"],
        false
    );
    let (status, body) = call(
        &w,
        &w.p2,
        "service:scheduler/resume",
        json!({"schedule_id": SCHEDULE_ID}),
    )
    .await;
    assert_eq!(
        result(status, &body, "scheduler.resume as P2")["enabled"],
        true
    );
    let (status, body) = call(
        &w,
        &w.p2,
        "service:scheduler/deregister",
        json!({"schedule_id": SCHEDULE_ID}),
    )
    .await;
    result(status, &body, "scheduler.deregister as P2");
    assert!(
        !listed(&w, &w.p1).await.contains(&SCHEDULE_ID.to_owned()),
        "the schedule P2 deregistered is gone for P1 too"
    );
}
