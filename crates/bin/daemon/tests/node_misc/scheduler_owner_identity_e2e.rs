//! End to end: a schedule is owned by the identity that registered it, not by
//! the key that signed the registration.
//!
//! The node runs four keys: P1 (the operator), P2 (a second key that P1's
//! pinned principal record adds, so it acts for the same identity), Q (a key
//! of another identity whose grant reaches only its own records, but may
//! register at any scope) and R (a key of a third identity whose grant
//! reaches only its own records). P1 registers a schedule. On a real daemon:
//!
//! 1. P2 lists it, reads its fires, pauses and resumes it and finally
//!    deregisters it;
//! 2. Q does not see it in its list, and its calls for the schedule's fires,
//!    to deregister it, and to register under the same id answer exactly as
//!    for a schedule id that does not exist.
//!
//! Every schedule service is judged by the gate at the schedule's owner. A
//! node-owned schedule is owned by the node's identity: R, whose grant reaches
//! only its own records, does not list it and is refused on it exactly as on a
//! schedule id that does not exist; P1, at scope any, lists, explains, pauses
//! and resumes it.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, write_authorized_key_with_capabilities, write_authorized_key_with_scopes,
};
use lillux::crypto::Ed25519SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_node_runtime::grant_body::{GrantCapability, GrantScope};
use serde_json::{Value, json};

const SCHEDULE_ID: &str = "owner-identity";
const ABSENT_ID: &str = "owner-identity-absent";

/// P2: a second key of the operator's identity, added by its pinned record.
fn second_key_of_p() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x71_u8; 32])
}

/// Q: a key of another identity, reaching only its own records.
fn other_identity() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x72_u8; 32])
}

/// R: a key of a third identity whose grant reaches only its own records.
fn own_only() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x73_u8; 32])
}

struct World {
    h: DaemonHarness,
    p1: Ed25519SigningKey,
    p2: Ed25519SigningKey,
    q: Ed25519SigningKey,
    r: Ed25519SigningKey,
}

async fn start() -> World {
    let (p2, q, r) = (second_key_of_p(), other_identity(), own_only());
    let (p2_plant, q_plant, r_plant) = (p2.clone(), q.clone(), r.clone());
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            write_authorized_key_with_scopes(
                state_path,
                &p2_plant,
                &fixture.node,
                &["ryeos.execute.*"],
            )?;
            // Q registers at scope any; every other service Q calls is judged
            // at the schedule's owner at scope own.
            write_authorized_key_with_capabilities(
                state_path,
                &q_plant,
                &fixture.node,
                &[
                    GrantCapability::any("ryeos.execute.service.scheduler/register"),
                    GrantCapability {
                        scope: GrantScope::Own,
                        ..GrantCapability::any("ryeos.execute.*")
                    },
                ],
            )?;
            write_authorized_key_with_capabilities(
                state_path,
                &r_plant,
                &fixture.node,
                &[GrantCapability {
                    scope: GrantScope::Own,
                    ..GrantCapability::any("ryeos.execute.*")
                }],
            )?;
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
    World { h, p1, p2, q, r }
}

/// Call `service` with `params` through a signed `/execute` as `key`.
async fn call(
    w: &World,
    key: &Ed25519SigningKey,
    service: &str,
    params: Value,
) -> (StatusCode, Value) {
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

async fn listed(w: &World, key: &Ed25519SigningKey) -> Vec<String> {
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

/// The node's maintenance schedule, as the daemon wrote it on start.
const NODE_SCHEDULE_ID: &str = "maintenance-gc";

#[tokio::test(flavor = "multi_thread")]
async fn a_node_owned_schedule_is_paused_only_by_a_scope_that_reaches_the_node() {
    let w = start().await;
    let node_key = w.h.node_key.as_ref().expect("fast fixture node key");
    let node_identity = ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(&lillux::signature::compute_fingerprint(
            &node_key.public_key(),
        ))
        .expect("the node key's identity")
        .principal;
    let spec_path =
        w.h.state_path
            .join(ryeos_engine::AI_DIR)
            .join("node/schedules")
            .join(format!("{NODE_SCHEDULE_ID}.yaml"));
    let raw = std::fs::read_to_string(&spec_path).unwrap_or_else(|error| {
        panic!(
            "the node's maintenance schedule at {}: {error}",
            spec_path.display()
        )
    });
    let spec: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
        .expect("the maintenance schedule parses");
    assert_eq!(
        spec["execution"]["owner"].as_str(),
        Some(node_identity.to_string().as_str()),
        "the maintenance schedule is owned by the node's identity: {spec:#}"
    );

    assert!(
        listed(&w, &w.p1)
            .await
            .contains(&NODE_SCHEDULE_ID.to_owned()),
        "P1's scope-any list holds the node's schedule"
    );
    assert!(
        !listed(&w, &w.r)
            .await
            .contains(&NODE_SCHEDULE_ID.to_owned()),
        "R's scope-own list leaves out the node's schedule"
    );
    let (status, body) = call(
        &w,
        &w.p1,
        "service:scheduler/explain",
        json!({"schedule_id": NODE_SCHEDULE_ID}),
    )
    .await;
    assert_eq!(
        result(
            status,
            &body,
            "scheduler.explain of the node's schedule as P1"
        )["schedule_id"],
        NODE_SCHEDULE_ID
    );

    let (status, body) = call(
        &w,
        &w.p1,
        "service:scheduler/next_fires",
        json!({"schedule_id": NODE_SCHEDULE_ID, "count": 3}),
    )
    .await;
    let fires = result(
        status,
        &body,
        "scheduler.next_fires of the node's schedule as P1",
    )["next_fires"]
        .as_array()
        .expect("next_fires is a list")
        .clone();
    assert!(fires.len() <= 3, "{fires:?}");
    assert!(
        fires
            .windows(2)
            .all(|pair| pair[0].as_i64() < pair[1].as_i64()),
        "{fires:?}"
    );

    // A count far over the item's limit is refused the owner with the typed
    // code that names the limit. A caller at scope own is stopped by the
    // service gate's owner lookup before the handler runs, so it gets the
    // answer an absent schedule gets whatever the count: the limit says
    // nothing about whether the schedule exists.
    for id in [NODE_SCHEDULE_ID, ABSENT_ID] {
        let (status, body) = call(
            &w,
            &w.p1,
            "service:scheduler/next_fires",
            json!({"schedule_id": id, "count": 1_000_000}),
        )
        .await;
        if id == NODE_SCHEDULE_ID {
            assert!(
                status.is_client_error()
                    && body.to_string().contains("next_fires_count_over_limit"),
                "a count over the limit as P1: {status} {body:#}"
            );
        }
    }
    let (status, body) = call(
        &w,
        &w.r,
        "service:scheduler/next_fires",
        json!({"schedule_id": NODE_SCHEDULE_ID, "count": 1_000_000}),
    )
    .await;
    let (absent_status, absent_body) = call(
        &w,
        &w.r,
        "service:scheduler/next_fires",
        json!({"schedule_id": ABSENT_ID, "count": 1_000_000}),
    )
    .await;
    assert!(status.is_client_error(), "{body:#}");
    assert!(
        !body.to_string().contains("next_fires_count_over_limit"),
        "an over-limit count tells R the limit before the owner lookup: {body:#}"
    );
    assert_eq!(
        (
            status,
            body.to_string().replace(NODE_SCHEDULE_ID, ABSENT_ID)
        ),
        (absent_status, absent_body.to_string()),
        "an over-limit count as R answers on the node's schedule as on one that does not exist"
    );

    for service in [
        "service:scheduler/explain",
        "service:scheduler/next_fires",
        "service:scheduler/show_fires",
        "service:scheduler/pause",
        "service:scheduler/resume",
    ] {
        // R's grant reaches only its own records; the refusal is the same for
        // the node's schedule as for an id that does not exist.
        let (status, body) =
            call(&w, &w.r, service, json!({"schedule_id": NODE_SCHEDULE_ID})).await;
        let (absent_status, absent_body) =
            call(&w, &w.r, service, json!({"schedule_id": ABSENT_ID})).await;
        assert!(status.is_client_error(), "{service} as R: {body:#}");
        assert_eq!(
            (
                status,
                body.to_string().replace(NODE_SCHEDULE_ID, ABSENT_ID)
            ),
            (absent_status, absent_body.to_string()),
            "{service} as R answers on the node's schedule as on one that does not exist"
        );
    }

    let (status, body) = call(
        &w,
        &w.p1,
        "service:scheduler/pause",
        json!({"schedule_id": NODE_SCHEDULE_ID}),
    )
    .await;
    assert_eq!(
        result(
            status,
            &body,
            "scheduler.pause of the node's schedule as P1"
        )["enabled"],
        false
    );
    let (status, body) = call(
        &w,
        &w.p1,
        "service:scheduler/resume",
        json!({"schedule_id": NODE_SCHEDULE_ID}),
    )
    .await;
    assert_eq!(
        result(
            status,
            &body,
            "scheduler.resume of the node's schedule as P1"
        )["enabled"],
        true
    );
}

/// A scope-own key registers a schedule of its own, which its identity then
/// owns and lists; registering over another identity's schedule id answers as
/// a schedule it cannot see.
#[tokio::test(flavor = "multi_thread")]
async fn a_scope_own_key_registers_its_own_schedule_and_not_over_anothers() {
    let w = start().await;
    let (status, body) = call(
        &w,
        &w.p1,
        "service:scheduler/register",
        registration(SCHEDULE_ID),
    )
    .await;
    result(status, &body, "scheduler.register as P1");

    let own_id = "owner-identity-own";
    let (status, body) = call(&w, &w.r, "service:scheduler/register", registration(own_id)).await;
    let created = result(status, &body, "scheduler.register as R at scope own");
    assert_eq!(created["created"], true, "{created:#}");
    assert!(
        created.get("spec_path").is_none(),
        "the answer names no node path: {created:#}"
    );
    assert!(
        listed(&w, &w.r).await.contains(&own_id.to_owned()),
        "R's list holds the schedule it registered"
    );
    let (status, body) = call(&w, &w.r, "service:scheduler/register", registration(own_id)).await;
    assert_eq!(
        result(status, &body, "R updates its own schedule")["created"],
        false
    );

    // A scope-own caller reads the next fire times of its own schedule: the
    // times are strictly increasing and no more than the count asked for.
    let (status, body) = call(
        &w,
        &w.r,
        "service:scheduler/next_fires",
        json!({"schedule_id": own_id, "count": 3}),
    )
    .await;
    let own_fires = result(
        status,
        &body,
        "scheduler.next_fires of R's own schedule as R",
    )["next_fires"]
        .as_array()
        .expect("next_fires is a list")
        .clone();
    assert!(
        !own_fires.is_empty() && own_fires.len() <= 3,
        "R reads fires of its own schedule: {own_fires:?}"
    );
    assert!(
        own_fires
            .windows(2)
            .all(|pair| pair[0].as_i64() < pair[1].as_i64()),
        "{own_fires:?}"
    );

    let (status, body) = call(
        &w,
        &w.r,
        "service:scheduler/register",
        registration(SCHEDULE_ID),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "R may not register over P's schedule: {body:#}"
    );
    assert!(
        listed(&w, &w.p1).await.contains(&SCHEDULE_ID.to_owned()),
        "P's schedule is still P's"
    );
}
