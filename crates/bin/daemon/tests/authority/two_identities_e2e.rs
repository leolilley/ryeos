//! End to end: one record, judged by the gate alone, answers three callers on
//! a real node.
//!
//! `POST /threads/{id}/cancel` reaches `service:threads/cancel` through the
//! service invoker straight to the gate: no route-level capability check
//! reads the caller first. The service item declares the thread's owner and
//! the answer for a caller outside the owner's scope.
//!
//! The node runs six keys. P1 (the operator) and Q's key R, each at scope any,
//! launch one thread each, so one thread belongs to identity P and one to
//! identity Q. P2 (a second key of P's pinned record) and Q (the key Q's
//! record is rooted at) hold the cancel capability at scope own; C (a third
//! key of P) and R hold it at scope any. On a real daemon:
//!
//! 1. P2 acts on P's thread and Q acts on Q's thread: each is admitted (a
//!    finished thread is not cancellable, answered 400 `method_invalid_arg`,
//!    an answer only a caller the gate admitted reaches);
//! 2. P2 is refused Q's thread and Q is refused P's, each exactly as for a
//!    thread id that does not exist, with the refusal the authority answer
//!    table records for another identity (the item's own record agrees);
//! 3. C, at scope any of P, gets the answer P2 got on P's thread;
//! 4. R, a key of identity Q at scope any, is admitted on P's thread too: the
//!    gate alone judges the call, so a scope-any holder reaches a thread of
//!    another identity.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, register_fixture_bundle, write_authorized_key_with_capabilities,
};
use lillux::crypto::SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_node_runtime::grant_body::{GrantCapability, GrantScope};
use serde_json::{Value, json};

const BUNDLE: &str = "twoidfix";
const TOOL_REF: &str = "tool:twoidfix/echo";
const CANCEL_CAP: &str = "ryeos.execute.service.threads/cancel";
const ABSENT_THREAD: &str = "T-00000000-0000-4000-8000-0000000000ff";

/// A direct subprocess tool that prints one line and exits: the cheapest
/// launch that leaves a finished thread behind.
const ECHO_TOOL: &str = "category: twoidfix
version: \"1.0.0\"
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
description: \"two identities fixture\"
config:
  command: /bin/echo
  args: [\"two-identities\"]
";

fn key_of(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn plant_bundle(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let root = state_path.join(".ryeos/bundles").join(BUNDLE);
    let tool = root.join(format!(".ryeos/tools/{BUNDLE}/echo.yaml"));
    std::fs::create_dir_all(tool.parent().expect("tool parent"))?;
    std::fs::write(
        &tool,
        lillux::signature::sign_content_at(
            ECHO_TOOL,
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    register_fixture_bundle(state_path, BUNDLE, &root, fixture)
}

struct World {
    h: DaemonHarness,
    p1: SigningKey,
    p2: SigningKey,
    c: SigningKey,
    q: SigningKey,
    r: SigningKey,
}

async fn start() -> World {
    let (p2, c, q, r) = (key_of(0x81), key_of(0x83), key_of(0x82), key_of(0x84));
    let launch_cap = "ryeos.execute.tool.twoidfix/echo";
    let planted = [
        (p2.clone(), GrantScope::Own, vec![CANCEL_CAP]),
        (c.clone(), GrantScope::Any, vec![CANCEL_CAP]),
        (q.clone(), GrantScope::Own, vec![CANCEL_CAP]),
        (r.clone(), GrantScope::Any, vec![launch_cap, CANCEL_CAP]),
    ];
    let (p2_pin, c_pin, q_root, r_pin) = (p2.clone(), c.clone(), q.clone(), r.clone());
    let plant = move |state_path: &Path,
                      _user: &Path,
                      fixture: &FastFixture|
          -> anyhow::Result<()> {
        plant_bundle(state_path, fixture)?;
        for (key, scope, names) in &planted {
            let capabilities: Vec<GrantCapability> = names
                .iter()
                .map(|name| GrantCapability {
                    scope: scope.clone(),
                    ..GrantCapability::any(*name)
                })
                .collect();
            write_authorized_key_with_capabilities(state_path, key, &fixture.node, &capabilities)?;
        }
        // P's record adds P2 and C; Q's record, rooted at Q, adds R.
        ryeos_engine::trust::pin_principal_record_for_tests(
            state_path,
            &fixture.node,
            &fixture.user,
            &[&p2_pin, &c_pin],
        )
        .map_err(|error| anyhow::anyhow!("pin P's record: {error}"))?;
        ryeos_engine::trust::pin_principal_record_for_tests(
            state_path,
            &fixture.node,
            &q_root,
            &[&r_pin],
        )
        .map_err(|error| anyhow::anyhow!("pin Q's record: {error}"))?;
        Ok(())
    };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start a daemon with two identities of two keys each");
    let p1 = h.user_key.clone().expect("fast fixture operator key");
    World { h, p1, p2, c, q, r }
}

async fn send(w: &World, key: &SigningKey, path: &str, bytes: Vec<u8>) -> (StatusCode, Value) {
    let node_key = w.h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{path}", w.h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(key, node_key, "POST", path, &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .expect("request timed out")
        .expect("request send failed");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

/// `key` launches the echo tool outside any project and waits for it.
async fn launch_as(w: &World, key: &SigningKey) -> String {
    let (status, body) = send(
        w,
        key,
        "/execute",
        serde_json::to_vec(&json!({
            "item_ref": TOOL_REF,
            "ref_bindings": {},
            "project_path": null,
            "parameters": {},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }))
        .expect("encode the launch"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "launch: {body:#}");
    body.pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the launch names no thread: {body:#}"))
        .to_owned()
}

async fn cancel(w: &World, key: &SigningKey, thread_id: &str) -> (StatusCode, Value) {
    send(w, key, &format!("/threads/{thread_id}/cancel"), Vec::new()).await
}

/// The status the authority answer table records for a caller of another
/// identity on `threads/cancel` (cell `after.g04_other`, `stopped:<code>`),
/// read from the table file and never written here.
fn table_non_owner_status() -> StatusCode {
    let table = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../daemon/ryeos-ui/tests/authority_answer_table.yaml"),
    )
    .expect("the authority answer table");
    let rows: serde_yaml::Value = serde_yaml::from_str(&table).expect("the table parses");
    let row = rows["rows"]
        .as_sequence()
        .and_then(|rows| rows.iter().find(|row| row["id"] == "threads/cancel"))
        .expect("the table has a threads/cancel row");
    let cell = row["after"]["g04_other"]
        .as_str()
        .expect("the g04_other cell");
    status_of(cell.strip_prefix("stopped:").expect("a stopped cell"))
}

/// The refusal the shipped cancel item records for a caller its owner scope
/// does not reach.
fn item_non_owner_status() -> StatusCode {
    let item = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/core/.ryeos/services/threads/cancel.yaml"),
    )
    .expect("the shipped cancel item");
    let item: serde_yaml::Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&item))
            .expect("the cancel item parses");
    status_of(
        item["non_owner_refusal"]
            .as_str()
            .expect("the item records a non-owner refusal"),
    )
}

fn status_of(code: &str) -> StatusCode {
    match code {
        "not_found" => StatusCode::NOT_FOUND,
        other => panic!("the test knows no status for the refusal `{other}`"),
    }
}

/// `key`'s call on another identity's thread answers as its call on a thread
/// that does not exist.
async fn assert_refused_as_absent(w: &World, key: &SigningKey, thread: &str, what: &str) {
    let (status, body) = cancel(w, key, thread).await;
    let (absent_status, absent_body) = cancel(w, key, ABSENT_THREAD).await;
    assert_eq!(status, table_non_owner_status(), "{what}: {body:#}");
    assert_eq!(status, item_non_owner_status(), "{what}: {body:#}");
    assert_eq!(
        (status, body.to_string().replace(thread, ABSENT_THREAD)),
        (absent_status, absent_body.to_string()),
        "{what}: the answer on another identity's thread is the answer on one that does not exist"
    );
}

async fn assert_admitted(w: &World, key: &SigningKey, thread: &str, what: &str) -> String {
    let (status, body) = cancel(w, key, thread).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {body:#}");
    assert_eq!(body["code"], "method_invalid_arg", "{what}: {body:#}");
    body.to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn each_scope_own_identity_acts_on_its_own_thread_and_is_refused_the_others() {
    let w = start().await;
    let p_thread = launch_as(&w, &w.p1).await;
    let q_thread = launch_as(&w, &w.r).await;

    let own = assert_admitted(&w, &w.p2, &p_thread, "P2 on P's thread").await;
    assert_admitted(&w, &w.q, &q_thread, "Q on Q's thread").await;

    assert_refused_as_absent(&w, &w.p2, &q_thread, "P2 on Q's thread").await;
    assert_refused_as_absent(&w, &w.q, &p_thread, "Q on P's thread").await;

    // A key at scope any of P is admitted on P's thread and gets P2's answer.
    let any = assert_admitted(&w, &w.c, &p_thread, "C on P's thread").await;
    assert_eq!(any, own, "C at scope any gets the answer P2 got");

    // A key of identity Q at scope any is admitted on P's thread as well.
    let other_any = assert_admitted(&w, &w.r, &p_thread, "R on P's thread").await;
    assert_eq!(other_any, own, "R at scope any gets the answer P2 got");
}

/// `service:threads/cancel` through `/execute` as `key`.
async fn execute_cancel(w: &World, key: &SigningKey, thread_id: &str) -> (StatusCode, Value) {
    send(
        w,
        key,
        "/execute",
        serde_json::to_vec(&json!({
            "item_ref": "service:threads/cancel",
            "ref_bindings": {},
            "project_path": null,
            "parameters": {"thread_id": thread_id},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }))
        .expect("encode the request"),
    )
    .await
}

/// The same two scope-own identities over `/execute`: no route-level check
/// turns a scope-own key away before the gate, so each answer equals the one
/// the gate-only route gives for the same call.
#[tokio::test(flavor = "multi_thread")]
async fn two_scope_own_identities_get_the_gate_answers_over_execute_too() {
    let w = start().await;
    let p_thread = launch_as(&w, &w.p1).await;
    let q_thread = launch_as(&w, &w.r).await;
    for (key, thread, what) in [
        (&w.p2, &p_thread, "P2 on P's thread"),
        (&w.q, &q_thread, "Q on Q's thread"),
        (&w.p2, &q_thread, "P2 on Q's thread"),
        (&w.q, &p_thread, "Q on P's thread"),
        (&w.c, &p_thread, "C on P's thread"),
        (&w.r, &p_thread, "R on P's thread"),
    ] {
        let (route_status, _) = cancel(&w, key, thread).await;
        let (status, body) = execute_cancel(&w, key, thread).await;
        assert_eq!(
            status, route_status,
            "{what}: /execute answers as the gate-only route does: {body:#}"
        );
    }
    // The refused calls are the table's refusal, the admitted ones are not.
    for (key, thread, what) in [
        (&w.p2, &q_thread, "P2 on Q's thread"),
        (&w.q, &p_thread, "Q on P's thread"),
    ] {
        let (status, body) = execute_cancel(&w, key, thread).await;
        let (absent_status, absent_body) = execute_cancel(&w, key, ABSENT_THREAD).await;
        assert_eq!(status, table_non_owner_status(), "{what}: {body:#}");
        assert_eq!(
            (status, body.to_string().replace(thread, ABSENT_THREAD)),
            (absent_status, absent_body.to_string()),
            "{what} over /execute answers as an absent id"
        );
    }
}
