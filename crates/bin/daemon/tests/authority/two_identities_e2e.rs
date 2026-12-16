//! End to end: one record, judged by the gate alone, answers three callers on
//! a real node.
//!
//! `POST /threads/{id}/cancel` reaches `service:threads/cancel` through the
//! service invoker straight to the gate: no route-level capability check
//! reads the caller first. The service item declares the thread's owner and
//! the answer for a caller outside the owner's scope.
//!
//! The node runs four keys: P1 (the operator), P2 (a second key that P1's
//! pinned principal record adds, so it speaks for the same identity, granted
//! the cancel capability at scope own), Q (a key of another identity, also at
//! scope own) and C (a third key of P1's identity, at scope any). A scope-any
//! key of another identity is not tried: the cancel handler still carries its
//! own owner check, which answers such a caller before the gate's scope-any
//! answer can be told apart. P1 launches a
//! thread and it finishes. On a real daemon:
//!
//! 1. P2, at scope own of the thread's owner, is admitted;
//! 2. Q, at scope own of another identity, is answered with the refusal the
//!    item records, exactly as for a thread id that does not exist;
//! 3. C, at scope any, is admitted and gets the answer P2 got: a finished
//!    thread is not cancellable, answered 400 `method_invalid_arg`, an answer
//!    only a caller the gate admitted reaches.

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
    q: SigningKey,
    c: SigningKey,
}

async fn start() -> World {
    let (p2, q, c) = (key_of(0x81), key_of(0x82), key_of(0x83));
    let planted = [
        (p2.clone(), GrantScope::Own),
        (q.clone(), GrantScope::Own),
        (c.clone(), GrantScope::Any),
    ];
    let (p2_pin, c_pin) = (p2.clone(), c.clone());
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            plant_bundle(state_path, fixture)?;
            for (key, scope) in &planted {
                write_authorized_key_with_capabilities(
                    state_path,
                    key,
                    &fixture.node,
                    &[GrantCapability {
                        scope: scope.clone(),
                        ..GrantCapability::any(CANCEL_CAP)
                    }],
                )?;
            }
            ryeos_engine::trust::pin_principal_record_for_tests(
                state_path,
                &fixture.node,
                &fixture.user,
                &[&p2_pin, &c_pin],
            )
            .map_err(|error| anyhow::anyhow!("pin the record that adds the key: {error}"))?;
            Ok(())
        };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start a daemon with a second key of the operator's record and two identities");
    let p1 = h.user_key.clone().expect("fast fixture operator key");
    World { h, p1, p2, q, c }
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

/// P1 launches the echo tool outside any project and waits for it.
async fn launch_as_operator(w: &World) -> String {
    let (status, body) = send(
        w,
        &w.p1,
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

/// The status the cancel item records for a caller its owner scope does not
/// reach, read from the shipped item and never written here.
fn recorded_non_owner_status() -> StatusCode {
    let item = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/core/.ryeos/services/threads/cancel.yaml"),
    )
    .expect("the shipped cancel item");
    let item: serde_yaml::Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&item))
            .expect("the cancel item parses");
    match item["non_owner_refusal"].as_str() {
        Some("not_found") => StatusCode::NOT_FOUND,
        other => panic!("the test knows no status for the recorded refusal {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scope_own_key_of_the_owner_and_a_scope_any_key_are_admitted_and_another_identity_is_not()
{
    let w = start().await;
    let thread = launch_as_operator(&w).await;

    // Another identity at scope own is answered as for a thread that does not
    // exist, measured against a real call on an absent id.
    let (status, body) = cancel(&w, &w.q, &thread).await;
    let (absent_status, absent_body) = cancel(&w, &w.q, ABSENT_THREAD).await;
    assert_eq!(status, recorded_non_owner_status(), "Q: {body:#}");
    assert_eq!(
        (status, body.to_string().replace(&thread, ABSENT_THREAD)),
        (absent_status, absent_body.to_string()),
        "Q's answer on P's thread is its answer on a thread that does not exist"
    );

    // A second key of the owner, at scope own, is admitted: it reaches the
    // handler, which answers that a finished thread cannot be cancelled.
    let (own_status, own_body) = cancel(&w, &w.p2, &thread).await;
    assert_eq!(own_status, StatusCode::BAD_REQUEST, "P2: {own_body:#}");
    assert_eq!(own_body["code"], "method_invalid_arg", "P2: {own_body:#}");

    // A key at scope any is admitted and gets the same answer.
    let (any_status, any_body) = cancel(&w, &w.c, &thread).await;
    assert_eq!(
        (any_status, any_body.to_string()),
        (own_status, own_body.to_string()),
        "C at scope any gets the answer P2 got"
    );
}
