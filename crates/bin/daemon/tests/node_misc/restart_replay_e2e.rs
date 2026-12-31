//! A signed request captured before a restart is refused after it, and the same
//! request signed again is accepted. The remembered nonces live in the daemon's
//! memory, so the refusal is what stands in for them across a restart.
//!
//! The wire carries a plain 401 for this refusal, the same as for every other
//! plain refusal of a signed request; the node names the reason in its own log
//! line, which the test reads. The very bytes the node accepted before the
//! restart are refused after it, with the reason in the log, while the same
//! request signed again is not, and adds no such line.

use std::time::Duration;

use ryeosd::test_support as common;

use common::{DaemonHarness, build_signed_headers_for_bytes};

/// One signed request, held as bytes: what a client on the wire would have
/// sent, and what anyone who recorded it could send again.
struct Captured {
    path: &'static str,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

fn capture(h: &DaemonHarness, path: &'static str, body: serde_json::Value) -> Captured {
    let body = serde_json::to_vec(&body).expect("body serializes");
    let headers = build_signed_headers_for_bytes(
        h.user_key.as_ref().expect("a fast fixture signs"),
        h.node_key.as_ref().expect("a fast fixture has a node key"),
        "POST",
        path,
        &body,
    );
    Captured {
        path,
        body,
        headers,
    }
}

const PREDATES: &str = "request_predates_node_start";

/// How many times the node's log names the refusal so far.
fn predates_lines(h: &DaemonHarness) -> usize {
    h.stderr_so_far().matches(PREDATES).count()
}

/// Send the captured bytes as they are, to the node's current address.
async fn send(h: &DaemonHarness, captured: &Captured) -> (reqwest::StatusCode, String) {
    let mut request = ryeos_http_egress::client_builder()
        .build()
        .expect("the HTTP client builds")
        .post(format!("http://{}{}", h.bind, captured.path))
        .header("content-type", "application/json")
        .body(captured.body.clone());
    for (name, value) in &captured.headers {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("the node answers");
    let status = response.status();
    (status, response.text().await.unwrap_or_default())
}

/// Capture, send once, restart, replay the same bytes, then sign again.
async fn replay_across_a_restart(path: &'static str, body: serde_json::Value) {
    let (mut h, _fixture) = DaemonHarness::start_fast()
        .await
        .expect("start fast daemon");
    let captured = capture(&h, path, body.clone());

    // Before the restart the capture is a fresh request: it passes
    // authentication (whatever the route then does with its body).
    let (before, before_body) = send(&h, &captured).await;
    assert_ne!(before, reqwest::StatusCode::UNAUTHORIZED, "{before_body}");
    assert_eq!(predates_lines(&h), 0, "nothing is refused as predating yet");

    // The node starts within the capture's own second when the machine is fast;
    // the freshness rule works in whole seconds, so let the second turn.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    h.restart().await.expect("restart the node");

    let (status, replayed) = send(&h, &captured).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "the replayed capture is refused: {replayed}"
    );
    // The answer is the plain 401; the node's log says why.
    let refused = predates_lines(&h);
    assert!(
        refused >= 1,
        "the node's log names {PREDATES} for the replayed capture:\n{}",
        h.stderr_tail(40)
    );

    // Signed again after the restart, the same request is not refused for that.
    let again = capture(&h, path, body);
    let (fresh, fresh_body) = send(&h, &again).await;
    assert_ne!(fresh, reqwest::StatusCode::UNAUTHORIZED, "{fresh_body}");
    assert_eq!(
        predates_lines(&h),
        refused,
        "the re-signed request adds no {PREDATES} line"
    );

    h.stop_gracefully().await.expect("final stop");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_captured_execute_request_is_refused_after_a_restart_and_accepted_signed_again() {
    replay_across_a_restart(
        "/execute",
        serde_json::json!({
            "item_ref": "service:threads/list",
            "ref_bindings": {},
            "project_path": null,
            "parameters": {"limit": 1},
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
        }),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_captured_offline_operation_submit_is_refused_after_a_restart() {
    // The submit route is authenticated like any other, so a capture of it
    // meets the same refusal before its body is read. The body here is not a
    // request the node would queue: the proof is that the replay is stopped at
    // authentication, where the unsent body is never judged.
    replay_across_a_restart("/offline-operations", serde_json::json!({})).await;
}
