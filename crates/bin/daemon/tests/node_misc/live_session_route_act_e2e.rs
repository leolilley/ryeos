//! A routed command to a live hosted chain is the thread act its route is.
//!
//! The session is the one `test_support::live_session` plants; its execution
//! item signs `followup` for `session.turn`. Two keys that are not the
//! operator hold every execute capability on any owner, so both reach the
//! operator's chain:
//!
//!   1. the key without the follow-up act is refused, naming the act, and the
//!      worker never sees the turn;
//!   2. the key with the act is admitted and its turn completes.

use ryeosd::test_support as common;

use std::time::Duration;

use anyhow::{Context, Result};
use common::DaemonHarness;
use common::live_session::{self, Gates};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

const FOLLOWUP: &str = "ryeos.act.thread.followup";

/// A routed command signed by `key`, as a client of the node sends it.
async fn command_as(
    daemon: &DaemonHarness,
    key: &Ed25519SigningKey,
    chain_root_id: &str,
    idempotency_key: &str,
) -> Result<(reqwest::StatusCode, Value)> {
    let body = json!({
        "item_ref": "service:worker-executions/command",
        "ref_bindings": {},
        "project_path": null,
        "parameters": {
            "chain_root_id": chain_root_id,
            "idempotency_key": idempotency_key,
            "route_id": "session.turn",
            "payload": {"session_id": live_session::SESSION_ID},
        },
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body)?;
    let node_key = daemon.node_key.as_ref().context("fast fixture node key")?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", daemon.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(120), request.send())
        .await
        .context("the routed command was not answered within 120 s")??;
    let status = response.status();
    Ok((status, response.json().await.unwrap_or(Value::Null)))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followup_route_needs_the_followup_act_on_a_live_chain() -> Result<()> {
    let gates_dir = tempfile::tempdir()?;
    let project = tempfile::tempdir()?;
    let gates = Gates::new(gates_dir.path());
    let without = lillux::crypto::generate_signing_key();
    let with = lillux::crypto::generate_signing_key();
    let (without_key, with_key) = (without.clone(), with.clone());
    let gates_for_plant = gates_dir.path().to_path_buf();
    let (mut daemon, _fixture) = DaemonHarness::start_fast_with(
        move |state, _user, fixture| {
            live_session::plant(state, fixture, &gates_for_plant)?;
            common::fast_fixture::write_member_key(
                state,
                &without_key,
                &fixture.node,
                &[],
                &["ryeos.execute.*", "ryeos.runtime.*"],
            )?;
            common::fast_fixture::write_member_key(
                state,
                &with_key,
                &fixture.node,
                &[],
                &["ryeos.execute.*", "ryeos.runtime.*", FOLLOWUP],
            )?;
            Ok(())
        },
        |_| {},
    )
    .await?;
    let chain_root_id = live_session::start(
        &mut daemon,
        project.path(),
        "L-0123456789abcdef0123456789abcdf0",
    )
    .await?;

    let (status, refused) = command_as(&daemon, &without, &chain_root_id, "without-act").await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a holder without the act is refused: {refused:#}"
    );
    let said = refused.to_string();
    assert!(
        said.contains("capability_missing") && said.contains(FOLLOWUP),
        "the refusal names the missing act: {refused:#}"
    );
    assert!(
        gates
            .wait_started(1, Duration::from_millis(500))
            .await
            .is_err(),
        "a refused turn never reaches the worker"
    );

    gates.release(1)?;
    let (status, admitted) = command_as(&daemon, &with, &chain_root_id, "with-act").await?;
    assert!(
        status.is_success(),
        "a holder with the act is admitted and its turn completes: {status}: {admitted:#}"
    );
    gates.release_all();
    Ok(())
}
