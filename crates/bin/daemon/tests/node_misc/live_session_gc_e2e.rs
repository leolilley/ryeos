//! Online garbage collection beside a live persistent session.
//!
//! The session is the one `test_support::live_session` plants: a worker on the
//! trusted process-group lane, so no process scope or administrator is needed.
//!
//!   1. With the session idle, `maintenance/gc` reports it parked, finishes,
//!      and a turn after it completes.
//!   2. With a turn held in flight, `maintenance/gc` refuses typed, naming the
//!      session, before anything is held; the turn then completes and the
//!      session answers another.

use ryeosd::test_support as common;

use std::time::Duration;

use anyhow::{Context, Result};
use common::DaemonHarness;
use common::live_session::{self, Gates};
use serde_json::{Value, json};

async fn start_session(
    gates_dir: &std::path::Path,
    project: &std::path::Path,
) -> Result<(DaemonHarness, String)> {
    let gates_for_plant = gates_dir.to_path_buf();
    let (mut daemon, _fixture) = DaemonHarness::start_fast_with(
        move |state, _user, fixture| live_session::plant(state, fixture, &gates_for_plant),
        |_| {},
    )
    .await?;
    let chain_root_id =
        live_session::start(&mut daemon, project, "L-0123456789abcdef0123456789abcdef").await?;
    Ok((daemon, chain_root_id))
}

async fn gc(daemon: &DaemonHarness) -> Result<(reqwest::StatusCode, Value)> {
    tokio::time::timeout(
        Duration::from_secs(180),
        daemon.post_execute("service:maintenance/gc", ".", json!({})),
    )
    .await
    .context("maintenance/gc did not answer within 180 s")?
}

#[tokio::test(flavor = "multi_thread")]
async fn gc_parks_an_idle_live_session_and_a_turn_after_it_completes() -> Result<()> {
    let gates_dir = tempfile::tempdir()?;
    let project = tempfile::tempdir()?;
    let gates = Gates::new(gates_dir.path());
    let (daemon, chain_root_id) = start_session(gates_dir.path(), project.path()).await?;

    let (status, body) = gc(&daemon).await?;
    assert!(status.is_success(), "gc refused: {status}: {body:#}");
    let parked = body["result"]["parked_sessions"]
        .as_array()
        .with_context(|| format!("no parked list: {body:#}"))?;
    assert_eq!(parked.len(), 1, "the live session is parked: {body:#}");

    gates.release(1)?;
    let (status, turn) = live_session::turn(&daemon, &chain_root_id, "after-gc").await?;
    assert!(
        status.is_success(),
        "a turn after GC did not complete: {status}: {turn:#}"
    );
    gates.release_all();
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn gc_refuses_typed_while_a_turn_is_held_and_the_turn_then_completes() -> Result<()> {
    let gates_dir = tempfile::tempdir()?;
    let project = tempfile::tempdir()?;
    let gates = Gates::new(gates_dir.path());
    let (daemon, chain_root_id) = start_session(gates_dir.path(), project.path()).await?;

    let held = live_session::turn(&daemon, &chain_root_id, "held-turn");
    let during = async {
        gates.wait_started(1, Duration::from_secs(60)).await?;
        let answer = gc(&daemon).await;
        // Whatever GC answered, the turn is let go so no worker stays held.
        gates.release(1)?;
        answer
    };
    let (held, during) = tokio::join!(held, during);

    let (status, refused) = during?;
    assert!(
        !status.is_success(),
        "GC ran over a turn in flight: {status}: {refused:#}"
    );
    assert!(
        refused.to_string().contains("gc_session_not_parked"),
        "the refusal is typed: {refused:#}"
    );
    assert!(
        refused.to_string().contains(live_session::SESSION_ID)
            || refused.to_string().contains(&chain_root_id),
        "the refusal names the session: {refused:#}"
    );
    let (held_status, held_body) = held?;
    assert!(
        held_status.is_success(),
        "the held turn did not complete: {held_status}: {held_body:#}"
    );

    // Nothing was left parked: a later turn on the same session completes.
    gates.release(2)?;
    let (status, turn) = live_session::turn(&daemon, &chain_root_id, "after-refusal").await?;
    assert!(
        status.is_success(),
        "a turn after the refusal did not complete: {status}: {turn:#}"
    );
    gates.release_all();
    Ok(())
}
