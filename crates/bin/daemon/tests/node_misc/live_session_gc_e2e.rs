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
//!   3. GC removes nothing the session's chain or pending state still uses:
//!      every stored object present before the pass survives it, an object
//!      nothing references is deleted by it (so the check can see a deletion),
//!      the session's thread row survives, no thread-runtime row or terminal
//!      chain is deleted or retired, and the session still answers.
//!   4. A turn that finishes while GC runs is never refused a write permit
//!      because of GC: its answer succeeds and neither the answer nor the
//!      daemon's log names a refused write permit.
//!
//!   5. A client that goes away while GC waits for a held turn ends the wait: the
//!      request is dropped by a real disconnect, GC stops before any gate, the
//!      daemon's log records `gc_interrupted` with the reason `client_gone`,
//!      nothing stays parked (the held turn completes, a turn after it
//!      completes, and a GC after it succeeds) and no session write is refused.
//!
//! Each of 3 and 4 has a twin that runs its check on a case where the check
//! must fail, so the check can fail.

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
    start_session_with_park_wait(gates_dir, project, None).await
}

/// `park_wait_millis` replaces the short park wait the fixture plants.
async fn start_session_with_park_wait(
    gates_dir: &std::path::Path,
    project: &std::path::Path,
    park_wait_millis: Option<u64>,
) -> Result<(DaemonHarness, String)> {
    let gates_for_plant = gates_dir.to_path_buf();
    let (mut daemon, _fixture) = DaemonHarness::start_fast_with(
        move |state, _user, fixture| {
            live_session::plant(state, fixture, &gates_for_plant)?;
            match park_wait_millis {
                Some(millis) => live_session::lengthen_gc_park(state, fixture, millis),
                None => Ok(()),
            }
        },
        |_| {},
    )
    .await?;
    let chain_root_id =
        live_session::start(&mut daemon, project, "L-0123456789abcdef0123456789abcdef").await?;
    Ok((daemon, chain_root_id))
}

async fn gc(daemon: &DaemonHarness) -> Result<(reqwest::StatusCode, Value)> {
    tokio::time::timeout(
        Duration::from_secs(120),
        daemon.post_execute("service:maintenance/gc", ".", json!({})),
    )
    .await
    .context("maintenance/gc did not answer within 120 s")?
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

/// What GC left of the session: its thread row is there and running, and the
/// pass deleted no thread-runtime row and retired no terminal chain.
async fn session_survives_gc(
    daemon: &DaemonHarness,
    chain_root_id: &str,
    gc_body: &Value,
) -> Result<(), String> {
    let result = &gc_body["result"];
    for counter in [
        "deleted_thread_runtime_rows",
        "retired_terminal_chains",
        "refused_fenced_chain_retirements",
    ] {
        let value = result[counter].as_u64();
        if value != Some(0) {
            return Err(format!("GC reported {counter} = {value:?}: {gc_body:#}"));
        }
    }
    match daemon.get_thread(chain_root_id).await {
        Ok(Some(thread)) if thread.to_string().contains("running") => Ok(()),
        Ok(Some(thread)) => Err(format!("the session's thread is not running: {thread:#}")),
        Ok(None) => Err(format!("the session's thread {chain_root_id} is gone")),
        Err(error) => Err(format!("the session's thread could not be read: {error:#}")),
    }
}

/// Every file under the node's object store, relative to it.
fn stored_objects(root: &std::path::Path) -> std::collections::BTreeSet<std::path::PathBuf> {
    fn walk(
        base: &std::path::Path,
        dir: &std::path::Path,
        out: &mut std::collections::BTreeSet<std::path::PathBuf>,
    ) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else if let Ok(relative) = path.strip_prefix(base) {
                out.insert(relative.to_path_buf());
            }
        }
    }
    let mut out = std::collections::BTreeSet::new();
    walk(root, root, &mut out);
    out
}

/// The objects present in `before` that `root` no longer holds.
fn vanished_objects(
    before: &std::collections::BTreeSet<std::path::PathBuf>,
    root: &std::path::Path,
) -> Vec<std::path::PathBuf> {
    let after = stored_objects(root);
    before.difference(&after).cloned().collect()
}

/// Whether text reports a write permit refused, as the daemon words it.
fn names_a_refused_write_permit(text: &str) -> bool {
    text.contains("cannot acquire") && text.contains("write permit")
}

#[tokio::test(flavor = "multi_thread")]
async fn gc_removes_nothing_the_live_session_uses() -> Result<()> {
    let gates_dir = tempfile::tempdir()?;
    let project = tempfile::tempdir()?;
    let gates = Gates::new(gates_dir.path());
    let (daemon, chain_root_id) = start_session(gates_dir.path(), project.path()).await?;
    let objects = daemon.state_path.join(".ryeos/state/objects");

    // A first pass settles whatever garbage the fixture left; what is stored
    // after it is what the session and the node use.
    let (status, body) = gc(&daemon).await?;
    assert!(status.is_success(), "gc refused: {status}: {body:#}");
    let before = stored_objects(&objects);
    assert!(
        !before.is_empty(),
        "no stored objects under {}",
        objects.display()
    );

    // One object nothing references: the next pass must delete it, so a
    // deletion is visible to this test.
    let orphan_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let orphan = lillux::shard_path(&objects, "objects", orphan_hash, ".json");
    std::fs::create_dir_all(orphan.parent().context("orphan shard has no parent")?)?;
    std::fs::write(&orphan, br#"{"kind":"orphan"}"#)?;

    let (status, body) = gc(&daemon).await?;
    assert!(status.is_success(), "gc refused: {status}: {body:#}");
    assert!(
        !orphan.exists(),
        "GC left the unreferenced object: {body:#}"
    );
    let vanished = vanished_objects(&before, &objects);
    assert!(
        vanished.is_empty(),
        "GC deleted objects present before the pass: {vanished:?}"
    );
    session_survives_gc(&daemon, &chain_root_id, &body)
        .await
        .map_err(anyhow::Error::msg)?;

    gates.release(1)?;
    let (status, turn) = live_session::turn(&daemon, &chain_root_id, "after-gc").await?;
    assert!(
        status.is_success(),
        "a turn after GC did not complete: {status}: {turn:#}"
    );
    gates.release_all();
    Ok(())
}

#[test]
fn the_object_check_sees_a_deleted_object() {
    let root = tempfile::tempdir().expect("tempdir");
    std::fs::write(root.path().join("kept"), b"1").expect("write");
    std::fs::write(root.path().join("lost"), b"2").expect("write");
    let before = stored_objects(root.path());
    assert!(vanished_objects(&before, root.path()).is_empty());
    std::fs::remove_file(root.path().join("lost")).expect("remove");
    assert_eq!(
        vanished_objects(&before, root.path()),
        vec![std::path::PathBuf::from("lost")]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reachability_check_fails_for_a_session_gc_did_remove() -> Result<()> {
    let gates_dir = tempfile::tempdir()?;
    let project = tempfile::tempdir()?;
    let (daemon, chain_root_id) = start_session(gates_dir.path(), project.path()).await?;

    // A thread that is not there fails the check, whatever GC reported.
    let clean = json!({"result": {
        "deleted_thread_runtime_rows": 0,
        "retired_terminal_chains": 0,
        "refused_fenced_chain_retirements": 0,
    }});
    let gone = session_survives_gc(&daemon, "T-not-a-session-thread", &clean).await;
    assert!(gone.is_err(), "a missing thread passed the check");
    // A pass that deleted a thread-runtime row fails it for the real session.
    let removed = json!({"result": {
        "deleted_thread_runtime_rows": 1,
        "retired_terminal_chains": 0,
        "refused_fenced_chain_retirements": 0,
    }});
    let deleted = session_survives_gc(&daemon, &chain_root_id, &removed).await;
    assert!(deleted.is_err(), "a deleted runtime row passed the check");
    // And the same check passes the live session when GC removed nothing.
    session_survives_gc(&daemon, &chain_root_id, &clean)
        .await
        .map_err(anyhow::Error::msg)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_turn_finishing_while_gc_runs_is_never_refused_a_write_permit() -> Result<()> {
    let gates_dir = tempfile::tempdir()?;
    let project = tempfile::tempdir()?;
    let gates = Gates::new(gates_dir.path());
    let (mut daemon, chain_root_id) = start_session(gates_dir.path(), project.path()).await?;

    let held = live_session::turn(&daemon, &chain_root_id, "finishing-turn");
    let during = async {
        gates.wait_started(1, Duration::from_secs(60)).await?;
        // The turn is let go and GC starts at once: GC either waits for it
        // to end or refuses typed; neither may starve the turn's write.
        gates.release(1)?;
        gc(&daemon).await
    };
    let (held, during) = tokio::join!(held, during);
    let (held_status, held_body) = held?;
    let (gc_status, gc_body) = during?;
    // GC's own answer is a success or the typed refusal, never a server error.
    assert!(
        gc_status.is_success()
            || (gc_status.is_client_error()
                && gc_body.to_string().contains("gc_session_not_parked")),
        "GC answered neither success nor the typed refusal: {gc_status}: {gc_body:#}"
    );
    assert!(
        held_status.is_success(),
        "the finishing turn did not complete: {held_status}: {held_body:#}"
    );
    for text in [held_body.to_string(), gc_body.to_string()] {
        assert!(!names_a_refused_write_permit(&text), "{text}");
    }
    let log = daemon.drain_stderr_nonblocking().await;
    assert!(
        !log.trim().is_empty(),
        "the daemon's log was not read or is empty, so it proves nothing"
    );
    assert!(
        !log.lines().any(names_a_refused_write_permit),
        "the daemon log names a refused write permit"
    );
    gates.release_all();
    Ok(())
}

#[test]
fn the_write_permit_check_fails_on_the_daemons_own_words() {
    assert!(names_a_refused_write_permit(
        "cannot acquire provider-publication write permit: the barrier is quiesced"
    ));
    assert!(!names_a_refused_write_permit(
        "gc_session_not_parked: the session had a turn in flight"
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_goes_away_ends_a_waiting_gc_and_the_log_records_the_reason() -> Result<()> {
    let gates_dir = tempfile::tempdir()?;
    let project = tempfile::tempdir()?;
    let gates = Gates::new(gates_dir.path());
    // A wait of 20 s a try, long enough that only the client leaving ends it
    // before the held turn does.
    let (mut daemon, chain_root_id) =
        start_session_with_park_wait(gates_dir.path(), project.path(), Some(20_000)).await?;

    let held = live_session::turn(&daemon, &chain_root_id, "held-turn");
    let during = async {
        gates.wait_started(1, Duration::from_secs(60)).await?;
        // The client asks for GC and leaves while it waits for the held turn:
        // dropping the request closes its connection.
        let waiting = tokio::time::timeout(Duration::from_millis(1500), gc(&daemon)).await;
        let answered_early = waiting.map(|answer| format!("{answer:?}")).ok();
        // The held turn stays held until the daemon has noticed the client is
        // gone and said so: releasing it at once would race the disconnect
        // against the park finishing, and a park that finishes first is no
        // interrupt. Within a poll of the disconnect the log carries the
        // line; if it never does, the turn is let go anyway so no worker stays
        // held, and the assertions below say what was missing.
        for _ in 0..150 {
            if daemon.stderr_so_far().contains("gc_interrupted") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        gates.release(1)?;
        Ok::<Option<String>, anyhow::Error>(answered_early)
    };
    let (held, during) = tokio::join!(held, during);
    let answered_early = during?;
    assert!(
        answered_early.is_none(),
        "GC answered before the client left, so no wait was cut short: {answered_early:?}; log tail:\n{}",
        daemon
            .drain_stderr_nonblocking()
            .await
            .lines()
            .rev()
            .take(40)
            .collect::<Vec<_>>()
            .join("\n")
    );
    let (held_status, held_body) = held?;
    assert!(
        held_status.is_success(),
        "the held turn did not complete: {held_status}: {held_body:#}"
    );

    // The record: the interrupted wait is named in the daemon's log. The
    // blocking wait notices the dropped request within a poll, so the line is
    // there well before the deadline; it is not there if the disconnect never
    // reached the parking loop.
    let mut log = String::new();
    for _ in 0..100 {
        log = daemon.drain_stderr_nonblocking().await;
        if log.contains("gc_interrupted") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        log.lines()
            .any(|line| line.contains("gc_interrupted") && line.contains("client_gone")),
        "the daemon's log does not record the interrupted GC and its reason; log tail:\n{}",
        log.lines()
            .rev()
            .take(40)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        !log.lines().any(names_a_refused_write_permit),
        "the daemon log names a refused write permit"
    );

    // Nothing stayed parked: a turn on the session completes and a GC after
    // it succeeds and parks the session again.
    gates.release(2)?;
    let (status, turn) = live_session::turn(&daemon, &chain_root_id, "after-interrupt").await?;
    assert!(
        status.is_success(),
        "a turn after the interrupted GC did not complete: {status}: {turn:#}"
    );
    let (status, body) = gc(&daemon).await?;
    assert!(
        status.is_success(),
        "a GC after the interrupted one refused: {status}: {body:#}"
    );
    gates.release_all();
    Ok(())
}
