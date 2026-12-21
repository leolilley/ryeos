//! Per-job memory ceilings, end to end under real process scopes.
//!
//! Every job a node launches runs in its own cgroup scope whose `memory.max`
//! is the node's job ceiling (its envelope less the controller reserve). These
//! tests run only under `RYEOS_TEST_REQUIRE_PROCESS_SCOPES=1`, as an
//! administrator on a host with a delegable cgroup-v2 hierarchy. They use a
//! small envelope so a job can pass its ceiling quickly.
//!
//! Not covered here: an out-of-memory kill that happens while the daemon is
//! stopped, finalized by restart reconciliation. That needs a job that
//! allocates on a signal from the test while the daemon is down, and an
//! ordinary sandboxed tool has no channel the test can signal it through.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::DaemonHarness;
use common::fast_fixture::FastFixture;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::Value;

/// The node's memory envelope and the part of it kept for the daemon, so a
/// job's ceiling is 384 MiB.
const ENVELOPE_BYTES: u64 = 512 * 1024 * 1024;
const RESERVE_BYTES: u64 = 128 * 1024 * 1024;

const ALLOCATE_REF: &str = "tool:jobmemory/allocate";
const ECHO_REF: &str = "tool:jobmemory/echo";

/// Holds two gigabytes in one shell variable: more than five times the job
/// ceiling, so the kernel ends the job at its limit.
const ALLOCATE_TOOL: &str = r#"category: jobmemory
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
config:
  command: /bin/sh
  args: ['-c', 'x=$(head -c 2147483648 /dev/zero | tr "\0" a); echo allocated']
"#;

const ECHO_TOOL: &str = r#"category: jobmemory
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
config:
  command: /bin/sh
  args: ['-c', 'echo job-memory-echo']
"#;

/// Whether this run is in the real process-scope mode; without it the suite
/// has nothing to judge and a run passes without starting a node.
fn real_scopes() -> bool {
    if common::process_scopes::required() {
        return true;
    }
    eprintln!(
        "not run: needs {}=1 and an administrator on a cgroup-v2 host",
        common::process_scopes::REQUIRE_PROCESS_SCOPES_ENV
    );
    false
}

fn plant(project: &Path, name: &str, body: &str, signer: &Ed25519SigningKey) {
    let dir = project.join(".ryeos/tools/jobmemory");
    std::fs::create_dir_all(&dir).expect("create project tools dir");
    std::fs::write(
        dir.join(format!("{name}.yaml")),
        lillux::signature::sign_content(body, signer, "#", None),
    )
    .expect("write tool");
}

async fn start() -> (DaemonHarness, FastFixture, tempfile::TempDir) {
    common::process_scopes::use_job_envelope(ENVELOPE_BYTES, RESERVE_BYTES);
    let (h, fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {})
        .await
        .expect("start a node under real process scopes");
    let project = common::process_scopes::tempdir().expect("project tempdir");
    plant(project.path(), "allocate", ALLOCATE_TOOL, &fixture.user);
    plant(project.path(), "echo", ECHO_TOOL, &fixture.user);
    (h, fixture, project)
}

/// The job leaves currently under the node's delegation.
fn thread_leaves(h: &DaemonHarness) -> Vec<String> {
    let parent = common::process_scopes::delegation_parent(&h.state_path)
        .expect("the node's delegation parent");
    let mut leaves: Vec<String> = std::fs::read_dir(&parent)
        .unwrap_or_else(|error| panic!("list {}: {error}", parent.display()))
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("thread-"))
        .collect();
    leaves.sort();
    leaves
}

/// A job's leaf is removed once its thread settles, which can be just after
/// the answer to the call that waited for it.
async fn wait_for_no_thread_leaves(h: &DaemonHarness) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let leaves = thread_leaves(h);
        if leaves.is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "job leaves still under the delegation: {leaves:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Launch `item` and wait for its answer, returning the answer and the id of
/// the thread it ran as.
async fn run(
    h: &DaemonHarness,
    project: &Path,
    item: &str,
) -> (reqwest::StatusCode, Value, String) {
    let before: Vec<String> = h
        .list_threads(200)
        .await
        .expect("list threads")
        .into_iter()
        .map(|thread| thread.thread_id)
        .collect();
    let (status, body) = h
        .post_execute(item, project.to_str().unwrap(), serde_json::json!({}))
        .await
        .expect("post execute");
    let thread_id = match body.pointer("/thread/thread_id").and_then(Value::as_str) {
        Some(id) => id.to_owned(),
        None => h
            .list_threads(200)
            .await
            .expect("list threads")
            .into_iter()
            .map(|thread| thread.thread_id)
            .find(|id| !before.contains(id))
            .unwrap_or_else(|| panic!("{item} left no thread: {status} {body:#}")),
    };
    (status, body, thread_id)
}

/// The thread's record once it carries a result.
async fn settled(h: &DaemonHarness, thread_id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(Some(detail)) = h.get_thread(thread_id).await
            && !detail["result"].is_null()
        {
            return detail;
        }
        assert!(
            Instant::now() < deadline,
            "thread {thread_id} never settled"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_past_its_memory_ceiling_fails_naming_the_limit_and_the_node_goes_on() {
    if !real_scopes() {
        return;
    }
    let (h, _fixture, project) = start().await;
    let ceiling = common::process_scopes::job_memory_ceiling_bytes();
    assert_eq!(ceiling, ENVELOPE_BYTES - RESERVE_BYTES);

    let (status, body, thread_id) = run(&h, project.path(), ALLOCATE_REF).await;
    let detail = settled(&h, &thread_id).await;
    assert_eq!(
        detail["thread"]["status"].as_str(),
        Some("failed"),
        "{status} {body:#}\n{detail:#}"
    );
    assert_eq!(
        detail["result"]["outcome_code"].as_str(),
        Some("job_memory_limit_exceeded"),
        "{status} {body:#}\n{detail:#}"
    );
    let error = match &detail["result"]["error"] {
        Value::String(text) => serde_json::from_str(text).expect("the error is JSON"),
        structured => structured.clone(),
    };
    assert_eq!(
        error["code"].as_str(),
        Some("job_memory_limit_exceeded"),
        "{error:#}"
    );
    assert_eq!(error["limit_bytes"].as_u64(), Some(ceiling), "{error:#}");
    assert!(
        error["oom_kill"].as_u64().is_some_and(|kills| kills >= 1),
        "{error:#}"
    );
    wait_for_no_thread_leaves(&h).await;

    // The kill ended one job's scope, not the node: it still answers, lists
    // the failed thread, and runs the next ordinary job.
    let listed = h.list_threads(200).await.expect("the node answers");
    assert!(
        listed.iter().any(|thread| thread.thread_id == thread_id),
        "the failed job is listed"
    );
    let (status, body, next) = run(&h, project.path(), ECHO_REF).await;
    assert!(status.is_success(), "{status} {body:#}");
    assert!(body.to_string().contains("job-memory-echo"), "{body:#}");
    let detail = settled(&h, &next).await;
    assert_eq!(
        detail["thread"]["status"].as_str(),
        Some("completed"),
        "{detail:#}"
    );
    wait_for_no_thread_leaves(&h).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sequential_jobs_leave_no_job_leaves_under_the_delegation() {
    if !real_scopes() {
        return;
    }
    let (h, _fixture, project) = start().await;
    assert!(
        thread_leaves(&h).is_empty(),
        "a fresh node starts with no job leaves"
    );
    for round in 0..5 {
        let (status, body, thread_id) = run(&h, project.path(), ECHO_REF).await;
        assert!(status.is_success(), "round {round}: {status} {body:#}");
        let detail = settled(&h, &thread_id).await;
        assert_eq!(
            detail["thread"]["status"].as_str(),
            Some("completed"),
            "round {round}: {detail:#}"
        );
    }
    wait_for_no_thread_leaves(&h).await;
}

/// The node's own state, opened the way the node itself opens it. The node
/// must be stopped first: it holds the state exclusively while it runs.
fn open_daemon_state(state_path: &Path) -> TestStateStore {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let identity = NodeIdentity::load(&identity_path).expect("load the node identity");
    let signer = std::sync::Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_owned(),
        identity.verifying_key().clone(),
    );
    TestStateStore::open(state_path, signer, std::sync::Arc::new(head_trust))
        .expect("open the stopped node's state")
}

/// A settled job's leaf is removed, and qualification later replays the
/// stored settlement. Absence of the leaf under its recorded delegation must
/// still prove the scope empty, not leave the replay unproved.
#[tokio::test(flavor = "multi_thread")]
async fn direct_verifier_settlement_replays_after_its_leaf_is_retired() {
    if !real_scopes() {
        return;
    }
    let (mut h, _fixture, project) = start().await;
    let (status, body, thread_id) = run(&h, project.path(), ECHO_REF).await;
    assert!(status.is_success(), "{status} {body:#}");
    let detail = settled(&h, &thread_id).await;
    assert_eq!(
        detail["thread"]["status"].as_str(),
        Some("completed"),
        "{detail:#}"
    );
    wait_for_no_thread_leaves(&h).await;

    h.kill_daemon().await.expect("stop the node");
    // The replay runs in this administrator process, as an offline reader
    // would: take the stopped node's delegation back first.
    common::process_scopes::reclaim_delegation_for_test(&h.state_path)
        .expect("reclaim the stopped node's delegation");
    let store = open_daemon_state(&h.state_path);
    let settlement = store
        .latest_thread_process_settlement(&thread_id)
        .expect("read the stored settlement")
        .unwrap_or_else(|| panic!("thread {thread_id} stored no process settlement"));
    assert!(
        settlement.process_identity.process_scope.is_some(),
        "the job ran under a process scope"
    );
    ryeos_app::process::assert_reaped_process_group_absent(&settlement.process_identity)
        .unwrap_or_else(|error| panic!("the retired leaf's settlement did not replay: {error:#}"));
    assert!(
        thread_leaves(&h).is_empty(),
        "the replay must not need the leaf"
    );
}
