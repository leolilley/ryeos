//! A directive run through a provider route whose transport is an admitted
//! local worker records its provider call under a cache key.
//!
//! The route is a contract fixture (`test_support::local_worker_route`): a
//! signed worker that answers every request with a fixed text. It checks the
//! route's records, not a model. A persistent session runs under a captured
//! filesystem ceiling, which only an enforced node admits, and its enclosure
//! mounts no system directories, so the worker is a static executable. This
//! suite runs in the process-scope lane (`isolation = "process_scope"` in
//! `e2e-coverage.toml`).

use std::path::Path;

use ryeosd::test_support as common;

use common::DaemonHarness;
use common::fast_fixture::FastFixture;
use common::local_worker_route;

const ROUTE_A: &str = "directive:test/local_route";
const ROUTE_B: &str = "directive:test/local_route_b";

/// Start a node with the fixture routes and plant the directive in a project
/// the node account can read.
async fn start_with_route() -> (DaemonHarness, FastFixture, tempfile::TempDir) {
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        local_worker_route::plant(state_path, fixture, &local_worker_route::worker_binary()?)
    };
    let (h, fixture) = DaemonHarness::start_fast_development_with(plant, |cmd| {
        cmd.env(
            "RUST_LOG",
            "info,ryeosd=debug,ryeos_executor=debug,ryeos_app=debug",
        );
    })
    .await
    .expect("start daemon with the local worker route fixture");
    local_worker_route::assert_transport(&h.state_path).expect("signed record names a worker");
    let project = common::process_scopes::tempdir().expect("project tempdir");
    local_worker_route::plant_directive(project.path(), "test/local_route", &fixture)
        .expect("plant directive");
    local_worker_route::plant_directive_on(
        project.path(),
        "test/local_route_b",
        &fixture,
        local_worker_route::PROVIDER_ID_B,
        local_worker_route::MODEL_B,
    )
    .expect("plant the second route's directive");
    common::process_scopes::hand_over(project.path())
        .expect("hand the project to the node account");
    (h, fixture, project)
}

/// Run a planted directive once and return the answer text; a run that does
/// not succeed panics with what the node knows about it.
async fn run_directive(h: &mut DaemonHarness, project: &Path, item: &str) -> String {
    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        h.post_execute(item, project.to_str().unwrap(), serde_json::json!({})),
    )
    .await
    .expect("the directive run answers within 60s")
    .expect("post /execute");
    if status != reqwest::StatusCode::OK || body["result"]["success"].as_bool() != Some(true) {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let stderr = h.drain_stderr_nonblocking().await;
        let threads = failure_threads(&*h).await;
        let modes = modes_under(&[
            project,
            &h.state_path
                .join(".ryeos/bundles")
                .join(local_worker_route::BUNDLE),
        ]);
        panic!(
            "the run did not succeed: {status}\nbody={body:#}\n--- owners and modes (uid:gid mode path) ---\n{modes}\n--- threads (diagnostics, detail, chain) ---\n{threads}\n--- daemon stderr ---\n{stderr}"
        );
    }
    let text = body["result"]["result"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(
        text.contains(local_worker_route::ANSWER_PREFIX),
        "the run's text is the worker's answer: {body:#}"
    );
    text
}

/// The provider-call observations of every root thread, read through the
/// daemon's replay service (a raw SQLite open of the node's operational
/// store is refused outside the daemon): `(thread_id, record_hash, source)`.
async fn provider_observations(h: &DaemonHarness) -> Vec<(String, String, Option<String>)> {
    let mut out = Vec::new();
    for thread in h.list_threads(20).await.expect("list threads") {
        if thread.thread_id != thread.chain_root_id {
            continue;
        }
        let events = h
            .existing_thread_events(&thread.thread_id)
            .await
            .expect("the root thread's events");
        for (kind, payload) in events {
            if kind != "provider_call_observation_recorded" {
                continue;
            }
            let hash = payload["record_hash"]
                .as_str()
                .expect("an observation names its record")
                .to_owned();
            let source = payload["source"].as_str().map(str::to_owned);
            out.push((thread.thread_id.clone(), hash, source));
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directive_through_the_local_worker_route_records_a_provider_call() {
    let (mut h, _fixture, project) = start_with_route().await;
    run_directive(&mut h, project.path(), ROUTE_A).await;
    let hashes: std::collections::BTreeSet<String> = provider_observations(&h)
        .await
        .into_iter()
        .map(|(_, hash, _)| hash)
        .collect();
    assert_eq!(
        hashes.len(),
        1,
        "exactly one provider-call record: {hashes:?}"
    );
    assert_eq!(
        hashes.iter().next().map(String::len),
        Some(64),
        "the record hash is a sha256: {hashes:?}"
    );
    h.stop_gracefully().await.expect("stop the node");
}

/// The same request is answered from its record. The worker's answer names
/// its own process, the clock and the request's place in it, so an answer the worker
/// gave a second time would not carry the first one's bytes: equal bytes
/// mean the worker was not asked again.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_request_replays_from_its_record_without_asking_the_worker() {
    let (mut h, _fixture, project) = start_with_route().await;
    let first = run_directive(&mut h, project.path(), ROUTE_A).await;
    let second = run_directive(&mut h, project.path(), ROUTE_A).await;
    assert_eq!(
        second, first,
        "the replayed answer carries the recorded bytes"
    );
    let observations = provider_observations(&h).await;
    let hashes: std::collections::BTreeSet<&str> = observations
        .iter()
        .map(|(_, hash, _)| hash.as_str())
        .collect();
    assert_eq!(
        hashes.len(),
        1,
        "both runs name one provider-call record: {observations:?}"
    );
    assert!(
        observations
            .iter()
            .any(|(_, _, source)| source.as_deref() == Some("replay")),
        "the second run's observation is a replay: {observations:?}"
    );
    h.stop_gracefully().await.expect("stop the node");
}

/// Find the planted worker executable under the fixture bundle.
fn planted_worker(h: &DaemonHarness) -> std::path::PathBuf {
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.file_name().and_then(|n| n.to_str()) == Some("local-route-worker") {
                out.push(path);
            }
        }
    }
    let mut found = Vec::new();
    walk(
        &h.state_path
            .join(".ryeos/bundles")
            .join(local_worker_route::BUNDLE),
        &mut found,
    );
    assert_eq!(found.len(), 1, "one planted worker executable: {found:?}");
    found.remove(0)
}

/// With the worker gone, the recorded request still answers with the recorded
/// bytes, and a request with no record fails with the provider's error. The
/// route has no network to cut (its worker is a local process on an inherited
/// socket), so the proof that a replay needs nothing outside the node is that
/// it does not need the only thing the route could reach.
#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_request_replays_with_the_worker_gone_and_a_new_request_fails() {
    let (mut h, fixture, project) = start_with_route().await;
    let first = run_directive(&mut h, project.path(), ROUTE_A).await;
    // A request the record does not cover: the same route, another prompt.
    let original = project.path().join(".ryeos/directives/test/local_route.md");
    let other = std::fs::read_to_string(&original)
        .expect("read the planted directive")
        .replace("name: local_route", "name: local_route_new")
        .replace("Say anything.", "Say something else.");
    std::fs::write(
        project
            .path()
            .join(".ryeos/directives/test/local_route_new.md"),
        other,
    )
    .expect("plant the uncovered request");
    common::process_scopes::hand_over(project.path())
        .expect("hand the project to the node account");
    let _ = &fixture;

    std::fs::remove_file(planted_worker(&h)).expect("remove the worker executable");

    let replayed = run_directive(&mut h, project.path(), ROUTE_A).await;
    assert_eq!(
        replayed, first,
        "the recorded request returns the recorded bytes with no worker"
    );
    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        h.post_execute(
            "directive:test/local_route_new",
            project.path().to_str().unwrap(),
            serde_json::json!({}),
        ),
    )
    .await
    .expect("the uncovered request answers within 60s")
    .expect("post /execute");
    assert!(
        status != reqwest::StatusCode::OK || body["result"]["success"].as_bool() != Some(true),
        "a request with no record cannot be answered without the worker: {body:#}"
    );
    h.stop_gracefully().await.expect("stop the node");
}

/// A second signed route, another provider record naming another model and
/// another worker item, is recorded and replayed the same way: its records
/// are its own, and nothing engine-side knows either route by name.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_route_with_another_model_and_worker_records_and_replays_its_own_call() {
    let (mut h, _fixture, project) = start_with_route().await;
    let first_a = run_directive(&mut h, project.path(), ROUTE_A).await;
    let first_b = run_directive(&mut h, project.path(), ROUTE_B).await;
    let second_b = run_directive(&mut h, project.path(), ROUTE_B).await;
    assert_eq!(second_b, first_b, "the second route replays its own bytes");
    assert_ne!(
        first_b, first_a,
        "the routes are answered by different workers"
    );
    let observations = provider_observations(&h).await;
    let hashes: std::collections::BTreeSet<&str> = observations
        .iter()
        .map(|(_, hash, _)| hash.as_str())
        .collect();
    assert_eq!(
        hashes.len(),
        2,
        "one record for each route, not one shared record: {observations:?}"
    );
    assert!(
        observations
            .iter()
            .any(|(_, _, source)| source.as_deref() == Some("replay")),
        "the second route's repeat is a replay: {observations:?}"
    );
    h.stop_gracefully().await.expect("stop the node");
}

/// The failed run's answer only points at its thread's diagnostics, and the
/// runtime's own warnings (a refused settlement names its reason there) never
/// reach the daemon's stderr, so read them through the public services.
async fn failure_threads(h: &DaemonHarness) -> String {
    let Ok(threads) = h.list_threads(20).await else {
        return "the thread list could not be read".to_owned();
    };
    let mut out = String::new();
    for thread in threads {
        for (service, params) in [
            (
                "service:threads/diagnostics",
                serde_json::json!({"thread_id": thread.thread_id}),
            ),
            (
                "service:threads/get",
                serde_json::json!({"thread_id": thread.thread_id}),
            ),
            (
                "service:events/chain_replay",
                serde_json::json!({"chain_root_id": thread.chain_root_id}),
            ),
        ] {
            let answer = h.post_execute(service, ".", params).await;
            out.push_str(&format!("{} {service}: {answer:?}\n", thread.thread_id));
        }
    }
    out
}

/// Owner and mode of every entry under `roots`, for a failure message: the
/// node's refusals do not name the path they were refused on.
fn modes_under(roots: &[&Path]) -> String {
    use std::os::unix::fs::MetadataExt as _;
    fn walk(path: &Path, out: &mut String) {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            out.push_str(&format!(
                "{}:{} {:o} {}\n",
                meta.uid(),
                meta.gid(),
                meta.mode() & 0o7777,
                path.display()
            ));
            if meta.is_dir()
                && let Ok(entries) = std::fs::read_dir(path)
            {
                for entry in entries.flatten() {
                    walk(&entry.path(), out);
                }
            }
        }
    }
    let mut out = String::new();
    for root in roots {
        walk(root, &mut out);
    }
    out
}
