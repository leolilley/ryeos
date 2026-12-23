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

#[tokio::test(flavor = "multi_thread")]
async fn a_directive_through_the_local_worker_route_records_a_provider_call() {
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        local_worker_route::plant(state_path, fixture, &local_worker_route::worker_binary()?)
    };
    let (mut h, fixture) = DaemonHarness::start_fast_development_with(plant, |cmd| {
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
    common::process_scopes::hand_over(project.path())
        .expect("hand the project to the node account");
    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        h.post_execute(
            "directive:test/local_route",
            project.path().to_str().unwrap(),
            serde_json::json!({}),
        ),
    )
    .await
    .expect("the directive run answers within 60s")
    .expect("post /execute");
    if status != reqwest::StatusCode::OK || body["result"]["success"].as_bool() != Some(true) {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let stderr = h.drain_stderr_nonblocking().await;
        let threads = failure_threads(&h).await;
        let modes = modes_under(&[
            project.path(),
            &h.state_path
                .join(".ryeos/bundles")
                .join(local_worker_route::BUNDLE),
        ]);
        panic!(
            "the run did not succeed: {status}\nbody={body:#}\n--- owners and modes (uid:gid mode path) ---\n{modes}\n--- threads (diagnostics, detail, chain) ---\n{threads}\n--- daemon stderr ---\n{stderr}"
        );
    }
    assert!(
        body["result"]["result"]
            .as_str()
            .unwrap_or_default()
            .contains(local_worker_route::ANSWER_PREFIX),
        "the run's text is the worker's answer: {body:#}"
    );
    h.stop_gracefully().await.expect("stop the node");
    let database = ryeos_engine::roots::RuntimeRoot::new(h.state_path.clone())
        .state()
        .join(ryeos_state::operational::OPERATIONAL_DB_FILENAME);
    let connection = rusqlite::Connection::open_with_flags(
        &database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open the stopped node's operational store");
    let keys: Vec<String> = connection
        .prepare("SELECT cache_key FROM replay_records WHERE namespace = ?1")
        .expect("prepare")
        .query_map(
            rusqlite::params![ryeos_provider_contract::PROVIDER_CALL_REPLAY_NAMESPACE],
            |row| row.get(0),
        )
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("collect");
    assert_eq!(keys.len(), 1, "exactly one provider-call record: {keys:?}");
    assert_eq!(keys[0].len(), 64, "the cache key is a sha256: {keys:?}");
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
