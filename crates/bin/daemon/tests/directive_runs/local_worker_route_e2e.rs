//! A directive run through a provider route whose transport is an admitted
//! local worker records its provider call under a cache key.
//!
//! The route is a contract fixture (`test_support::local_worker_route`): a
//! signed worker that answers every request with one fixed text. It checks the
//! route's records, not a model.

use std::path::Path;

use ryeosd::test_support as common;

use common::DaemonHarness;
use common::fast_fixture::{FastFixture, register_workflow_bundles};
use common::local_worker_route;

#[tokio::test(flavor = "multi_thread")]
async fn a_directive_through_the_local_worker_route_records_a_provider_call() {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let counter = scratch.path().join("worker-starts");
    let counter_for_plant = counter.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            local_worker_route::plant(state_path, fixture, &counter_for_plant)
        };
    let (mut h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env(
            "RUST_LOG",
            "info,ryeosd=debug,ryeos_executor=debug,ryeos_app=debug",
        );
    })
    .await
    .expect("start daemon with the local worker route fixture");
    local_worker_route::assert_transport(&h.state_path).expect("signed record names a worker");

    let project = tempfile::tempdir().expect("project tempdir");
    local_worker_route::plant_directive(project.path(), "test/local_route", &fixture)
        .expect("plant directive");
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
        panic!("the run did not succeed: {status}\nbody={body:#}\n--- daemon stderr ---\n{stderr}");
    }
    assert!(
        body["result"]["result"]
            .as_str()
            .unwrap_or_default()
            .contains(local_worker_route::ANSWER_TEXT),
        "the run's text is the worker's answer: {body:#}"
    );
    assert_eq!(
        local_worker_route::starts(&counter).expect("read counter"),
        1,
        "the worker started once"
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
