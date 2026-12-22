//! End to end: `service:bundle-release/bootstrap` over the daemon's HTTP
//! surface, on a node that publishes a catalog namespace.
//!
//! The node starts on the release-authority composition, which includes the
//! bundle-release bundle, and names its own key as the publisher of the `official` namespace. These tests judge what the call does
//! before the release graph starts to run: the launch record it writes, the
//! genesis refusal, the operator check and request validation. The graph's own
//! outcome is not asserted; a test node may fail it later.

use ryeosd::test_support as common;

use common::DaemonHarness;
use common::bundle_release_fixture::plant_release_catalog;
use common::fast_fixture::{FastFixture, write_authorized_key_with_scopes};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::bundle_publication::release_records::{
    GENESIS_EXISTS_CODE, ReleaseCatalog, ReleaseRecordStore, ReleaseRunOutcome,
};
use serde_json::{Value, json};

const SERVICE: &str = "service:bundle-release/bootstrap";
const NAMESPACE: &str = "official";
const REMOTE: &str = "bundle-source";

fn client_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x71; 32])
}

/// A second local client, which holds the release-start capability and
/// nothing else.
fn holder_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x72; 32])
}

/// A node that publishes the `official` namespace and serves the
/// bundle-release services.
async fn start() -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_release_authority_with(
        |state_path, _, fixture| plant_release_catalog(state_path, fixture, NAMESPACE),
        |_| {},
    )
    .await
    .expect("start a node that serves bundle-release")
}

/// One service call signed by `key` (the harness itself signs only as the
/// node's operator).
async fn execute_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    service: &str,
    params: Value,
) -> (u16, Value) {
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let body = json!({
        "item_ref": service,
        "ref_bindings": {},
        "project_path": null,
        "parameters": params,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body).unwrap();
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("post /execute");
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or_else(|_| json!({})))
}

/// A complete bootstrap request for the `official` catalog.
fn request(h: &DaemonHarness) -> Value {
    json!({
        "project_path": h.user_space.path().to_string_lossy(),
        "catalog_remote": REMOTE,
        "source_snapshot_hash": "a".repeat(64),
        "target": {},
        "catalog_namespace": NAMESPACE,
        "channel": "stable",
        "set_name": "first",
    })
}

/// A node whose catalog already had its genesis: a bootstrap run record,
/// completed, planted before the node starts so it is the node's own like the
/// rest of its state. A completed run survives the start's reconciliation,
/// which closes any open run whose root thread has ended (a planted open run
/// names no real thread, so a start would close it).
async fn start_with_completed_genesis(
    authorize_non_operator: bool,
) -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_release_authority_with(
        move |state_path, _, fixture| {
            plant_release_catalog(state_path, fixture, NAMESPACE)?;
            if authorize_non_operator {
                // Two local clients that are not the operator, written before
                // the start like the rest of the state: one holds a capability
                // that is not the release-start one, the other holds exactly
                // the release-start capability.
                write_authorized_key_with_scopes(
                    state_path,
                    &client_key(),
                    &fixture.node,
                    &["ryeos.execute.service.threads/list"],
                )?;
                write_authorized_key_with_scopes(
                    state_path,
                    &holder_key(),
                    &fixture.node,
                    &["ryeos.execute.service.bundle-release/bootstrap"],
                )?;
            }
            let store = ReleaseRecordStore::for_app_root(state_path);
            let genesis = store.begin_catalog_run(
                "bootstrap",
                ReleaseCatalog {
                    catalog_remote: REMOTE.to_owned(),
                    catalog_namespace: NAMESPACE.to_owned(),
                },
                "c".repeat(64),
                "T-planted-genesis",
                None,
            )?;
            store.close_run(
                &genesis,
                ReleaseRunOutcome::Completed(&json!({"planted": "a completed genesis"})),
            )?;
            Ok(())
        },
        |_| {},
    )
    .await
    .expect("start a node that serves bundle-release, with a completed genesis")
}

/// Whether `value` holds an `operation_id` field equal to `operation_id`, at
/// any depth: a field of the answer, not a message that quotes the id.
fn names_operation(value: &Value, operation_id: &str) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, inner)| {
            (key == "operation_id" && inner == operation_id) || names_operation(inner, operation_id)
        }),
        Value::Array(items) => items
            .iter()
            .any(|inner| names_operation(inner, operation_id)),
        _ => false,
    }
}

fn records(h: &DaemonHarness) -> ReleaseRecordStore {
    ReleaseRecordStore::for_app_root(&h.state_path)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_operators_bootstrap_of_a_fresh_catalog_writes_a_launch_record() {
    let (h, _fixture) = start().await;
    if common::process_scopes::required() {
        // The node's own capability report, not the harness's setup: every
        // per-scope floor entry is provided, and the line is quoted by a
        // routed gate run as evidence the node started under process scopes.
        common::process_scopes::assert_scope_capabilities_provided(&h.state_path)
            .expect("the node provides every per-scope floor capability");
        let provided = common::process_scopes::provided_scope_capabilities(&h.state_path)
            .expect("read the node's capability report");
        // Written on the raw stderr handle: libtest captures `println!` and
        // shows it only for a failing test, and the routed step runs the
        // binary without `--show-output`, so a captured line would never reach
        // the log of a passing run.
        use std::io::Write as _;
        writeln!(
            std::io::stderr(),
            "node started under process scopes: {}",
            provided.join(", ")
        )
        .expect("write the process-scope line");
    }
    let operator = h.user_key.clone().expect("fast fixture operator key");

    let (status, reply) = execute_as(&h, &operator, SERVICE, request(&h)).await;
    assert_eq!(status, 200, "{reply:#}");
    let result = &reply["result"];
    assert_eq!(
        result["schema"], "ryeos.bundle_release_submission.v1",
        "{reply:#}"
    );
    let operation_id = result["operation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no operation_id: {reply:#}"))
        .to_owned();

    // The operation id the bootstrap answered is the one the status service
    // reads: the caller can follow the release it started.
    let (status, read) = execute_as(
        &h,
        &operator,
        "service:bundle-release/status",
        json!({"operation_id": operation_id}),
    )
    .await;
    assert_eq!(status, 200, "{read:#}");
    assert!(
        names_operation(&read["result"], &operation_id),
        "the status read names the operation in an `operation_id` field: {read:#}"
    );

    let loaded = records(&h).load_all().expect("load release records");
    let run = loaded
        .iter()
        .map(|loaded| &loaded.record)
        .find(|record| record.operation_id == operation_id)
        .unwrap_or_else(|| panic!("no record for {operation_id}"));
    assert_eq!(run.operation.as_deref(), Some("bootstrap"));
    assert!(run.is_run(), "the record is a run record");
    assert_eq!(
        run.catalog,
        Some(ReleaseCatalog {
            catalog_remote: REMOTE.to_owned(),
            catalog_namespace: NAMESPACE.to_owned(),
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_operators_bootstrap_of_a_catalog_with_a_completed_genesis_is_refused() {
    let (h, _fixture) = start_with_completed_genesis(false).await;
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let before = records(&h).load_all().expect("load").len();
    assert_eq!(before, 1);

    let (status, reply) = execute_as(&h, &operator, SERVICE, request(&h)).await;
    assert_eq!(status, 409, "{reply:#}");
    assert!(reply.to_string().contains(GENESIS_EXISTS_CODE), "{reply:#}");
    assert_eq!(
        records(&h).load_all().expect("load").len(),
        before,
        "a refused bootstrap wrote a record"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_without_the_release_start_capability_is_refused_before_the_catalog_is_read() {
    let (h, _fixture) = start_with_completed_genesis(true).await;
    let intruder = client_key();
    let before = records(&h).load_all().expect("load").len();

    let (status, reply) = execute_as(&h, &intruder, SERVICE, request(&h)).await;
    assert_eq!(status, 403, "{reply:#}");
    assert!(
        reply
            .to_string()
            .contains("ryeos.execute.service.bundle-release/bootstrap"),
        "the refusal names the missing capability: {reply:#}"
    );
    assert!(
        !reply.to_string().contains(GENESIS_EXISTS_CODE),
        "the genesis answer reached a caller without the capability: {reply:#}"
    );
    assert!(
        !reply.to_string().contains("local_operator_required"),
        "{reply:#}"
    );
    assert_eq!(
        records(&h).load_all().expect("load").len(),
        before,
        "a refused bootstrap wrote a record"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_holder_of_the_release_start_capability_who_is_not_the_operator_reaches_the_genesis_answer()
 {
    let (h, _fixture) = start_with_completed_genesis(true).await;
    let holder = holder_key();
    let before = records(&h).load_all().expect("load").len();

    let (status, reply) = execute_as(&h, &holder, SERVICE, request(&h)).await;
    assert_eq!(status, 409, "{reply:#}");
    assert!(reply.to_string().contains(GENESIS_EXISTS_CODE), "{reply:#}");
    assert_eq!(records(&h).load_all().expect("load").len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_holder_of_the_release_start_capability_who_is_not_the_operator_starts_the_first_release_and_reads_it()
 {
    let (h, _fixture) = DaemonHarness::start_fast_release_authority_with(
        |state_path, _, fixture| {
            plant_release_catalog(state_path, fixture, NAMESPACE)?;
            write_authorized_key_with_scopes(
                state_path,
                &holder_key(),
                &fixture.node,
                &[
                    "ryeos.execute.service.bundle-release/bootstrap",
                    "ryeos.execute.service.bundle-release/status",
                ],
            )?;
            Ok(())
        },
        |_| {},
    )
    .await
    .expect("start a node that serves bundle-release, with a holder");
    let holder = holder_key();

    let (status, reply) = execute_as(&h, &holder, SERVICE, request(&h)).await;
    assert_eq!(status, 200, "{reply:#}");
    let operation_id = reply["result"]["operation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no operation_id: {reply:#}"))
        .to_owned();
    let (status, read) = execute_as(
        &h,
        &holder,
        "service:bundle-release/status",
        json!({"operation_id": operation_id}),
    )
    .await;
    assert_eq!(status, 200, "{read:#}");
    assert!(names_operation(&read["result"], &operation_id), "{read:#}");
    assert!(
        !reply.to_string().contains("local_operator_required"),
        "{reply:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_bootstrap_request_is_refused_and_writes_no_record() {
    let (h, _fixture) = start().await;
    let operator = h.user_key.clone().expect("fast fixture operator key");

    let mut unknown = request(&h);
    unknown["bundle_name"] = json!("core");
    let mut missing = request(&h);
    missing.as_object_mut().unwrap().remove("set_name");
    for params in [unknown, missing] {
        let (status, reply) = execute_as(&h, &operator, SERVICE, params).await;
        assert!(
            (400..500).contains(&status),
            "a malformed request was answered {status}: {reply:#}"
        );
        assert!(
            !reply.to_string().contains(GENESIS_EXISTS_CODE),
            "{reply:#}"
        );
        assert!(
            records(&h).load_all().expect("load").is_empty(),
            "a refused request wrote a record"
        );
    }
}
