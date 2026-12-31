//! End to end: a thread's owner is an identity id, and it is the same one
//! before and after the operator's key is rotated.
//!
//! The node runs with the operator key K1. K1 launches a thread T1. The node
//! is stopped and the operator's key is rotated the way
//! `ryeos node operator rotate` rotates it (the same functions the command
//! calls: the succession statement, the offline apply that re-issues the
//! grant to the same identity and retires the old key's grant, and the
//! installed new key), and the node starts again. The new key K2 launches a
//! thread T2. The tests prove, through the daemon, that:
//!
//! 1. a thread's `requested_by` is the fingerprint of the key that launched
//!    it;
//! 2. K1, retired by the rotation, is refused as an unauthorized caller;
//! 3. a member of another principal reads neither thread as anything but a
//!    thread that does not exist;
//! 4. in the node's registry both fingerprints resolve to one identity id,
//!    which has the identity-id form and is not a fingerprint;
//! 5. with the node stopped again, the owner stored on T1 and on T2 is that
//!    one identity id, read from the node's own store.
//!
//! The operator reads and lists every identity's threads, so K2's reads of
//! T1 and T2 show the operator's reach, not who owns them: the stored owner
//! is read from the store.
//!
//! The rotation is run in process because this harness holds no installed
//! command binary beside the daemon.

use ryeosd::test_support as common;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, register_fixture_bundle, write_authorized_key_with_own_scopes,
};
use lillux::crypto::Ed25519SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_node::key_rotation::{RotatedKey, install_staged_key, prepare_rotation};
use ryeos_node::offline_operation::BareHost;
use ryeos_node::offline_operation::apply::{LocalDraft, apply_local};
use serde_json::{Value, json};

const BUNDLE: &str = "rotationfix";
const TOOL_REF: &str = "tool:rotationfix/echo";
/// A well-formed thread id no node holds.
const ABSENT_THREAD: &str = "T-00000000-0000-4000-8000-000000000000";

/// A direct subprocess tool that prints one line and exits: the cheapest
/// launch that leaves a thread behind.
const ECHO_TOOL: &str = "category: rotationfix
version: \"1.0.0\"
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
description: \"operator rotation fixture\"
config:
  command: /bin/echo
  args: [\"rotation\"]
";

/// A key of another principal, with only what its own identity owns.
fn stranger() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x71_u8; 32])
}

fn fingerprint_of(key: &Ed25519SigningKey) -> String {
    format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&key.public_key())
    )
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

/// A signed `/execute` call as `key`.
async fn execute_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    body: Value,
) -> (StatusCode, Value) {
    let bytes = serde_json::to_vec(&body).expect("encode the request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

/// Launch [`TOOL_REF`] outside any project as `key` and return its thread id.
async fn launch_as(h: &DaemonHarness, key: &Ed25519SigningKey) -> String {
    let (status, body) = execute_as(
        h,
        key,
        json!({
            "item_ref": TOOL_REF,
            "ref_bindings": {},
            "project_path": null,
            "parameters": {},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "launch: {body:#}");
    body.pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the launch names no thread: {body:#}"))
        .to_owned()
}

async fn service_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    item_ref: &str,
    parameters: Value,
) -> (StatusCode, Value) {
    execute_as(
        h,
        key,
        json!({
            "item_ref": item_ref,
            "ref_bindings": {},
            "parameters": parameters,
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await
}

async fn get_as(h: &DaemonHarness, key: &Ed25519SigningKey, thread: &str) -> (StatusCode, Value) {
    service_as(h, key, "service:threads/get", json!({"thread_id": thread})).await
}

async fn listed_ids(h: &DaemonHarness, key: &Ed25519SigningKey) -> Vec<String> {
    let (status, body) = service_as(h, key, "service:threads/list", json!({"limit": 200})).await;
    assert_eq!(status, StatusCode::OK, "threads/list: {body:#}");
    body.pointer("/result/rows")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("threads/list answered no rows: {body:#}"))
        .iter()
        .map(|row| row["thread_id"].as_str().expect("row thread_id").to_owned())
        .collect()
}

/// `ryeos node operator rotate` on the stopped node at `state_path`, as the
/// command runs it, ending with the new key installed. The operator's key is
/// the one on the node's volume.
fn rotate_operator(state_path: &Path) -> Ed25519SigningKey {
    let root = ryeos_engine::roots::RuntimeRoot::new(state_path.to_path_buf());
    let old = lillux::crypto::load_signing_key(&root.operator_signing_key_path())
        .expect("the operator's key on the volume");
    let prepared =
        prepare_rotation(state_path, RotatedKey::Operator).expect("prepare the rotation");
    let mut inputs = BTreeMap::from([("succession".to_owned(), prepared.statement)]);
    inputs.insert(
        "genesis".to_owned(),
        prepared
            .genesis
            .expect("an operator rotation carries a genesis"),
    );
    apply_local(
        state_path,
        &BareHost,
        &old,
        LocalDraft {
            operation: RotatedKey::Operator.operation().to_owned(),
            arguments: json!({}),
            inputs,
            expected_result: BTreeMap::new(),
        },
    )
    .expect("the node applies the rotation");
    install_staged_key(state_path, RotatedKey::Operator).expect("install the new key");
    lillux::crypto::load_signing_key(&root.operator_signing_key_path())
        .expect("the installed operator key")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_threads_owner_is_the_same_identity_before_and_after_the_operators_key_rotates() {
    let q = stranger();
    let q_plant = q.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            plant_bundle(state_path, fixture)?;
            write_authorized_key_with_own_scopes(
                state_path,
                &q_plant,
                &fixture.node,
                &["ryeos.execute.*"],
            )
        };
    let (mut h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start a daemon with a stranger's key");
    let k1 = h.user_key.clone().expect("fast fixture operator key");
    let t1 = launch_as(&h, &k1).await;

    h.kill_daemon()
        .await
        .expect("stop the node before the rotation");
    let k2 = rotate_operator(&h.state_path);
    assert_ne!(fingerprint_of(&k1), fingerprint_of(&k2), "the key rotated");
    h.respawn_with(|_| {})
        .await
        .expect("start the node under the new operator key");
    h.user_key = Some(k2.clone());
    let t2 = launch_as(&h, &k2).await;

    // Each thread names the key that launched it.
    let (status, first) = get_as(&h, &k2, &t1).await;
    assert_eq!(status, StatusCode::OK, "K2 reads T1: {first:#}");
    assert!(
        first.to_string().contains(&fingerprint_of(&k1)),
        "T1 names K1 as its requester: {first:#}"
    );
    let (status, second) = get_as(&h, &k2, &t2).await;
    assert_eq!(status, StatusCode::OK, "K2 reads T2: {second:#}");
    assert!(
        second.to_string().contains(&fingerprint_of(&k2)),
        "T2 names K2 as its requester: {second:#}"
    );

    // The operator's reach, not an owner proof: the operator lists every
    // identity's threads.
    let listed = listed_ids(&h, &k2).await;
    assert!(
        listed.contains(&t1) && listed.contains(&t2),
        "K2 lists both threads: {listed:?}"
    );

    // The stranger's isolation: it reads neither, as it reads a thread that
    // does not exist.
    let (absent_status, absent_body) = get_as(&h, &q, ABSENT_THREAD).await;
    for thread in [&t1, &t2] {
        let (status, body) = get_as(&h, &q, thread).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body:#}");
        assert_eq!(
            (
                status,
                body.to_string().replace(thread.as_str(), ABSENT_THREAD)
            ),
            (absent_status, absent_body.to_string()),
            "the stranger's read of {thread} is the answer on a thread that does not exist"
        );
    }
    let strangers = listed_ids(&h, &q).await;
    assert!(
        !strangers.contains(&t1) && !strangers.contains(&t2),
        "the stranger lists neither: {strangers:?}"
    );

    // The retired key is refused.
    let (status, body) = get_as(&h, &k1, &t1).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized")),
        "the retired key is refused as unauthorized: {body:#}"
    );

    // In the registry both fingerprints are one identity, and it is an
    // identity id, not a fingerprint.
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(&h.state_path)
        .expect("the node registry loads");
    let owner = trust
        .owner_for(&fingerprint_of(&k2))
        .expect("the new key has an owner")
        .principal;
    let retired = trust
        .signing_principal_of(&fingerprint_of(&k1), None)
        .expect("the retired key still speaks for its principal in the record");
    assert_eq!(owner, retired, "one identity before and after the rotation");
    assert!(
        !owner.to_string().starts_with("fp:"),
        "the owner is an identity id: {owner}"
    );

    // The owner stored on each thread, read from the stopped node's store:
    // the same identity id for both, equal to the registry's, and not a
    // fingerprint.
    h.kill_daemon().await.expect("stop daemon");
    let store = common::open_stopped_node_store(&h.state_path).expect("open the stopped store");
    let stored_owner = |thread: &str| {
        store
            .thread_owner(thread, thread)
            .expect("read the thread's owner")
            .unwrap_or_else(|| panic!("{thread} stores no owner"))
    };
    let (first_owner, second_owner) = (stored_owner(&t1), stored_owner(&t2));
    assert_eq!(
        first_owner, second_owner,
        "one stored owner on both threads"
    );
    assert_eq!(
        first_owner, owner,
        "the stored owner is the registry's identity"
    );
    assert!(
        !first_owner.to_string().starts_with("fp:"),
        "the stored owner is an identity id, not a fingerprint: {first_owner}"
    );
}
