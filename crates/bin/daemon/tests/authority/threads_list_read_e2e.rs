//! End to end: `service:threads/list` on the shared read envelope, judged row
//! by row by the caller's thread reader.
//!
//! The node runs three keys: P1 (the operator), P2 (a second key linked to
//! P1's owner, so it speaks for the same principal) and Q (a key of another
//! principal). P1 registers a checkout as a stated project and launches
//! threads in it and outside any project. These tests prove, on a real
//! daemon, that:
//!
//! 1. a stated project's thread is listed to every key of its owner, a
//!    projectless thread only to the key that launched it, and nothing of P
//!    to Q;
//! 2. the cursor pages without repeating a row, the pages together are the
//!    unpaged answer, and a cursor that was altered or that another
//!    principal presents is refused;
//! 3. `if_revision` equal to the answer's revision answers `not_modified`
//!    until a new thread changes the answer;
//! 4. a caller with no signature is refused before any row is read;
//! 5. `project` narrows to a project named by identity and refuses a path;
//! 6. a thread of a kind whose signed profile declares `exact_id_only` is
//!    left out unless the caller asks for it, and asking never widens what
//!    the reader may read. The kind is planted here and is not a seat kind,
//!    so the read names no kind.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, register_fixture_bundle, write_authorized_key_with_scopes,
};
use lillux::crypto::Ed25519SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const BUNDLE: &str = "threadsfix";
const TOOL_REF: &str = "tool:threadsfix/echo";
const PROJECT_NAME: &str = "threads-list-project";
const PROBE_REF: &str = "probe:threadsfix/echo";

/// The core tool kind schema, the base of the planted probe kind.
const TOOL_KIND_SCHEMA: &str =
    include_str!("../../../../../bundles/core/.ryeos/node/engine/kinds/tool/tool.kind-schema.yaml");

/// A kind that behaves as a tool but is its own kind with its own thread
/// profile, `probe_run`, which declares `listing: exact_id_only`.
fn probe_kind_schema() -> String {
    let mut body = TOOL_KIND_SCHEMA
        .lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .collect::<Vec<_>>()
        .join("\n");
    body.push('\n');
    for (old, new) in [
        (
            "category: \"engine/kinds/tool\"",
            "category: \"engine/kinds/probe\"",
        ),
        ("\n  directory: tools\n", "\n  directory: probe_items\n"),
        (
            "\n    name: tool_run\n",
            "\n    name: probe_run\n    listing: exact_id_only\n",
        ),
    ] {
        assert_eq!(
            body.matches(old).count(),
            1,
            "the tool schema changed: {old}"
        );
        body = body.replacen(old, new, 1);
    }
    body
}

/// A direct subprocess tool that prints one line and exits: the cheapest
/// launch that leaves a thread behind.
const ECHO_TOOL: &str = "category: threadsfix
version: \"1.0.0\"
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
description: \"threads list fixture\"
config:
  command: /bin/echo
  args: [\"threads-list\"]
";

/// P2: a second key of the operator's principal, joined to it by a key link.
fn second_key_of_p() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x61_u8; 32])
}

/// Q: a key of another principal.
fn other_principal() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x62_u8; 32])
}

fn principal_of(key: &Ed25519SigningKey) -> String {
    format!("fp:{}", key.fingerprint().to_hex())
}

/// Register a bundle holding [`ECHO_TOOL`], so it can be launched with or
/// without a project.
fn plant_bundle(state_path: &Path, fixture: &FastFixture, probe: bool) -> anyhow::Result<()> {
    let root = state_path.join(".ryeos/bundles").join(BUNDLE);
    if probe {
        let kinds = root.join(".ryeos/node/engine/kinds/probe");
        std::fs::create_dir_all(&kinds)?;
        std::fs::write(
            kinds.join("probe.kind-schema.yaml"),
            lillux::signature::sign_content_at(
                &probe_kind_schema(),
                &fixture.publisher,
                "#",
                None,
                FAST_FIXTURE_TIME,
            ),
        )?;
        let item = root.join(format!(".ryeos/probe_items/{BUNDLE}/echo.yaml"));
        std::fs::create_dir_all(item.parent().expect("probe parent"))?;
        std::fs::write(
            &item,
            lillux::signature::sign_content_at(
                ECHO_TOOL,
                &fixture.publisher,
                "#",
                None,
                FAST_FIXTURE_TIME,
            ),
        )?;
    }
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

/// Pin a link that joins `added` to the owner the operator key acts for,
/// before the daemon loads its registry.
fn link_to_operator_owner(
    state_path: &Path,
    fixture: &FastFixture,
    added: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(state_path)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let owner = trust
        .owner_for(&principal_of(&fixture.user))
        .map_err(|error| anyhow::anyhow!("operator owner: {error}"))?
        .principal
        .to_string();
    ryeos_engine::trust::pin_link_for_tests(
        state_path,
        &fixture.node,
        &fixture.user,
        added,
        &owner,
        3600,
    )
    .map_err(|error| anyhow::anyhow!("pin the second key's link: {error}"))?;
    Ok(())
}

/// The running node and its three keys, with P1's registered checkout.
struct World {
    h: DaemonHarness,
    p1: std::sync::Arc<Ed25519SigningKey>,
    p2: std::sync::Arc<Ed25519SigningKey>,
    q: std::sync::Arc<Ed25519SigningKey>,
    project: tempfile::TempDir,
    /// The project's identity, `pid:v1:<owner>/<name>`.
    identity: String,
}

async fn start() -> World {
    start_with(false).await
}

/// The node with the planted `exact_id_only` probe kind, when `probe`.
async fn start_with(probe: bool) -> World {
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            let (p2_plant, q_plant) = (second_key_of_p(), other_principal());
            plant_bundle(state_path, fixture, probe)?;
            write_authorized_key_with_scopes(
                state_path,
                &p2_plant,
                &fixture.node,
                &["ryeos.execute.*"],
            )?;
            write_authorized_key_with_scopes(
                state_path,
                &q_plant,
                &fixture.node,
                &["ryeos.execute.*"],
            )?;
            link_to_operator_owner(state_path, fixture, &p2_plant)
        };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start a daemon with a linked second key and another principal");
    let p1 = h.user_key.clone().expect("fast fixture operator key");
    let (p2, q) = (
        std::sync::Arc::new(second_key_of_p()),
        std::sync::Arc::new(other_principal()),
    );

    let project = tempfile::tempdir().expect("project tempdir");
    std::fs::create_dir_all(project.path().join(".ryeos")).expect("project .ryeos directory");
    // The checkout states its project's name, so a launch there seals the
    // registered identity.
    std::fs::write(
        project.path().join(".ryeos/manifest.yaml"),
        format!("name: {PROJECT_NAME}\n"),
    )
    .expect("project manifest");
    h.register_checkout_for_key(&p1, project.path(), PROJECT_NAME)
        .expect("register P's checkout");
    let identity = project_identity(&h.state_path, &p1);
    World {
        h,
        p1,
        p2,
        q,
        project,
        identity,
    }
}

/// The identity a checkout registered by `key` under [`PROJECT_NAME`] has.
fn project_identity(state_path: &Path, key: &Ed25519SigningKey) -> String {
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(state_path)
        .unwrap_or_else(|error| panic!("load the node registry: {error}"));
    let owner = trust
        .owner_for(&principal_of(key))
        .unwrap_or_else(|error| panic!("owner of the operator key: {error}"))
        .principal;
    ryeos_state::project_identity::ProjectIdentity::new(
        owner,
        ryeos_state::project_identity::ProjectName::new(PROJECT_NAME).expect("project name"),
    )
    .to_string()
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
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

fn thread_id_of(status: StatusCode, body: &Value) -> String {
    assert_eq!(status, StatusCode::OK, "launch: {body:#}");
    body.pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the launch names no thread: {body:#}"))
        .to_owned()
}

/// Launch [`TOOL_REF`] outside any project as `key`.
async fn launch_projectless(w: &World, key: &Ed25519SigningKey) -> String {
    let (status, body) = execute_as(
        &w.h,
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
    thread_id_of(status, &body)
}

/// Launch [`PROBE_REF`] outside any project as `key`.
async fn launch_probe(w: &World, key: &Ed25519SigningKey) -> String {
    let (status, body) = execute_as(
        &w.h,
        key,
        json!({
            "item_ref": PROBE_REF,
            "ref_bindings": {},
            "project_path": null,
            "parameters": {},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await;
    thread_id_of(status, &body)
}

/// Launch [`TOOL_REF`] in P's registered checkout as `key`.
async fn launch_in_project(w: &World, key: &Ed25519SigningKey) -> String {
    let (status, body) = execute_as(
        &w.h,
        key,
        json!({
            "item_ref": TOOL_REF,
            "ref_bindings": {},
            "project_path": w.project.path().to_str().expect("utf-8 project path"),
            "parameters": {},
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await;
    thread_id_of(status, &body)
}

/// `service:threads/list` as `key` with `params`.
async fn list_as(w: &World, key: &Ed25519SigningKey, params: Value) -> (StatusCode, Value) {
    execute_as(
        &w.h,
        key,
        json!({
            "item_ref": "service:threads/list",
            "ref_bindings": {},
            "parameters": params,
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await
}

/// The rows of a successful answer.
fn rows(status: StatusCode, body: &Value) -> Vec<Value> {
    assert_eq!(status, StatusCode::OK, "threads/list: {body:#}");
    body.pointer("/result/rows")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("threads/list answered no rows array: {body:#}"))
        .clone()
}

/// The thread ids of a successful answer, in answer order.
fn listed_ids(status: StatusCode, body: &Value) -> Vec<String> {
    rows(status, body)
        .iter()
        .map(|row| {
            row["thread_id"]
                .as_str()
                .unwrap_or_else(|| panic!("a row has no thread_id: {row}"))
                .to_owned()
        })
        .collect()
}

fn next_cursor(body: &Value) -> Option<String> {
    body.pointer("/result/page/next_cursor")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn assert_cursor_refused(status: StatusCode, body: &Value) {
    assert!(
        status.is_client_error(),
        "refused cursor: {status} {body:#}"
    );
    assert!(
        body.to_string().contains("threads_list_cursor_invalid"),
        "the refusal names the cursor: {body:#}"
    );
    assert!(body.pointer("/result/rows").is_none(), "{body:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_project_thread_is_listed_to_every_key_of_its_owner_and_a_projectless_one_only_to_its_launcher()
 {
    let w = start().await;
    let project_thread = launch_in_project(&w, &w.p1).await;
    let projectless_thread = launch_projectless(&w, &w.p1).await;

    // P1 launched both and lists both; the project row names its project by
    // identity, the projectless row names none.
    let (status, body) = list_as(&w, &w.p1, json!({"limit": 200})).await;
    assert_eq!(
        body.pointer("/result/schema"),
        Some(&json!("ryeos.read.threads.list/v1")),
        "{body:#}"
    );
    assert_eq!(
        body.pointer("/result/coverage/state"),
        Some(&json!("observed")),
        "{body:#}"
    );
    assert_eq!(
        body.pointer("/result/coverage/reason"),
        Some(&json!("projection_locator_not_exhaustive")),
        "{body:#}"
    );
    let p1_rows = rows(status, &body);
    let row_of = |id: &str| {
        p1_rows
            .iter()
            .find(|row| row["thread_id"] == json!(id))
            .unwrap_or_else(|| panic!("P1 does not list {id}: {body:#}"))
            .clone()
    };
    assert_eq!(
        row_of(&project_thread)["project"]["identity"],
        json!(w.identity),
        "{body:#}"
    );
    assert_eq!(
        row_of(&projectless_thread)["project"],
        Value::Null,
        "{body:#}"
    );

    // P2 speaks for P's owner: it reads the project's thread, never the
    // projectless thread P1 launched.
    let (status, body) = list_as(&w, &w.p2, json!({"limit": 200})).await;
    let p2_ids = listed_ids(status, &body);
    assert!(p2_ids.contains(&project_thread), "{body:#}");
    assert!(!p2_ids.contains(&projectless_thread), "{body:#}");

    // Q is another principal: none of P's threads.
    let (status, body) = list_as(&w, &w.q, json!({"limit": 200})).await;
    let q_ids = listed_ids(status, &body);
    assert!(!q_ids.contains(&project_thread), "{body:#}");
    assert!(!q_ids.contains(&projectless_thread), "{body:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cursor_pages_without_repeats_and_is_bound_to_its_reader() {
    let w = start().await;
    let mut launched = vec![launch_in_project(&w, &w.p1).await];
    for _ in 0..3 {
        launched.push(launch_projectless(&w, &w.p1).await);
    }

    let (status, body) = list_as(&w, &w.p1, json!({"limit": 200})).await;
    let unpaged = listed_ids(status, &body);
    assert_eq!(next_cursor(&body), None, "{body:#}");
    for id in &launched {
        assert!(unpaged.contains(id), "P1 does not list {id}: {body:#}");
    }

    // Page one row at a time until the read says there is no more.
    let mut paged: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut first_cursor: Option<String> = None;
    for _ in 0..=unpaged.len() + 1 {
        let mut params = json!({"limit": 1});
        if let Some(cursor) = &cursor {
            params["cursor"] = json!(cursor);
        }
        let (status, body) = list_as(&w, &w.p1, params).await;
        let page = listed_ids(status, &body);
        assert!(page.len() <= 1, "a page over its limit: {body:#}");
        for id in page {
            assert!(!paged.contains(&id), "{id} listed twice: {body:#}");
            paged.push(id);
        }
        cursor = next_cursor(&body);
        if first_cursor.is_none() {
            first_cursor.clone_from(&cursor);
        }
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(cursor, None, "paging did not end");
    assert_eq!(paged, unpaged, "the pages together are the unpaged answer");

    // A cursor altered in one character is refused.
    let issued = first_cursor.expect("a limit-1 page of several rows has a next cursor");
    let mut altered = issued.clone();
    let replacement = if altered.starts_with('A') { "B" } else { "A" };
    altered.replace_range(0..1, replacement);
    let (status, body) = list_as(&w, &w.p1, json!({"limit": 1, "cursor": altered})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:#}");
    assert_cursor_refused(status, &body);

    // P1's cursor is bound to P1's reader: Q presenting it is refused.
    let (status, body) = list_as(&w, &w.q, json!({"limit": 1, "cursor": issued})).await;
    assert_cursor_refused(status, &body);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unchanged_listing_answers_not_modified_until_a_thread_is_launched() {
    let w = start().await;
    let first_thread = launch_projectless(&w, &w.p1).await;

    let (status, body) = list_as(&w, &w.p1, json!({})).await;
    assert!(
        listed_ids(status, &body).contains(&first_thread),
        "{body:#}"
    );
    let revision = body
        .pointer("/result/revision")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the answer carries no revision: {body:#}"))
        .to_owned();

    // The same read with that revision: not modified, and no rows.
    let (status, body) = list_as(&w, &w.p1, json!({"if_revision": revision})).await;
    assert_eq!(status, StatusCode::OK, "{body:#}");
    assert_eq!(
        body.pointer("/result/not_modified"),
        Some(&json!(true)),
        "{body:#}"
    );
    assert_eq!(
        body.pointer("/result/revision"),
        Some(&json!(revision)),
        "{body:#}"
    );
    assert!(body.pointer("/result/rows").is_none(), "{body:#}");

    // A new thread changes the answer: the same request gets rows and a new
    // revision.
    let second_thread = launch_projectless(&w, &w.p1).await;
    let (status, body) = list_as(&w, &w.p1, json!({"if_revision": revision})).await;
    assert!(
        listed_ids(status, &body).contains(&second_thread),
        "{body:#}"
    );
    assert!(body.pointer("/result/not_modified").is_none(), "{body:#}");
    let changed = body
        .pointer("/result/revision")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the answer carries no revision: {body:#}"));
    assert_ne!(changed, revision, "{body:#}");
}

/// `/execute` admits only signed requests, so a caller with no key never
/// reaches the read: it is refused at the route, and no row is returned.
#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_listing_is_refused_before_any_row_is_read() {
    let w = start().await;
    let thread = launch_projectless(&w, &w.p1).await;

    let response = tokio::time::timeout(
        Duration::from_secs(60),
        reqwest::Client::new()
            .post(format!("http://{}/execute", w.h.bind))
            .json(&json!({
                "item_ref": "service:threads/list",
                "ref_bindings": {},
                "parameters": {"limit": 200},
                "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
            }))
            .send(),
    )
    .await
    .expect("/execute timed out")
    .expect("/execute send failed");
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(!body.contains("\"rows\""), "{body}");
    assert!(!body.contains(&thread), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_project_named_by_identity_narrows_the_listing_and_a_path_is_refused() {
    let w = start().await;
    let project_thread = launch_in_project(&w, &w.p1).await;
    let projectless_thread = launch_projectless(&w, &w.p1).await;

    // A path is never a project name.
    let path = w
        .project
        .path()
        .canonicalize()
        .expect("canonical checkout")
        .to_str()
        .expect("utf-8 project path")
        .to_owned();
    let (status, body) = list_as(&w, &w.p1, json!({"project": path})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:#}");
    assert!(
        body.to_string()
            .contains("thread_list_project_not_identity"),
        "the refusal names its code: {body:#}"
    );
    assert!(body.pointer("/result/rows").is_none(), "{body:#}");

    // P's identity narrows to P's project: the projectless thread is gone.
    let (status, body) = list_as(&w, &w.p1, json!({"project": w.identity, "limit": 200})).await;
    let narrowed = rows(status, &body);
    let ids: Vec<&str> = narrowed
        .iter()
        .filter_map(|row| row["thread_id"].as_str())
        .collect();
    assert!(ids.contains(&project_thread.as_str()), "{body:#}");
    assert!(!ids.contains(&projectless_thread.as_str()), "{body:#}");
    for row in &narrowed {
        assert_eq!(row["project"]["identity"], json!(w.identity), "{body:#}");
    }

    // P2 naming the same project reads its thread; Q reads none of it.
    let (status, body) = list_as(&w, &w.p2, json!({"project": w.identity, "limit": 200})).await;
    let p2_ids = listed_ids(status, &body);
    assert!(p2_ids.contains(&project_thread), "{body:#}");
    assert!(!p2_ids.contains(&projectless_thread), "{body:#}");
    let (status, body) = list_as(&w, &w.q, json!({"project": w.identity, "limit": 200})).await;
    let q_ids = listed_ids(status, &body);
    assert!(!q_ids.contains(&project_thread), "{body:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_thread_of_an_exact_id_only_kind_is_left_out_unless_asked_and_asking_widens_nothing() {
    let w = start_with(true).await;
    let ordinary = launch_projectless(&w, &w.p1).await;
    let probe = launch_probe(&w, &w.p1).await;

    // By default the kind is left out and the ordinary thread is listed.
    let (status, body) = list_as(&w, &w.p1, json!({"limit": 200})).await;
    let ids = listed_ids(status, &body);
    assert!(ids.contains(&ordinary), "{body:#}");
    assert!(!ids.contains(&probe), "left out by default: {body:#}");

    // Asked for, the reader who may read it lists it.
    let (status, body) = list_as(
        &w,
        &w.p1,
        json!({"limit": 200, "include_exact_id_only": true}),
    )
    .await;
    let ids = listed_ids(status, &body);
    assert!(ids.contains(&ordinary), "{body:#}");
    assert!(ids.contains(&probe), "listed when asked for: {body:#}");

    // Asked for, a reader who may not read it still does not list it: another
    // principal, and a second key of P's owner (the thread is projectless, so
    // only its launcher reads it).
    for key in [&w.q, &w.p2] {
        let (status, body) = list_as(
            &w,
            key,
            json!({"limit": 200, "include_exact_id_only": true}),
        )
        .await;
        let ids = listed_ids(status, &body);
        assert!(!ids.contains(&probe), "not widened: {body:#}");
        assert!(!ids.contains(&ordinary), "not widened: {body:#}");
    }
}
