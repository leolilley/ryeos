//! End to end: `service:items/list` on the shared read envelope, scoped by
//! the caller's reader.
//!
//! The node runs three keys: P1 (the operator), P2 (a second key linked to
//! P1's owner, so it speaks for the same principal) and Q (a key of another
//! principal). P1 registers a checkout as a stated project holding a few
//! signed knowledge items. These tests prove, on a real daemon, that:
//!
//! 1. a key that names no project lists bundle items only, with an exact
//!    total;
//! 2. a project named by identity adds that project's items for a key it is
//!    admitted to, and is refused for a key of another principal; a path is
//!    never a project, and only `project` and `bundle` are spaces;
//! 3. the cursor pages without repeating a row, the pages together are the
//!    unpaged answer, and a cursor that was altered or that another
//!    principal presents is refused;
//! 4. `if_revision` equal to the answer's revision answers `not_modified`;
//! 5. a name is read only from a trusted item of a kind that declares one;
//!    an untrusted item, and an item of a kind that declares none, is named
//!    by its bare id's leaf, as a derived name;
//! 6. the node's own configuration is never an item root, for the operator
//!    too; a row's source path reaches the operator only.

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture, write_authorized_key_with_scopes};
use lillux::crypto::Ed25519SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const PROJECT_NAME: &str = "items-list-project";
/// The namespace every planted item sits under, so a query on it narrows a
/// listing to the planted items.
const NAMESPACE: &str = "itemsfix";
/// The planted project items, by leaf.
const PROJECT_ITEMS: &[&str] = &["alpha", "beta", "field-notes"];
/// The most pages any listing here walks before the test gives up.
const MAX_PAGES: usize = 50;

/// P2: a second key of the operator's principal, joined to it by a key link.
fn second_key_of_p() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x63_u8; 32])
}

/// Q: a key of another principal.
fn other_principal() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x64_u8; 32])
}

fn principal_of(key: &Ed25519SigningKey) -> String {
    format!("fp:{}", key.fingerprint().to_hex())
}

/// Plant a signed knowledge item at `<root>/.ryeos/knowledge/<NAMESPACE>/<leaf>.md`.
/// Its front matter carries an authored `title`, which a kind that declares
/// no display name never shows.
fn plant_knowledge(root: &Path, leaf: &str, signer: &Ed25519SigningKey) -> PathBuf {
    let path = root.join(format!(".ryeos/knowledge/{NAMESPACE}/{leaf}.md"));
    std::fs::create_dir_all(path.parent().expect("knowledge parent dir"))
        .expect("create the knowledge directory");
    let content = format!(
        "```yaml\nname: {leaf}\ncategory: \"{NAMESPACE}\"\ntitle: \"Authored {leaf}\"\n```\n\nItems list fixture {leaf}.\n"
    );
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            &content,
            signer,
            "<!--",
            Some("-->"),
            FAST_FIXTURE_TIME,
        ),
    )
    .expect("write the knowledge item");
    path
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
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            let (p2_plant, q_plant) = (second_key_of_p(), other_principal());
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
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start a daemon with a linked second key and another principal");
    let p1 = h.user_key.clone().expect("fast fixture operator key");
    let (p2, q) = (
        std::sync::Arc::new(second_key_of_p()),
        std::sync::Arc::new(other_principal()),
    );

    let project = tempfile::tempdir().expect("project tempdir");
    for leaf in PROJECT_ITEMS {
        plant_knowledge(project.path(), leaf, &fixture.publisher);
    }
    // The checkout states its project's name, so a launch there seals the
    // registered identity.
    std::fs::create_dir_all(project.path().join(".ryeos")).expect("project .ryeos directory");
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

/// `service:items/list` as `key` with `params`.
async fn list_as(w: &World, key: &Ed25519SigningKey, params: Value) -> (StatusCode, Value) {
    execute_as(
        &w.h,
        key,
        json!({
            "item_ref": "service:items/list",
            "ref_bindings": {},
            "parameters": params,
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await
}

/// The rows of a successful answer.
fn rows(status: StatusCode, body: &Value) -> Vec<Value> {
    assert_eq!(status, StatusCode::OK, "items/list: {body:#}");
    assert_eq!(
        body.pointer("/result/schema"),
        Some(&json!("ryeos.read.items.list/v1")),
        "{body:#}"
    );
    body.pointer("/result/rows")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("items/list answered no rows array: {body:#}"))
        .clone()
}

fn str_field<'a>(row: &'a Value, field: &str) -> &'a str {
    row[field]
        .as_str()
        .unwrap_or_else(|| panic!("a row has no {field}: {row}"))
}

/// The canonical refs of `rows`, in answer order.
fn refs_of(rows: &[Value]) -> Vec<String> {
    rows.iter()
        .map(|row| str_field(row, "canonical_ref").to_owned())
        .collect()
}

fn next_cursor(body: &Value) -> Option<String> {
    body.pointer("/result/page/next_cursor")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn total_of(body: &Value) -> u64 {
    body.pointer("/result/page/total")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("the answer carries no page total: {body:#}"))
}

/// Every row `params` admits, read at the largest page size, with the total
/// the first page stated. Fails the test if paging never ends.
async fn list_all(w: &World, key: &Ed25519SigningKey, params: Value) -> (Vec<Value>, u64) {
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;
    let mut total = None;
    for _ in 0..MAX_PAGES {
        let mut page_params = params.clone();
        page_params["limit"] = json!(200);
        if let Some(cursor) = &cursor {
            page_params["cursor"] = json!(cursor);
        }
        let (status, body) = list_as(w, key, page_params).await;
        all.extend(rows(status, &body));
        let state = body
            .pointer("/result/coverage/state")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("the answer carries no coverage state: {body:#}"));
        assert!(
            state == "complete" || state == "partial",
            "coverage state {state}: {body:#}"
        );
        total.get_or_insert_with(|| total_of(&body));
        cursor = next_cursor(&body);
        if cursor.is_none() {
            return (all, total.expect("a first page"));
        }
    }
    panic!("paging did not end within {MAX_PAGES} pages");
}

/// A refusal: a client error whose body names `code`, with no rows.
fn assert_refused(status: StatusCode, body: &Value, code: &str) {
    assert!(status.is_client_error(), "{code}: {status} {body:#}");
    assert!(
        body.to_string().contains(code),
        "the refusal names {code}: {body:#}"
    );
    assert!(body.pointer("/result/rows").is_none(), "{body:#}");
}

fn project_ref(leaf: &str) -> String {
    format!("knowledge:{NAMESPACE}/{leaf}")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_names_no_project_lists_bundle_items_only_with_an_exact_total() {
    let w = start().await;

    for key in [&w.q, &w.p1] {
        let (all, total) = list_all(&w, key, json!({})).await;
        assert!(!all.is_empty(), "the node's bundles list no items");
        assert_eq!(total, all.len() as u64, "the total is the rows paged");
        for row in &all {
            assert_eq!(row["space"], json!("bundle"), "{row}");
        }
        let refs = refs_of(&all);
        for leaf in PROJECT_ITEMS {
            assert!(!refs.contains(&project_ref(leaf)), "{leaf} listed");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_project_named_by_identity_adds_its_items_only_for_a_key_it_is_admitted_to() {
    let w = start().await;

    // P1 (the operator) and P2 (the same owner) name P's project by
    // identity: its items are listed in project space, beside bundle items.
    for key in [&w.p1, &w.p2] {
        let (all, total) = list_all(&w, key, json!({"project": w.identity})).await;
        assert_eq!(total, all.len() as u64);
        let refs = refs_of(&all);
        for leaf in PROJECT_ITEMS {
            let row = all
                .iter()
                .find(|row| row["canonical_ref"] == json!(project_ref(leaf)))
                .unwrap_or_else(|| panic!("{leaf} is not listed: {refs:?}"));
            assert_eq!(row["space"], json!("project"), "{row}");
            assert_eq!(row["kind"], json!("knowledge"), "{row}");
            assert!(row["trust"]["class"].is_string(), "{row}");
        }
        assert!(
            all.iter().any(|row| row["space"] == json!("bundle")),
            "no bundle rows beside the project's"
        );

        // `space: project` narrows to the project's rows alone.
        let (status, body) = list_as(
            &w,
            key,
            json!({"project": w.identity, "space": "project", "limit": 200}),
        )
        .await;
        let narrowed = rows(status, &body);
        assert_eq!(narrowed.len(), PROJECT_ITEMS.len(), "{body:#}");
        for row in &narrowed {
            assert_eq!(row["space"], json!("project"), "{row}");
        }
    }

    // Q is another principal: no checkout of P is admitted to its key.
    let (status, body) = list_as(&w, &w.q, json!({"project": w.identity})).await;
    assert_refused(status, &body, "no_project_bound");

    // A path is never a project, whoever sends it.
    let path = w
        .project
        .path()
        .canonicalize()
        .expect("canonical checkout")
        .to_str()
        .expect("utf-8 project path")
        .to_owned();
    for key in [&w.p1, &w.q] {
        let (status, body) = list_as(&w, key, json!({"project": path})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body:#}");
        assert_refused(status, &body, "items_list_project_not_identity");
    }

    // Only the spaces this read walks are spaces.
    let (status, body) = list_as(&w, &w.p1, json!({"space": "user"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:#}");
    assert_refused(status, &body, "items_list_space_invalid");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cursor_pages_without_repeats_and_is_bound_to_its_reader() {
    let w = start().await;
    let filter = json!({"project": w.identity, "kind": "knowledge", "query": NAMESPACE});

    let mut unpaged_params = filter.clone();
    unpaged_params["limit"] = json!(200);
    let (status, body) = list_as(&w, &w.p1, unpaged_params).await;
    let unpaged = refs_of(&rows(status, &body));
    assert_eq!(next_cursor(&body), None, "{body:#}");
    for leaf in PROJECT_ITEMS {
        assert!(unpaged.contains(&project_ref(leaf)), "{body:#}");
    }

    // Page one row at a time until the read says there is no more.
    let mut paged: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut first_cursor: Option<String> = None;
    for _ in 0..=unpaged.len() + 1 {
        let mut params = filter.clone();
        params["limit"] = json!(1);
        if let Some(cursor) = &cursor {
            params["cursor"] = json!(cursor);
        }
        let (status, body) = list_as(&w, &w.p1, params).await;
        let page = refs_of(&rows(status, &body));
        assert!(page.len() <= 1, "a page over its limit: {body:#}");
        assert_eq!(total_of(&body), unpaged.len() as u64, "{body:#}");
        for canonical_ref in page {
            assert!(
                !paged.contains(&canonical_ref),
                "{canonical_ref} listed twice: {body:#}"
            );
            paged.push(canonical_ref);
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
    let mut params = filter.clone();
    params["limit"] = json!(1);
    params["cursor"] = json!(altered);
    let (status, body) = list_as(&w, &w.p1, params).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:#}");
    assert_refused(status, &body, "items_list_cursor_invalid");

    // A cursor is bound to its reader. Q cannot name P's project at all, so
    // the binding is shown on a bundle-only filter both keys may read: P1's
    // cursor presented by Q, with the same filter, is refused.
    let bundle_filter = json!({"kind": "knowledge", "limit": 1});
    let (status, body) = list_as(&w, &w.p1, bundle_filter.clone()).await;
    rows(status, &body);
    let p1_cursor = next_cursor(&body).expect("more than one bundle knowledge item");
    let mut params = bundle_filter.clone();
    params["cursor"] = json!(p1_cursor);
    let (status, body) = list_as(&w, &w.q, params).await;
    assert_refused(status, &body, "items_list_cursor_invalid");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unchanged_listing_answers_not_modified() {
    let w = start().await;
    let filter = json!({"project": w.identity, "kind": "knowledge", "query": NAMESPACE});

    let (status, body) = list_as(&w, &w.p1, filter.clone()).await;
    assert_eq!(rows(status, &body).len(), PROJECT_ITEMS.len(), "{body:#}");
    let revision = body
        .pointer("/result/revision")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the answer carries no revision: {body:#}"))
        .to_owned();

    let mut params = filter.clone();
    params["if_revision"] = json!(revision);
    let (status, body) = list_as(&w, &w.p1, params).await;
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
}

/// The knowledge kind declares an authored `title`. A trusted knowledge item
/// shows its title; the same title in an item signed by a key the node does
/// not trust is never read, and that item is named by its bare id's leaf,
/// with separators read as spaces. An item of a kind that declares no display
/// name is named by its leaf too. The heading case is covered by the
/// engine's unit tests in `item_display_name.rs`.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_is_read_only_from_a_trusted_item_of_a_kind_that_declares_one() {
    let w = start().await;
    let stray = plant_knowledge(
        w.project.path(),
        "stray-notes",
        &Ed25519SigningKey::from_seed(&[0x65_u8; 32]),
    );
    assert!(stray.exists());

    let (status, body) = list_as(
        &w,
        &w.p1,
        json!({"project": w.identity, "kind": "knowledge", "query": "notes"}),
    )
    .await;
    let listed = rows(status, &body);
    let row_of = |leaf: &str| {
        listed
            .iter()
            .find(|row| row["canonical_ref"] == json!(project_ref(leaf)))
            .unwrap_or_else(|| panic!("{leaf} is not listed: {body:#}"))
            .clone()
    };

    let trusted = row_of("field-notes");
    assert_eq!(
        trusted["bare_id"],
        json!(format!("{NAMESPACE}/field-notes")),
        "{trusted}"
    );
    assert_eq!(trusted["namespace"], json!(NAMESPACE), "{trusted}");
    assert_eq!(trusted["label"], json!("field-notes"), "{trusted}");
    assert_eq!(trusted["trust"]["class"], json!("trusted"), "{trusted}");
    assert_eq!(
        trusted["name"]["text"],
        json!("Authored field-notes"),
        "{trusted}"
    );
    assert_eq!(trusted["name"]["source"], json!("authored"), "{trusted}");

    let untrusted = row_of("stray-notes");
    assert_ne!(untrusted["trust"]["class"], json!("trusted"), "{untrusted}");
    assert_eq!(
        untrusted["name"]["text"],
        json!("stray notes"),
        "{untrusted}"
    );
    assert_eq!(untrusted["name"]["source"], json!("derived"), "{untrusted}");

    // `client` declares no display name.
    let (status, body) = list_as(&w, &w.p1, json!({"kind": "client"})).await;
    let clients = rows(status, &body);
    assert!(!clients.is_empty(), "no client item is listed: {body:#}");
    for row in &clients {
        let leaf = str_field(row, "bare_id")
            .rsplit('/')
            .next()
            .expect("a bare id has a leaf")
            .replace(['-', '_'], " ");
        assert_eq!(row["name"]["text"], json!(leaf), "{row}");
        assert_eq!(row["name"]["source"], json!("derived"), "{row}");
    }
}

/// The node's configuration root is the node's app root; its `.ryeos` holds
/// node state and the registered bundles laid in under `bundles/`. A walk
/// never reads it as an item root: an item planted there is never listed,
/// and no row's source lies under it outside a bundle.
#[tokio::test(flavor = "multi_thread")]
async fn the_node_configuration_is_never_an_item_root() {
    let w = start().await;
    let node_ai =
        w.h.state_path
            .canonicalize()
            .expect("canonical app root")
            .join(".ryeos");
    let node_local = plant_knowledge(
        &w.h.state_path,
        "node-local",
        &common::fast_fixture::publisher_signing_key(),
    );
    assert!(node_local.exists());
    let node_local_ref = project_ref("node-local");

    // `source_path` reaches the operator only, so the operator's listings
    // show where every row was read from; Q's shows that the planted item is
    // never among its rows.
    let listings = [
        (&w.p1, true, json!({})),
        (&w.p1, true, json!({"project": w.identity})),
        (&w.q, false, json!({})),
    ];
    for (key, operator, params) in listings {
        let (all, _) = list_all(&w, key, params.clone()).await;
        for row in &all {
            assert_ne!(
                row["canonical_ref"],
                json!(node_local_ref),
                "{params}: {row}"
            );
            if !operator {
                assert!(row.get("source_path").is_none(), "{params}: {row}");
                continue;
            }
            let source = PathBuf::from(str_field(row, "source_path"));
            assert!(
                !source.starts_with(&node_ai) || source.starts_with(node_ai.join("bundles")),
                "{params}: a row read from the node configuration: {row}"
            );
            assert!(
                !source.starts_with(w.h.state_path.join(".ryeos"))
                    || source.starts_with(w.h.state_path.join(".ryeos/bundles")),
                "{params}: a row read from the node configuration: {row}"
            );
        }
    }
}
