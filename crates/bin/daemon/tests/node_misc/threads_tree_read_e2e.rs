//! End to end: `service:threads/tree` on the shared read envelope, judged all
//! or nothing by the caller's thread reader. The file is a module of the
//! `node_misc` family binary, so a change here runs this module's tests alone.
//!
//! The node runs three keys: P1 (the operator), P2 (a second key that P1's pinned
//! principal record adds, so it speaks for the same principal) and Q (a key of another
//! principal). P1 registers a checkout as a stated project and launches a
//! graph in it whose first node follows a child graph: the parent suspends
//! (`continued`), the child runs as a fresh chain root (a `follow` edge from
//! the parent) and a resumed successor finishes the parent's work (a
//! `continued` edge from the parent). That is a three-member tree made with no
//! test-only support. These tests prove, on a real daemon, that:
//!
//! 1. every key of the project's owner reads the whole tree, each member a row
//!    with its parent and relation, from the root or from a child; another
//!    principal gets the tree absent, never part of it;
//! 2. a bound that cuts the tree answers it partial, with at least the rows
//!    shown, and an uncut tree is observed with no total claimed;
//! 3. `if_revision` equal to the answer's revision answers `not_modified`, and
//!    other bounds are another revision;
//! 4. a request that names no thread answers no rows, complete, and bounds
//!    outside their ranges are refused with the read's own codes.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_workflow_bundles, write_authorized_key_with_own_scopes,
};
use lillux::crypto::Ed25519SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const PROJECT_NAME: &str = "threads-tree-project";
const SCHEMA: &str = "ryeos.read.threads.tree/v1";

/// The followed child: one gate, then a return.
const CHILD_GRAPH: &str = r#"category: test
version: "1.0.0"
config:
  start: work
  nodes:
    work:
      node_type: gate
      next:
        type: conditional
        branches:
          - to: fin
    fin:
      node_type: return
"#;

/// The parent: follows the child, then a gate and a return that only the
/// resumed successor runs.
const PARENT_GRAPH: &str = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.graph.tree_child
config:
  start: fetch
  nodes:
    fetch:
      node_type: action
      follow: true
      action:
        item_id: "graph:tree_child"
        ref_bindings: {}
        params: {}
      next:
        type: unconditional
        to: mark
    mark:
      node_type: gate
      next:
        type: conditional
        branches:
          - to: done
    done:
      node_type: return
"#;

/// P2: a second key of the operator's principal, added by its pinned record.
fn second_key_of_p() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x71_u8; 32])
}

/// Q: a key of another principal.
fn other_principal() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x72_u8; 32])
}

/// Seal a provider key in the node vault so the graph runtime's preflight
/// passes; no graph here calls a provider.
fn plant_vault_with_zen_key(state_path: &Path) -> anyhow::Result<()> {
    use std::collections::HashMap;
    let pub_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("public_key.pem");
    let pub_key = lillux::vault::read_public_key(&pub_path)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    let secrets = HashMap::from([(
        "ZEN_API_KEY".to_string(),
        "test-zen-api-key-value".to_string(),
    )]);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pub_key, &secrets)?;
    Ok(())
}

fn plant_graph(project: &Path, signer: &Ed25519SigningKey, name: &str, body: &str) {
    let dir = project.join(".ryeos/graphs");
    std::fs::create_dir_all(&dir).expect("graphs dir");
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join(format!("{name}.yaml")), signed).expect("write graph");
}

/// Pin the operator's principal record adding `added`,
/// before the daemon loads its registry.
fn add_to_operator_record(
    state_path: &Path,
    fixture: &FastFixture,
    added: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    ryeos_engine::trust::pin_principal_record_for_tests(
        state_path,
        &fixture.node,
        &fixture.user,
        &[added],
    )
    .map_err(|error| anyhow::anyhow!("pin the record that adds the key: {error}"))?;
    Ok(())
}

/// The running node and its three keys, with P1's registered checkout holding
/// the parent and child graphs.
struct World {
    h: DaemonHarness,
    p1: Ed25519SigningKey,
    p2: Ed25519SigningKey,
    q: Ed25519SigningKey,
    project: tempfile::TempDir,
}

async fn start() -> World {
    let (p2, q) = (second_key_of_p(), other_principal());
    let (p2_plant, q_plant) = (p2.clone(), q.clone());
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            plant_vault_with_zen_key(state_path)?;
            write_authorized_key_with_own_scopes(
                state_path,
                &p2_plant,
                &fixture.node,
                &["ryeos.execute.*"],
            )?;
            write_authorized_key_with_own_scopes(
                state_path,
                &q_plant,
                &fixture.node,
                &["ryeos.execute.*"],
            )?;
            add_to_operator_record(state_path, fixture, &p2_plant)
        };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {}).await.expect(
        "start a daemon with the workflow bundles, a second key of the operator's record and another principal",
    );
    let p1 = h.user_key.clone().expect("fast fixture operator key");

    let project = tempfile::tempdir().expect("project tempdir");
    std::fs::create_dir_all(project.path().join(".ryeos")).expect("project .ryeos directory");
    plant_graph(
        project.path(),
        &fixture.publisher,
        "tree_child",
        CHILD_GRAPH,
    );
    plant_graph(
        project.path(),
        &fixture.publisher,
        "tree_parent",
        PARENT_GRAPH,
    );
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
    World {
        h,
        p1,
        p2,
        q,
        project,
    }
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

/// `service:threads/tree` as `key` with `params`.
async fn tree_as(w: &World, key: &Ed25519SigningKey, params: Value) -> (StatusCode, Value) {
    execute_as(
        &w.h,
        key,
        json!({
            "item_ref": "service:threads/tree",
            "ref_bindings": {},
            "parameters": params,
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await
}

/// The rows of a successful answer.
fn rows(status: StatusCode, body: &Value) -> Vec<Value> {
    assert_eq!(status, StatusCode::OK, "threads/tree: {body:#}");
    body.pointer("/result/rows")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("threads/tree answered no rows array: {body:#}"))
        .clone()
}

fn thread_id(row: &Value) -> &str {
    row["thread_id"]
        .as_str()
        .unwrap_or_else(|| panic!("a row has no thread_id: {row}"))
}

fn relation(row: &Value) -> &str {
    row["tree"]["relation"]
        .as_str()
        .unwrap_or_else(|| panic!("a row has no tree relation: {row}"))
}

fn revision(body: &Value) -> String {
    body.pointer("/result/revision")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the answer carries no revision: {body:#}"))
        .to_owned()
}

/// The parent, its followed child and its resumed successor, once every one
/// of them has settled.
struct FollowTree {
    parent: String,
    child: String,
    successor: String,
}

/// Launch the parent graph in P's checkout as P1 and wait until P1's tree of
/// it shows the parent suspended, the child completed under a `follow` edge
/// and the successor completed under a `continued` edge. While members are
/// still moving the read may answer the tree absent; that is retried, never
/// asserted on. A member can still be written after its status is final, so
/// the tree counts as settled only once two reads in a row carry the same
/// revision.
async fn settled_follow_tree(w: &mut World) -> FollowTree {
    let (status, body) = execute_as(
        &w.h,
        &w.p1,
        json!({
            "item_ref": "graph:tree_parent",
            "ref_bindings": {},
            "project_path": w.project.path().to_str().expect("utf-8 project path"),
            "parameters": {},
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "launch the parent graph: {body:#}");
    assert_eq!(
        body.pointer("/result/status"),
        Some(&json!("continued")),
        "the parent suspends at its follow node: {body:#}"
    );
    let parent = body
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the launch names no thread: {body:#}"))
        .to_owned();

    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last_revision: Option<String> = None;
    loop {
        let (status, body) = tree_as(&*w, &w.p1, json!({"thread_id": parent})).await;
        if status == StatusCode::OK {
            let current = revision(&body);
            let unchanged = last_revision.as_deref() == Some(current.as_str());
            last_revision = Some(current);
            let rows = rows(status, &body);
            let settled = rows
                .iter()
                .all(|row| matches!(row["status"].as_str(), Some("completed" | "continued")));
            let child = rows.iter().find(|row| relation(row) == "follow");
            let successor = rows.iter().find(|row| relation(row) == "continued");
            if settled
                && unchanged
                && let (Some(child), Some(successor)) = (child, successor)
            {
                return FollowTree {
                    parent,
                    child: thread_id(child).to_owned(),
                    successor: thread_id(successor).to_owned(),
                };
            }
        }
        if Instant::now() >= deadline {
            let stderr = w.h.drain_stderr_nonblocking().await;
            panic!(
                "the follow tree did not settle in 120s; last answer {status} {body:#}\n\
                 --- daemon stderr ---\n{stderr}"
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_key_of_the_owner_reads_the_whole_tree_and_another_principal_reads_none() {
    let mut w = start().await;
    let tree = settled_follow_tree(&mut w).await;

    // P1 reads the three members: the parent is the root, the child and the
    // successor hang off it by their own relations.
    let (status, body) = tree_as(&w, &w.p1, json!({"thread_id": tree.parent})).await;
    assert_eq!(
        body.pointer("/result/schema"),
        Some(&json!(SCHEMA)),
        "{body:#}"
    );
    let p1_rows = rows(status, &body);
    assert_eq!(p1_rows.len(), 3, "{body:#}");
    let row_of = |id: &str| {
        p1_rows
            .iter()
            .find(|row| thread_id(row) == id)
            .unwrap_or_else(|| panic!("P1's tree has no row {id}: {body:#}"))
            .clone()
    };
    let parent_row = row_of(&tree.parent);
    assert_eq!(parent_row["tree"]["relation"], json!("root"), "{body:#}");
    assert_eq!(parent_row["tree"]["depth"], json!(0), "{body:#}");
    assert_eq!(
        parent_row["tree"]["parent_thread_id"],
        Value::Null,
        "{body:#}"
    );
    assert_eq!(parent_row["tree"]["has_children"], json!(true), "{body:#}");
    let child_row = row_of(&tree.child);
    assert_eq!(
        child_row["tree"]["parent_thread_id"],
        json!(tree.parent),
        "{body:#}"
    );
    assert_eq!(child_row["tree"]["relation"], json!("follow"), "{body:#}");
    assert_eq!(child_row["tree"]["depth"], json!(1), "{body:#}");
    assert_eq!(child_row["tree"]["has_children"], json!(false), "{body:#}");
    let successor_row = row_of(&tree.successor);
    assert_eq!(
        successor_row["tree"]["parent_thread_id"],
        json!(tree.parent),
        "{body:#}"
    );
    assert_eq!(
        successor_row["tree"]["relation"],
        json!("continued"),
        "{body:#}"
    );

    // Opening the tree from the child resolves to the same root and members.
    let (status, from_child) = tree_as(&w, &w.p1, json!({"thread_id": tree.child})).await;
    let mut from_child_ids: Vec<String> = rows(status, &from_child)
        .iter()
        .map(|row| thread_id(row).to_owned())
        .collect();
    let mut p1_ids: Vec<String> = p1_rows
        .iter()
        .map(|row| thread_id(row).to_owned())
        .collect();
    from_child_ids.sort();
    p1_ids.sort();
    assert_eq!(from_child_ids, p1_ids, "{from_child:#}");

    // P2 speaks for P's owner and every member is in P's project: the same
    // three rows.
    let (status, body) = tree_as(&w, &w.p2, json!({"thread_id": tree.parent})).await;
    let mut p2_ids: Vec<String> = rows(status, &body)
        .iter()
        .map(|row| thread_id(row).to_owned())
        .collect();
    p2_ids.sort();
    assert_eq!(p2_ids, p1_ids, "{body:#}");

    // Q is another principal: the tree is absent, from the root or from a
    // member, and no part of it is answered.
    for selected in [&tree.parent, &tree.child, &tree.successor] {
        let (status, body) = tree_as(&w, &w.q, json!({"thread_id": selected})).await;
        assert!(
            status.is_client_error(),
            "Q reading the tree of {selected}: {status} {body:#}"
        );
        assert!(body.pointer("/result/rows").is_none(), "{body:#}");
        for member in [&tree.parent, &tree.child, &tree.successor] {
            assert!(
                !body.to_string().contains(member.as_str()) || member == selected,
                "Q's refusal names the member {member}: {body:#}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cut_tree_is_partial_and_its_revision_answers_not_modified() {
    let mut w = start().await;
    let tree = settled_follow_tree(&mut w).await;

    // The whole tree is observed through its signed edges and claims no
    // total.
    let (status, body) = tree_as(&w, &w.p1, json!({"thread_id": tree.parent})).await;
    assert_eq!(rows(status, &body).len(), 3, "{body:#}");
    assert_eq!(
        body.pointer("/result/coverage/state"),
        Some(&json!("observed")),
        "{body:#}"
    );
    assert_eq!(
        body.pointer("/result/coverage/reason"),
        Some(&json!("projection_located_signed_edges")),
        "{body:#}"
    );
    assert_eq!(
        body.pointer("/result/page/total_basis"),
        Some(&json!("unknown")),
        "{body:#}"
    );
    let whole = revision(&body);

    // One member at most: the root alone, partial, at least what it shows.
    let (status, body) =
        tree_as(&w, &w.p1, json!({"thread_id": tree.parent, "max_nodes": 1})).await;
    let cut = rows(status, &body);
    assert_eq!(cut.len(), 1, "{body:#}");
    assert_eq!(thread_id(&cut[0]), tree.parent, "{body:#}");
    assert_eq!(
        body.pointer("/result/coverage/state"),
        Some(&json!("partial")),
        "{body:#}"
    );
    assert_eq!(
        body.pointer("/result/coverage/reason"),
        Some(&json!("bounded_tree_limit")),
        "{body:#}"
    );
    assert_eq!(
        body.pointer("/result/page/total_basis"),
        Some(&json!("at_least")),
        "{body:#}"
    );
    assert_eq!(
        body.pointer("/result/page/total"),
        Some(&Value::Null),
        "{body:#}"
    );
    let one_node = revision(&body);
    assert_ne!(one_node, whole, "other bounds are another revision");

    // Depth one reaches the members at depth one and stops there: also cut.
    let (status, body) =
        tree_as(&w, &w.p1, json!({"thread_id": tree.parent, "max_depth": 1})).await;
    assert_eq!(rows(status, &body).len(), 3, "{body:#}");
    assert_eq!(
        body.pointer("/result/coverage/state"),
        Some(&json!("partial")),
        "{body:#}"
    );
    assert_eq!(
        body.pointer("/result/coverage/reason"),
        Some(&json!("bounded_tree_limit")),
        "{body:#}"
    );

    // The whole tree's revision sent back: not modified, and no rows. A
    // member row can still gain a late field after the tree reads as settled
    // (a thread's finalisation lands a moment after its status), which moves
    // the revision between the two reads. The read is right to say so, so the
    // revision is taken again from the answer that moved, and the check is
    // made on a revision the tree still holds. The rows that moved are named
    // in the failure if the tree never holds one.
    let mut whole = whole;
    let mut moved: Vec<Value> = Vec::new();
    let held_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (status, body) = tree_as(
            &w,
            &w.p1,
            json!({"thread_id": tree.parent, "if_revision": whole}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body:#}");
        if body.pointer("/result/not_modified") == Some(&json!(true)) {
            assert_eq!(
                body.pointer("/result/revision"),
                Some(&json!(whole)),
                "{body:#}"
            );
            assert!(body.pointer("/result/rows").is_none(), "{body:#}");
            break;
        }
        let answered = rows(status, &body);
        moved.push(json!({
            "from": whole,
            "to": revision(&body),
            "rows": answered
                .iter()
                .map(|row| json!({
                    "thread_id": row["thread_id"],
                    "status": row["status"],
                    "updated_at": row["updated_at"],
                    "current_node": row["current_node"],
                }))
                .collect::<Vec<_>>(),
        }));
        assert!(
            Instant::now() < held_deadline,
            "the tree never held one revision for two reads: {moved:#?}"
        );
        whole = revision(&body);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if !moved.is_empty() {
        eprintln!("the tree's revision moved after it read as settled: {moved:#?}");
    }

    // The same revision under other bounds is not that answer: rows again.
    let (status, body) = tree_as(
        &w,
        &w.p1,
        json!({"thread_id": tree.parent, "max_nodes": 2, "if_revision": whole}),
    )
    .await;
    assert_eq!(rows(status, &body).len(), 2, "{body:#}");
    assert!(body.pointer("/result/not_modified").is_none(), "{body:#}");
    assert_ne!(revision(&body), whole, "{body:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_thread_selects_no_rows_and_bounds_outside_their_ranges_are_refused() {
    let w = start().await;

    // No thread named, or a blank one: no rows, complete, nothing selected.
    for params in [json!({}), json!({"thread_id": "  "})] {
        let (status, body) = tree_as(&w, &w.p1, params).await;
        assert!(rows(status, &body).is_empty(), "{body:#}");
        assert_eq!(
            body.pointer("/result/schema"),
            Some(&json!(SCHEMA)),
            "{body:#}"
        );
        assert_eq!(
            body.pointer("/result/coverage/state"),
            Some(&json!("complete")),
            "{body:#}"
        );
        assert_eq!(
            body.pointer("/result/coverage/reason"),
            Some(&json!("thread_not_selected")),
            "{body:#}"
        );
    }

    // Each bound outside its range is refused by its own code, before any
    // thread is read.
    for (params, code) in [
        (json!({"max_depth": 0}), "threads_tree_max_depth_invalid"),
        (json!({"max_depth": 65}), "threads_tree_max_depth_invalid"),
        (json!({"max_nodes": 0}), "threads_tree_max_nodes_invalid"),
        (json!({"max_nodes": 1001}), "threads_tree_max_nodes_invalid"),
    ] {
        let (status, body) = tree_as(&w, &w.p1, params.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{params}: {body:#}");
        assert!(
            body.to_string().contains(code),
            "the refusal of {params} names {code}: {body:#}"
        );
        assert!(body.pointer("/result/rows").is_none(), "{body:#}");
    }
}
