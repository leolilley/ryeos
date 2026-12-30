//! `tree/diff` and `blob/diff` compare snapshots reached through typed read
//! roots, each side judged by the one scope check every root read makes.
//!
//! A run's result snapshot (a worker's candidate) is reached through its
//! `thread_result` root, a handed-off worker's through its `placement` root.
//! The same content compared through a real worker-candidate root on one side
//! and through the plain `project_head` on the other gives the same answer
//! both ways round, and a digest the caller's root does not reach is refused
//! with the typed scope code and the side that named it, never read as
//! "absent" or answered with a server error.

use std::collections::BTreeMap;

use ryeos_api::handler_context::HandlerContext;
use ryeos_api::handlers::{blob_diff, tree_diff};
use ryeos_api::objects_read_scope::OBJECT_NOT_IN_SCOPE;
use ryeos_api::test_support as test_state;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::service_registry::ServiceLimits;
use ryeos_app::state::AppState;
use ryeos_app::state_store::{FinalizeThreadRecord, NodeIdentitySigner};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_state::objects::{ProjectFile, ProjectSnapshot, ProjectTree};
use ryeos_state::project_identity::{ProjectHeadKey, ProjectName};
use serde_json::{Value, json};

const TREE_CAP: &str = "ryeos.execute.service.tree/diff";
const BLOB_CAP: &str = "ryeos.execute.service.blob/diff";

fn store_snapshot(cas: &lillux::CasStore, files: &[(&str, &str, u32)]) -> String {
    let mut tree = BTreeMap::new();
    for (path, text, mode) in files {
        let file = ProjectFile {
            blob_hash: cas.store_blob(text.as_bytes()).unwrap(),
            size: text.len() as u64,
            normalized_mode: *mode,
        };
        tree.insert(
            (*path).to_owned(),
            cas.store_object(&file.to_value()).unwrap(),
        );
    }
    let snapshot = ProjectSnapshot {
        project_tree_hash: cas
            .store_object(&ProjectTree { files: tree }.to_value())
            .unwrap(),
        effective_policy_hash: cas.store_object(&json!({"policy": "test"})).unwrap(),
        message: None,
        parent_hashes: Vec::new(),
        created_at: lillux::time::iso8601_now(),
        source: "push".to_owned(),
        restored_from: None,
    };
    cas.store_object(&snapshot.to_value()).unwrap()
}

struct Node {
    state: AppState,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
    principal: String,
    cas: lillux::CasStore,
}

fn node() -> Node {
    let (tmp, owner, state) = test_state::build_test_state();
    let principal =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap()
            .principal_id();
    let cas = state
        .state_store
        .pinned_state_authority()
        .unwrap()
        .cas_store()
        .unwrap();
    Node {
        state,
        _owner: owner,
        _tmp: tmp,
        principal,
        cas,
    }
}

impl Node {
    /// The caller's own `project_head` named `name` now points at `snapshot`.
    fn set_head(&self, name: &str, snapshot: &str) {
        let owner =
            ryeos_app::project_owner::owner_principal(&self.state, &self.principal).unwrap();
        let key = ProjectHeadKey::owned_by(&owner, &ProjectName::new(name).unwrap());
        let advancer =
            ryeos_app::project_owner::head_advancer(&self.state, &self.principal, key.owner())
                .unwrap();
        let guard = self
            .state
            .state_store
            .pinned_state_authority()
            .unwrap()
            .acquire_shared_guard()
            .unwrap();
        self.state
            .state_store
            .write_project_head_ref(
                &key,
                snapshot,
                &advancer,
                &NodeIdentitySigner::from_identity(&self.state.identity),
                &guard,
            )
            .unwrap();
    }

    /// A finished run owned by the caller whose result is `snapshot`.
    fn finished_run(&self, thread_id: &str, snapshot: &str) {
        let stamp = self
            .state
            .engine
            .trust_store
            .owner_for(&self.principal)
            .ok()
            .map(|resolved| resolved.principal);
        let record = ryeos_api::test_support::dedicated_session_fixtures::root_thread(
            thread_id,
            &self.principal,
        );
        self.state
            .state_store
            .create_thread_for_test(&ryeos_app::state_store::NewThreadRecord {
                owner: stamp,
                ..record
            })
            .unwrap();
        self.state
            .state_store
            .mark_thread_running(thread_id, None)
            .unwrap();
        self.state
            .state_store
            .finalize_thread(
                thread_id,
                &FinalizeThreadRecord {
                    status: "completed".to_owned(),
                    outcome_code: None,
                    result_json: Some(json!({})),
                    error_json: None,
                    artifacts: Vec::new(),
                    final_cost: None,
                    managed_envelope: None,
                    result_project_snapshot_hash: Some(snapshot.to_owned()),
                    result_workspace_output_capture_hash: None,
                },
            )
            .unwrap();
    }

    fn context(&self, capability: &str, limits: &[(&str, u64)]) -> HandlerContext {
        let context = test_state::signed_request_context(
            self.principal.clone(),
            vec![capability.to_owned()],
            AuthorizedKeyPrincipalClass::LocalClient,
            b"request",
        );
        test_state::gated::gated(&self.state, context, capability)
            .with_service_limits(ServiceLimits::from_bounds(limits.iter().copied()))
    }
}

fn head(name: &str) -> Value {
    json!({"kind": "project_head", "project": {"kind": "named", "name": name}})
}

fn thread(id: &str) -> Value {
    json!({"kind": "thread_result", "thread_id": id})
}

fn side(root: Value, snapshot: Option<&str>) -> Value {
    match snapshot {
        Some(digest) => json!({"root": root, "snapshot": digest}),
        None => json!({"root": root}),
    }
}

async fn tree_diff(
    node: &Node,
    from: Value,
    to: Value,
    max_items: u64,
) -> Result<Value, HandlerError> {
    let request: tree_diff::Request =
        serde_json::from_value(json!({"from": from, "to": to})).unwrap();
    tree_diff::handle(
        request,
        node.context(TREE_CAP, &[("max_items", max_items)]),
        std::sync::Arc::new(node.state.clone()),
    )
    .await
}

async fn blob_diff(node: &Node, from: Value, to: Value, path: &str) -> Result<Value, HandlerError> {
    let request: blob_diff::Request =
        serde_json::from_value(json!({"from": from, "to": to, "path": path})).unwrap();
    blob_diff::handle(
        request,
        node.context(
            BLOB_CAP,
            &[
                ("max_blob_bytes", 262_144),
                ("max_diff_edits", 2_000),
                ("max_hunks", 200),
                ("context_lines", 3),
            ],
        ),
        std::sync::Arc::new(node.state.clone()),
    )
    .await
}

fn refusal(error: HandlerError) -> (String, u16, Value) {
    match error {
        HandlerError::Structured { code, status, body } => (code.to_string(), status, body),
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

fn paths(answer: &Value, bucket: &str) -> Vec<String> {
    answer[bucket]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["path"].as_str().unwrap().to_owned())
        .collect()
}

const BASE: &[(&str, &str, u32)] = &[
    ("keep.txt", "same\n", 0o644),
    ("gone.txt", "bye\n", 0o644),
    ("edit.txt", "one\ntwo\nthree\n", 0o644),
    ("mode.sh", "echo hi\n", 0o644),
];
const CANDIDATE: &[(&str, &str, u32)] = &[
    ("keep.txt", "same\n", 0o644),
    ("new.txt", "hello\n", 0o644),
    ("edit.txt", "one\n2\nthree\nfour\n", 0o644),
    ("mode.sh", "echo hi\n", 0o755),
];

#[tokio::test]
async fn a_run_result_and_the_plain_head_compare_the_same_both_ways_round() {
    let node = node();
    let base = store_snapshot(&node.cas, BASE);
    let candidate = store_snapshot(&node.cas, CANDIDATE);
    node.set_head("base", &base);
    node.set_head("candidate", &candidate);
    node.finished_run("T-run-a", &candidate);

    let through_head = tree_diff(
        &node,
        side(head("base"), None),
        side(head("candidate"), None),
        100,
    )
    .await
    .unwrap();
    assert_eq!(paths(&through_head, "added"), ["new.txt"]);
    assert_eq!(paths(&through_head, "removed"), ["gone.txt"]);
    assert_eq!(paths(&through_head, "changed"), ["edit.txt", "mode.sh"]);
    assert_eq!(through_head["truncated"], false);

    // The candidate reached through the run's result root is the same answer
    // as the plain head, whichever side it is on.
    let to_side = tree_diff(
        &node,
        side(head("base"), None),
        side(thread("T-run-a"), Some(&candidate)),
        100,
    )
    .await
    .unwrap();
    assert_eq!(to_side, through_head);

    let from_side = tree_diff(
        &node,
        side(thread("T-run-a"), Some(&candidate)),
        side(head("base"), None),
        100,
    )
    .await
    .unwrap();
    let reversed = tree_diff(
        &node,
        side(head("candidate"), None),
        side(head("base"), None),
        100,
    )
    .await
    .unwrap();
    assert_eq!(from_side, reversed);
    assert_eq!(paths(&from_side, "added"), ["gone.txt"]);
    assert_eq!(paths(&from_side, "removed"), ["new.txt"]);
}

#[tokio::test]
async fn the_base_through_a_head_and_the_candidate_through_a_run_have_different_root_kinds() {
    let node = node();
    let base = store_snapshot(&node.cas, BASE);
    let candidate = store_snapshot(&node.cas, CANDIDATE);
    node.set_head("base", &base);
    node.finished_run("T-run-b", &candidate);

    let answer = blob_diff(
        &node,
        side(head("base"), None),
        side(thread("T-run-b"), Some(&candidate)),
        "edit.txt",
    )
    .await
    .unwrap();
    assert_eq!(answer["binary"], false);
    assert_eq!(answer["from"], json!({"present": true, "size": 14}));
    assert_eq!(answer["to"], json!({"present": true, "size": 17}));
    let lines: Vec<(String, String)> = answer["hunks"][0]["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| {
            (
                line["op"].as_str().unwrap().to_owned(),
                line["text"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(lines.contains(&("remove".to_owned(), "two".to_owned())));
    assert!(lines.contains(&("add".to_owned(), "2".to_owned())));
    assert!(lines.contains(&("add".to_owned(), "four".to_owned())));
}

#[tokio::test]
async fn a_digest_the_root_does_not_reach_is_a_typed_refusal_naming_its_side() {
    let node = node();
    let base = store_snapshot(&node.cas, BASE);
    let candidate = store_snapshot(&node.cas, CANDIDATE);
    // In the store, but under neither the run's root nor the head.
    let stray = store_snapshot(&node.cas, &[("stray.txt", "x\n", 0o644)]);
    node.set_head("base", &base);
    node.finished_run("T-run-c", &candidate);

    for (from, to, named) in [
        (
            side(thread("T-run-c"), Some(&stray)),
            side(thread("T-run-c"), Some(&candidate)),
            "from",
        ),
        (
            side(thread("T-run-c"), Some(&candidate)),
            side(thread("T-run-c"), Some(&stray)),
            "to",
        ),
    ] {
        let (code, status, body) = refusal(
            tree_diff(&node, from.clone(), to.clone(), 100)
                .await
                .unwrap_err(),
        );
        assert_eq!((code.as_str(), status), (OBJECT_NOT_IN_SCOPE, 403));
        assert_eq!(body["side"], named);
        let (code, status, body) =
            refusal(blob_diff(&node, from, to, "stray.txt").await.unwrap_err());
        assert_eq!((code.as_str(), status), (OBJECT_NOT_IN_SCOPE, 403));
        assert_eq!(body["side"], named);
    }

    // A run the caller does not own is refused the same way, on its side.
    let (code, _, body) = refusal(
        tree_diff(
            &node,
            side(head("base"), None),
            side(thread("T-no-such-run"), Some(&candidate)),
            100,
        )
        .await
        .unwrap_err(),
    );
    assert_eq!(code, OBJECT_NOT_IN_SCOPE);
    assert_eq!(body["side"], "to");
}

#[tokio::test]
async fn a_head_never_pushed_is_a_refusal_naming_its_side_not_an_empty_diff() {
    let node = node();
    let base = store_snapshot(&node.cas, BASE);
    node.set_head("base", &base);
    let error = tree_diff(
        &node,
        side(head("base"), None),
        side(head("never-pushed"), None),
        100,
    )
    .await
    .unwrap_err();
    let (_, _, body) = refusal(error);
    assert_eq!(body["side"], "to");
}

#[tokio::test]
async fn a_snapshot_whose_objects_are_missing_is_an_error_not_an_absent_side() {
    let node = node();
    let base = store_snapshot(&node.cas, BASE);
    node.set_head("base", &base);
    // A run whose result digest names bytes the store never held: reached by
    // the root, unreadable.
    let missing = "ab".repeat(32);
    node.finished_run("T-run-d", &missing);
    let error = tree_diff(
        &node,
        side(head("base"), None),
        side(thread("T-run-d"), Some(&missing)),
        100,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, HandlerError::Internal(_)),
        "a read error stays an error, not an absent side: {error:?}"
    );
}

#[tokio::test]
async fn limits_bound_the_work_not_only_the_answer() {
    let node = node();
    let many: Vec<(String, String)> = (0..10)
        .map(|n| (format!("f{n:02}.txt"), format!("{n}\n")))
        .collect();
    let rows: Vec<(&str, &str, u32)> = many
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str(), 0o644))
        .collect();
    let empty = store_snapshot(&node.cas, &[]);
    let full = store_snapshot(&node.cas, &rows);
    node.set_head("empty", &empty);
    node.set_head("full", &full);

    let cut = tree_diff(
        &node,
        side(head("empty"), None),
        side(head("full"), None),
        4,
    )
    .await
    .unwrap();
    assert_eq!(paths(&cut, "added").len(), 4);
    assert_eq!(cut["truncated"], true);
    let exact = tree_diff(
        &node,
        side(head("empty"), None),
        side(head("full"), None),
        10,
    )
    .await
    .unwrap();
    assert_eq!(paths(&exact, "added").len(), 10);
    assert_eq!(exact["truncated"], false);

    // A file over `max_blob_bytes` is refused before it is read into a diff.
    let big = "x\n".repeat(200_000);
    let heavy = store_snapshot(&node.cas, &[("big.txt", big.as_str(), 0o644)]);
    node.set_head("heavy", &heavy);
    let (code, status, body) = refusal(
        blob_diff(
            &node,
            side(head("heavy"), None),
            side(head("full"), None),
            "big.txt",
        )
        .await
        .unwrap_err(),
    );
    assert_eq!((code.as_str(), status), ("blob_diff_over_limit", 413));
    assert_eq!(body["side"], "from");
}

#[tokio::test]
async fn a_binary_file_is_named_as_binary_with_no_hunks() {
    let node = node();
    let file = |bytes: &[u8]| {
        let item = ProjectFile {
            blob_hash: node.cas.store_blob(bytes).unwrap(),
            size: bytes.len() as u64,
            normalized_mode: 0o644,
        };
        node.cas.store_object(&item.to_value()).unwrap()
    };
    let snapshot = |bytes: &[u8]| {
        let mut files = BTreeMap::new();
        files.insert("img.bin".to_owned(), file(bytes));
        let tree = node
            .cas
            .store_object(&ProjectTree { files }.to_value())
            .unwrap();
        let snapshot = ProjectSnapshot {
            project_tree_hash: tree,
            effective_policy_hash: node.cas.store_object(&json!({"p": 1})).unwrap(),
            message: None,
            parent_hashes: Vec::new(),
            created_at: lillux::time::iso8601_now(),
            source: "push".to_owned(),
            restored_from: None,
        };
        node.cas.store_object(&snapshot.to_value()).unwrap()
    };
    node.set_head("a", &snapshot(&[0, 1, 2]));
    node.set_head("b", &snapshot(&[0, 1, 3]));
    let answer = blob_diff(
        &node,
        side(head("a"), None),
        side(head("b"), None),
        "img.bin",
    )
    .await
    .unwrap();
    assert_eq!(answer["binary"], true);
    assert_eq!(answer["hunks"], json!([]));
}

fn placement(id: &str) -> Value {
    json!({"kind": "placement", "placement_id": id})
}

/// The one node a retained handoff job names as its peer reads the
/// placement's candidate; a snapshot outside the placement's roots is refused
/// on its side, and the same candidate through the placement and through a
/// second placement that holds it compares as equal.
#[tokio::test]
async fn a_candidate_through_a_placement_root_is_read_by_its_peer_only() {
    use base64::Engine as _;
    let node = node();
    let before = store_snapshot(&node.cas, BASE);
    let candidate = store_snapshot(&node.cas, CANDIDATE);
    let stray = store_snapshot(&node.cas, &[("stray.txt", "x\n", 0o644)]);
    let peer = lillux::crypto::Ed25519SigningKey::from_seed(&[71; 32]);
    let peer_principal = format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&peer.public_key())
    );
    ryeos_api::remote::config::write_remote_pin(
        &node.state.config.app_root,
        node.state.identity.signing_key(),
        &ryeos_api::remote::config::RemoteConfig {
            name: "node-b".to_owned(),
            url: None,
            reachability: ryeos_api::remote::config::Reachability::InboundOnly,
            principal_id: peer_principal.clone(),
            signing_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(peer.public_key().raw_bytes())
            ),
            site_id: "site:node-b".to_owned(),
            vault_fingerprint: "sha256:vault".to_owned(),
            ingest_ignore: None,
            project_bindings: Default::default(),
        },
        ryeos_api::remote::config::PinSource::DescriptorWithoutContact,
        None,
    )
    .unwrap();
    node.state
        .state_store
        .with_state_db(|db| {
            db.create_sync_job(&ryeos_state::NewSyncJob {
                project_identity: None,
                job_id: "worker-handoff-source:op-1".to_owned(),
                operation_type: "worker_session_handoff".to_owned(),
                operation: json!({"operation_type": "worker_session_handoff"}),
                peer: Some("node-b".to_owned()),
                roots: vec![before.clone(), candidate.clone()],
                heads: Vec::new(),
                max_attempts: 4,
            })
        })
        .unwrap();
    let context = |principal: &str| {
        HandlerContext::new_with_authority(
            principal.to_owned(),
            Vec::new(),
            true,
            Some(AuthorizedKeyPrincipalClass::RemoteNode),
            Some("site:origin".to_owned()),
        )
        .with_service_limits(ServiceLimits::from_bounds([("max_items", 100)]))
    };
    let run = |principal: String, from: Value, to: Value| {
        let request: tree_diff::Request =
            serde_json::from_value(json!({"from": from, "to": to})).unwrap();
        let state = std::sync::Arc::new(node.state.clone());
        async move { tree_diff::handle(request, context(&principal), state).await }
    };

    let answer = run(
        peer_principal.clone(),
        side(placement("op-1"), Some(&before)),
        side(placement("op-1"), Some(&candidate)),
    )
    .await
    .unwrap();
    assert_eq!(paths(&answer, "added"), ["new.txt"]);
    assert_eq!(paths(&answer, "removed"), ["gone.txt"]);

    let (code, status, body) = refusal(
        run(
            peer_principal.clone(),
            side(placement("op-1"), Some(&before)),
            side(placement("op-1"), Some(&stray)),
        )
        .await
        .unwrap_err(),
    );
    assert_eq!((code.as_str(), status), (OBJECT_NOT_IN_SCOPE, 403));
    assert_eq!(body["side"], "to");

    // A node the job does not name reads nothing of the placement.
    let third = lillux::crypto::Ed25519SigningKey::from_seed(&[72; 32]);
    let third_principal = format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&third.public_key())
    );
    let (code, _, body) = refusal(
        run(
            third_principal,
            side(placement("op-1"), Some(&before)),
            side(placement("op-1"), Some(&candidate)),
        )
        .await
        .unwrap_err(),
    );
    assert_eq!(code, OBJECT_NOT_IN_SCOPE);
    assert_eq!(body["side"], "from");
}
