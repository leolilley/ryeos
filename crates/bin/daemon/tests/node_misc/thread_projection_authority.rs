//! Continuation-authority projection against the REAL signed workflow bundles.
//!
//! The lighter `server.rs` unit tests build `KindProfileRegistry::build(None)`
//! (only internal, non-continuable profiles), so they can pin the projection
//! WIRING but always observe `supports_continuation: false`. This integration
//! test loads the actual shipped kind schemas — where `directive_run`
//! (continuation + operator follow-up), `graph_run`, and `worker_execution`
//! (machine continuation, NO operator follow-up) live — and asserts the daemon-authored
//! `execution.{supports_continuation, supports_operator_followup}` reflect that
//! contrast through `threads.get` and `threads.list`.
//!
//! This is the honest form of the contrast: it asserts the values the bundle
//! actually ships, not a synthetic profile injected by a test constructor.

use std::path::PathBuf;
use std::sync::Arc;

use ryeos_app::event_store_service::EventStoreService;
use ryeos_app::event_stream::{DEFAULT_EVENT_STREAM_CAPACITY, ThreadEventHub};
use ryeos_app::kind_profiles::KindProfileRegistry;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_app::thread_lifecycle::{ThreadCreateParams, ThreadLifecycleService};
use ryeos_engine::kind_registry::KindRegistry;
use ryeos_node_runtime::identity::NodeIdentity;
use tempfile::TempDir;

fn captured_policy(item_ref: &str) -> ryeos_state::objects::CapturedThreadHistoryPolicy {
    let hash = "a".repeat(64);
    ryeos_state::objects::CapturedThreadHistoryPolicy {
        retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
        canonical_item_ref: item_ref.to_string(),
        item_content_hash: hash.clone(),
        item_signer_fingerprint: Some(hash.clone()),
        item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
        kind_schema_content_hash: hash,
        resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
            node_policy: ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
        },
    }
}

fn workspace_root() -> PathBuf {
    ryeos_engine::test_support::workspace_root()
}

/// A `ThreadLifecycleService` whose `KindProfileRegistry` is derived from the
/// REAL signed `core` + `standard` bundle kind schemas (so `directive_run`,
/// `graph_run`, and `worker_execution` and their continuation flags are present), backed by a temp
/// state store. The temp dir is returned so it outlives the service.
/// The Store owner sits between the directory and the lifecycle service so
/// destructuring drops the service before the Store closes.
fn lifecycle_with_real_kinds() -> (TempDir, TestStateStore, Arc<ThreadLifecycleService>) {
    let tmp = TempDir::new().unwrap();

    let trust_store = ryeosd::test_support::fixture_trust_store();

    let root = workspace_root();
    let kinds = KindRegistry::load_base(
        &[
            root.join("bundles/core/.ryeos/node/engine/kinds"),
            root.join("bundles/knowledge/.ryeos/node/engine/kinds"),
            root.join("bundles/directive/.ryeos/node/engine/kinds"),
            root.join("bundles/graph/.ryeos/node/engine/kinds"),
        ],
        &trust_store,
    )
    .expect("load live core + workflow kind schemas");
    let kind_profiles = Arc::new(KindProfileRegistry::build(Some(&kinds)));

    let identity = NodeIdentity::create(&tmp.path().join("identity").join("node-key.pem")).unwrap();
    let signer = Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_string(),
        identity.verifying_key().clone(),
    );
    let store_owner = TestStateStore::open(tmp.path(), signer, Arc::new(head_trust)).unwrap();
    let state_store = std::sync::Arc::clone(store_owner.store());
    let events = Arc::new(EventStoreService::new(state_store.clone()));
    events.set_shared_replay_budget(6_291_456).unwrap();
    let event_streams = Arc::new(ThreadEventHub::new(DEFAULT_EVENT_STREAM_CAPACITY));
    let engine = Arc::new(
        ryeos_engine::engine::Engine::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
            ryeos_engine::parsers::ParserDispatcher::new(
                ryeos_engine::parsers::ParserRegistry::empty(),
                Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            ),
            Vec::new(),
        )
        // Roots in these tests carry a requesting key, so the node must resolve
        // owners: the registry store, which carries the succession graph.
        .with_trust_store(trust_store),
    );
    let threads = Arc::new(
        ThreadLifecycleService::new_for_test_with_site_id(
            state_store,
            engine,
            kind_profiles,
            events,
            event_streams,
            "site:testhost",
        )
        .unwrap(),
    );
    (tmp, store_owner, threads)
}

fn create_params(thread_id: &str, kind: &str) -> ThreadCreateParams {
    let item_ref = match kind {
        "directive_run" => "directive:test/item",
        "graph_run" => "graph:test/item",
        "worker_execution" => "worker:ryeos/test",
        other => panic!("unsupported fixture kind: {other}"),
    };
    ThreadCreateParams {
        owner_override: Some(ryeos_app::state_store::fixture_owner()),
        thread_id: thread_id.to_string(),
        chain_root_id: thread_id.to_string(),
        kind: kind.to_string(),
        item_ref: item_ref.to_string(),
        executor_ref: "test/executor".to_string(),
        launch_mode: "wait".to_string(),
        current_site_id: "site:test".to_string(),
        origin_site_id: "site:test".to_string(),
        upstream_thread_id: None,
        requested_by: Some("user:test".to_string()),
        project_root: None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        base_project_snapshot_hash: None,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: Some(captured_policy(item_ref)),
    }
}

#[test]
fn get_thread_view_reflects_real_kind_continuation_authority() {
    let (_tmp, _store_owner, threads) = lifecycle_with_real_kinds();

    // directive_run ships `supports_continuation: true`.
    threads
        .create_thread_for_test(&create_params("T-dir", "directive_run"))
        .unwrap();
    let dir = serde_json::to_value(
        threads
            .get_thread_view("T-dir")
            .unwrap()
            .expect("directive thread"),
    )
    .unwrap();
    assert_eq!(dir["kind"], "directive_run");
    assert_eq!(
        dir["execution"]["supports_continuation"], true,
        "directive_run is continuable in the directive bundle: {dir:#?}"
    );
    assert_eq!(
        dir["execution"]["supports_operator_followup"], true,
        "directive_run accepts operator follow-up: {dir:#?}"
    );

    // graph_run is machine-continuable (segment-budget cut + checkpoint resume)
    // but folds no conversation, so it advertises continuation WITHOUT operator
    // follow-up.
    threads
        .create_thread_for_test(&create_params("T-graph", "graph_run"))
        .unwrap();
    let graph = serde_json::to_value(
        threads
            .get_thread_view("T-graph")
            .unwrap()
            .expect("graph thread"),
    )
    .unwrap();
    assert_eq!(graph["kind"], "graph_run");
    assert_eq!(
        graph["execution"]["supports_continuation"], true,
        "graph_run is machine-continuable: {graph:#?}"
    );
    assert_eq!(
        graph["execution"]["supports_operator_followup"], false,
        "graph_run refuses operator follow-up: {graph:#?}"
    );

    // worker_execution uses a daemon-trusted machine continuation to restore
    // a signed portable-state manifest. It deliberately does not grant callers
    // the conversational/operator continuation surface.
    threads
        .create_thread_for_test(&create_params("T-worker", "worker_execution"))
        .unwrap();
    let worker = serde_json::to_value(
        threads
            .get_thread_view("T-worker")
            .unwrap()
            .expect("worker-execution thread"),
    )
    .unwrap();
    assert_eq!(worker["kind"], "worker_execution");
    assert_eq!(
        worker["execution"]["supports_continuation"], true,
        "worker_execution is machine-continuable: {worker:#?}"
    );
    assert_eq!(
        worker["execution"]["supports_operator_followup"], false,
        "worker_execution refuses operator follow-up: {worker:#?}"
    );
}

#[test]
fn a_worker_thread_that_sealed_no_acts_reads_none_and_takes_no_follow_up() {
    let (_tmp, _store_owner, threads) = lifecycle_with_real_kinds();
    for (id, kind) in [("T-worker", "worker_execution"), ("T-dir", "directive_run")] {
        threads
            .create_thread_for_test(&create_params(id, kind))
            .unwrap();
        let view = serde_json::to_value(threads.get_thread_view(id).unwrap().expect("thread view"))
            .unwrap();
        // Nothing sealed is absent, never the mode `none`.
        assert!(
            view.get("acts").is_none(),
            "{kind} with no sealed acts must not project acts: {view:#?}"
        );
    }
    assert!(
        !threads
            .supports_operator_followup_for_thread("worker_execution", "T-worker")
            .unwrap(),
        "a worker thread that sealed nothing takes no operator follow-up"
    );
    assert!(
        threads
            .supports_operator_followup_for_thread("directive_run", "T-dir")
            .unwrap(),
        "a kind that does not read its acts from the item keeps its own follow-up fact"
    );
}

#[test]
fn thread_list_reflects_real_kind_continuation_authority() {
    let (_tmp, _store_owner, threads) = lifecycle_with_real_kinds();
    threads
        .create_thread_for_test(&create_params("T-dir", "directive_run"))
        .unwrap();
    threads
        .create_thread_for_test(&create_params("T-graph", "graph_run"))
        .unwrap();
    threads
        .create_thread_for_test(&create_params("T-worker", "worker_execution"))
        .unwrap();

    let listing = threads.list_threads_filtered(100, None).unwrap();
    let rows = listing["threads"].as_array().expect("threads array");
    let fact = |id: &str, key: &str| {
        rows.iter()
            .find(|r| r["thread_id"] == id)
            .unwrap_or_else(|| panic!("row {id} missing from list: {listing:#?}"))["execution"][key]
            .clone()
    };

    // directive: continuation + operator follow-up.
    assert_eq!(
        fact("T-dir", "supports_continuation"),
        true,
        "directive_run row continuable"
    );
    assert_eq!(
        fact("T-dir", "supports_operator_followup"),
        true,
        "directive_run row accepts operator follow-up"
    );
    // graph: machine continuation, NO operator follow-up.
    assert_eq!(
        fact("T-graph", "supports_continuation"),
        true,
        "graph_run row machine-continuable"
    );
    assert_eq!(
        fact("T-graph", "supports_operator_followup"),
        false,
        "graph_run row refuses operator follow-up"
    );
    // worker execution: trusted machine continuation, NO operator follow-up.
    assert_eq!(
        fact("T-worker", "supports_continuation"),
        true,
        "worker_execution row machine-continuable"
    );
    assert_eq!(
        fact("T-worker", "supports_operator_followup"),
        false,
        "worker_execution row refuses operator follow-up"
    );
}
