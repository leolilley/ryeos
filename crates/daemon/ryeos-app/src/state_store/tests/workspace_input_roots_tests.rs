//! A detached child's captured workspace input as a GC root.
use super::*;

fn input_pair(snapshot: &str, capture: &str) -> ryeos_state::objects::WorkspaceGenerationPair {
    ryeos_state::objects::WorkspaceGenerationPair {
        snapshot_hash: snapshot.repeat(64),
        output_capture_hash: Some(capture.repeat(64)),
    }
}

/// Reserve a detached action intent that captured `pair`, leaving its
/// workspace operation `Quiesced` (the phase the capture itself ends in).
fn quiesced_detached_input(
    store: &StateStore,
    child: &str,
    pair: &ryeos_state::objects::WorkspaceGenerationPair,
) -> String {
    use runtime_db::RuntimeWorkspaceOperationPhase::{Quiescing, Reserved};
    let invocation = ryeos_runtime::workload_client::WorkloadInvocationSource::Cli {
        external_request_id: format!("detached-{}", child.to_ascii_lowercase()),
    };
    let grant = "c".repeat(64);
    let boot = "a".repeat(64);
    let authority = "b".repeat(64);
    let operation_id = invocation.runtime_operation_id(&grant).unwrap();
    let g = store.lock().unwrap();
    g.runtime_db
        .reserve_runtime_action_intent_with_workspace(
            &operation_id,
            "T-workspace-root",
            "T-workspace-root",
            runtime_db::RuntimeActionMode::Detached,
            &"e".repeat(64),
            child,
            None,
            Some(&runtime_db::NewRuntimeWorkspaceOperation {
                workspace_id: "workspace-parent",
                access: ryeos_engine::kind_registry::WorkspaceAccess::ImmutableCurrentGeneration,
                worker_instance_id: "test-worker",
                worker_boot_epoch: 1,
                worker_boot_identity_hash: &boot,
                project_authority_digest: &authority,
                workload_client_grant_digest: &grant,
                invocation,
            }),
        )
        .unwrap();
    g.runtime_db
        .transition_runtime_workspace_operation(&operation_id, &[Reserved], Quiescing)
        .unwrap();
    g.runtime_db
        .bind_runtime_workspace_input_generation(&operation_id, pair)
        .unwrap();
    operation_id
}

fn release_operation(store: &StateStore, operation_id: &str) {
    use runtime_db::RuntimeWorkspaceOperationPhase::{Quiesced, Released};
    store
        .lock()
        .unwrap()
        .runtime_db
        .transition_runtime_workspace_operation(operation_id, &[Quiesced], Released)
        .unwrap();
}

fn birth_detached_child(
    store: &StateStore,
    child: &str,
    input: Option<ryeos_state::objects::WorkspaceGenerationPair>,
) {
    let mut resume = continuation_resume_context(ProjectContext::LocalPath {
        path: PathBuf::from("/work/project"),
    });
    resume.workspace_input = input;
    let launch_metadata = crate::launch_metadata::RuntimeLaunchMetadata::default()
        .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime)
        .with_resume_context(resume);
    store
        .create_root_thread_with_events_and_launch_metadata(
            &thread_record(child, child),
            Vec::new(),
            Some(&launch_metadata),
        )
        .expect("detached child thread");
}

fn rooted(
    store: &StateStore,
    pair: &ryeos_state::objects::WorkspaceGenerationPair,
) -> (bool, bool) {
    let roots = store.active_resume_snapshot_roots().unwrap();
    (
        roots.contains(&pair.snapshot_hash),
        roots.contains(pair.output_capture_hash.as_ref().unwrap()),
    )
}

/// The input is rooted at every point from the capture until the child ends:
/// by the quiesced operation, then by the released intent while no child row
/// exists, then by the child's own sealed resume authority, and it is dropped
/// when the child reaches a terminal state.
#[test]
fn a_detached_childs_workspace_input_is_rooted_from_capture_until_the_child_ends() {
    let store = test_store();
    let pair = input_pair("c", "d");
    assert_eq!(rooted(&store, &pair), (false, false));

    let operation_id = quiesced_detached_input(&store, "T-detached", &pair);
    assert_eq!(rooted(&store, &pair), (true, true), "quiesced operation");

    // The window between capture and child birth: the parent is no longer
    // fenced and no thread row carries the input yet.
    release_operation(&store, &operation_id);
    assert!(store.get_thread("T-detached").unwrap().is_none());
    assert_eq!(
        rooted(&store, &pair),
        (true, true),
        "a sweep forced between capture and child creation keeps the input"
    );

    // Created, then running: the child's sealed context holds the input even
    // though its intent is released and no longer does.
    birth_detached_child(&store, "T-detached", Some(pair.clone()));
    assert_eq!(rooted(&store, &pair), (true, true), "created child");
    store.mark_thread_running("T-detached", None).unwrap();
    assert_eq!(rooted(&store, &pair), (true, true), "running child");

    finish_workspace_test_thread(&store, "T-detached");
    assert_eq!(
        rooted(&store, &pair),
        (false, false),
        "the input is released with the child's terminal state"
    );
}

/// A released intent whose child exists and carries no input roots nothing:
/// the clause bridges only the window before the child's birth.
#[test]
fn a_released_intent_roots_its_input_only_until_its_child_exists() {
    let store = test_store();
    let pair = input_pair("e", "f");
    let operation_id = quiesced_detached_input(&store, "T-bare-child", &pair);
    release_operation(&store, &operation_id);
    assert_eq!(rooted(&store, &pair), (true, true));
    birth_detached_child(&store, "T-bare-child", None);
    assert_eq!(rooted(&store, &pair), (false, false));
}

/// Once the capture has sealed an input pair on the intent, nothing rebinds
/// it: a different pair is refused while the operation is quiesced and after
/// its release, and the stored pair stays the first one.
#[test]
fn a_sealed_input_pair_cannot_be_replaced_by_a_newer_capture() {
    let store = test_store();
    let first = input_pair("5", "6");
    let newer = input_pair("7", "8");
    let operation_id = quiesced_detached_input(&store, "T-sealed", &first);
    let bind = |pair: &ryeos_state::objects::WorkspaceGenerationPair| {
        store
            .lock()
            .unwrap()
            .runtime_db
            .bind_runtime_workspace_input_generation(&operation_id, pair)
    };
    // Control: binding the same pair again is accepted.
    bind(&first).unwrap();
    let error = bind(&newer).unwrap_err();
    assert!(
        format!("{error:#}").contains("selected a different input"),
        "{error:#}"
    );

    release_operation(&store, &operation_id);
    let error = bind(&newer).unwrap_err();
    assert!(
        format!("{error:#}").contains("is not awaiting immutable input"),
        "{error:#}"
    );

    let stored = store
        .get_runtime_action_intent(&operation_id)
        .unwrap()
        .and_then(|intent| intent.workspace_operation)
        .unwrap();
    assert_eq!(
        stored.input_snapshot_hash.as_deref(),
        Some(first.snapshot_hash.as_str())
    );
    assert_eq!(stored.input_output_capture_hash, first.output_capture_hash);
    assert_eq!(rooted(&store, &first), (true, true));
    assert_eq!(rooted(&store, &newer), (false, false));
}

const HOUR_MS: i64 = 60 * 60 * 1000;

/// An abandoned spawn: the capture released the parent's workspace and the
/// child was never created. The intent keeps rooting the captured input until
/// it is old enough to retire; the retirement then lets a sweep collect it.
#[test]
fn an_abandoned_detached_intent_is_retired_and_its_input_is_no_longer_rooted() {
    let store = test_store();
    let pair = input_pair("1", "2");
    let operation_id = quiesced_detached_input(&store, "T-never-born", &pair);
    release_operation(&store, &operation_id);
    assert!(store.get_thread("T-never-born").unwrap().is_none());
    assert_eq!(rooted(&store, &pair), (true, true), "no child yet");

    let now = lillux::time::timestamp_millis();
    let age = abandoned_detached_intent_age(None);
    // A young intent is kept: its spawn may still be running.
    let young = store.retire_abandoned_detached_intents(now, age).unwrap();
    assert!(young.retired.is_empty());
    assert_eq!(rooted(&store, &pair), (true, true), "young intent kept");

    // Past the bound it is retired, and a sweep no longer roots the input.
    let old = store
        .retire_abandoned_detached_intents(now + 2 * HOUR_MS, age)
        .unwrap();
    assert_eq!(old.retired, vec![operation_id.clone()]);
    assert!(
        store
            .get_runtime_action_intent(&operation_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        rooted(&store, &pair),
        (false, false),
        "a sweep after the retirement collects the input"
    );
    // Retiring again finds nothing.
    let again = store
        .retire_abandoned_detached_intents(now + 2 * HOUR_MS, age)
        .unwrap();
    assert!(again.retired.is_empty());
}

/// An intent whose child exists is never retired, however old: the child's
/// own authority owns its input from then on.
#[test]
fn an_old_detached_intent_with_a_child_is_not_retired() {
    let store = test_store();
    let pair = input_pair("3", "4");
    let operation_id = quiesced_detached_input(&store, "T-born", &pair);
    release_operation(&store, &operation_id);
    birth_detached_child(&store, "T-born", Some(pair.clone()));
    let report = store
        .retire_abandoned_detached_intents(
            lillux::time::timestamp_millis() + 48 * HOUR_MS,
            abandoned_detached_intent_age(None),
        )
        .unwrap();
    assert!(report.retired.is_empty());
    assert!(
        store
            .get_runtime_action_intent(&operation_id)
            .unwrap()
            .is_some()
    );
    assert_eq!(rooted(&store, &pair), (true, true));
}

#[test]
fn the_abandoned_intent_age_defaults_and_clamps() {
    use std::time::Duration;
    assert_eq!(
        abandoned_detached_intent_age(None),
        Duration::from_secs(3600)
    );
    assert_eq!(
        abandoned_detached_intent_age(Some(Duration::from_secs(60))),
        Duration::from_secs(60)
    );
    assert_eq!(
        abandoned_detached_intent_age(Some(Duration::from_secs(10 * 24 * 3600))),
        Duration::from_secs(24 * 3600)
    );
}

fn captured_policy() -> ryeos_state::objects::CapturedThreadHistoryPolicy {
    use ryeos_state::objects::{
        CapturedEffectiveTrustClass, CapturedItemTrustClass, CapturedNodeHistoryPolicyProvenance,
        CapturedPolicyProvenance, CapturedThreadHistoryPolicy, ThreadHistoryRetention,
    };
    let hash = "a".repeat(64);
    CapturedThreadHistoryPolicy {
        retention: ThreadHistoryRetention::TerminalFor { seconds: 60 },
        canonical_item_ref: "directive:test".to_string(),
        item_content_hash: hash.clone(),
        item_signer_fingerprint: Some(hash.clone()),
        item_trust_class: CapturedItemTrustClass::Trusted,
        kind_schema_content_hash: hash,
        resolved_from: CapturedPolicyProvenance::ItemAuthored {
            composed_path: "history".to_string(),
            requested_seconds: 60,
            effective_trust_class: CapturedEffectiveTrustClass::TrustedBundle,
            minimum_clamp: None,
            node_policy: CapturedNodeHistoryPolicyProvenance::test_policy(),
        },
    }
}

fn stored_input_pair(
    cas: &lillux::CasStore,
    owner: &str,
) -> ryeos_state::objects::WorkspaceGenerationPair {
    use ryeos_state::objects::thread_snapshot::{ThreadSnapshotBuilder, ThreadStatus};
    let store_one = |name: &str| {
        let snapshot = ThreadSnapshotBuilder::new(
            name,
            name,
            "directive",
            "directive:test",
            "directive-runtime",
        )
        .captured_history_policy(Some(captured_policy()))
        .status(ThreadStatus::Completed)
        .created_at("2026-01-01T00:00:00Z".to_string())
        .updated_at("2026-01-01T00:00:00Z".to_string())
        .finished_at(Some("2026-01-01T00:00:00Z".to_string()))
        .build();
        cas.store_object(&snapshot.to_value()).unwrap()
    };
    ryeos_state::objects::WorkspaceGenerationPair {
        snapshot_hash: store_one(&format!("{owner}-snapshot")),
        output_capture_hash: Some(store_one(&format!("{owner}-capture"))),
    }
}

/// A real sweep over real objects, with the roots the production path
/// reports: the retired abandoned intent's input is deleted, and the input of
/// a child that exists is kept. The kept pair is the positive control: a sweep
/// that deleted everything would fail it.
#[test]
fn a_sweep_after_retiring_an_abandoned_intent_deletes_its_input_and_keeps_a_born_childs() {
    let app_root = tempdir().expect("tempdir").keep();
    let identity =
        ryeos_node_runtime::identity::NodeIdentity::create(&app_root.join("node-key.pem"))
            .expect("test node identity");
    let signer: Arc<dyn Signer> = Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_string(),
        identity.verifying_key().clone(),
    );
    let sweep_trust = head_trust.clone();
    let node = TestStateStore::open(&app_root, signer, Arc::new(head_trust)).expect("store");
    let store = node.store();
    let state_dir = TestStateStore::runtime_state_dir(&app_root);
    let cas = lillux::CasStore::new(state_dir.join("objects"));
    let abandoned = stored_input_pair(&cas, "abandoned");
    let kept = stored_input_pair(&cas, "kept");
    let path =
        |hash: &str| lillux::shard_path(&state_dir.join("objects"), "objects", hash, ".json");
    for hash in [
        &abandoned.snapshot_hash,
        abandoned.output_capture_hash.as_ref().unwrap(),
        &kept.snapshot_hash,
        kept.output_capture_hash.as_ref().unwrap(),
    ] {
        assert!(path(hash).is_file(), "stored {hash}");
    }

    let abandoned_op = quiesced_detached_input(store, "T-never-born", &abandoned);
    release_operation(store, &abandoned_op);
    let kept_op = quiesced_detached_input(store, "T-born", &kept);
    release_operation(store, &kept_op);
    birth_detached_child(store, "T-born", Some(kept.clone()));

    let age = abandoned_detached_intent_age(None);
    let retired = store
        .retire_abandoned_detached_intents(lillux::time::timestamp_millis() + 2 * HOUR_MS, age)
        .unwrap();
    assert_eq!(retired.retired, vec![abandoned_op]);

    // The roots the production path reports. The fixture's born child also
    // names a placeholder original snapshot that was never stored, so only the
    // roots this test stored objects for go to the sweep.
    let reported = store.active_resume_snapshot_roots().unwrap();
    assert!(reported.contains(&kept.snapshot_hash));
    assert!(reported.contains(kept.output_capture_hash.as_ref().unwrap()));
    assert!(!reported.contains(&abandoned.snapshot_hash));
    assert!(!reported.contains(abandoned.output_capture_hash.as_ref().unwrap()));
    let roots = ryeos_state::gc::AdditionalCasRoots {
        object_hashes: reported
            .into_iter()
            .filter(|hash| path(hash).is_file())
            .collect(),
        blob_hashes: Vec::new(),
    };
    ryeos_state::gc::run_gc_with_additional_roots(
        &state_dir,
        &sweep_trust,
        None,
        &ryeos_state::gc::GcParams::default(),
        &roots,
    )
    .unwrap();
    assert!(!path(&abandoned.snapshot_hash).exists());
    assert!(!path(abandoned.output_capture_hash.as_ref().unwrap()).exists());
    assert!(path(&kept.snapshot_hash).is_file());
    assert!(path(kept.output_capture_hash.as_ref().unwrap()).is_file());
}
