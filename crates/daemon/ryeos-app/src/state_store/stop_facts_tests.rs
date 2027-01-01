//! The recorded facts of a thread stop: request, fence, acknowledgement,
//! termination and unresolved effects, the bounded post-stop exemption, and
//! the inventory of every place the source reads or writes a stop.
use super::*;

const OWNER: &str = "fp:test";
const ITEM: &str = "directive:test";
const EXECUTOR: &str = "native:test";

fn new_store() -> super::test_native::TestStateStore {
    let root = tempfile::tempdir().expect("tempdir").keep();
    let identity = ryeos_node_runtime::identity::NodeIdentity::create(&root.join("node-key.pem"))
        .expect("test node identity");
    let signer: Arc<dyn Signer> = Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut trust = ryeos_state::refs::TrustStore::new();
    trust.insert(
        identity.fingerprint().to_string(),
        identity.verifying_key().clone(),
    );
    super::test_native::TestStateStore::open(&root, signer, Arc::new(trust)).expect("state store")
}

fn record(id: &str) -> NewThreadRecord {
    let hash = "a".repeat(64);
    NewThreadRecord {
        thread_id: id.to_string(),
        chain_root_id: id.to_string(),
        kind: "directive_run".to_string(),
        item_ref: ITEM.to_string(),
        executor_ref: EXECUTOR.to_string(),
        launch_mode: "wait".to_string(),
        current_site_id: "site:test".to_string(),
        origin_site_id: "site:test".to_string(),
        upstream_thread_id: None,
        requested_by: Some(OWNER.to_string()),
        backend_kind: None,
        project_root: None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        base_project_snapshot_hash: None,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
            retention: ryeos_state::objects::ThreadHistoryRetention::TerminalFor { seconds: 60 },
            canonical_item_ref: ITEM.to_string(),
            item_content_hash: hash.clone(),
            item_signer_fingerprint: Some(hash.clone()),
            item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
            kind_schema_content_hash: hash,
            resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                node_policy: ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(
                ),
            },
        }),
        owner: None,
    }
}

fn running(store: &StateStore, id: &str) {
    store.create_thread_for_test(&record(id)).unwrap();
    store
        .claim_thread_launch(id, &format!("claim-{id}"), "daemon:test")
        .unwrap();
    store.mark_thread_running(id, None).unwrap();
}

fn request(intent: StopIntent) -> StopRequest {
    StopRequest::new(
        intent,
        StopRequestOrigin::Explicit,
        StopRequester::Principal(OWNER.to_string()),
    )
}

fn event(event_type: &str, payload: Value) -> NewEventRecord {
    NewEventRecord {
        event_type: event_type.to_string(),
        storage_class: "indexed".to_string(),
        payload,
    }
}

fn tool_start(operation_id: &str) -> NewEventRecord {
    event(
        ryeos_state::event_types::TOOL_CALL_START,
        json!({"operation_id": operation_id, "tool": "tool:test/echo", "call_id": operation_id}),
    )
}

fn tool_result(operation_id: &str) -> NewEventRecord {
    event(
        ryeos_state::event_types::TOOL_CALL_RESULT,
        json!({"operation_id": operation_id, "tool": "tool:test/echo", "call_id": operation_id}),
    )
}

fn observed() -> NewEventRecord {
    event(
        ryeos_state::event_types::THREAD_STOP_OBSERVED,
        json!({"via": "sigterm"}),
    )
}

/// The thread's stop facts and exempt runtime records, in chain order.
fn stop_story(store: &StateStore, id: &str) -> Vec<(String, Value)> {
    let wanted = [
        ryeos_state::event_types::THREAD_STOP_REQUESTED,
        ryeos_state::event_types::THREAD_STOP_FENCED,
        ryeos_state::event_types::THREAD_STOP_OBSERVED,
        ryeos_state::event_types::THREAD_STOP_ACKNOWLEDGED,
        ryeos_state::event_types::THREAD_STOP_TERMINATED,
        ryeos_state::event_types::THREAD_EFFECT_UNRESOLVED,
        ryeos_state::event_types::THREAD_EFFECT_RESOLVED,
        ryeos_state::event_types::TOOL_CALL_RESULT,
        ryeos_state::event_types::THREAD_CANCELLED,
        ryeos_state::event_types::THREAD_KILLED,
    ];
    store
        .replay_events(id, Some(id), None, 4096, 16 * 1024 * 1024)
        .unwrap()
        .events
        .into_iter()
        .filter(|record| wanted.contains(&record.event_type.as_str()))
        .map(|record| (record.event_type, record.payload))
        .collect()
}

fn kinds(story: &[(String, Value)]) -> Vec<&str> {
    story.iter().map(|(kind, _)| kind.as_str()).collect()
}

fn cancelled() -> FinalizeThreadRecord {
    FinalizeThreadRecord {
        status: ThreadStatus::Cancelled.as_str().to_owned(),
        outcome_code: Some("cancelled".to_owned()),
        result_json: None,
        error_json: Some(json!({"reason": "cancelled_by_request"})),
        artifacts: Vec::new(),
        final_cost: None,
        managed_envelope: None,
        result_project_snapshot_hash: None,
        result_workspace_output_capture_hash: None,
    }
}

#[test]
fn stop_facts_are_append_only_and_ordered() {
    let store = new_store();
    running(&store, "T-order");
    store
        .request_thread_stop(
            "T-order",
            &request(StopIntent::Cancel).with_reason(Some("wrong input".into())),
        )
        .unwrap();
    let story = stop_story(&store, "T-order");
    assert_eq!(
        kinds(&story),
        ["thread_stop_requested", "thread_stop_fenced"]
    );
    assert_eq!(story[0].1["intent"], "cancel");
    assert_eq!(story[0].1["origin"], "explicit");
    assert_eq!(
        story[0].1["requested_by"],
        json!({"kind": "principal", "id": OWNER})
    );
    assert_eq!(story[0].1["reason"], "wrong input");
    assert!(story[1].1["fenced_at"].as_i64().is_some());

    store.finalize_thread("T-order", &cancelled()).unwrap();
    let story = stop_story(&store, "T-order");
    assert_eq!(
        kinds(&story),
        [
            "thread_stop_requested",
            "thread_stop_fenced",
            "thread_stop_terminated",
            "thread_cancelled",
        ],
        "the termination is committed just before the terminal event"
    );
    assert_eq!(story[2].1["status"], "cancelled");
    assert_eq!(story[2].1["kill_method"], STOP_KILL_UNOBSERVED);
    // A stop of a terminal thread records nothing.
    store
        .request_thread_stop("T-order", &request(StopIntent::Kill))
        .unwrap();
    assert_eq!(stop_story(&store, "T-order").len(), 4);
}

#[test]
fn a_kill_after_a_cancel_appends_a_second_request() {
    let store = new_store();
    running(&store, "T-kill");
    store
        .request_thread_stop("T-kill", &request(StopIntent::Cancel))
        .unwrap();
    let runtime = store
        .request_thread_stop("T-kill", &request(StopIntent::Kill))
        .unwrap();
    assert_eq!(runtime.stop_intent, Some(StopIntent::Kill));
    let story = stop_story(&store, "T-kill");
    assert_eq!(
        kinds(&story),
        [
            "thread_stop_requested",
            "thread_stop_fenced",
            "thread_stop_requested"
        ],
        "one fence, and the escalation is a second request"
    );
    assert_eq!(story[0].1["intent"], "cancel");
    assert_eq!(story[2].1["intent"], "kill");
}

#[test]
fn a_stop_request_takes_its_requester_from_the_caller_and_bounds_its_reason() {
    let store = new_store();
    running(&store, "T-who");
    let node = StopRequest::new(
        StopIntent::Cancel,
        StopRequestOrigin::GrantRevoked,
        StopRequester::Node("node:self".into()),
    );
    store.request_thread_stop("T-who", &node).unwrap();
    let parent = StopRequest::new(
        StopIntent::Kill,
        StopRequestOrigin::ParentEnd,
        StopRequester::Thread("T-parent".into()),
    );
    store.request_thread_stop("T-who", &parent).unwrap();
    let story = stop_story(&store, "T-who");
    assert_eq!(story[0].1["origin"], "grant_revoked");
    assert_eq!(
        story[0].1["requested_by"],
        json!({"kind": "node", "id": "node:self"})
    );
    assert_eq!(story[2].1["origin"], "parent_end");
    assert_eq!(
        story[2].1["requested_by"],
        json!({"kind": "thread", "id": "T-parent"})
    );
    for reason in [
        "x".repeat(MAX_STOP_REASON_BYTES + 1),
        String::new(),
        "two\nlines".to_string(),
    ] {
        assert!(
            request(StopIntent::Cancel)
                .with_reason(Some(reason))
                .validate()
                .is_err()
        );
    }
    request(StopIntent::Cancel)
        .with_reason(Some("x".repeat(MAX_STOP_REASON_BYTES)))
        .validate()
        .unwrap();
}

#[test]
fn a_second_stop_observed_is_refused() {
    let store = new_store();
    running(&store, "T-seen");
    store
        .request_thread_stop("T-seen", &request(StopIntent::Cancel))
        .unwrap();
    let first = store
        .append_events_if_thread_running("T-seen", "T-seen", &[observed()])
        .unwrap();
    assert!(first.is_some(), "the first observation is admitted");
    let second = store
        .append_events_if_thread_running("T-seen", "T-seen", &[observed()])
        .unwrap();
    assert!(second.is_none(), "a second observation is dropped");
    let story = stop_story(&store, "T-seen");
    assert_eq!(
        kinds(&story),
        [
            "thread_stop_requested",
            "thread_stop_fenced",
            "thread_stop_observed",
            "thread_stop_acknowledged",
        ]
    );
    assert_eq!(story[3].1["source"], "runtime");
    // Two in one batch are refused whole.
    running(&store, "T-twice");
    store
        .request_thread_stop("T-twice", &request(StopIntent::Cancel))
        .unwrap();
    assert!(
        store
            .append_events_if_thread_running("T-twice", "T-twice", &[observed(), observed()])
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_stop_observed_before_any_stop_is_refused() {
    let store = new_store();
    running(&store, "T-early");
    assert!(
        store
            .append_events_if_thread_running("T-early", "T-early", &[observed()])
            .is_err()
    );
}

#[test]
fn a_tool_result_with_no_recorded_start_is_refused() {
    let store = new_store();
    running(&store, "T-tool");
    store
        .append_events_if_thread_running("T-tool", "T-tool", &[tool_start("op-open")])
        .unwrap()
        .unwrap();
    store
        .request_thread_stop("T-tool", &request(StopIntent::Cancel))
        .unwrap();
    assert!(
        store
            .append_events_if_thread_running("T-tool", "T-tool", &[tool_result("op-never")])
            .unwrap()
            .is_none(),
        "a result for a call that never started is dropped"
    );
    assert!(
        store
            .append_events_if_thread_running(
                "T-tool",
                "T-tool",
                &[tool_result("op-open"), tool_result("op-open")],
            )
            .unwrap()
            .is_none(),
        "two results for one call are dropped whole"
    );
    assert!(
        store
            .append_events_if_thread_running(
                "T-tool",
                "T-tool",
                &[event(ryeos_state::event_types::COGNITION_OUT, json!({}))],
            )
            .unwrap()
            .is_none(),
        "any other record stays dropped"
    );
    store
        .append_events_if_thread_running("T-tool", "T-tool", &[tool_result("op-open")])
        .unwrap()
        .expect("the open call's one result is admitted");
    assert!(
        store
            .append_events_if_thread_running("T-tool", "T-tool", &[tool_result("op-open")])
            .unwrap()
            .is_none(),
        "a closed call admits no second result"
    );
}

#[test]
fn nothing_is_accepted_after_termination() {
    let store = new_store();
    running(&store, "T-done");
    store
        .append_events_if_thread_running("T-done", "T-done", &[tool_start("op-late")])
        .unwrap()
        .unwrap();
    store
        .request_thread_stop("T-done", &request(StopIntent::Cancel))
        .unwrap();
    store.finalize_thread("T-done", &cancelled()).unwrap();
    for batch in [vec![observed()], vec![tool_result("op-late")]] {
        assert!(
            store
                .append_events_if_thread_running("T-done", "T-done", &batch)
                .unwrap()
                .is_none()
        );
    }
    let story = stop_story(&store, "T-done");
    assert!(!kinds(&story).contains(&"thread_stop_observed"));
    assert!(!kinds(&story).contains(&"tool_call_result"));
}

#[test]
fn a_tool_call_open_at_termination_is_unresolved_and_its_late_result_resolves_it() {
    let store = new_store();
    running(&store, "T-open");
    store
        .append_events_if_thread_running(
            "T-open",
            "T-open",
            &[tool_start("op-a"), tool_start("op-b"), tool_result("op-b")],
        )
        .unwrap()
        .unwrap();
    store
        .request_thread_stop("T-open", &request(StopIntent::Cancel))
        .unwrap();
    store.finalize_thread("T-open", &cancelled()).unwrap();
    let story = stop_story(&store, "T-open");
    let unresolved: Vec<&Value> = story
        .iter()
        .filter(|(kind, _)| kind == "thread_effect_unresolved")
        .map(|(_, payload)| payload)
        .collect();
    assert_eq!(
        unresolved,
        [&json!({"subsystem": "tool_call", "record_id": "op-a", "kind": "open_call"})],
        "only the call with a start and no result is unresolved, named by id"
    );
    let resolved = store
        .record_late_tool_results(
            "T-open",
            "T-open",
            &[(
                ryeos_state::event_types::TOOL_CALL_RESULT.to_string(),
                json!({"operation_id": "op-a"}),
            )],
        )
        .unwrap();
    assert_eq!(resolved.len(), 1);
    assert_eq!(
        resolved[0].payload,
        json!({"subsystem": "tool_call", "record_id": "op-a", "outcome": "result_after_termination"})
    );
    // A repeat resolves nothing more, and the result itself is not written.
    assert!(
        store
            .record_late_tool_results(
                "T-open",
                "T-open",
                &[(
                    ryeos_state::event_types::TOOL_CALL_RESULT.to_string(),
                    json!({"operation_id": "op-a"}),
                )],
            )
            .unwrap()
            .is_empty()
    );
    let story = stop_story(&store, "T-open");
    assert_eq!(
        story
            .iter()
            .filter(
                |(kind, payload)| kind == "tool_call_result" && payload["operation_id"] == "op-a"
            )
            .count(),
        0
    );
}

#[test]
fn an_unsettled_sigkill_writes_termination_only_when_settled() {
    let store = new_store();
    running(&store, "T-unsettled");
    store
        .request_thread_stop("T-unsettled", &request(StopIntent::Kill))
        .unwrap();
    store.mark_stop_kill_in_flight("T-unsettled").unwrap();
    let written = store
        .record_stop_kill_method("T-unsettled", crate::process::SIGKILL_DELIVERED_UNSETTLED)
        .unwrap();
    assert!(written.is_empty(), "no termination before settlement");
    assert!(!kinds(&stop_story(&store, "T-unsettled")).contains(&"thread_stop_terminated"));
    // Recovery finalizes the thread once the group is gone.
    store.finalize_thread("T-unsettled", &cancelled()).unwrap();
    let story = stop_story(&store, "T-unsettled");
    let terminated = story
        .iter()
        .find(|(kind, _)| kind == "thread_stop_terminated")
        .expect("termination written at settlement");
    assert_eq!(terminated.1["status"], "killed");
    assert_eq!(
        terminated.1["kill_method"],
        crate::process::SIGKILL_DELIVERED_UNSETTLED
    );
}

#[test]
fn a_kill_still_running_at_finalization_writes_the_termination_itself() {
    let store = new_store();
    running(&store, "T-race");
    store
        .request_thread_stop("T-race", &request(StopIntent::Cancel))
        .unwrap();
    store.mark_stop_kill_in_flight("T-race").unwrap();
    store.finalize_thread("T-race", &cancelled()).unwrap();
    assert!(!kinds(&stop_story(&store, "T-race")).contains(&"thread_stop_terminated"));
    let written = store
        .record_stop_kill_method("T-race", "scope_graceful")
        .unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].payload["kill_method"], "scope_graceful");
    assert_eq!(written[0].payload["status"], "cancelled");
    // Once only.
    assert!(
        store
            .record_stop_kill_method("T-race", "scope_graceful")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_runtime_that_never_acknowledges_has_no_ack_fact() {
    let store = new_store();
    running(&store, "T-silent");
    store
        .request_thread_stop("T-silent", &request(StopIntent::Cancel))
        .unwrap();
    store.finalize_thread("T-silent", &cancelled()).unwrap();
    assert!(!kinds(&stop_story(&store, "T-silent")).contains(&"thread_stop_acknowledged"));
    // An acknowledgement after termination is not recorded either.
    assert!(
        store
            .acknowledge_thread_stop("T-silent", StopAckSource::CommandClaim)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_claimed_stop_command_acknowledges_once_per_source() {
    let store = new_store();
    running(&store, "T-claim");
    assert!(
        store
            .acknowledge_thread_stop("T-claim", StopAckSource::CommandClaim)
            .unwrap()
            .is_empty(),
        "no fence, no acknowledgement"
    );
    store
        .request_thread_stop("T-claim", &request(StopIntent::Cancel))
        .unwrap();
    assert_eq!(
        store
            .acknowledge_thread_stop("T-claim", StopAckSource::CommandClaim)
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .acknowledge_thread_stop("T-claim", StopAckSource::CommandClaim)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_two_added_fence_checks_refuse_after_the_stop() {
    let store = new_store();
    running(&store, "T-fence");
    crate::callback_token::refuse_callback_admission_after_stop(&store, "T-fence").unwrap();
    store
        .request_thread_stop("T-fence", &request(StopIntent::Cancel))
        .unwrap();
    let error =
        crate::callback_token::refuse_callback_admission_after_stop(&store, "T-fence").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("callback admission refused after cancel")
    );
    let error = store
        .reserve_runtime_action_intent(
            &"c".repeat(64),
            "T-fence",
            runtime_db::RuntimeActionMode::Detached,
            &"d".repeat(64),
            "T-fence-child",
            None,
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("runtime action reservation refused after cancel"),
        "{error:#}"
    );
}

// ── Inventory of every place the source reads or writes a stop ─────────────

/// Every function in the daemon's state and executor sources that reads or
/// writes a thread's stop (`stop_intent` or `stop_requested_at_ms`), with what
/// it does with it:
/// - `admission`: refuses new work once the stop's fence is up;
/// - `stop`: writes the stop or carries it out;
/// - `settle`: settles or finalizes a stopped thread;
/// - `read`: reads the stop to report it or to decide something else.
///
/// The list is checked against a scan of the sources, so a new place that
/// reads or writes the stop fails here until it is named and classified.
const STOP_SITES: &[(&str, &str, &str)] = &[
    ("app:cascade.rs", "launch_lineage_stopped", "read"),
    (
        "app:callback_token.rs",
        "refuse_callback_admission_after_stop",
        "admission",
    ),
    ("app:runtime_db.rs", "attach_process_with_mode", "admission"),
    (
        "app:runtime_db.rs",
        "authorize_workspace_binding",
        "admission",
    ),
    (
        "app:runtime_db.rs",
        "bind_thread_process_scope",
        "admission",
    ),
    (
        "app:runtime_db.rs",
        "fence_thread_process_scope_recovery",
        "stop",
    ),
    ("app:runtime_db.rs", "get_runtime_info", "read"),
    (
        "app:runtime_db.rs",
        "record_child_link_with_options",
        "stop",
    ),
    (
        "app:runtime_db.rs",
        "remove_orphaned_continuation_seed",
        "read",
    ),
    (
        "app:runtime_db.rs",
        "remove_seeded_continuation_runtime",
        "read",
    ),
    (
        "app:runtime_db.rs",
        "reserve_thread_process_scope",
        "admission",
    ),
    ("app:runtime_db.rs", "runtime_schema_spec", "read"),
    ("app:runtime_db.rs", "runtime_schema_sql", "read"),
    (
        "app:runtime_db.rs",
        "seed_continuation_runtime",
        "admission",
    ),
    ("app:runtime_db.rs", "validate", "stop"),
    (
        "app:runtime_db/external_execution.rs",
        "direct_owner_is_contactable",
        "admission",
    ),
    (
        "app:runtime_db/external_execution/channel.rs",
        "external_direct_finalization_output",
        "settle",
    ),
    (
        "app:runtime_db/external_execution/channel.rs",
        "external_direct_settled_owner_output",
        "settle",
    ),
    (
        "app:runtime_db/restored_verifier_attempt.rs",
        "require_current_callback_launch",
        "admission",
    ),
    (
        "app:runtime_db/scoped_child_attempt.rs",
        "attach_scoped_child_process",
        "admission",
    ),
    (
        "app:runtime_db/scoped_child_attempt.rs",
        "bind_scoped_child_scope",
        "admission",
    ),
    (
        "app:runtime_db/scoped_child_attempt.rs",
        "complete_scoped_child_input_operation",
        "admission",
    ),
    (
        "app:runtime_db/scoped_child_attempt.rs",
        "permit_scoped_child_release",
        "admission",
    ),
    (
        "app:runtime_db/scoped_child_attempt.rs",
        "record_scoped_child_natural_empty",
        "settle",
    ),
    (
        "app:runtime_db/scoped_child_attempt.rs",
        "reserve_scoped_child_attempt",
        "admission",
    ),
    (
        "app:runtime_db/scoped_child_attempt.rs",
        "reserve_scoped_child_input_operation",
        "admission",
    ),
    (
        "app:scoped_producer_stop.rs",
        "stop_scoped_producer_for_root",
        "stop",
    ),
    (
        "app:state_store/commands_windows.rs",
        "record_child_link_locked",
        "stop",
    ),
    (
        "app:state_store/continuation.rs",
        "create_running_continuation_successor",
        "admission",
    ),
    (
        "app:state_store/events.rs",
        "append_events_if_thread_running_inner",
        "admission",
    ),
    (
        "app:state_store/events.rs",
        "append_launch_attempt_events",
        "admission",
    ),
    (
        "app:state_store/follow.rs",
        "parent_admits_child_locked",
        "admission",
    ),
    (
        "app:state_store/in_process_handlers.rs",
        "link_in_process_chain_member_locked",
        "read",
    ),
    (
        "app:state_store/in_process_handlers.rs",
        "replay_in_process_chain_member_link_locked",
        "read",
    ),
    (
        "app:state_store/process_attachment.rs",
        "authorize_attached_process_release",
        "admission",
    ),
    (
        "app:state_store/process_attachment.rs",
        "ensure_running_runtime_mutation_allowed",
        "admission",
    ),
    (
        "app:state_store/process_attachment.rs",
        "ensure_runtime_callback_mutation_allowed",
        "admission",
    ),
    (
        "app:state_store/process_attachment.rs",
        "request_thread_stop_if_admission_open",
        "stop",
    ),
    (
        "app:state_store/publications.rs",
        "publish_project_observation",
        "admission",
    ),
    (
        "app:state_store/runtime_actions.rs",
        "append_completed_hook_outcome",
        "admission",
    ),
    (
        "app:state_store/runtime_actions.rs",
        "refuse_new_runtime_action_after_stop",
        "admission",
    ),
    (
        "app:state_store/scoped_child.rs",
        "ensure_scoped_child_root_running_locked",
        "admission",
    ),
    (
        "app:state_store/seat_leases.rs",
        "append_seat_pair_if_mixed_cut",
        "admission",
    ),
    (
        "app:state_store/seat_leases.rs",
        "running_append_snapshot",
        "admission",
    ),
    (
        "app:state_store/seat_leases.rs",
        "stop_intent_clear",
        "read",
    ),
    (
        "app:state_store/seat_leases.rs",
        "with_exact_seat_cut",
        "admission",
    ),
    (
        "app:state_store/stop_facts/requests.rs",
        "record_merged_stop_locked",
        "stop",
    ),
    (
        "app:state_store/stop_facts/requests.rs",
        "request_thread_stop_recorded",
        "stop",
    ),
    (
        "app:state_store/stop_facts/requests.rs",
        "stop_window_is_open",
        "admission",
    ),
    (
        "app:state_store/thread_finalize.rs",
        "finalize_if_nonterminal",
        "settle",
    ),
    (
        "app:state_store/thread_finalize.rs",
        "finalize_if_nonterminal_owned",
        "settle",
    ),
    (
        "app:state_store/thread_finalize.rs",
        "finalize_thread_with_rows",
        "settle",
    ),
    (
        "app:state_store/thread_finalize.rs",
        "mark_thread_running_with_events",
        "admission",
    ),
    (
        "app:state_store/thread_queries.rs",
        "publish_state_anchor",
        "admission",
    ),
    (
        "app:state_store/workspaces.rs",
        "attach_workspace_creator",
        "admission",
    ),
    ("app:thread_stop.rs", "stop_thread", "stop"),
    (
        "executor:execution/launch.rs",
        "attached_identity_launch_blocker",
        "admission",
    ),
    (
        "executor:execution/process_attachment.rs",
        "finalize_requested_stop_if_present",
        "settle",
    ),
    (
        "executor:execution/runner/external_direct.rs",
        "check_control",
        "read",
    ),
    (
        "executor:execution/runner/external_direct.rs",
        "drop",
        "stop",
    ),
    (
        "executor:execution/runner/external_direct.rs",
        "finish_error",
        "settle",
    ),
    (
        "executor:execution/runtime_dispatch.rs",
        "prepare_awaited_product_root",
        "admission",
    ),
    ("executor:executor.rs", "inherited_stop_terminal", "settle"),
];

const STOP_WORDS: [&str; 2] = ["stop_intent", "stop_requested_at_ms"];

/// The function a source line declares, if it declares one.
fn declared_fn(line: &str) -> Option<String> {
    let mut rest = line.trim();
    loop {
        if let Some(after) = rest.strip_prefix("pub(") {
            let close = after.find(')')?;
            rest = after[close + 1..].trim_start();
            continue;
        }
        let mut stripped = false;
        for prefix in ["pub ", "async ", "const ", "unsafe "] {
            if let Some(after) = rest.strip_prefix(prefix) {
                rest = after;
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    let rest = rest.strip_prefix("fn ")?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

fn collect_sources(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_sources(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let name = path.file_name().unwrap().to_string_lossy();
            let in_tests_dir = path
                .strip_prefix(root)
                .unwrap()
                .parent()
                .is_some_and(|parent| parent.components().any(|c| c.as_os_str() == "tests"));
            if !name.contains("test") && !in_tests_dir {
                out.push(path);
            }
        }
    }
}

/// `(crate:file, function)` of every non-test source line naming the stop.
fn scanned_stop_sites() -> BTreeSet<(String, String)> {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let roots = [
        ("app", manifest.join("src")),
        ("executor", manifest.join("../../engine/ryeos-executor/src")),
    ];
    let mut sites = BTreeSet::new();
    for (label, root) in roots {
        let mut files = Vec::new();
        collect_sources(&root, &root, &mut files);
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            let relative = file
                .strip_prefix(&root)
                .unwrap()
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let mut current = "<module>".to_owned();
            for (index, line) in lines.iter().enumerate() {
                if *line == "#[cfg(test)]"
                    && lines
                        .get(index + 1)
                        .is_some_and(|next| next.starts_with("mod ") && next.ends_with('{'))
                {
                    break;
                }
                if let Some(name) = declared_fn(line) {
                    current = name;
                }
                if line.trim().starts_with("//") {
                    continue;
                }
                if STOP_WORDS.iter().any(|word| line.contains(word)) {
                    sites.insert((format!("{label}:{relative}"), current.clone()));
                }
            }
        }
    }
    sites
}

#[test]
fn every_admission_site_refuses_after_the_fence() {
    let listed: BTreeSet<(String, String)> = STOP_SITES
        .iter()
        .map(|(file, function, _)| ((*file).to_owned(), (*function).to_owned()))
        .collect();
    assert_eq!(listed.len(), STOP_SITES.len(), "a site is listed twice");
    let scanned = scanned_stop_sites();
    let unlisted: Vec<_> = scanned.difference(&listed).collect();
    let gone: Vec<_> = listed.difference(&scanned).collect();
    assert!(
        unlisted.is_empty() && gone.is_empty(),
        "the stop sites changed: name and classify each new one, drop each removed one\n\
         unlisted: {unlisted:#?}\nno longer in the source: {gone:#?}"
    );
    for (_, _, role) in STOP_SITES {
        assert!(
            matches!(*role, "admission" | "stop" | "settle" | "read"),
            "unknown role `{role}`"
        );
    }
    // The two checks this inventory closed are admission sites.
    for site in [
        (
            "app:state_store/runtime_actions.rs",
            "refuse_new_runtime_action_after_stop",
        ),
        (
            "app:callback_token.rs",
            "refuse_callback_admission_after_stop",
        ),
    ] {
        assert!(
            STOP_SITES
                .iter()
                .any(|(file, function, role)| (*file, *function) == site && *role == "admission"),
            "{site:?} is not listed as an admission site"
        );
    }
}

#[test]
fn a_session_cancel_answer_is_an_acknowledgement() {
    let store = new_store();
    running(&store, "T-session");
    let answer = || {
        anyhow::Error::new(crate::persistent_session::PersistentSessionCancelAnswered)
            .context("persistent-session request was cancelled")
    };
    assert!(
        crate::thread_stop::record_session_cancel_answer(&store, "T-session", &answer()).is_empty(),
        "a cancel that is not a stop records nothing"
    );
    store
        .request_thread_stop("T-session", &request(StopIntent::Cancel))
        .unwrap();
    assert!(
        crate::thread_stop::record_session_cancel_answer(
            &store,
            "T-session",
            &anyhow!("persistent-session worker error: boom"),
        )
        .is_empty(),
        "an ordinary worker error is no answer"
    );
    let facts = crate::thread_stop::record_session_cancel_answer(&store, "T-session", &answer());
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].event_type, "thread_stop_acknowledged");
    assert_eq!(facts[0].payload["source"], "session_cancel");
    assert!(
        crate::thread_stop::record_session_cancel_answer(&store, "T-session", &answer()).is_empty(),
        "once per source"
    );
}

#[test]
fn a_child_born_under_a_stopped_parent_records_an_inherited_request() {
    let store = new_store();
    running(&store, "T-inherit-parent");
    store
        .request_thread_stop("T-inherit-parent", &request(StopIntent::Kill))
        .unwrap();
    running(&store, "T-inherit-child");
    let inherited = store
        .record_child_link("T-inherit-parent", "T-inherit-child", "dispatch")
        .unwrap();
    assert_eq!(inherited, Some(StopIntent::Kill));
    let story = stop_story(&store, "T-inherit-child");
    assert_eq!(
        kinds(&story),
        ["thread_stop_requested", "thread_stop_fenced"]
    );
    assert_eq!(story[0].1["origin"], "inherited");
    assert_eq!(story[0].1["intent"], "kill");
    assert_eq!(
        story[0].1["requested_by"],
        json!({"kind": "thread", "id": "T-inherit-parent"})
    );
    // An exact replay of the link records nothing more.
    store
        .record_child_link("T-inherit-parent", "T-inherit-child", "dispatch")
        .unwrap();
    assert_eq!(stop_story(&store, "T-inherit-child").len(), 2);
}

#[test]
fn a_stop_that_left_nothing_unknown_records_no_unresolved_fact() {
    let store = new_store();
    running(&store, "T-nothing-open");
    store
        .request_thread_stop("T-nothing-open", &request(StopIntent::Cancel))
        .unwrap();
    store
        .finalize_thread("T-nothing-open", &cancelled())
        .unwrap();
    let story = stop_story(&store, "T-nothing-open");
    assert!(
        story
            .iter()
            .all(|(kind, _)| kind != "thread_effect_unresolved"),
        "{story:?}"
    );
    assert!(
        story
            .iter()
            .any(|(kind, _)| kind == "thread_stop_terminated")
    );
}

#[test]
fn a_settled_child_launch_resolves_its_unresolved_effect() {
    let store = new_store();
    running(&store, "T-launch-parent");
    running(&store, "T-launch-child");
    store
        .record_child_link("T-launch-parent", "T-launch-child", "dispatch")
        .unwrap();
    store
        .request_thread_stop("T-launch-parent", &request(StopIntent::Cancel))
        .unwrap();
    store
        .finalize_thread("T-launch-parent", &cancelled())
        .unwrap();
    let story = stop_story(&store, "T-launch-parent");
    assert!(
        story
            .iter()
            .any(|(kind, payload)| kind == "thread_effect_unresolved"
                && *payload
                    == json!({
                        "subsystem": "child_launch",
                        "record_id": "T-launch-child",
                        "kind": "admitted_unsettled",
                    })),
        "{story:?}"
    );
    // The child ends on its own; its link settles, closing the effect.
    let mut completed = cancelled();
    completed.status = ThreadStatus::Completed.as_str().to_owned();
    completed.outcome_code = Some("completed".to_owned());
    completed.error_json = None;
    completed.result_json = Some(json!({"ok": true}));
    store.finalize_thread("T-launch-child", &completed).unwrap();
    let story = stop_story(&store, "T-launch-parent");
    assert!(
        story
            .iter()
            .any(|(kind, payload)| kind == "thread_effect_resolved"
                && *payload
                    == json!({
                        "subsystem": "child_launch",
                        "record_id": "T-launch-child",
                        "outcome": "settled",
                    })),
        "{story:?}"
    );
}
