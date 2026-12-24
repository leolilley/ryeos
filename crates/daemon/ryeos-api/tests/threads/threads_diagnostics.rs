//! `threads/diagnostics` serves the reason a launch ended in `engine_error`.
//! The thread's own terminal error holds just the code and the step, so the
//! owner's thread read never carries the reason. Who may read the reason (a
//! holder of the capability at scope any, the item declaring no owner) is
//! tested through the real route by the ryeos-ui `authority_family_threads`
//! test.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::handler_context::HandlerContext;
use ryeos_api::handlers::{threads_diagnostics, threads_get};
use ryeos_app::runtime_db::ThreadFailureDiagnostics;
use ryeos_app::state::AppState;
use ryeos_app::state_store::{FinalizeThreadRecord, NewThreadRecord};
use ryeos_state::objects::{
    EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
    PinnedTerminalPublication,
};
use serde_json::{Value, json};

/// The identity a test key acts for: its digest as an identity id.
fn identity(key: &str) -> ryeos_state::principal_id::PrincipalId {
    format!("pid:v1:{}", key.strip_prefix("fp:").unwrap())
        .parse()
        .unwrap()
}

fn create_thread(state: &AppState, thread_id: &str, owner: &str) {
    let hash = "a".repeat(64);
    let base = "b".repeat(64);
    let project_authority = ExecutionProjectAuthority::pinned(
        "d".repeat(64),
        None,
        base.clone(),
        PinnedProjectRealization::Cow {
            terminal_publication: PinnedTerminalPublication::RetainResult,
        },
        EnvironmentAuthority::None,
        Vec::new(),
    )
    .unwrap();
    state
        .state_store
        .create_thread_for_test(&NewThreadRecord {
            thread_id: thread_id.to_owned(),
            chain_root_id: thread_id.to_owned(),
            kind: "tool".to_owned(),
            item_ref: "tool:test/retained".to_owned(),
            executor_ref: "native:test".to_owned(),
            backend_kind: None,
            launch_mode: "wait".to_owned(),
            current_site_id: "site:test".to_owned(),
            origin_site_id: "site:test".to_owned(),
            upstream_thread_id: None,
            requested_by: Some(owner.to_owned()),
            project_root: None,
            project_authority,
            base_project_snapshot_hash: Some(base),
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: "tool:test/retained".to_owned(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }),
            owner: Some(identity(owner)),
        })
        .unwrap();
}

fn fail_at_spawn(state: &AppState, thread_id: &str) {
    state
        .state_store
        .finalize_thread(
            thread_id,
            &FinalizeThreadRecord {
                status: "failed".to_owned(),
                outcome_code: Some("engine_error".to_owned()),
                result_json: None,
                error_json: Some(json!({ "code": "engine_error", "step": "spawn" })),
                artifacts: Vec::new(),
                final_cost: None,
                managed_envelope: None,
                result_project_snapshot_hash: None,
                result_workspace_output_capture_hash: None,
            },
        )
        .unwrap();
}

const MEMBER: &str = "fp:1111111111111111111111111111111111111111111111111111111111111111";

async fn diagnostics(state: Arc<AppState>, thread_id: &str) -> anyhow::Result<Value> {
    threads_diagnostics::handle(
        threads_diagnostics::Request {
            thread_id: thread_id.to_owned(),
        },
        state,
    )
    .await
}

#[tokio::test]
async fn the_reason_is_served_beside_the_thread_and_never_in_its_read() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    create_thread(&state, "T-fail", MEMBER);
    create_thread(&state, "T-quiet", MEMBER);
    fail_at_spawn(&state, "T-fail");
    let reason = "spawn item: subprocess launch failed: No such file or directory";
    assert_eq!(
        state
            .state_store
            .record_thread_failure_diagnostics(
                "T-fail",
                &ThreadFailureDiagnostics::new("spawn", reason),
            )
            .unwrap(),
        ryeos_app::runtime_db::FailureRecord::Written
    );
    let state = Arc::new(state);

    // The reason, or null when none was recorded.
    let answer = diagnostics(state.clone(), "T-fail").await.unwrap();
    assert_eq!(answer["thread_id"], "T-fail");
    assert_eq!(
        answer["diagnostics"],
        json!({ "schema_version": 1, "step": "spawn", "reason": reason })
    );
    let quiet = diagnostics(state.clone(), "T-quiet").await.unwrap();
    assert_eq!(quiet["diagnostics"], Value::Null);

    // A thread that does not exist is not found, and an unknown field is a
    // bad request.
    let missing = diagnostics(state.clone(), "T-none").await.unwrap_err();
    assert!(
        matches!(
            missing.downcast_ref::<ryeos_api::handler_error::HandlerError>(),
            Some(ryeos_api::handler_error::HandlerError::NotFound)
        ),
        "{missing:#}"
    );
    assert!(
        serde_json::from_value::<threads_diagnostics::Request>(
            json!({ "thread_id": "T-fail", "extra": 1 })
        )
        .is_err()
    );

    // The owner's thread read carries the code and step and not the reason.
    let read = threads_get::handle(
        threads_get::Request {
            thread_id: "T-fail".to_owned(),
            include: Vec::new(),
            event_limit: None,
        },
        HandlerContext::new(MEMBER.to_owned(), Vec::new(), true)
            .with_identity(Some(identity(MEMBER))),
        state,
    )
    .await
    .unwrap();
    let text = read.to_string();
    assert!(text.contains("engine_error"), "{text}");
    assert!(!text.contains("No such file or directory"), "{text}");
}

#[tokio::test]
async fn a_reason_recorded_before_the_thread_has_a_runtime_row_is_served_and_kept() {
    use ryeos_app::runtime_db::FailureRecord;

    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let first = "admit: the launch was refused before the thread started";
    // The failure is recorded while the thread has no runtime row yet.
    assert_eq!(
        state
            .state_store
            .record_thread_failure_diagnostics(
                "T-early",
                &ThreadFailureDiagnostics::new("admit", first),
            )
            .unwrap(),
        FailureRecord::Written
    );
    // The thread is then born and finalized as failed.
    create_thread(&state, "T-early", MEMBER);
    fail_at_spawn(&state, "T-early");
    // A later failure for the same thread does not replace the first reason.
    assert_eq!(
        state
            .state_store
            .record_thread_failure_diagnostics(
                "T-early",
                &ThreadFailureDiagnostics::new("spawn", "a later reason"),
            )
            .unwrap(),
        FailureRecord::AlreadyHeld
    );
    let state = Arc::new(state);
    let answer = diagnostics(state, "T-early").await.unwrap();
    assert_eq!(
        answer["diagnostics"],
        json!({ "schema_version": 1, "step": "admit", "reason": first })
    );
}
