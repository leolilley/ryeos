//! A pending approval through the registered `worker-executions` routes: it is
//! still there when a client reads again, a decision bound to a stale request
//! or option set is refused typed, a second decision on a decided approval is
//! refused typed, and none of the refusals reaches the worker. Every contact
//! with the worker is recorded on the root chain before it is made, so the
//! count of those records is the count of messages the worker could have
//! received.

use ryeos_api::test_support as test_state;
use ryeos_api::test_support::dedicated_session_fixtures::{
    PendingTurnFixture, create_pending_approval, project_turn_start, reserve_approval,
    seed_pending_turn_fixture_owned_by,
};
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::runtime_db::{ApprovalDecisionLostCas, DedicatedSessionApprovalRecord};
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use serde_json::{Value, json};
use std::sync::Arc;

const APPROVALS_CAP: &str = "ryeos.execute.service.worker-executions/approvals";
const RESOLVE_CAP: &str = "ryeos.execute.service.worker-executions/resolve-approval";

fn operator(state: &AppState) -> String {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .principal_id()
}

/// The owner's own signed request: resolving an approval is a fresh act.
fn context(owner: &str) -> HandlerContext {
    ryeos_api::test_support::signed_request_context(
        owner.to_owned(),
        vec![APPROVALS_CAP.to_owned(), RESOLVE_CAP.to_owned()],
        AuthorizedKeyPrincipalClass::LocalClient,
        b"approval decision",
    )
}

async fn call(
    state: &Arc<AppState>,
    owner: &str,
    endpoint: &str,
    params: Value,
) -> anyhow::Result<Value> {
    ryeos_api::test_support::call_endpoint(endpoint, params, context(owner), Arc::clone(state))
        .await
}

fn refusal(error: &anyhow::Error) -> (&str, u16) {
    match error.downcast_ref::<HandlerError>() {
        Some(HandlerError::Structured { code, status, .. }) => (code.as_str(), *status),
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

/// Fields drop in order: the application, then the Store owner that closes the
/// Store, then the directory.
struct Seeded {
    state: Arc<AppState>,
    _store_owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
    owner: String,
    root: &'static str,
    pending: PendingTurnFixture,
}

fn seeded(root: &'static str) -> Seeded {
    let (tmp, store_owner, state) = test_state::build_test_state();
    let owner = operator(&state);
    let pending = seed_pending_turn_fixture_owned_by(
        &state,
        root,
        false,
        json!(ryeos_state::objects::PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION),
        &owner,
    );
    project_turn_start(&state, root, &pending.turn_id);
    Seeded {
        state: Arc::new(state),
        owner,
        root,
        pending,
        _tmp: tmp,
        _store_owner: store_owner,
    }
}

async fn listed(seed: &Seeded) -> Vec<Value> {
    call(
        &seed.state,
        &seed.owner,
        "worker-executions.approvals",
        json!({"chain_root_id": seed.root}),
    )
    .await
    .unwrap()["approvals"]
        .as_array()
        .unwrap()
        .clone()
}

fn resolve_params(seed: &Seeded, approval: &DedicatedSessionApprovalRecord) -> Value {
    json!({
        "chain_root_id": seed.root,
        "approval_id": approval.approval_id,
        "request_digest": approval.request_digest,
        "option_set_digest": approval.option_set_digest,
        "accept": false,
    })
}

fn stored_state(seed: &Seeded, approval_id: &str) -> String {
    seed.state
        .state_store
        .dedicated_session_approval(seed.root, approval_id)
        .unwrap()
        .unwrap()
        .state
}

#[tokio::test]
async fn a_pending_approval_is_read_again_unchanged_after_a_reconnect() {
    let seed = seeded("T-approval-reconnect");
    let approval = create_pending_approval(&seed.state, seed.root, &seed.pending, "request-one");
    let first = listed(&seed).await;
    let second = listed(&seed).await;
    assert_eq!(first.len(), 1);
    assert_eq!(first, second);
    assert_eq!(first[0]["approval_id"], approval.approval_id);
    assert_eq!(first[0]["request_digest"], approval.request_digest);
    assert_eq!(first[0]["state"], "pending");
    assert_eq!(stored_state(&seed, &approval.approval_id), "pending");
}

#[tokio::test]
async fn a_decision_bound_to_a_stale_request_is_refused_typed_and_leaves_it_pending() {
    let seed = seeded("T-approval-stale-request");
    let approval = create_pending_approval(&seed.state, seed.root, &seed.pending, "request-one");
    let mut params = resolve_params(&seed, &approval);
    params["request_digest"] = json!("f".repeat(64));
    let error = call(
        &seed.state,
        &seed.owner,
        "worker-executions.resolve-approval",
        params,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal(&error), ("approval_request_stale", 409));
    assert_eq!(stored_state(&seed, &approval.approval_id), "pending");
    assert_eq!(listed(&seed).await.len(), 1);
}

#[tokio::test]
async fn a_decision_naming_another_option_set_is_refused_typed_through_the_route() {
    let seed = seeded("T-approval-option-set-route");
    let approval = create_pending_approval(&seed.state, seed.root, &seed.pending, "request-one");
    let mut params = resolve_params(&seed, &approval);
    params["option_set_digest"] = json!("e".repeat(64));
    let error = call(
        &seed.state,
        &seed.owner,
        "worker-executions.resolve-approval",
        params,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal(&error), ("approval_option_set_mismatch", 409));
    assert_eq!(stored_state(&seed, &approval.approval_id), "pending");
}

/// What the chain holds of the kinds a decision writes.
fn decision_events(seed: &Seeded) -> usize {
    let wanted = [
        "hosted_approval.decision_reserved".to_owned(),
        ryeos_state::event_types::ACT_QUEUED.to_owned(),
    ];
    seed.state
        .state_store
        .replay_events_of_types(seed.root, None, None, 50, 1 << 20, Some(&wanted))
        .unwrap()
        .events
        .len()
}

#[tokio::test]
async fn a_reason_the_thread_cannot_take_is_refused_typed_through_the_route_and_writes_nothing() {
    let seed = seeded("T-approval-reason-refused");
    let approval = create_pending_approval(&seed.state, seed.root, &seed.pending, "request-one");
    let before = decision_events(&seed);
    // The seeded thread sealed no decline block: it takes no reason. (The
    // same refusal point, with a block that takes one, is the limit: a longer
    // reason is refused there and never cut.)
    let mut params = resolve_params(&seed, &approval);
    params["reason"] = json!("use the other file");
    let error = call(
        &seed.state,
        &seed.owner,
        "worker-executions.resolve-approval",
        params,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal(&error), ("decline_reason_not_taken", 409));
    assert_eq!(stored_state(&seed, &approval.approval_id), "pending");
    assert_eq!(decision_events(&seed), before);
    // A reason on an accept is refused the same way.
    let mut params = resolve_params(&seed, &approval);
    params["accept"] = json!(true);
    params["reason"] = json!("fine");
    let error = call(
        &seed.state,
        &seed.owner,
        "worker-executions.resolve-approval",
        params,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal(&error), ("decline_reason_on_accept", 409));
    assert_eq!(stored_state(&seed, &approval.approval_id), "pending");
    assert_eq!(decision_events(&seed), before);
}

/// A hosted session whose thread sealed a decline that takes a reason of at
/// most `LIMIT` characters, with one pending approval.
const LIMIT: usize = 20;

fn seeded_with_sealed_limit(root: &'static str) -> (Seeded, DedicatedSessionApprovalRecord) {
    let (tmp, store_owner, state) = test_state::build_test_state();
    let owner = operator(&state);
    let worker_instance_id = "worker-sealed-limit";
    state
        .state_store
        .install_dedicated_session_sealing_acts(
            &state,
            root,
            &format!("W-{root}"),
            worker_instance_id,
            &owner,
            std::path::Path::new("/external-placement-test"),
            json!({
                "interrupt": {"mode": "none"},
                "followup": {"mode": "none"},
                "decline": {"reason": "in_reply", "max_chars": LIMIT}
            }),
        )
        .unwrap();
    let pending = PendingTurnFixture {
        worker_instance_id: worker_instance_id.to_owned(),
        command_payload: json!({}),
        request_digest: "d".repeat(64),
        sequence: 1,
        turn_id: "turn-seeded".to_owned(),
        result: json!({}),
    };
    let approval = create_pending_approval(&state, root, &pending, "request-one");
    (
        Seeded {
            state: Arc::new(state),
            owner,
            root,
            pending,
            _tmp: tmp,
            _store_owner: store_owner,
        },
        approval,
    )
}

#[tokio::test]
async fn a_reason_over_the_threads_sealed_limit_is_refused_and_at_it_is_taken() {
    let (seed, approval) = seeded_with_sealed_limit("T-approval-sealed-limit");
    let before = decision_events(&seed);
    // One character over the limit the thread sealed: refused typed, never cut,
    // and nothing is written.
    let mut params = resolve_params(&seed, &approval);
    params["reason"] = json!("x".repeat(LIMIT + 1));
    let error = call(
        &seed.state,
        &seed.owner,
        "worker-executions.resolve-approval",
        params,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal(&error), ("decline_reason_too_long", 400));
    assert_eq!(stored_state(&seed, &approval.approval_id), "pending");
    assert_eq!(decision_events(&seed), before);
    // At the limit the bound passes: whatever the route answers next, it is not
    // a refusal of the reason, and the decision is reserved with the reason.
    let mut params = resolve_params(&seed, &approval);
    params["reason"] = json!("x".repeat(LIMIT));
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        call(
            &seed.state,
            &seed.owner,
            "worker-executions.resolve-approval",
            params,
        ),
    )
    .await
    .expect("the route answers");
    if let Err(error) = &answer {
        let code = match error.downcast_ref::<HandlerError>() {
            Some(HandlerError::Structured { code, .. }) => code.as_str(),
            _ => "",
        };
        assert!(
            !code.starts_with("decline_reason"),
            "a reason at the limit was refused: {error:#}"
        );
    }
    assert!(decision_events(&seed) > before, "{answer:?}");
}

#[tokio::test]
async fn a_second_decision_on_a_decided_approval_is_refused_typed_and_reaches_no_worker() {
    let seed = seeded("T-approval-decided-once");
    let decided = reserve_approval(&seed.state, seed.root, &seed.pending, "request-one");
    assert_eq!(
        stored_state(&seed, &decided.approval_id),
        "decision_reserved"
    );
    let approval = seed
        .state
        .state_store
        .dedicated_session_approval(seed.root, &decided.approval_id)
        .unwrap()
        .unwrap();
    // A reconnecting client no longer sees it as pending.
    assert!(listed(&seed).await.is_empty());
    let error = call(
        &seed.state,
        &seed.owner,
        "worker-executions.resolve-approval",
        resolve_params(&seed, &approval),
    )
    .await
    .unwrap_err();
    assert_eq!(refusal(&error), ("approval_not_pending", 409));
    // The refusal came before any contact with the worker: the approval is
    // still exactly where the first decision left it.
    assert_eq!(
        stored_state(&seed, &decided.approval_id),
        "decision_reserved"
    );
    // The store's own compare and set refuses a second reservation by type.
    let again = seed
        .state
        .state_store
        .reserve_dedicated_session_approval_decision(
            seed.root,
            &decided.approval_id,
            1,
            &decided.request_digest,
            "fp:test-operator",
            &json!({"kind": "approval_decision"}),
            &"d".repeat(64),
            "reservation-again",
        )
        .unwrap_err();
    assert!(again.downcast_ref::<ApprovalDecisionLostCas>().is_some());
}

/// How many times the daemon recorded that it was about to contact the worker
/// with a decision. The record is appended before the contact, so a contact
/// without a record is not possible.
fn contacts_recorded(seed: &Seeded) -> usize {
    seed.state
        .state_store
        .replay_events_of_types(
            seed.root,
            None,
            None,
            1000,
            16 * 1024 * 1024,
            Some(&["hosted_approval.delivery_contacting".to_owned()]),
        )
        .unwrap()
        .events
        .len()
}

#[tokio::test]
async fn a_reconnect_and_every_refusal_send_the_worker_nothing() {
    let seed = seeded("T-approval-no-resend");
    let approval = create_pending_approval(&seed.state, seed.root, &seed.pending, "request-one");
    assert_eq!(contacts_recorded(&seed), 0);
    // A client reads, reconnects and reads again.
    let _ = listed(&seed).await;
    let _ = listed(&seed).await;
    // A decision on a stale request, and on another option set, is refused.
    for (field, value) in [
        ("request_digest", "f".repeat(64)),
        ("option_set_digest", "e".repeat(64)),
    ] {
        let mut params = resolve_params(&seed, &approval);
        params[field] = json!(value);
        call(
            &seed.state,
            &seed.owner,
            "worker-executions.resolve-approval",
            params,
        )
        .await
        .unwrap_err();
    }
    assert_eq!(
        contacts_recorded(&seed),
        0,
        "nothing the client did before deciding reached the worker"
    );
    assert_eq!(stored_state(&seed, &approval.approval_id), "pending");
}

#[tokio::test]
async fn a_second_decision_after_the_first_adds_no_contact() {
    let seed = seeded("T-approval-no-second-contact");
    let approval = create_pending_approval(&seed.state, seed.root, &seed.pending, "request-one");
    // The first decision reaches the point of contact: its record is written
    // before the worker is addressed. The fixture's session has no attached
    // worker, so the contact itself fails; the count is what is asked here.
    let _ = call(
        &seed.state,
        &seed.owner,
        "worker-executions.resolve-approval",
        resolve_params(&seed, &approval),
    )
    .await;
    let after_first = contacts_recorded(&seed);
    assert_eq!(after_first, 1, "the counter sees a decision's contact");
    // A reconnecting client reads again and decides again; the approval is no
    // longer pending, so the second decision is refused before any contact.
    let _ = listed(&seed).await;
    let error = call(
        &seed.state,
        &seed.owner,
        "worker-executions.resolve-approval",
        resolve_params(&seed, &approval),
    )
    .await
    .unwrap_err();
    assert_eq!(refusal(&error), ("approval_not_pending", 409));
    assert_eq!(
        contacts_recorded(&seed),
        after_first,
        "the second decision added no message to the worker"
    );
}
