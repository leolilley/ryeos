//! A dedicated session and its handoff operations are owned through their
//! placement thread's birth stamp: every key of the stamped identity owns
//! them, another identity is refused as if the session were absent, and a
//! session whose thread carries no stamp is owned by nobody.

use ryeos_api::test_support as test_state;
use ryeos_api::test_support::dedicated_session_fixtures::{
    project_turn_start, root_thread, seed_pending_turn_fixture_stamped,
};
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_app::worker_handoff::{WorkerHandoffJobRole, WorkerSessionHandoffJobOperation};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_state::principal_id::PrincipalId;
use serde_json::{Value, json};
use std::sync::Arc;

const APPROVALS_CAP: &str = "ryeos.execute.service.worker-executions/approvals";
const SECOND_KEY: &str = "fp:5ec0d5ec0d5ec0d5ec0d5ec0d5ec0d5ec0d5ec0d5ec0d5ec0d5ec0d5ec0d5ec0";
const OTHER_IDENTITY: &str =
    "pid:v1:0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";

fn operator(state: &AppState) -> String {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .principal_id()
}

fn owner_of(state: &AppState, key: &str) -> PrincipalId {
    state.engine.trust_store.owner_for(key).unwrap().principal
}

fn other_identity() -> PrincipalId {
    OTHER_IDENTITY.parse().unwrap()
}

fn context(key: &str, identity: Option<PrincipalId>) -> HandlerContext {
    context_holding(key, identity, APPROVALS_CAP)
}

fn context_holding(key: &str, identity: Option<PrincipalId>, cap: &str) -> HandlerContext {
    HandlerContext::new_with_authority(
        key.to_owned(),
        vec![cap.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
    .with_identity(identity)
}

async fn approvals(
    state: &Arc<AppState>,
    ctx: HandlerContext,
    root: &str,
) -> anyhow::Result<Value> {
    ryeos_api::test_support::call_endpoint(
        "worker-executions.approvals",
        json!({"chain_root_id": root}),
        ctx,
        Arc::clone(state),
    )
    .await
}

fn is_not_found(result: anyhow::Result<Value>) -> bool {
    matches!(
        result
            .as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<HandlerError>()),
        Some(HandlerError::NotFound)
    )
}

/// Fields drop in order: the application, then the Store owner that closes
/// the Store, then the directory.
struct Seeded {
    state: Arc<AppState>,
    _store_owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

const ROOT: &str = "T-session-owner";

fn seeded(stamped: bool) -> Seeded {
    let (tmp, store_owner, state) = test_state::build_test_state();
    let key = operator(&state);
    let stamp = stamped.then(|| owner_of(&state, &key));
    let pending = seed_pending_turn_fixture_stamped(
        &state,
        ROOT,
        false,
        json!(ryeos_state::objects::PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION),
        &key,
        stamp,
    );
    project_turn_start(&state, ROOT, &pending.turn_id);
    Seeded {
        state: Arc::new(state),
        _store_owner: store_owner,
        _tmp: tmp,
    }
}

#[test]
fn every_key_of_the_stamped_identity_owns_the_session_and_another_identity_does_not() {
    let seed = seeded(true);
    let (state, root) = (Arc::clone(&seed.state), ROOT);
    let key = operator(&state);
    let owner = owner_of(&state, &key);
    let session = state.state_store.dedicated_session(root).unwrap().unwrap();
    let stamp = ryeos_app::record_owner::session_owner(&state, &session).unwrap();
    assert_eq!(stamp.as_ref(), Some(&owner));

    let trust = &state.engine.trust_store;
    assert!(context(&key, Some(owner.clone())).is_owner(trust, stamp.as_ref()));
    assert!(context(SECOND_KEY, Some(owner)).is_owner(trust, stamp.as_ref()));
    assert!(!context(SECOND_KEY, Some(other_identity())).is_owner(trust, stamp.as_ref()));
}

#[tokio::test]
async fn the_session_routes_answer_its_identity_and_refuse_another_as_absent() {
    let seed = seeded(true);
    let (state, root) = (Arc::clone(&seed.state), ROOT);
    let key = operator(&state);
    let owner = owner_of(&state, &key);

    approvals(&state, context(&key, Some(owner)), root)
        .await
        .expect("the stamped identity reads its session");
    approvals(&state, context(&key, None), root)
        .await
        .expect("a key with no stated identity owns by its key's identity");
    assert!(is_not_found(
        approvals(&state, context(&key, Some(other_identity())), root).await
    ));
}

#[tokio::test]
async fn a_session_whose_thread_carries_no_stamp_is_owned_by_nobody() {
    let seed = seeded(false);
    let (state, root) = (Arc::clone(&seed.state), ROOT);
    let key = operator(&state);
    let owner = owner_of(&state, &key);
    let session = state.state_store.dedicated_session(root).unwrap().unwrap();
    assert_eq!(
        ryeos_app::record_owner::session_owner(&state, &session).unwrap(),
        None
    );
    assert!(is_not_found(
        approvals(&state, context(&key, Some(owner)), root).await
    ));
    assert!(is_not_found(
        approvals(&state, context(&key, None), root).await
    ));
}

fn handoff(
    role: WorkerHandoffJobRole,
    chain_root_id: &str,
    local_thread: &str,
) -> WorkerSessionHandoffJobOperation {
    let hash = |offset: usize| format!("{:064x}", 0x5e55_0000 + offset);
    let (source, successor) = match role {
        WorkerHandoffJobRole::Source => (local_thread.to_owned(), "T-handoff-remote".to_owned()),
        WorkerHandoffJobRole::Target => ("T-handoff-remote".to_owned(), local_thread.to_owned()),
    };
    let mut operation = WorkerSessionHandoffJobOperation::new(
        WorkerHandoffJobRole::Target,
        hash(1),
        hash(2),
        hash(3),
        "fp:owner".to_owned(),
        chain_root_id.to_owned(),
        "site:origin".to_owned(),
        "site:source".to_owned(),
        "site:target".to_owned(),
        source,
        successor,
        hash(4),
        hash(5),
        hash(6),
        hash(7),
        "source".to_owned(),
        "/source/project".to_owned(),
        "/target/project".to_owned(),
        hash(8),
        "credential:target".to_owned(),
        "worker:handoff-fixture/portable".to_owned(),
        None,
    )
    .unwrap();
    operation.role = role;
    operation
}

#[test]
fn a_handoff_operation_follows_the_stamp_of_its_placement_thread_here() {
    let (_tmp, _store_owner, state) = test_state::build_test_state();
    let key = operator(&state);
    let owner = owner_of(&state, &key);
    let stamped = "T-handoff-stamped";
    let unstamped = "T-handoff-unstamped";
    state
        .state_store
        .create_thread_for_test(&ryeos_app::state_store::NewThreadRecord {
            owner: Some(owner.clone()),
            ..root_thread(stamped, &key)
        })
        .unwrap();
    ryeos_app::state_store::with_legacy_unstamped_roots(|| {
        state
            .state_store
            .create_thread_for_test(&ryeos_app::state_store::NewThreadRecord {
                owner: None,
                ..root_thread(unstamped, &key)
            })
            .unwrap()
    });

    // The source node holds the source placement, the target node the
    // successor; either way the owner is that thread's stamp, through its
    // chain root's.
    for role in [WorkerHandoffJobRole::Source, WorkerHandoffJobRole::Target] {
        let operation = handoff(role, stamped, stamped);
        assert_eq!(
            ryeos_app::record_owner::handoff_owner(&state, &operation).unwrap(),
            Some(owner.clone())
        );
        let operation = handoff(role, unstamped, unstamped);
        assert_eq!(
            ryeos_app::record_owner::handoff_owner(&state, &operation).unwrap(),
            None
        );
    }
}

/// The hand-off entry judges the caller against the session's stamped owner
/// before it reads anything else: a caller whose key belongs to another
/// identity is answered as if the session did not exist, so a run is never
/// handed off by a key of a different owner. The placement's owner key is then
/// read from the source session's own record, never from the request.
#[tokio::test]
async fn a_handoff_by_a_key_of_another_identity_is_refused_as_absent() {
    let seed = seeded(true);
    let (state, root) = (Arc::clone(&seed.state), ROOT);
    let key = operator(&state);
    let request = json!({
        "chain_root_id": root,
        "manifest_ref": format!("cas:{}", "a".repeat(64)),
        "remote": "target-remote",
        "target_credential_profile_id": "profile-target",
        "preflight_id": "preflight-1",
    });
    let result = ryeos_api::test_support::call_endpoint(
        "worker-executions.handoff",
        request,
        context_holding(
            &key,
            Some(other_identity()),
            "ryeos.execute.service.worker-executions/handoff",
        ),
        Arc::clone(&state),
    )
    .await;
    let shown = format!("{result:?}");
    assert!(
        is_not_found(result),
        "another identity's hand-off is refused as absent: {shown}"
    );
}
