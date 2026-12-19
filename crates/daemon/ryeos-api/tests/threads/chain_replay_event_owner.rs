//! `events/chain_replay` returns a chain's events only for the threads the
//! caller's scope reaches. A descendant thread owned by another identity stays
//! out of a scope-own reader's replay; a scope-any reader reads the whole
//! chain; a named-owners reader reads the named identities' threads. (The
//! service gate refuses a caller whose scope misses the root; that is tested
//! through the real route by the ryeos-ui `authority_family_threads` test.)
//! The timeline fold reads the chain through the same rule: its event page
//! holds only the threads the reader may see.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::handler_context::HandlerContext;
use ryeos_api::handler_error::HandlerError;
use ryeos_api::handlers::events_chain_replay;
use ryeos_api::timeline_host::{ThreadFilter, chain_usage_for, visible_page};
use ryeos_app::state::AppState;
use ryeos_app::state_store::{NewEventRecord, NewThreadRecord};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{
    CallerGrant, EntrySource, GrantEntry, Judged, Owner, Proof, Scope, Target,
};
use ryeos_state::principal_id::PrincipalId;
use serde_json::Value;

const A: &str = "fp:1111111111111111111111111111111111111111111111111111111111111111";
const B: &str = "fp:2222222222222222222222222222222222222222222222222222222222222222";

/// The identity a test key acts for: the key's own digest as an identity id.
fn identity(key: &str) -> ryeos_state::principal_id::PrincipalId {
    format!("pid:v1:{}", key.strip_prefix("fp:").unwrap())
        .parse()
        .unwrap()
}

fn thread(thread_id: &str, chain_root_id: &str, owner: &str) -> NewThreadRecord {
    let hash = "a".repeat(64);
    let is_root = thread_id == chain_root_id;
    NewThreadRecord {
        thread_id: thread_id.to_owned(),
        chain_root_id: chain_root_id.to_owned(),
        kind: "tool".to_owned(),
        item_ref: "tool:test/chain".to_owned(),
        executor_ref: "native:test".to_owned(),
        launch_mode: "wait".to_owned(),
        current_site_id: "site:test".to_owned(),
        origin_site_id: "site:test".to_owned(),
        upstream_thread_id: (!is_root).then(|| chain_root_id.to_owned()),
        requested_by: Some(owner.to_owned()),
        owner: Some(identity(owner)),
        backend_kind: None,
        project_root: None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        base_project_snapshot_hash: None,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: is_root.then(|| {
            ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: "tool:test/chain".to_owned(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }
        }),
    }
}

/// A chain rooted at `root_owner` with a descendant requested by `B`.
fn seed_chain_for(state: &AppState, root: &str, root_owner: &str) {
    state
        .state_store
        .create_thread_for_test(&thread(root, root, root_owner))
        .unwrap();
    state
        .state_store
        .create_thread_for_test(&thread(&format!("{root}-other"), root, B))
        .unwrap();
}

fn seed(state: &AppState) {
    state
        .state_store
        .create_thread_for_test(&thread("T-root", "T-root", A))
        .unwrap();
    state
        .state_store
        .create_thread_for_test(&thread("T-mine", "T-root", A))
        .unwrap();
    state
        .state_store
        .create_thread_for_test(&thread("T-theirs", "T-root", B))
        .unwrap();
}

/// Record `input_tokens` of cumulative usage for `thread_id` the way a runtime
/// does: a `thread_usage` event, which the projection keeps as the thread's
/// latest usage row.
fn record_usage(state: &AppState, thread_id: &str, input_tokens: u64) {
    let event_type = ryeos_runtime::events::RuntimeEventType::ThreadUsage;
    state
        .state_store
        .append_events(
            "T-root",
            thread_id,
            &[NewEventRecord {
                event_type: event_type.as_str().to_owned(),
                storage_class: event_type.storage_class().as_str().to_owned(),
                payload: serde_json::json!({
                    "completed_turns": 1,
                    "input_tokens": input_tokens,
                    "output_tokens": 1,
                    "spend_usd": ryeos_accounting::UsdNanos::from_nanos(1_000).unwrap(),
                    "spawns_used": 0,
                    "started_at": "2026-06-01T00:00:00Z",
                    "settled_at": "2026-06-01T00:05:00Z",
                    "last_settled_turn_seq": 1,
                    "elapsed_ms": 100,
                }),
            }],
        )
        .unwrap();
}

fn user(key: &str) -> HandlerContext {
    HandlerContext::new(key.to_owned(), Vec::new(), true).with_identity(Some(identity(key)))
}

const CAPABILITY: &str = "ryeos.execute.service.events/chain_replay";

/// The proof the one check makes for a caller acting for `caller` holding
/// the replay capability at `scope`, judged at a chain rooted by `root_owner`.
fn proof_at(caller: &PrincipalId, scope: Scope, root_owner: &PrincipalId) -> Proof {
    let grant = CallerGrant {
        identity: Some(caller.clone()),
        entries: vec![GrantEntry {
            capability: CAPABILITY.to_owned(),
            scope,
            resources: None,
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    };
    Authorizer::new()
        .check(
            &grant,
            &AuthorizationPolicy::require(CAPABILITY),
            &Target {
                owner: Owner::Known(root_owner.clone()),
                resource: None,
            },
        )
        .expect("the scope reaches the chain's root")
}

async fn replay(
    state: Arc<AppState>,
    ctx: HandlerContext,
    after: Option<i64>,
) -> Result<Value, HandlerError> {
    let caller = ctx
        .identity
        .clone()
        .expect("a test caller acts for an identity");
    let proof = proof_at(&caller, Scope::Own, &caller);
    replay_chain(state, ctx, &proof, "T-root", after).await
}

async fn replay_chain(
    state: Arc<AppState>,
    ctx: HandlerContext,
    proof: &Proof,
    chain_root_id: &str,
    after: Option<i64>,
) -> Result<Value, HandlerError> {
    events_chain_replay::handle(
        events_chain_replay::Request {
            chain_root_id: chain_root_id.to_owned(),
            after_chain_seq: after,
            limit: 200,
        },
        ctx,
        proof,
        state,
    )
    .await
}

fn thread_ids(answer: &Value) -> Vec<String> {
    answer["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["thread_id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn the_root_owner_reads_only_the_events_of_threads_they_requested() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    seed(&state);
    // The operator owns the root of a second chain, which holds a thread
    // requested by B; the operator sees both.
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    seed_chain_for(&state, "O-root", &operator.principal_id());
    let state = Arc::new(state);

    let operator_identity = identity(&operator.principal_id());
    let operator_view = replay_chain(
        state.clone(),
        HandlerContext::new_with_authority(
            operator.principal_id(),
            Vec::new(),
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        )
        .with_identity(Some(operator_identity.clone())),
        &proof_at(&operator_identity, Scope::Any, &operator_identity),
        "O-root",
        None,
    )
    .await
    .unwrap();
    let all = thread_ids(&operator_view);
    assert!(all.iter().any(|id| id == "O-root"), "{all:?}");
    assert!(all.iter().any(|id| id == "O-root-other"), "{all:?}");

    let mine = replay(state.clone(), user(A), None).await.unwrap();
    let seen = thread_ids(&mine);
    assert!(seen.iter().any(|id| id == "T-root"));
    assert!(seen.iter().any(|id| id == "T-mine"));
    assert!(
        !seen.iter().any(|id| id == "T-theirs"),
        "another principal's thread must not reach the root owner: {seen:?}"
    );
    assert!(mine["next_cursor"].is_null() || mine["next_cursor"].is_number());
}

#[tokio::test]
async fn a_scope_any_reader_reads_every_thread_and_a_named_reader_the_named() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    seed(&state);
    let state = Arc::new(state);

    let any = replay_chain(
        state.clone(),
        user(B),
        &proof_at(&identity(B), Scope::Any, &identity(A)),
        "T-root",
        None,
    )
    .await
    .unwrap();
    let seen = thread_ids(&any);
    for thread in ["T-root", "T-mine", "T-theirs"] {
        assert!(seen.iter().any(|id| id == thread), "{thread}: {seen:?}");
    }

    let named = replay_chain(
        state,
        user(B),
        &proof_at(
            &identity(B),
            Scope::NamedOwners(vec![identity(A)]),
            &identity(A),
        ),
        "T-root",
        None,
    )
    .await
    .unwrap();
    let seen = thread_ids(&named);
    assert!(seen.iter().any(|id| id == "T-mine"), "{seen:?}");
    assert!(!seen.iter().any(|id| id == "T-theirs"), "{seen:?}");
}

fn timeline_threads(state: &AppState, filter: Option<&ThreadFilter<'_>>) -> Vec<String> {
    let mut judged = std::collections::HashMap::new();
    let page = visible_page(state, "T-root", None, filter, &mut judged).unwrap();
    let mut ids: Vec<String> = page
        .events
        .iter()
        .map(|event| event["thread_id"].as_str().unwrap().to_owned())
        .collect();
    ids.dedup();
    ids
}

#[test]
fn the_timeline_page_holds_only_the_threads_the_reader_owns_and_the_operator_sees_all() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    seed(&state);

    let all = timeline_threads(&state, None);
    assert!(all.iter().any(|id| id == "T-theirs"), "{all:?}");

    let ctx = user(A);
    let owns = |thread_id: &str| {
        state
            .state_store
            .get_thread(thread_id)
            .ok()
            .flatten()
            .and_then(|detail| {
                ryeos_app::record_owner::stamped_owner(
                    &state,
                    &detail.chain_root_id,
                    &detail.thread_id,
                )
                .ok()
            })
            .is_some_and(|owner| ctx.is_owner(&state.engine.trust_store, owner.as_ref()))
    };
    let filter = ThreadFilter { admits: &owns };
    let mine = timeline_threads(&state, Some(&filter));
    assert!(mine.iter().any(|id| id == "T-root"), "{mine:?}");
    assert!(mine.iter().any(|id| id == "T-mine"), "{mine:?}");
    assert!(!mine.iter().any(|id| id == "T-theirs"), "{mine:?}");
}

#[test]
fn a_readers_usage_totals_count_only_the_threads_they_own() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    seed(&state);
    record_usage(&state, "T-mine", 100);
    record_usage(&state, "T-theirs", 1000);

    let whole_chain = chain_usage_for(&state, "T-root", None).unwrap();
    assert_eq!(whole_chain.input_tokens, 1100);

    let ctx = user(A);
    let owns = |thread_id: &str| {
        state
            .state_store
            .get_thread(thread_id)
            .ok()
            .flatten()
            .and_then(|detail| {
                ryeos_app::record_owner::stamped_owner(
                    &state,
                    &detail.chain_root_id,
                    &detail.thread_id,
                )
                .ok()
            })
            .is_some_and(|owner| ctx.is_owner(&state.engine.trust_store, owner.as_ref()))
    };
    let filter = ThreadFilter { admits: &owns };
    let mine = chain_usage_for(&state, "T-root", Some(&filter)).unwrap();
    assert_eq!(mine.input_tokens, 100, "B's thread is not counted");
}

fn seqs(answer: &Value) -> Vec<(String, i64)> {
    answer["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            (
                event["thread_id"].as_str().unwrap().to_owned(),
                event["chain_seq"].as_i64().unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn the_cursor_is_the_position_of_the_last_event_the_reader_receives() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    seed(&state);
    record_usage(&state, "T-root", 1);
    record_usage(&state, "T-theirs", 2);
    record_usage(&state, "T-theirs", 3);
    record_usage(&state, "T-mine", 4);
    record_usage(&state, "T-theirs", 5);
    let state = Arc::new(state);

    let whole = replay_chain(
        state.clone(),
        user(B),
        &proof_at(&identity(B), Scope::Any, &identity(A)),
        "T-root",
        None,
    )
    .await
    .unwrap();
    let whole = seqs(&whole);
    let theirs: Vec<i64> = whole
        .iter()
        .filter(|(thread, _)| thread == "T-theirs")
        .map(|(_, seq)| *seq)
        .collect();
    assert!(!theirs.is_empty(), "{whole:?}");
    let expected: Vec<(String, i64)> = whole
        .iter()
        .filter(|(thread, _)| thread != "T-theirs")
        .cloned()
        .collect();

    // One event a page: every page holds one of A's events, and each cursor
    // is that event's position, never one of B's.
    let a = identity(A);
    let mut after = None;
    let mut read = Vec::new();
    for _ in 0..=whole.len() {
        let page = events_chain_replay::handle(
            events_chain_replay::Request {
                chain_root_id: "T-root".to_owned(),
                after_chain_seq: after,
                limit: 1,
            },
            user(A),
            &proof_at(&a, Scope::Own, &a),
            state.clone(),
        )
        .await
        .unwrap();
        let events = seqs(&page);
        read.extend(events.clone());
        match page["next_cursor"].as_i64() {
            Some(cursor) => {
                assert!(!theirs.contains(&cursor), "cursor {cursor} is B's");
                assert_eq!(events.last().map(|(_, seq)| *seq), Some(cursor));
                after = Some(cursor);
            }
            None => break,
        }
    }
    assert_eq!(read, expected);
}
