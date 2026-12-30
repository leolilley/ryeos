//! The chain tail streams a chain's events to the chain root's owner only for
//! the threads that owner's identity owns. A thread in the same chain owned by
//! another identity stays out of the feed, and the cursor still moves past
//! its events: a resume from `Last-Event-ID` neither replays them nor stops on
//! them. A caller who does not own the root is refused as before.

use ryeos_api::test_support as test_state;

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, Method};
use futures_util::StreamExt;
use ryeos_api::route_error::RouteDispatchError;
use ryeos_api::routes::invocation::{
    RouteInvocationContext, RouteInvocationResult, RoutePrincipal,
};
use ryeos_api::routes::invokers::chain_tail_invocation::CompiledChainTailInvocation;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use ryeos_app::state::AppState;
use ryeos_app::state_store::{NewEventRecord, NewThreadRecord};
use ryeos_app::stream_envelope::RouteStreamEnvelope;

const A: &str = "fp:1111111111111111111111111111111111111111111111111111111111111111";
const B: &str = "fp:2222222222222222222222222222222222222222222222222222222222222222";

/// The identity a test key acts for: the key's own digest as an identity id.
fn identity(key: &str) -> ryeos_state::principal_id::PrincipalId {
    format!("pid:v1:{}", key.strip_prefix("fp:").unwrap())
        .parse()
        .unwrap()
}

fn thread(thread_id: &str, owner: &str) -> NewThreadRecord {
    let hash = "a".repeat(64);
    let is_root = thread_id == "T-root";
    NewThreadRecord {
        thread_id: thread_id.to_owned(),
        chain_root_id: "T-root".to_owned(),
        kind: "tool".to_owned(),
        item_ref: "tool:test/chain".to_owned(),
        executor_ref: "native:test".to_owned(),
        launch_mode: "wait".to_owned(),
        current_site_id: "site:test".to_owned(),
        origin_site_id: "site:test".to_owned(),
        upstream_thread_id: (!is_root).then(|| "T-root".to_owned()),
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

/// One durable event written by `thread_id`, in chain order.
fn record_event(state: &AppState, thread_id: &str) {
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
                    "input_tokens": 1,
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

/// A chain rooted at `A` with one thread of `A`'s and one of `B`'s, and the
/// events root, theirs, mine, theirs in chain order.
fn seed(state: &AppState) {
    for (id, owner) in [("T-root", A), ("T-mine", A), ("T-theirs", B)] {
        ryeos_app::state_store::with_legacy_mixed_owner_chains(|| {
            state
                .state_store
                .create_thread_for_test(&thread(id, owner))
                .unwrap();
        });
    }
    for id in ["T-root", "T-theirs", "T-mine", "T-theirs"] {
        record_event(state, id);
    }
}

fn principal(key: &str) -> RoutePrincipal {
    RoutePrincipal {
        id: key.to_owned(),
        scopes: Vec::new(),
        verifier_key: "ryeos_signed",
        verified: true,
        authorized_key_class: None,
        authenticated_origin_site_id: None,
        authenticated_grant_authority: None,
        minted_session_grant: None,
        source_address: None,
        // The identity the signed verifier records for a key it admits.
        metadata: std::collections::BTreeMap::from([(
            "identity".to_owned(),
            identity(key).to_string(),
        )]),
    }
}

async fn tail(
    state: AppState,
    key: &str,
    last_event_id: Option<i64>,
) -> Result<RouteInvocationResult, RouteDispatchError> {
    let mut headers = HeaderMap::new();
    if let Some(id) = last_event_id {
        headers.insert(
            "last-event-id",
            HeaderValue::from_str(&id.to_string()).unwrap(),
        );
    }
    CompiledChainTailInvocation {
        keep_alive_secs: 15,
    }
    .invoke_with_floor(
        RouteInvocationContext {
            route_id: "core/chain-tail".into(),
            method: Method::GET,
            uri: "/chains/T-root/tail".parse().unwrap(),
            captures: Default::default(),
            headers,
            body_raw: Vec::new(),
            input: serde_json::json!({ "chain_root_id": "T-root" }),
            principal: Some(principal(key)),
            workspace_lifeline: None,
            launch_timings: None,
            state,
            publication: None,
            webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
            arrival: Default::default(),
        },
        None,
    )
    .await
}

/// The thread events the tail sends before it goes quiet: the replay is sent
/// at once, then the tail waits on live events that never come.
async fn replayed(result: RouteInvocationResult) -> Vec<RouteStreamEnvelope> {
    let RouteInvocationResult::Stream(stream) = result else {
        panic!("the chain tail answers a stream");
    };
    let mut events = stream.events;
    let mut frames = Vec::new();
    while let Ok(Some(frame)) =
        tokio::time::timeout(Duration::from_millis(500), events.next()).await
    {
        let frame = frame.unwrap();
        if frame.event_type != "stream_started" {
            frames.push(frame);
        }
    }
    frames
}

fn thread_of(frame: &RouteStreamEnvelope) -> &str {
    frame.payload["thread_id"].as_str().unwrap()
}

fn seq_of(frame: &RouteStreamEnvelope) -> i64 {
    frame.payload["chain_seq"].as_i64().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_root_owner_tails_only_the_threads_it_requested() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    seed(&state);

    let frames = replayed(tail(state, A, None).await.unwrap()).await;
    // Every event of the tailer's own threads may be served (births and
    // usage alike); the set of threads served is exactly its own, so the
    // other principal's thread sends nothing.
    let served: std::collections::BTreeSet<&str> = frames.iter().map(thread_of).collect();
    assert_eq!(
        served,
        std::collections::BTreeSet::from(["T-mine", "T-root"]),
        "{frames:?}"
    );
    for frame in &frames {
        assert_eq!(
            frame.id.as_deref(),
            Some(seq_of(frame).to_string().as_str())
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resume_moves_past_the_hidden_events_without_replaying_them() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    seed(&state);
    let chain = state
        .state_store
        .replay_events("T-root", None, None, 1_000, 1 << 20)
        .unwrap()
        .events;

    let served = replayed(tail(state.clone(), A, None).await.unwrap()).await;
    let served_seqs: Vec<i64> = served.iter().map(seq_of).collect();
    // In chain order, an event of the other principal's thread lies between
    // two events the tailer is sent.
    let (before, next) = served_seqs
        .windows(2)
        .map(|pair| (pair[0], pair[1]))
        .find(|(before, next)| {
            chain.iter().any(|event| {
                event.thread_id == "T-theirs"
                    && event.chain_seq > *before
                    && event.chain_seq < *next
            })
        })
        .unwrap_or_else(|| {
            panic!("no hidden event between two served ones: {chain:?} {served_seqs:?}")
        });

    // Resumed from the event before it, the next one sent is the tailer's
    // own, past the hidden event, and the rest is what it was sent before.
    let resumed = replayed(tail(state.clone(), A, Some(before)).await.unwrap()).await;
    let seqs: Vec<i64> = resumed.iter().map(seq_of).collect();
    assert_eq!(seqs.first(), Some(&next), "{resumed:?}");
    assert_eq!(
        seqs,
        served_seqs
            .iter()
            .copied()
            .filter(|seq| *seq > before)
            .collect::<Vec<_>>(),
        "{resumed:?}"
    );
    assert!(resumed.iter().all(|frame| thread_of(frame) != "T-theirs"));

    // After the tailer's last event only the other principal's follow:
    // a resume from there sends nothing.
    let last = *served_seqs.last().unwrap();
    let later: Vec<&str> = chain
        .iter()
        .filter(|event| event.chain_seq > last)
        .map(|event| event.thread_id.as_str())
        .collect();
    assert!(
        !later.is_empty() && later.iter().all(|thread| *thread == "T-theirs"),
        "{later:?}"
    );
    let after = replayed(tail(state, A, Some(last)).await.unwrap()).await;
    assert!(after.is_empty(), "{after:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_who_does_not_own_the_root_is_refused() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    seed(&state);

    let refused = tail(state, B, None).await;
    assert!(matches!(refused, Err(RouteDispatchError::NotFound)));
}
