//! A thread's title: stored at start, read by the list and by `threads.get`,
//! renamed through `threads.set_facet`, and readable only by a reader of the
//! thread. A rename is the owner's or the operator's act; a caller who cannot
//! read the thread gets the answer a missing thread gets.

use ryeos_api::test_support as test_state;

use std::collections::BTreeMap;
use std::sync::Arc;

use ryeos_api::handler_context::HandlerContext;
use ryeos_api::handler_error::HandlerError;
use ryeos_api::handlers::{threads_get, threads_set_facet};
use ryeos_app::state::AppState;
use ryeos_app::state_store::{NewEventRecord, NewThreadRecord};
use ryeos_app::thread_lifecycle::{TITLE_FACET_KEY, facets_with_default_title};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_state::objects::{
    EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
    PinnedTerminalPublication,
};

const OWNER: &str = "fp:1111111111111111111111111111111111111111111111111111111111111111";
const OTHER: &str = "fp:2222222222222222222222222222222222222222222222222222222222222222";

fn record(thread_id: &str, owner: &str, item_ref: &str) -> NewThreadRecord {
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
    NewThreadRecord {
        thread_id: thread_id.to_owned(),
        chain_root_id: thread_id.to_owned(),
        kind: "tool".to_owned(),
        item_ref: item_ref.to_owned(),
        executor_ref: "native:test".to_owned(),
        launch_mode: "wait".to_owned(),
        current_site_id: "site:test".to_owned(),
        origin_site_id: "site:test".to_owned(),
        upstream_thread_id: None,
        requested_by: Some(owner.to_owned()),
        backend_kind: None,
        project_root: None,
        project_authority,
        base_project_snapshot_hash: Some(base),
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
            retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
            canonical_item_ref: item_ref.to_owned(),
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

/// A root thread born with the facets its admission would stamp.
fn create_titled(state: &AppState, thread_id: &str, owner: &str, item_ref: &str) {
    let facets = facets_with_default_title(&BTreeMap::new(), item_ref);
    state
        .state_store
        .create_root_thread_with_events(
            &record(thread_id, owner, item_ref),
            NewEventRecord::thread_facet_set_events(&facets),
        )
        .unwrap();
    // Appends are refused for a thread that is not running, so a thread a
    // rename targets is started first, as a live one is.
    state
        .state_store
        .mark_thread_running(thread_id, None)
        .unwrap();
}

fn ctx(key: &str) -> HandlerContext {
    HandlerContext::new(key.to_owned(), Vec::new(), true)
}

async fn rename(
    state: Arc<AppState>,
    id: &str,
    value: &str,
    caller: HandlerContext,
) -> Result<serde_json::Value, HandlerError> {
    threads_set_facet::handle(
        threads_set_facet::Request {
            thread_id: id.to_owned(),
            key: TITLE_FACET_KEY.to_owned(),
            value: value.to_owned(),
        },
        caller,
        state,
    )
    .await
}

fn stored_title(state: &AppState, id: &str) -> Option<String> {
    state.state_store.get_thread(id).unwrap().unwrap().title
}

#[tokio::test]
async fn a_thread_started_without_a_title_reads_back_the_one_derived_at_start() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    create_titled(&state, "T-derived", OWNER, "tool:test/weekly_review");
    // The exact thread read carries the stored title.
    assert_eq!(
        stored_title(&state, "T-derived").as_deref(),
        Some("weekly_review")
    );
    // So does the list read.
    let listed = state
        .threads
        .list_thread_views_filtered(10, Some(OWNER))
        .unwrap();
    let row = listed
        .iter()
        .find(|view| view.item.thread_id == "T-derived")
        .expect("thread is listed");
    assert_eq!(row.title.as_deref(), Some("weekly_review"));
    // And `threads.get` names it on the thread.
    let state = Arc::new(state);
    let read = threads_get::handle(
        threads_get::Request {
            thread_id: "T-derived".to_owned(),
        },
        ctx(OWNER),
        state,
    )
    .await
    .unwrap();
    assert_eq!(read["thread"]["title"], "weekly_review");
}

#[tokio::test]
async fn a_stated_title_at_start_wins_over_the_item_ref() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let stated = BTreeMap::from([(TITLE_FACET_KEY.to_string(), "Plan the move".to_string())]);
    state
        .state_store
        .create_root_thread_with_events(
            &record("T-stated", OWNER, "tool:test/weekly_review"),
            NewEventRecord::thread_facet_set_events(&facets_with_default_title(
                &stated,
                "tool:test/weekly_review",
            )),
        )
        .unwrap();
    assert_eq!(
        stored_title(&state, "T-stated").as_deref(),
        Some("Plan the move")
    );
}

#[tokio::test]
async fn the_owner_renames_and_the_newest_title_wins_with_the_old_one_in_history() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    create_titled(&state, "T-rename", OWNER, "tool:test/weekly_review");
    let state = Arc::new(state);

    let appended = rename(state.clone(), "T-rename", "  Packing list ", ctx(OWNER))
        .await
        .unwrap();
    assert_eq!(appended["event_type"], "thread_facet_set");
    assert_eq!(
        stored_title(&state, "T-rename").as_deref(),
        Some("Packing list")
    );
    // The first title is still an event of the thread.
    let page = state
        .state_store
        .replay_events("T-rename", Some("T-rename"), None, 100, 1 << 20)
        .unwrap();
    let titles: Vec<_> = page
        .events
        .iter()
        .filter(|event| event.event_type == "thread_facet_set")
        .filter(|event| event.payload["key"] == TITLE_FACET_KEY)
        .map(|event| {
            event.payload["value"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    assert_eq!(titles, ["weekly_review", "Packing list"]);
}

#[tokio::test]
async fn a_caller_who_cannot_read_the_thread_gets_the_answer_a_missing_thread_gets() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    create_titled(&state, "T-private", OWNER, "tool:test/weekly_review");
    let state = Arc::new(state);

    let stranger = rename(state.clone(), "T-private", "Mine now", ctx(OTHER))
        .await
        .unwrap_err();
    let missing = rename(state.clone(), "T-nowhere", "Mine now", ctx(OTHER))
        .await
        .unwrap_err();
    assert!(matches!(stranger, HandlerError::NotFound), "{stranger:?}");
    assert!(matches!(missing, HandlerError::NotFound), "{missing:?}");
    // The title was not touched, and the stranger's own read finds nothing.
    assert_eq!(
        stored_title(&state, "T-private").as_deref(),
        Some("weekly_review")
    );
    let read = threads_get::handle(
        threads_get::Request {
            thread_id: "T-private".to_owned(),
        },
        ctx(OTHER),
        state,
    )
    .await
    .unwrap_err();
    assert!(matches!(read, HandlerError::NotFound), "{read:?}");
}

#[tokio::test]
async fn a_title_of_nothing_or_too_long_or_with_control_characters_is_refused() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    create_titled(&state, "T-bound", OWNER, "tool:test/weekly_review");
    let state = Arc::new(state);

    for bad in [
        String::new(),
        "   ".to_owned(),
        "x".repeat(161),
        "a\nb".to_owned(),
        "a\u{7}b".to_owned(),
    ] {
        let refused = rename(state.clone(), "T-bound", &bad, ctx(OWNER))
            .await
            .unwrap_err();
        assert!(
            matches!(refused, HandlerError::BadRequest(_)),
            "{bad:?} must be refused: {refused:?}"
        );
    }
    // Nothing accepted today is refused: exactly 160 characters passes.
    rename(state.clone(), "T-bound", &"y".repeat(160), ctx(OWNER))
        .await
        .unwrap();
    assert_eq!(
        stored_title(&state, "T-bound").unwrap().chars().count(),
        160
    );
}

#[tokio::test]
async fn the_operator_renames_a_thread_it_can_read() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let principal = operator.principal_id();
    create_titled(&state, "T-operator", &principal, "tool:test/weekly_review");
    let operator_ctx = HandlerContext::new_with_authority(
        principal.clone(),
        Vec::new(),
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    assert!(
        ryeos_app::operator_authority::disclosure_class_for(&state, &operator_ctx).is_operator()
    );
    assert!(
        !ryeos_app::operator_authority::disclosure_class_for(&state, &ctx(OTHER)).is_operator()
    );
    let state = Arc::new(state);
    rename(state.clone(), "T-operator", "Operator's name", operator_ctx)
        .await
        .unwrap();
    assert_eq!(
        stored_title(&state, "T-operator").as_deref(),
        Some("Operator's name")
    );
}
