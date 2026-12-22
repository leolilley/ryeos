use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use serde_json::{Value, json};

const CAP: &str = "ryeos.execute.service.threads/usage/window";

fn member() -> HandlerContext {
    HandlerContext::new_with_authority(
        format!("fp:{}", "a".repeat(64)),
        vec![CAP.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some(format!("site:{}", "c".repeat(64))),
    )
}

fn operator(state: &AppState) -> HandlerContext {
    let owner =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap()
            .principal_id();
    HandlerContext::new_with_authority(
        owner,
        vec![CAP.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

async fn read(state: Arc<AppState>, ctx: HandlerContext, params: Value) -> anyhow::Result<Value> {
    ryeos_api::test_support::call_endpoint("threads.usage.window", params, ctx, state).await
}

#[tokio::test]
async fn a_member_reads_own_and_the_answer_states_the_scope_and_window() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    for params in [
        json!({"window":"last_hour"}),
        json!({"window":"today","scope":"own"}),
    ] {
        let answer = read(state.clone(), member(), params).await.unwrap();
        assert_eq!(answer["scope"], "own");
        assert_eq!(answer["attribution"], "thread_settled_in_window");
        assert_eq!(answer["duration"], "active");
        assert_eq!(answer["totals"]["threads"], 0);
        assert_eq!(answer["spend_total"], json!({}));
        assert!(answer["tokens_per_second"].is_null());
        assert_eq!(answer["reason"], "no_thread_duration_in_window");
        assert_eq!(answer["truncated"], false);
        let start = answer["window_start"].as_str().unwrap();
        let end = answer["window_end"].as_str().unwrap();
        assert!(start.ends_with('Z') && end.ends_with('Z') && start <= end);
    }
}

#[tokio::test]
async fn a_member_at_scope_any_reads_node() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let answer = read(
        Arc::new(state),
        member(),
        json!({"window":"last_7d","scope":"node"}),
    )
    .await
    .unwrap();
    assert_eq!(answer["scope"], "node");
}

#[tokio::test]
async fn a_browser_seat_asking_for_node_is_refused_with_a_typed_code() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let seat = member().with_seat_reader(ryeos_app::seat_authority::ThreadReader::for_signed_key(
        &"a".repeat(64),
    ));
    let error = read(
        Arc::new(state),
        seat,
        json!({"window":"last_7d","scope":"node"}),
    )
    .await
    .unwrap_err();
    match error.downcast_ref::<ryeos_app::handler_error::HandlerError>() {
        Some(ryeos_app::handler_error::HandlerError::Structured { code, status, body }) => {
            assert_eq!(code, "node_scope_requires_scope_any");
            assert_eq!(*status, 403);
            assert_eq!(body["code"], "node_scope_requires_scope_any");
        }
        other => panic!("expected the structured refusal, got {other:?} ({error:#})"),
    }
}

#[tokio::test]
async fn the_operator_reads_node_and_the_answer_says_node() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = operator(&state);
    let answer = read(
        Arc::new(state),
        ctx,
        json!({"window":"last_7d","scope":"node"}),
    )
    .await
    .unwrap();
    assert_eq!(answer["scope"], "node");
    assert_eq!(answer["window"], "last_7d");
}

#[tokio::test]
async fn an_unknown_window_or_field_is_refused() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    for params in [
        json!({}),
        json!({"window":"last_year"}),
        json!({"window":"today","scope":"everyone"}),
        json!({"window":"today","asserted_by":"fp:x"}),
    ] {
        assert!(
            read(state.clone(), member(), params.clone()).await.is_err(),
            "{params}"
        );
    }
}
