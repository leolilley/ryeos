//! A failed member of a group follow carries its typed failure code to the
//! parent's `on_error`, or to the graph's own failure when there is none.

use super::*;
use ryeos_runtime::graph_result::GraphResult;

fn member_failure_value(code: &str) -> Value {
    json!({
        "kind": ryeos_runtime::RUNTIME_FAILURE_KIND,
        "version": ryeos_runtime::RUNTIME_FAILURE_VERSION,
        "code": code,
        "origin": "platform",
        "summary": "the member failed",
        "diagnostic_locator": {"thread_id": "T-member", "event_type": "thread_failed"},
        "retryable": false,
    })
}

fn failed_member(thread: &str, code: &str) -> Value {
    follow_terminal_envelope_for_thread(
        thread,
        RuntimeResultStatus::Failed,
        member_failure_value(code),
    )
}

/// A cohort of the given settled members, listed in the follow's input order.
fn cohort(items: Vec<(FanoutItemStatus, Value)>) -> (Value, Value) {
    let snapshot = Value::Array(
        (0..items.len())
            .map(|index| json!({"kind": format!("k{index}"), "value": index, "lane": "l"}))
            .collect(),
    );
    let failed = items
        .iter()
        .filter(|(status, _)| *status == FanoutItemStatus::Failed)
        .count();
    let wrapper = json!({
        "fanout": true,
        "expected": items.len(),
        "failed": failed,
        "statuses": items.iter().map(|(status, _)| status).collect::<Vec<_>>(),
        "items": items.into_iter().map(|(_, item)| item).collect::<Vec<_>>(),
    });
    (snapshot, wrapper)
}

async fn run(yaml: &str, items: Vec<(FanoutItemStatus, Value)>) -> GraphResult {
    let (snapshot, wrapper) = cohort(items);
    let graph = make_graph(yaml);
    let params = fanout_resume(&graph, snapshot, Some(wrapper));
    let (walker, _) = make_recording_walker(graph, vec![], None);
    walker.execute(params, Some("gr-fan".into())).await
}

fn redirecting() -> String {
    FOLLOW_FANOUT_YAML.replace(
        "    recover:\n      node_type: return\n",
        "    recover:\n      node_type: return\n      output: \"${state._outcome.failure_code}\"\n",
    )
}

fn failing() -> String {
    FOLLOW_FANOUT_YAML.replace("      on_error: recover\n", "")
}

#[tokio::test]
async fn a_failed_member_redirects_to_on_error_with_its_code() {
    let result = run(
        &redirecting(),
        vec![
            (
                FanoutItemStatus::Completed,
                follow_terminal_envelope_for_thread(
                    "T-ok",
                    RuntimeResultStatus::Completed,
                    json!({"ok": 1}),
                ),
            ),
            (
                FanoutItemStatus::Failed,
                failed_member("T-bad", "member_code"),
            ),
        ],
    )
    .await;
    assert_eq!(result.status, GraphRunStatus::Completed, "{result:?}");
    assert_eq!(result.state["_outcome"]["failure_code"], "member_code");
    assert_eq!(result.state["_outcome"]["failure_origin"], "platform");
    assert_eq!(result.result, Some(json!("member_code")), "{result:?}");
}

#[tokio::test]
async fn with_several_failed_members_the_lowest_index_code_is_held() {
    // The higher index is listed as having failed first in the fixture's
    // thread ids; the code held is still the lower index's, because the
    // members are read in the follow's input order once all have settled.
    let result = run(
        &redirecting(),
        vec![
            (
                FanoutItemStatus::Failed,
                failed_member("T-late", "lower_index_code"),
            ),
            (
                FanoutItemStatus::Failed,
                failed_member("T-early", "higher_index_code"),
            ),
        ],
    )
    .await;
    assert_eq!(result.state["_outcome"]["failure_code"], "lower_index_code");
    assert_eq!(result.state["_outcome"]["child_thread_id"], "T-late");
}

#[tokio::test]
async fn a_member_with_no_typed_failure_holds_no_code_and_the_next_typed_one_is_held() {
    let untyped = follow_terminal_envelope_for_thread(
        "T-untyped",
        RuntimeResultStatus::Failed,
        json!("boom"),
    );
    let result = run(
        &redirecting(),
        vec![
            (FanoutItemStatus::Failed, untyped),
            (
                FanoutItemStatus::Failed,
                failed_member("T-typed", "typed_code"),
            ),
        ],
    )
    .await;
    assert_eq!(result.state["_outcome"]["failure_code"], "typed_code");
}

#[tokio::test]
async fn with_no_on_error_the_graph_fails_carrying_the_lowest_index_code() {
    let result = run(
        &failing(),
        vec![
            (
                FanoutItemStatus::Failed,
                failed_member("T-a", "lower_index_code"),
            ),
            (
                FanoutItemStatus::Failed,
                failed_member("T-b", "higher_index_code"),
            ),
        ],
    )
    .await;
    assert_eq!(result.status, GraphRunStatus::Error, "{result:?}");
    let failure = result
        .failure
        .expect("the graph carries the member's failure");
    assert_eq!(failure.code, "lower_index_code");
}

#[tokio::test]
async fn a_member_failure_with_no_typed_code_leaves_the_graph_failure_as_before() {
    let untyped = follow_terminal_envelope_for_thread(
        "T-untyped",
        RuntimeResultStatus::Failed,
        json!("boom"),
    );
    let result = run(&failing(), vec![(FanoutItemStatus::Failed, untyped)]).await;
    assert_eq!(result.status, GraphRunStatus::Error, "{result:?}");
    assert!(result.failure.is_none(), "{result:?}");
}
