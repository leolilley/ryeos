//! The answer a callback gets when shutdown has closed admission.

use super::routing::shutting_down;
use ryeos_app::app_state_tasks::{AppStateTasks, AppStateTasksClosed, SHUTDOWN_REFUSAL_CODE};

#[test]
fn a_request_after_shutdown_gets_the_typed_retryable_refusal() {
    let answer = shutting_down(7, &AppStateTasksClosed);
    assert_eq!(answer.request_id, 7);
    assert!(answer.result.is_none());
    let error = answer.error.expect("a refusal");
    assert_eq!(error.code, SHUTDOWN_REFUSAL_CODE);
    assert!(error.retryable);
    assert_eq!(error.details["code"], SHUTDOWN_REFUSAL_CODE);
}

#[tokio::test]
async fn a_closed_tracker_refuses_with_the_error_that_answer_is_made_from() {
    let tasks = AppStateTasks::default();
    assert_eq!(
        tasks
            .close_and_join(std::time::Duration::from_millis(5))
            .await,
        0
    );
    let refused = tasks.spawn(async {}).unwrap_err();
    assert_eq!(
        shutting_down(1, &refused).error.unwrap().code,
        SHUTDOWN_REFUSAL_CODE
    );
}
