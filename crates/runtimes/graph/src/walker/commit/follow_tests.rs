use super::refused_follow_outcome;
use ryeos_runtime::callback::CallbackError;

fn refusal(code: &str, retryable: bool) -> anyhow::Error {
    anyhow::Error::new(CallbackError::ActionFailed {
        code: code.to_string(),
        message: "refused".to_string(),
        retryable,
    })
}

#[test]
fn a_classified_non_retryable_refusal_is_a_failed_outcome_with_its_code() {
    let outcome = refused_follow_outcome(&refusal("caller_capability_not_covered", false))
        .expect("a refusal before the suspend is an outcome");
    assert_eq!(outcome["failure_code"], "caller_capability_not_covered");
    assert_eq!(outcome["status"], "failed");
}

#[test]
fn a_planned_stop_of_the_daemon_stays_on_the_handoff_failure_path() {
    assert!(refused_follow_outcome(&refusal("daemon_shutting_down", true)).is_none());
}

#[test]
fn an_unclassified_answer_stays_on_the_handoff_failure_path() {
    assert!(refused_follow_outcome(&refusal("request_failed", false)).is_none());
}

#[test]
fn a_transport_fault_stays_on_the_handoff_failure_path() {
    assert!(refused_follow_outcome(&anyhow::anyhow!("socket closed")).is_none());
}
