use super::*;
use serde_json::json;

fn capsule_with(runtime_data: Value) -> Value {
    json!({"runtime_data": runtime_data})
}

#[test]
fn the_sealed_modes_are_read_as_the_item_wrote_them() {
    let capsule = capsule_with(json!({"worker_execution": {"thread_acts": {
        "interrupt": {"mode": "mid_turn"},
        "followup": {"mode": "none"},
        "decline": {"reason": "next_prompt"}
    }}}));
    let acts = SealedThreadActs::from_runtime_launch(&capsule)
        .unwrap()
        .unwrap();
    assert_eq!(acts.interrupt, "mid_turn");
    assert_eq!(acts.followup, "none");
    assert_eq!(acts.decline, "next_prompt");
    assert!(acts.takes_interrupt());
    assert!(!acts.takes_followup());
}

#[test]
fn a_launch_that_sealed_none_reads_as_absent_not_as_none() {
    let capsule = capsule_with(json!({"worker_execution": {"route_set": "session"}}));
    assert_eq!(
        SealedThreadActs::from_runtime_launch(&capsule).unwrap(),
        None
    );
}

#[test]
fn a_malformed_sealed_block_is_an_error_not_a_default() {
    for acts in [
        json!({"interrupt": {"mode": "none"}, "followup": {"mode": "none"}}),
        json!({"interrupt": {"mode": 1}, "followup": {"mode": "none"}, "decline": {"reason": "none"}}),
        json!({"interrupt": {"mode": ""}, "followup": {"mode": "none"}, "decline": {"reason": "none"}}),
    ] {
        let capsule = capsule_with(json!({"worker_execution": {"thread_acts": acts}}));
        assert!(SealedThreadActs::from_runtime_launch(&capsule).is_err());
    }
}

#[test]
fn an_act_not_taken_is_a_typed_409_with_its_mode() {
    let refused = ThreadActNotSupported {
        act: "interrupt".to_string(),
        thread_id: "T-1".to_string(),
        mode: "not_sealed",
    };
    match refused.into_handler_error() {
        crate::handler_error::HandlerError::Structured { code, status, body } => {
            assert_eq!(code, "thread_act_not_supported");
            assert_eq!(status, 409);
            assert_eq!(body["mode"], "not_sealed");
            assert_eq!(body["act"], "interrupt");
        }
        other => panic!("expected a structured refusal, got {other:?}"),
    }
}

#[test]
fn a_command_the_status_does_not_allow_is_a_typed_409() {
    let refused = CommandNotAllowed {
        command: "cancel".to_string(),
        thread_id: "T-1".to_string(),
        status: "completed".to_string(),
    };
    match refused.into_handler_error() {
        crate::handler_error::HandlerError::Structured { code, status, body } => {
            assert_eq!(code, "command_not_allowed");
            assert_eq!(status, 409);
            assert_eq!(body["thread_status"], "completed");
        }
        other => panic!("expected a structured refusal, got {other:?}"),
    }
}
