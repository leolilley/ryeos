//! The supervised status channel after the target pid on a launch with no
//! receipt consumer: a receipt or a refusal document, then the optional
//! not-executed document, then EOF. A refusal is carried; any other line is a
//! violation that becomes a refusal of its own.

use super::*;

const NOT_EXECUTED_SCHEMA: &str = "test.not-executed/v1";

fn drive(lines: Vec<Vec<u8>>) -> PostPidStatus {
    let pipe = supervised_launcher_status_pipe().unwrap();
    let reader = match pipe.reader.state {
        SupervisedProcessStatusState::Run { reader } => reader,
        _ => unreachable!(),
    };
    let (initial_tx, _initial_rx) = std::sync::mpsc::channel();
    let (post_pid_tx, post_pid_rx) = std::sync::mpsc::channel();
    let thread = spawn_supervised_launcher_status_reader(
        reader,
        initial_tx,
        None,
        None,
        None,
        post_pid_tx,
        Arc::new(DrainStop::new().unwrap()),
    )
    .unwrap();
    let descriptor = pipe.writer.inherited_descriptor().unwrap();
    for line in lines {
        crate::write_inherited_descriptor(descriptor, &line).unwrap();
    }
    drop(pipe.writer);
    let outcome = post_pid_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    thread.join().unwrap();
    outcome
}

fn pid() -> Vec<u8> {
    b"{\"child-pid\":42}\n".to_vec()
}

fn line(value: serde_json::Value) -> Vec<u8> {
    format!("{value}\n").into_bytes()
}

fn receipt() -> Vec<u8> {
    line(
        serde_json::json!({"schema": "isolation.applied-launch/v1", "applied-launch": {"owned_child_pid": 42}}),
    )
}

fn refusal(message: &str) -> Vec<u8> {
    line(serde_json::json!({"refused": {"code": "launch_refused", "message": message}}))
}

fn not_executed() -> Vec<u8> {
    line(serde_json::json!({
        "schema": NOT_EXECUTED_SCHEMA,
        "not-executed": {"stage": "exec", "errno": 2, "diagnostic": "x"},
    }))
}

fn violation(outcome: PostPidStatus) -> String {
    outcome.expect_err("the grammar refuses this stream")
}

#[test]
fn a_refusal_after_the_pid_is_carried_with_its_stage() {
    let diagnostic = drive(vec![pid(), refusal("sandbox setup failed")])
        .unwrap()
        .expect("a refusal is carried");
    let value: serde_json::Value = serde_json::from_str(&diagnostic).unwrap();
    assert_eq!(value["code"], "launch_refused");
    assert_eq!(value["message"], "sandbox setup failed");
    assert_eq!(value["details"]["stage"], POST_PID_REFUSAL_STAGE);
}

#[test]
fn a_refusal_then_a_not_executed_document_is_still_the_refusal() {
    let outcome = drive(vec![pid(), refusal("r"), not_executed()]);
    assert!(outcome.unwrap().is_some());
}

#[test]
fn the_ordinary_stream_says_nothing() {
    assert_eq!(drive(vec![pid()]), Ok(None));
    assert_eq!(drive(vec![pid(), receipt()]), Ok(None));
    assert_eq!(drive(vec![pid(), receipt(), not_executed()]), Ok(None));
}

#[test]
fn every_line_the_grammar_does_not_allow_is_a_violation() {
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("second receipt", vec![pid(), receipt(), receipt()]),
        ("second refusal", vec![pid(), refusal("a"), refusal("b")]),
        (
            "refusal after receipt",
            vec![pid(), receipt(), refusal("a")],
        ),
        (
            "receipt after refusal",
            vec![pid(), refusal("a"), receipt()],
        ),
        (
            "document after not-executed",
            vec![pid(), receipt(), not_executed(), refusal("a")],
        ),
        (
            "second not-executed",
            vec![pid(), receipt(), not_executed(), not_executed()],
        ),
        ("not-executed first", vec![pid(), not_executed()]),
        ("non-document line", vec![pid(), b"not json\n".to_vec()]),
        (
            "an unknown document",
            vec![pid(), line(serde_json::json!({"something": 1}))],
        ),
        (
            "a duplicate key",
            vec![pid(), b"{\"refused\":{},\"refused\":{}}\n".to_vec()],
        ),
        (
            "oversize line",
            vec![pid(), {
                let mut bytes = vec![b'a'; SUPERVISED_STATUS_MAX_LINE_BYTES + 16];
                bytes.push(b'\n');
                bytes
            }],
        ),
        (
            "incomplete line at EOF",
            vec![pid(), b"{\"refused\"".to_vec()],
        ),
    ];
    for (name, lines) in cases {
        let reason = violation(drive(lines));
        assert!(!reason.is_empty(), "{name} has no reason");
        let diagnostic: serde_json::Value =
            serde_json::from_str(&post_pid_violation_diagnostic(&reason)).unwrap();
        assert_eq!(diagnostic["code"], "launch_refused", "{name}");
        assert_eq!(
            diagnostic["details"]["stage"], POST_PID_REFUSAL_STAGE,
            "{name}"
        );
    }
}
