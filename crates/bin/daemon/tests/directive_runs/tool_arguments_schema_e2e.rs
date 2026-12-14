//! A tool call whose arguments do not fit the tool's `config_schema`, end to
//! end against the scripted chat stub: it is not dispatched and not charged,
//! and the model's next request carries a result naming the field. A tool
//! that advertises another schema is dispatched unchecked, as before.
//!
//! These need the bundle bins, so run them with a bundle state that matches
//! the branch.

use crate::stub_rig;

use std::time::Duration;

use serde_json::Value;
use stub_rig::{RigOptions, launch_on, plant_python_tool_with_header, start_rig, wait_terminal};

const MAX_WAIT: Duration = Duration::from_secs(120);

const COUNT_SCHEMA: &str = "#     type: object\n#     properties:\n#       count: {type: integer}\n#     required: [count]\n#     additionalProperties: false\n";

/// A tool that appends one line per run to `aux/<name>.log`.
fn plant_logging_tool(rig: &stub_rig::Rig, name: &str, schema_header: &str) {
    let log = rig.aux.path().join(format!("{name}.log"));
    plant_python_tool_with_header(
        rig.project.path(),
        name,
        schema_header,
        &format!(
            "with open({log:?}, 'a') as f:\n    f.write('ran\\n')\nprint(json.dumps({{'ran': True}}))",
            log = log.to_str().expect("utf-8 path"),
        ),
        &rig.publisher,
    )
    .expect("plant tool");
}

fn runs_of(rig: &stub_rig::Rig, name: &str) -> usize {
    std::fs::read_to_string(rig.aux.path().join(format!("{name}.log")))
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

/// The text of the tool result under `call_id` in the request at `index`.
async fn tool_result_text(rig: &stub_rig::Rig, index: usize, call_id: &str) -> String {
    let bodies = rig.stub.request_bodies().await;
    let messages = bodies[index]["messages"].as_array().expect("messages");
    messages
        .iter()
        .find(|message| message["tool_call_id"] == call_id)
        .and_then(|message| message["content"].as_str())
        .unwrap_or_default()
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_misses_the_config_schema_is_not_run_or_charged() {
    // Plain calls take the batch path. One tool call allowed: the refused
    // call must not spend it, so the corrected call in the next turn runs.
    let script = "steps:\n  - tool_calls:\n      - { id: \"call_bad\", name: checked_checked, arguments: \"{\\\"count\\\": \\\"PRIVATE_VALUE\\\"}\" }\n  - tool_calls:\n      - { id: \"call_good\", name: checked_checked, arguments: \"{\\\"count\\\": 2}\" }\n  - text: \"done\"\n";
    let rig = start_rig(
        script,
        RigOptions {
            limits: Some((5, 1)),
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_logging_tool(
        &rig,
        "checked",
        &format!("#   config_schema:\n{COUNT_SCHEMA}"),
    );

    let thread_id = launch_on(&rig).await.expect("launch");
    let (status, _) = wait_terminal(&rig.h, &thread_id, MAX_WAIT).await;
    assert_eq!(status, "completed");
    assert_eq!(rig.stub.requests().await.len(), 3);
    assert_eq!(runs_of(&rig, "checked"), 1, "only the corrected call runs");

    let refused = tool_result_text(&rig, 1, "call_bad").await;
    let body: Value = serde_json::from_str(&refused).expect("a JSON result");
    assert_eq!(body["error"]["code"], "tool_arguments_invalid", "{refused}");
    assert_eq!(body["error"]["retryable"], true, "{refused}");
    assert_eq!(body["error"]["fields"][0]["path"], "/count", "{refused}");
    assert_eq!(
        body["error"]["fields"][0]["expected"], "integer",
        "{refused}"
    );
    assert_eq!(body["error"]["fields"][0]["found"], "string", "{refused}");
    assert!(!refused.contains("PRIVATE_VALUE"), "{refused}");

    let ran = tool_result_text(&rig, 2, "call_good").await;
    assert!(ran.contains("ran"), "{ran}");
}

/// A turn carrying `directive_return` takes the serial path; the refused call
/// is not charged there either.
#[tokio::test(flavor = "multi_thread")]
async fn on_the_serial_path_a_refused_call_is_not_charged() {
    let script = "steps:\n  - tool_calls:\n      - { id: \"call_bad\", name: checked_checked, arguments: \"{\\\"count\\\": \\\"many\\\"}\" }\n      - { id: \"call_good\", name: checked_checked, arguments: \"{\\\"count\\\": 2}\" }\n      - { id: \"call_return\", name: directive_return, arguments: {} }\n";
    let rig = start_rig(
        script,
        RigOptions {
            limits: Some((5, 1)),
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_logging_tool(
        &rig,
        "checked",
        &format!("#   config_schema:\n{COUNT_SCHEMA}"),
    );

    let thread_id = launch_on(&rig).await.expect("launch");
    let (status, _) = wait_terminal(&rig.h, &thread_id, MAX_WAIT).await;
    assert_eq!(status, "completed");
    assert_eq!(rig.stub.requests().await.len(), 1);
    assert_eq!(
        runs_of(&rig, "checked"),
        1,
        "the refused call took no budget, so the good call ran"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_declaring_a_retired_schema_key_is_refused_and_never_runs() {
    for (name, key) in [
        ("retired_input", "input_schema"),
        ("retired_params", "parameters"),
    ] {
        let script = format!(
            "steps:\n  - tool_calls:\n      - {{ id: \"call_old\", name: {name}_{name}, arguments: \"{{\\\"count\\\": 1}}\" }}\n  - text: \"done\"\n"
        );
        let rig = start_rig(&script, RigOptions::default())
            .await
            .expect("start rig");
        plant_logging_tool(&rig, name, &format!("#   {key}:\n{COUNT_SCHEMA}"));

        let thread_id = launch_on(&rig).await.expect("launch");
        let (status, _) = wait_terminal(&rig.h, &thread_id, MAX_WAIT).await;
        assert_eq!(status, "completed");
        assert_eq!(
            runs_of(&rig, name),
            0,
            "a tool carrying `{key}` is refused before it runs"
        );
        // The model sees the platform's one refusal for a plan that could
        // not be built, not the key: the typed code and `retryable: false`.
        let refused = tool_result_text(&rig, 1, "call_old").await;
        let body: Value = serde_json::from_str(&refused).expect("a JSON result");
        assert_eq!(body["error"]["code"], "subprocess_run_failed", "{refused}");
        assert_eq!(body["error"]["retryable"], false, "{refused}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_of_refused_calls_ends_at_the_turn_limit() {
    let bad =
        "  - tool_calls:\n      - { id: \"call_bad\", name: checked_checked, arguments: \"{}\" }\n";
    let script = format!("steps:\n{}", bad.repeat(6));
    let rig = start_rig(
        &script,
        RigOptions {
            limits: Some((3, 10)),
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_logging_tool(
        &rig,
        "checked",
        &format!("#   config_schema:\n{COUNT_SCHEMA}"),
    );

    let thread_id = launch_on(&rig).await.expect("launch");
    let (status, _) = wait_terminal(&rig.h, &thread_id, MAX_WAIT).await;
    assert_ne!(status, "running");
    assert_eq!(runs_of(&rig, "checked"), 0);
    assert!(
        rig.stub.requests().await.len() <= 3,
        "refused calls must not outrun the turn limit"
    );
}
