//! A run that fails after its thread exists answers the caller with a code and
//! a step, never the cause, and the cause is readable only through the
//! diagnostics read.
//!
//! The executor's `test-support` fault seam makes one site of a waited tool
//! run fail with planted text: the blocking spawn task panics, observing the
//! reaped process fails, or settling it fails. Each answer, and the thread a
//! caller can read, carries none of the planted text.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture};
use serde_json::{Value, json};

const TOOL: &str = "tool:x98/seam-probe";

fn plant(project: &Path, fixture: &FastFixture) {
    let path = project.join(".ryeos/tools/x98/seam-probe.yaml");
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            r#"category: "x98"
version: "1.0.0"
description: "X-98 seam fixture"
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
config:
  command: /bin/echo
  args: ["seam-probe"]
  timeout_secs: 30
"#,
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )
    .expect("write signed tool");
}

fn assert_no_planted_text(view: &Value) {
    let rendered = view.to_string();
    for word in ["x98-planted-seam-cause", "/srv/planted/path"] {
        assert!(
            !rendered.contains(word),
            "the caller-visible view carries `{word}`: {view}"
        );
    }
}

/// The ids of every thread the caller can list, found wherever the answer
/// names them.
fn thread_ids(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(id) = map.get("thread_id").and_then(Value::as_str) {
                found.push(id.to_owned());
            }
            map.values().for_each(|inner| thread_ids(inner, found));
        }
        Value::Array(items) => items.iter().for_each(|inner| thread_ids(inner, found)),
        _ => {}
    }
}

async fn newest_thread_id(h: &DaemonHarness) -> String {
    let (status, listed) = h
        .post_execute(
            "service:threads/list",
            ".",
            json!({"sort": "newest", "limit": 5}),
        )
        .await
        .expect("threads/list");
    assert!(status.is_success(), "threads/list: {status} {listed}");
    let mut ids = Vec::new();
    thread_ids(&listed, &mut ids);
    ids.into_iter()
        .next()
        .unwrap_or_else(|| panic!("no thread listed: {listed}"))
}

async fn diagnostics_reason(h: &DaemonHarness, thread_id: &str) -> Option<String> {
    let (status, diagnostics) = h
        .post_execute(
            "service:threads/diagnostics",
            ".",
            json!({"thread_id": thread_id}),
        )
        .await
        .expect("threads/diagnostics");
    assert!(status.is_success(), "diagnostics: {status} {diagnostics}");
    diagnostics["result"]["diagnostics"]["reason"]
        .as_str()
        .map(str::to_owned)
}

async fn start_with_fault(site: &str) -> (DaemonHarness, tempfile::TempDir) {
    let (h, fixture) = DaemonHarness::start_fast_with(
        |_state_path, _user_space, _fixture| Ok(()),
        |command| {
            command.env(ryeos_app::env_contract::CALLER_ERROR_FAULT_TEST_ENV, site);
        },
    )
    .await
    .expect("start the fast-fixture daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), &fixture);
    (h, project)
}

async fn run(h: &DaemonHarness, project: &Path) -> (reqwest::StatusCode, Value) {
    h.post_execute(TOOL, project.to_str().expect("utf-8 path"), json!({}))
        .await
        .expect("post execute")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_observe_or_settle_fault_answers_with_its_step_and_no_cause() {
    for step in ["observe", "settle"] {
        let (h, project) = start_with_fault(step).await;
        let (status, answer) = run(&h, project.path()).await;
        assert!(!status.is_success(), "{step}: {status} {answer}");
        assert_eq!(answer["code"], "subprocess_run_failed", "{step}: {answer}");
        assert_eq!(answer["details"]["step"], step, "{step}: {answer}");
        assert_no_planted_text(&answer);

        let thread_id = newest_thread_id(&h).await;
        let (_, thread) = h
            .post_execute("service:threads/get", ".", json!({"thread_id": thread_id}))
            .await
            .expect("threads/get");
        assert_no_planted_text(&thread);
        // The reason is the planted cause: the fault fired.
        let reason = diagnostics_reason(&h, &thread_id)
            .await
            .unwrap_or_else(|| panic!("{step}: no diagnostics reason"));
        assert!(
            reason.contains("x98-planted-seam-cause"),
            "{step}: {reason}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spawn_fault_fails_the_thread_and_answers_without_the_cause() {
    let (h, project) = start_with_fault("spawn").await;
    let (status, answer) = run(&h, project.path()).await;
    assert!(!status.is_success(), "spawn: {status} {answer}");
    assert_no_planted_text(&answer);
    let thread_id = newest_thread_id(&h).await;
    let (_, thread) = h
        .post_execute("service:threads/get", ".", json!({"thread_id": thread_id}))
        .await
        .expect("threads/get");
    assert_no_planted_text(&thread);
    // The fault fired: the stored error is the panic code, with no cause
    // text, and the answer names the step.
    assert_eq!(
        thread["result"]["result"]["error"]["code"], "task_panic",
        "{thread}"
    );
    assert_eq!(answer["code"], "subprocess_run_failed", "{answer}");
    assert_eq!(answer["details"]["step"], "spawn", "{answer}");
    let reason = diagnostics_reason(&h, &thread_id)
        .await
        .expect("spawn: a diagnostics reason");
    assert!(reason.contains("x98-planted-seam-cause"), "{reason}");
}

/// The runtime-request path of a directive launch fails before the runtime
/// process is built: the thread is finalized with a code and a step, and the
/// reason is read only through the diagnostics record.
#[tokio::test(flavor = "multi_thread")]
async fn a_pre_runtime_fault_stores_a_code_and_a_step_and_no_cause() {
    use common::fast_fixture::{register_config_fixture_bundle, register_workflow_bundles};
    use common::mock_provider::{MockProvider, MockResponse};

    use super::endorsement_launch_e2e::{
        plant_directive_with_context, plant_mock_provider, plant_model_routing,
    };

    let mock = MockProvider::start(vec![MockResponse::Text("never reached".into())]).await;
    let mock_url = mock.base_url.clone();
    let project = tempfile::tempdir().expect("project tempdir");
    let project_path = project.path().to_path_buf();
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_config_fixture_bundle(state_path, "fixture-seam-model-config", fixture, |root| {
            plant_mock_provider(root, &mock_url, &fixture.publisher)
        })?;
        plant_model_routing(&project_path, &fixture.publisher)?;
        plant_directive_with_context(
            &project_path,
            "test/seam_dir",
            "Say hello.",
            &[],
            &fixture.publisher,
        )?;
        Ok(())
    };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |command| {
        command.env(
            ryeos_app::env_contract::CALLER_ERROR_FAULT_TEST_ENV,
            "pre_runtime",
        );
    })
    .await
    .expect("start the fast-fixture daemon");

    let (status, answer) = h
        .post_execute(
            "directive:test/seam_dir",
            project.path().to_str().expect("utf-8 path"),
            json!({"name": "test"}),
        )
        .await
        .expect("post execute");
    assert!(!status.is_success(), "{status} {answer}");
    assert_no_planted_text(&answer);
    assert_eq!(answer["code"], "pre_runtime_failure", "{answer}");
    assert_eq!(answer["details"]["step"], "pre_runtime", "{answer}");

    let thread_id = newest_thread_id(&h).await;
    let (_, thread) = h
        .post_execute("service:threads/get", ".", json!({"thread_id": thread_id}))
        .await
        .expect("threads/get");
    assert_no_planted_text(&thread);
    let error = &thread["result"]["result"]["error"];
    assert_eq!(error["code"], "pre_runtime_failure", "{thread}");
    assert_eq!(error["step"], "pre_runtime", "{thread}");
    assert!(error.get("message").is_none(), "{thread}");
    let reason = diagnostics_reason(&h, &thread_id)
        .await
        .expect("a diagnostics reason");
    assert!(reason.contains("x98-planted-seam-cause"), "{reason}");
}

/// A run that fails once its thread id is fixed and before its thread row is
/// published has no thread to read. The answer still names the id and a
/// closed cause code, the reason is read from the stored record under that id
/// by a caller holding the diagnostics capability, an id nothing holds is not
/// found, and a caller without the capability reads none of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_failing_before_its_thread_row_names_its_id_and_keeps_its_reason_readable() {
    let outsider = lillux::crypto::Ed25519SigningKey::from_seed(&[0x73_u8; 32]);
    let outsider_plant = outsider.clone();
    let (h, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user_space, fixture| {
            common::fast_fixture::write_authorized_key_with_own_scopes(
                state_path,
                &outsider_plant,
                &fixture.node,
                &["ryeos.execute.*"],
            )
        },
        |command| {
            command.env(
                ryeos_app::env_contract::CALLER_ERROR_FAULT_TEST_ENV,
                "pre_thread",
            );
        },
    )
    .await
    .expect("start the fast-fixture daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), &fixture);

    let (status, answer) = run(&h, project.path()).await;
    assert!(!status.is_success(), "{status} {answer}");
    assert_eq!(answer["code"], "subprocess_run_failed", "{answer}");
    assert_eq!(answer["details"]["step"], "admit", "{answer}");
    assert_eq!(answer["details"]["cause"], "unclassified", "{answer}");
    assert_no_planted_text(&answer);
    let thread_id = answer["details"]["thread_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the answer names no thread: {answer}"))
        .to_owned();

    // The reason is held under the id although no thread row exists.
    let reason = diagnostics_reason(&h, &thread_id)
        .await
        .expect("the stored reason is readable without a thread row");
    assert!(reason.contains("x98-planted-seam-cause"), "{reason}");

    // An id with neither a thread nor a record is not found.
    let (status, unknown) = h
        .post_execute(
            "service:threads/diagnostics",
            ".",
            json!({"thread_id": "T-00000000000000000000000000000000"}),
        )
        .await
        .expect("threads/diagnostics");
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{unknown}");

    // A caller without the capability reads none of the node's text.
    let body = json!({
        "item_ref": "service:threads/diagnostics",
        "ref_bindings": {},
        "parameters": {"thread_id": thread_id},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body).expect("encode");
    let node_key = h.node_key.as_ref().expect("node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(&outsider, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("send");
    let refused_status = response.status();
    let refused: Value = response.json().await.unwrap_or(Value::Null);
    assert!(!refused_status.is_success(), "{refused_status} {refused}");
    assert_no_planted_text(&refused);
}

/// A graph node that runs an ordinary tool whose run fails reports the failure
/// with its cause code and the thread whose diagnostics hold the reason, and
/// that reason is readable.
#[tokio::test(flavor = "multi_thread")]
async fn a_graph_node_running_a_failing_tool_reports_its_cause_and_the_stored_reason() {
    graph_node_reports_cause("pre_thread", "unclassified").await;
}

/// The same, where the run fails as an unusable process scope does: the node's
/// text names the process-scope code.
#[tokio::test(flavor = "multi_thread")]
async fn a_graph_node_whose_process_scope_fails_names_the_process_scope_code() {
    graph_node_reports_cause("scope", "process_scope_unavailable").await;
}

async fn graph_node_reports_cause(site: &str, expected_cause: &str) {
    let (h, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user_space, fixture| {
            common::fast_fixture::register_workflow_bundles(state_path, fixture)
        },
        |command| {
            command.env(ryeos_app::env_contract::CALLER_ERROR_FAULT_TEST_ENV, site);
        },
    )
    .await
    .expect("start the fast-fixture daemon with the workflow bundles");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), &fixture);
    let graphs = project.path().join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs).expect("graphs dir");
    std::fs::write(
        graphs.join("probe.yaml"),
        lillux::signature::sign_content(
            r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.tool.x98/seam-probe
config:
  start: run
  nodes:
    run:
      action:
        item_id: "tool:x98/seam-probe"
        ref_bindings: {}
        params: {}
      next:
        type: unconditional
        to: done
    done:
      node_type: return
"#,
            &fixture.publisher,
            "#",
            None,
        ),
    )
    .expect("write signed graph");

    let (_, body) = h
        .post_execute(
            "graph:probe",
            project.path().to_str().expect("utf-8 path"),
            json!({}),
        )
        .await
        .expect("post execute");
    assert_no_planted_text(&body);
    let error = body["result"]["result"]["error"]
        .as_str()
        .unwrap_or_else(|| panic!("the graph names no node error: {body:#}"));
    assert!(
        error.contains(&format!("(cause `{expected_cause}`)")),
        "{error}"
    );
    let thread_id = error
        .split("diagnostics of thread ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("the node error names no thread: {error}"))
        .to_owned();
    let reason = diagnostics_reason(&h, &thread_id)
        .await
        .expect("the stored reason is readable");
    assert!(reason.contains("x98-planted-seam-cause"), "{reason}");
}
