//! A stop is recorded as its separate facts on the stopped thread: who asked
//! (`thread_stop_requested`), from when no new work was admitted
//! (`thread_stop_fenced`), whether the run showed it saw the stop
//! (`thread_stop_acknowledged`), how it ended (`thread_stop_terminated`) and
//! which effects it left unknown (`thread_effect_unresolved`). Each run here
//! is a directive whose mock model calls a tool that hangs, so the stop lands
//! while a tool call is in flight. No model spend: the provider is the FIFO
//! mock.

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::DaemonHarness;
use common::build_signed_headers_for_bytes;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

fn plant_mock_provider(
    root: &Path,
    mock_base_url: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"family: chat_completions
capabilities: {{seed: true, temperature: true}}
reviewed: unreviewed
transport:
  kind: remote_http
  base_url: "{mock_base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth: {{}}
headers: {{}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
pricing:
  input_per_million: "0.0"
  output_per_million: "0.0"
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
    Ok(())
}

fn plant_model_routing(root: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let body = r#"tiers:
  general:
    provider: mock
    model: mock-model
    context_window: 200000
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("model_routing.yaml"), signed)?;
    Ok(())
}

fn plant_directive(root: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let path = root.join(".ryeos/directives/test/stop_facts.md");
    std::fs::create_dir_all(path.parent().expect("directive parent dir"))?;
    let body = r#"---
name: stop_facts
category: "test"
description: "stop facts e2e fixture"
inputs:
  - name: name
    type: string
    required: true
model:
  tier: general
requires:
  capabilities:
    declared:
      - "ryeos.execute.tool.*"
---
Call the stopprobe tool.
"#;
    let signed = lillux::signature::sign_content(body, signer, "<!--", Some("-->"));
    std::fs::write(&path, signed)?;
    Ok(())
}

/// A tool that records its pid, then hangs for ten minutes.
fn plant_hanging_tool(
    root: &Path,
    pid_file: &Path,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/tools/stopprobe");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "stopprobe"
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/tool_streaming"
#   description: "stop probe: hangs"

import os, time

with open({pid_file:?}, "w") as f:
    f.write(str(os.getpid()))
time.sleep(600)
"#,
        pid_file = pid_file.to_str().expect("utf-8 pid file"),
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("stopprobe.py"), signed)?;
    Ok(())
}

fn pid_alive(pid: i32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => false,
        Ok(stat) => stat
            .rsplit(')')
            .next()
            .and_then(|rest| rest.trim().chars().next())
            .is_some_and(|state| state != 'Z'),
    }
}

/// Kills the probe's tool if an assertion fails, so a regression cannot leak
/// a ten-minute sleeper.
struct PidReaper(Vec<i32>);
impl Drop for PidReaper {
    fn drop(&mut self) {
        for pid in &self.0 {
            if pid_alive(*pid) {
                unsafe { libc::kill(*pid, libc::SIGKILL) };
            }
        }
    }
}

struct Rig {
    h: DaemonHarness,
    fixture: FastFixture,
    _mock: MockProvider,
    dirs: Vec<tempfile::TempDir>,
    reaper: PidReaper,
}

/// A daemon whose mock model answers each of `runs` directives with a call of
/// the hanging tool.
async fn rig(runs: usize) -> Rig {
    let mut responses = Vec::new();
    for index in 0..runs {
        responses.push(MockResponse::ToolCall {
            id: format!("c{index}"),
            name: "stopprobe_stopprobe".into(),
            arguments: "{}".into(),
        });
    }
    for _ in 0..runs {
        responses.push(MockResponse::Text("done".into()));
    }
    let mock = MockProvider::start(responses).await;
    let mock_url = mock.base_url.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_config_fixture_bundle(
                state_path,
                "fixture-directive-model-config",
                fixture,
                |bundle_root| plant_mock_provider(bundle_root, &mock_url, &fixture.publisher),
            )
        };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,ryeosd=debug".into()),
        );
    })
    .await
    .expect("start daemon with mock + workflow bundles");
    Rig {
        h,
        fixture,
        _mock: mock,
        dirs: Vec::new(),
        reaper: PidReaper(Vec::new()),
    }
}

impl Rig {
    /// Launch one directive and return its thread id once its tool is running.
    async fn launch_until_tool_runs(&mut self, launch_id: &str) -> String {
        let project = tempfile::tempdir().expect("project tempdir");
        let pid_dir = tempfile::tempdir().expect("pid tempdir");
        let pid_file: PathBuf = pid_dir.path().join("pid");
        plant_model_routing(project.path(), &self.fixture.publisher).expect("plant routing");
        plant_hanging_tool(project.path(), &pid_file, &self.fixture.publisher).expect("plant tool");
        plant_directive(project.path(), &self.fixture.publisher).expect("plant directive");
        let (status, body) = self
            .h
            .post_json(
                "/execute/launch",
                json!({
                    "item_ref": "directive:test/stop_facts",
                    "launch_id": launch_id,
                    "ref_bindings": { "model": "directive:test/stop_facts" },
                    "project_path": project.path().to_str().unwrap(),
                    "parameters": {"name": "World"},
                    "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
                        ryeos_app::execution_policy::ExecutionResponse::Accepted
                    ),
                }),
            )
            .await
            .expect("post /execute/launch");
        assert_eq!(status, reqwest::StatusCode::ACCEPTED, "body={body}");
        let thread_id = body["thread_id"]
            .as_str()
            .unwrap_or_else(|| panic!("accepted response missing thread_id: {body}"))
            .to_string();
        let deadline = Instant::now() + Duration::from_secs(60);
        let pid = loop {
            if let Some(pid) = std::fs::read_to_string(&pid_file)
                .ok()
                .and_then(|text| text.trim().parse::<i32>().ok())
            {
                break pid;
            }
            assert!(Instant::now() < deadline, "tool never wrote its pid file");
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        self.reaper.0.push(pid);
        self.dirs.push(project);
        self.dirs.push(pid_dir);
        thread_id
    }

    async fn status(&self, thread_id: &str) -> String {
        self.h
            .get_thread(thread_id)
            .await
            .expect("threads/get")
            .and_then(|v| v["thread"]["status"].as_str().map(str::to_owned))
            .unwrap_or_default()
    }

    async fn wait_status(&self, thread_id: &str, wanted: &str) {
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut status = self.status(thread_id).await;
        while status != wanted && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(200)).await;
            status = self.status(thread_id).await;
        }
        assert_eq!(status, wanted, "thread {thread_id} must settle {wanted}");
    }

    /// Cancel through `threads.cancel`, signed as the thread's owner.
    async fn cancel(&self, thread_id: &str) -> (reqwest::StatusCode, Value) {
        let path = format!("/threads/{thread_id}/cancel");
        let node_key = self.h.node_key.as_ref().expect("fast fixture node key");
        let user_key = self.h.user_key.as_ref().expect("fast fixture user key");
        let mut request = reqwest::Client::new().post(format!("http://{}{}", self.h.bind, path));
        for (name, value) in build_signed_headers_for_bytes(user_key, node_key, "POST", &path, &[])
        {
            request = request.header(name, value);
        }
        let response = request.send().await.expect("POST cancel");
        let status = response.status();
        (status, response.json().await.unwrap_or_else(|_| json!({})))
    }

    /// Submit a cancel or kill through `commands.submit`, signed as the owner.
    async fn submit(&self, thread_id: &str, command: &str) -> (reqwest::StatusCode, Value) {
        self.h
            .post_execute(
                "service:commands/submit",
                ".",
                json!({"thread_id": thread_id, "command_type": command, "params": {}}),
            )
            .await
            .expect("post commands/submit")
    }

    /// The thread's own events, `(event_type, payload)`, in chain order.
    async fn events(&self, thread_id: &str) -> Vec<(String, Value)> {
        self.h
            .principal_events()
            .await
            .into_iter()
            .filter(|(thread, _, _)| thread == thread_id)
            .map(|(_, kind, payload)| (kind, payload))
            .collect()
    }

    /// The thread's events once its termination fact is recorded.
    async fn events_after_termination(&self, thread_id: &str) -> Vec<(String, Value)> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let events = self.events(thread_id).await;
            if events
                .iter()
                .any(|(kind, _)| kind == "thread_stop_terminated")
            {
                return events;
            }
            assert!(
                Instant::now() < deadline,
                "no thread_stop_terminated on {thread_id}: {:?}",
                kinds(&events)
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

fn kinds(events: &[(String, Value)]) -> Vec<&str> {
    events.iter().map(|(kind, _)| kind.as_str()).collect()
}

fn position(events: &[(String, Value)], kind: &str) -> usize {
    events
        .iter()
        .position(|(event, _)| event == kind)
        .unwrap_or_else(|| panic!("no {kind} in {:?}", kinds(events)))
}

fn all_of<'a>(events: &'a [(String, Value)], kind: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|(event, _)| event == kind)
        .map(|(_, payload)| payload)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_directive_records_request_fence_ack_termination() {
    let mut rig = rig(1).await;
    let thread_id = rig
        .launch_until_tool_runs("L-5f00000000000000000000000000000a")
        .await;
    let (status, body) = rig.cancel(&thread_id).await;
    assert!(status.is_success(), "cancel returned {status}: {body}");
    rig.wait_status(&thread_id, "cancelled").await;
    let events = rig.events_after_termination(&thread_id).await;

    let requested = position(&events, "thread_stop_requested");
    let fenced = position(&events, "thread_stop_fenced");
    let acknowledged = position(&events, "thread_stop_acknowledged");
    let terminated = position(&events, "thread_stop_terminated");
    assert!(
        requested < fenced && fenced < acknowledged && acknowledged < terminated,
        "facts out of order: {:?}",
        kinds(&events)
    );
    let request = &events[requested].1;
    assert_eq!(request["intent"], "cancel");
    assert_eq!(request["origin"], "explicit");
    assert_eq!(request["requested_by"]["kind"], "principal");
    assert!(
        request["requested_by"]["id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
    assert_eq!(all_of(&events, "thread_stop_fenced").len(), 1);
    assert_eq!(events[acknowledged].1["source"], "runtime");
    assert_eq!(
        all_of(&events, "thread_stop_observed").len(),
        1,
        "the directive says once that it saw the stop"
    );
    let termination = &events[terminated].1;
    assert_eq!(termination["status"], "cancelled");
    assert!(
        termination["kill_method"]
            .as_str()
            .is_some_and(|method| !method.is_empty()),
        "{termination}"
    );
    assert_eq!(all_of(&events, "thread_stop_terminated").len(), 1);
    drop(rig);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_call_in_flight_at_cancel_is_an_unresolved_effect_and_its_late_result_closes_it() {
    let mut rig = rig(1).await;
    let thread_id = rig
        .launch_until_tool_runs("L-5f00000000000000000000000000000b")
        .await;
    let (status, body) = rig.cancel(&thread_id).await;
    assert!(status.is_success(), "cancel returned {status}: {body}");
    rig.wait_status(&thread_id, "cancelled").await;
    let events = rig.events_after_termination(&thread_id).await;

    let operation = |payload: &Value| payload["operation_id"].as_str().map(str::to_owned);
    let started: Vec<String> = all_of(&events, "tool_call_start")
        .into_iter()
        .filter_map(operation)
        .collect();
    assert!(
        !started.is_empty(),
        "the tool call was recorded before the cancel: {:?}",
        kinds(&events)
    );
    let fenced = position(&events, "thread_stop_fenced");
    let terminated = position(&events, "thread_stop_terminated");
    let results: Vec<String> = all_of(&events, "tool_call_result")
        .into_iter()
        .filter_map(operation)
        .collect();
    // A result the runtime sent after the stop is admitted only inside the
    // stop window and only for a started call.
    for (index, (kind, payload)) in events.iter().enumerate() {
        if kind == "tool_call_result" && index > fenced {
            assert!(
                index < terminated,
                "a result after termination was admitted"
            );
            assert!(started.contains(&operation(payload).unwrap()));
        }
    }
    let unresolved: Vec<&Value> = all_of(&events, "thread_effect_unresolved")
        .into_iter()
        .filter(|payload| payload["subsystem"] == "tool_call")
        .collect();
    for operation_id in &started {
        let named = unresolved
            .iter()
            .filter(|payload| payload["record_id"] == operation_id.as_str())
            .count();
        if results.contains(operation_id) {
            assert_eq!(named, 0, "a closed call {operation_id} is not unresolved");
        } else {
            assert_eq!(
                named, 1,
                "the call {operation_id} open at termination is one unresolved effect"
            );
        }
    }
    for payload in &unresolved {
        assert_eq!(payload["kind"], "open_call");
        assert_eq!(
            payload.as_object().map(|map| map.len()),
            Some(3),
            "an unresolved effect names the record and copies nothing: {payload}"
        );
    }
    drop(rig);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_runtime_that_never_acknowledges_has_no_ack_fact() {
    let mut rig = rig(1).await;
    let thread_id = rig
        .launch_until_tool_runs("L-5f00000000000000000000000000000c")
        .await;
    // A kill is SIGKILL at once: the runtime never sees it.
    let (status, body) = rig.submit(&thread_id, "kill").await;
    assert!(status.is_success(), "kill returned {status}: {body}");
    rig.wait_status(&thread_id, "killed").await;
    let events = rig.events_after_termination(&thread_id).await;
    position(&events, "thread_stop_requested");
    position(&events, "thread_stop_fenced");
    assert!(
        all_of(&events, "thread_stop_acknowledged").is_empty(),
        "no acknowledgement: {:?}",
        kinds(&events)
    );
    assert!(all_of(&events, "thread_stop_observed").is_empty());
    assert_eq!(
        events[position(&events, "thread_stop_terminated")].1["status"],
        "killed"
    );
    drop(rig);
}

#[tokio::test(flavor = "multi_thread")]
async fn both_cancel_routes_record_the_same_request_fact_with_the_requester() {
    let mut rig = rig(2).await;
    let by_cancel = rig
        .launch_until_tool_runs("L-5f00000000000000000000000000000d")
        .await;

    // A caller refused before is still refused, and records nothing.
    let anonymous = reqwest::Client::new()
        .post(format!("http://{}/threads/{by_cancel}/cancel", rig.h.bind))
        .send()
        .await
        .expect("anonymous cancel");
    assert!(
        !anonymous.status().is_success(),
        "an unsigned cancel must stay refused, got {}",
        anonymous.status()
    );
    let anonymous_submit = reqwest::Client::new()
        .post(format!("http://{}/execute", rig.h.bind))
        .json(&json!({
            "item_ref": "service:commands/submit",
            "ref_bindings": {},
            "parameters": {"thread_id": by_cancel, "command_type": "cancel", "params": {}},
        }))
        .send()
        .await
        .expect("anonymous submit");
    assert!(
        !anonymous_submit.status().is_success(),
        "an unsigned command submit must stay refused, got {}",
        anonymous_submit.status()
    );
    assert!(
        all_of(&rig.events(&by_cancel).await, "thread_stop_requested").is_empty(),
        "a refused caller records no request"
    );

    let (status, body) = rig.cancel(&by_cancel).await;
    assert!(status.is_success(), "cancel returned {status}: {body}");
    rig.wait_status(&by_cancel, "cancelled").await;

    let by_command = rig
        .launch_until_tool_runs("L-5f00000000000000000000000000000e")
        .await;
    let (status, body) = rig.submit(&by_command, "cancel").await;
    assert!(
        status.is_success(),
        "commands.submit returned {status}: {body}"
    );
    rig.wait_status(&by_command, "cancelled").await;

    let first = rig.events_after_termination(&by_cancel).await;
    let second = rig.events_after_termination(&by_command).await;
    let request = |events: &[(String, Value)]| {
        let requests = all_of(events, "thread_stop_requested");
        assert_eq!(requests.len(), 1, "{:?}", kinds(events));
        requests[0].clone()
    };
    let from_cancel = request(&first);
    let from_command = request(&second);
    assert_eq!(
        from_cancel, from_command,
        "both routes record the same request: the caller, the intent and the origin"
    );
    assert_eq!(from_cancel["intent"], "cancel");
    assert_eq!(from_cancel["origin"], "explicit");
    assert_eq!(from_cancel["requested_by"]["kind"], "principal");
    drop(rig);
}
