//! The adapter end to end against the scripted protocol peer: the real
//! adapter binary, started the way the bridge starts it, with the peer as its
//! pinned tool. The peer shows the mechanism only.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const ADAPTER: &str = env!("CARGO_BIN_EXE_ryeos-acp-adapter");
const TOOL: &str = env!("CARGO_BIN_EXE_ryeos-acp-script-tool");
const WAIT: Duration = Duration::from_secs(10);

fn sha256_of(path: &str) -> String {
    lillux::sha256_hex(&std::fs::read(path).unwrap())
}

fn adapter_digest() -> String {
    sha256_of(ADAPTER)
}

fn args(cancel: &str, timeout_ms: u64, replay: &[&str]) -> Vec<String> {
    let mut list = vec![
        "--cancel".to_owned(),
        cancel.to_owned(),
        "--cancel-timeout-ms".to_owned(),
        timeout_ms.to_string(),
        "--auth-method-kind".to_owned(),
        "none".to_owned(),
        "--tool-sha256".to_owned(),
        sha256_of(TOOL),
        "--replay".to_owned(),
    ];
    list.extend(replay.iter().map(|value| (*value).to_owned()));
    list
}

fn default_args() -> Vec<String> {
    args("wait_for_prompt", 5_000, &["session_resume"])
}

struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Value>,
    dir: tempfile::TempDir,
}

impl Session {
    fn start(script: Value, args: Vec<String>) -> Self {
        Self::start_as(script, args, adapter_digest(), PathBuf::from(TOOL))
    }

    fn start_as(script: Value, args: Vec<String>, digest: String, tool: PathBuf) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let script_path = dir.path().join("script.json");
        std::fs::write(&script_path, serde_json::to_vec(&script).unwrap()).unwrap();
        let mut child = Command::new(ADAPTER)
            .args(args)
            .env("RYEOS_WORKLOAD_CAPTURE_DIGEST", digest)
            .env("ACP_TOOL_EXECUTABLE", tool)
            .env("ACP_SCRIPT", &script_path)
            .env("ACP_SCRIPT_LOG", dir.path().join("tool.log"))
            .env("ACP_SCRIPT_SELF", TOOL)
            .env("ACP_SLEEPER_PID", dir.path().join("sleeper.pid"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else {
                    return;
                };
                if sender.send(serde_json::from_str(&line).unwrap()).is_err() {
                    return;
                }
            }
        });
        Self {
            child,
            stdin,
            lines,
            dir,
        }
    }

    fn send(&mut self, message: Value) {
        let stdin = self.stdin.as_mut().unwrap();
        let mut line = serde_json::to_vec(&message).unwrap();
        line.push(b'\n');
        stdin.write_all(&line).unwrap();
        stdin.flush().unwrap();
    }

    fn recv(&self) -> Value {
        self.lines
            .recv_timeout(WAIT)
            .expect("the adapter sent nothing in time")
    }

    /// Whether the adapter's output closed with nothing more on it.
    fn output_closed(&self) -> bool {
        matches!(
            self.lines.recv_timeout(WAIT),
            Err(RecvTimeoutError::Disconnected)
        )
    }

    fn initialize(&mut self) -> Value {
        self.send(json!({"id": 1, "method": "initialize", "params": {"protocolVersion": 1}}));
        let response = self.recv();
        assert_eq!(response["id"], 1, "{response}");
        response
    }

    /// Close the adapter's input and wait for it to exit.
    fn finish(mut self) -> (bool, Vec<Value>, tempfile::TempDir) {
        drop(self.stdin.take());
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the adapter did not exit");
            std::thread::sleep(Duration::from_millis(20));
        };
        let log = tool_log(self.dir.path());
        (status.success(), log, self.dir)
    }
}

fn tool_log(dir: &Path) -> Vec<Value> {
    std::fs::read_to_string(dir.join("tool.log"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn v1_init() -> Value {
    json!({"protocolVersion": 1, "agentCapabilities": {}, "authMethods": []})
}

fn v2_init() -> Value {
    json!({"protocolVersion": 2, "capabilities": {}})
}

/// The opening steps every script shares: initialize and one new session.
fn opening(init: Value) -> Vec<Value> {
    vec![
        json!({"expect": "initialize"}),
        json!({"reply": "initialize", "result": init}),
        json!({"expect": "session/new"}),
        json!({"reply": "session/new", "result": {"sessionId": "s1"}}),
    ]
}

fn open(session: &mut Session) {
    let init = session.initialize();
    assert!(init.get("result").is_some(), "{init}");
    session
        .send(json!({"id": 2, "method": "session/new", "params": {"cwd": "/w", "mcpServers": []}}));
    let created = session.recv();
    assert_eq!(created["result"]["sessionId"], "s1", "{created}");
}

fn prompt(session: &mut Session, id: u64) {
    session.send(json!({
        "id": id,
        "method": "session/prompt",
        "params": {"sessionId": "s1", "prompt": [{"type": "text", "text": "go"}]}
    }));
}

/// Send a first-generation prompt and take its acknowledgement: the
/// adapter's own, empty, so no turn-end rule can read anything in it.
fn prompt_v1(session: &mut Session, id: u64) {
    prompt(session, id);
    let ack = session.recv();
    assert_eq!(ack["id"], id, "{ack}");
    assert_eq!(ack["result"], json!({}), "{ack}");
    assert_adapter_generated(&ack);
}

/// The first generation's turn end, passed up as a notification: its result.
fn v1_end(message: &Value) -> &Value {
    assert_eq!(message["method"], "acp.prompt_response", "{message}");
    assert_eq!(message["params"]["sessionId"], "s1", "{message}");
    &message["params"]["result"]
}

fn update(kind: &str, extra: Value) -> Value {
    let mut update = json!({"sessionUpdate": kind});
    for (name, value) in extra.as_object().unwrap() {
        update[name] = value.clone();
    }
    json!({"method": "session/update", "params": {"sessionId": "s1", "update": update}})
}

fn testimony(message: &Value) -> (&str, &str) {
    (
        message["testimony"]["kind"].as_str().unwrap_or("absent"),
        message["testimony"]["adapter_digest"]
            .as_str()
            .unwrap_or("absent"),
    )
}

fn assert_worker_asserted(message: &Value) {
    assert_eq!(
        testimony(message),
        ("worker_asserted", adapter_digest().as_str()),
        "{message}"
    );
}

fn assert_adapter_generated(message: &Value) {
    assert_eq!(
        testimony(message),
        ("adapter_generated", adapter_digest().as_str()),
        "{message}"
    );
}

#[test]
fn a_session_names_the_pinned_adapter_digest_and_refuses_another() {
    let mut script = opening(v1_init());
    script.truncate(2);
    let mut session = Session::start(json!(script), default_args());
    let init = session.initialize();
    assert_worker_asserted(&init);
    assert_eq!(init["result"]["relay"]["generation"], "v1");
    assert_eq!(init["result"]["relay"]["advertisedProtocolVersion"], 1);
    assert_eq!(
        init["result"]["relay"]["toolExecutableSha256"],
        sha256_of(TOOL)
    );
    let (clean, _, _) = session.finish();
    assert!(clean);

    // Handed another digest, the adapter refuses before the tool ever runs.
    let other = Session::start_as(
        json!(opening(v1_init())),
        default_args(),
        "0".repeat(64),
        PathBuf::from(TOOL),
    );
    assert!(other.output_closed());
    let (clean, log, dir) = other.finish();
    assert!(!clean);
    assert!(log.is_empty());
    assert!(!dir.path().join("tool.log").exists());
}

#[test]
fn a_swapped_tool_binary_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let swapped = dir.path().join("tool");
    let mut bytes = std::fs::read(TOOL).unwrap();
    bytes.push(0);
    std::fs::write(&swapped, bytes).unwrap();
    // The signed data still names the pinned tool's digest.
    let session = Session::start_as(
        json!(opening(v1_init())),
        default_args(),
        adapter_digest(),
        swapped,
    );
    assert!(session.output_closed());
    let (clean, log, dir) = session.finish();
    assert!(!clean);
    assert!(log.is_empty());
    assert!(!dir.path().join("tool.log").exists());
}

#[test]
fn every_relayed_event_is_worker_asserted_with_the_adapter_digest() {
    let mut script = opening(v1_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"send": update("agent_message_chunk", json!({"content": {"type": "text", "text": "hi"}}))}),
        json!({"send": update("tool_call", json!({"toolCallId": "t1", "kind": "edit", "title": "edit"}))}),
        json!({"send": {"id": 7, "method": "session/request_permission", "params": {
            "sessionId": "s1",
            "toolCall": {"toolCallId": "t1"},
            "options": [
                {"optionId": "a", "kind": "allow_once", "name": "Allow"},
                {"optionId": "r", "kind": "reject_once", "name": "Reject"}
            ]
        }}}),
        json!({"expect_response": 7}),
        json!({"reply": "session/prompt", "result": {"stopReason": "end_turn"}}),
    ]);
    let mut session = Session::start(json!(script), default_args());
    open(&mut session);
    prompt_v1(&mut session, 3);
    let chunk = session.recv();
    let call = session.recv();
    let permission = session.recv();
    assert_eq!(permission["method"], "session/request_permission");
    session.send(json!({"id": 7, "result": {"outcome": {"outcome": "selected", "optionId": "a"}}}));
    let end = session.recv();
    assert_eq!(v1_end(&end)["stopReason"], "end_turn");
    for message in [&chunk, &call, &permission, &end] {
        assert_worker_asserted(message);
    }
    assert_eq!(chunk["replay"], false);
    let (clean, log, _) = session.finish();
    assert!(clean);
    assert!(
        log.iter()
            .any(|line| line["id"] == 7 && line["result"]["outcome"]["optionId"] == "a")
    );
}

#[test]
fn an_answer_the_adapter_makes_at_cancel_is_adapter_generated() {
    let mut script = opening(v1_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"send": {"id": 9, "method": "session/request_permission", "params": {
            "sessionId": "s1",
            "toolCall": {"toolCallId": "t1", "kind": "execute"},
            "options": [{"optionId": "a", "kind": "allow_once", "name": "Allow"}]
        }}}),
        json!({"expect": "session/cancel"}),
        json!({"reply": "session/prompt", "result": {"stopReason": "cancelled"}}),
    ]);
    let mut session = Session::start(json!(script), default_args());
    open(&mut session);
    prompt_v1(&mut session, 3);
    let permission = session.recv();
    assert_worker_asserted(&permission);
    session.send(json!({"method": "session/cancel", "params": {"sessionId": "s1"}}));
    let answered = session.recv();
    assert_eq!(answered["method"], "acp.adapter_answered", "{answered}");
    assert_eq!(answered["params"]["requestId"], 9);
    assert_eq!(answered["params"]["outcome"], "cancelled");
    assert_adapter_generated(&answered);
    let end = session.recv();
    assert_eq!(v1_end(&end)["stopReason"], "cancelled");
    // The tool's own end is the tool's word.
    assert_worker_asserted(&end);
    // A late decision on the answered request is dropped, never sent twice.
    session.send(json!({"id": 9, "result": {"outcome": {"outcome": "selected", "optionId": "a"}}}));
    let (clean, log, _) = session.finish();
    assert!(clean);
    let answers: Vec<&Value> = log.iter().filter(|line| line["id"] == 9).collect();
    assert_eq!(answers.len(), 1, "{log:?}");
    assert_eq!(answers[0]["result"]["outcome"]["outcome"], "cancelled");
}

#[test]
fn a_v1_and_a_v2_turn_end_both_close_the_bridge_turn() {
    // First generation: the prompt response is the end, so a second prompt
    // is relayed rather than refused as a second turn.
    let mut script = opening(v1_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"reply": "session/prompt", "result": {"stopReason": "end_turn"}}),
        json!({"expect": "session/prompt"}),
        json!({"reply": "session/prompt", "result": {"stopReason": "end_turn"}}),
    ]);
    let mut session = Session::start(json!(script), default_args());
    open(&mut session);
    prompt_v1(&mut session, 3);
    let first = session.recv();
    assert_eq!(v1_end(&first)["stopReason"], "end_turn");
    assert_worker_asserted(&first);
    // The acknowledgement of a second prompt is not a refusal: the first
    // turn ended.
    prompt_v1(&mut session, 4);
    let second = session.recv();
    assert_eq!(v1_end(&second)["stopReason"], "end_turn");
    assert!(session.finish().0);

    // Second generation: the prompt returns early and the idle state ends
    // the turn.
    let mut script = opening(v2_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"reply": "session/prompt", "result": {}}),
        json!({"send": update("state_update", json!({"state": "idle", "stopReason": "end_turn"}))}),
        json!({"expect": "session/prompt"}),
        json!({"reply": "session/prompt", "result": {}}),
    ]);
    let mut session = Session::start(json!(script), default_args());
    let init = session.initialize();
    assert_eq!(init["result"]["relay"]["generation"], "v2");
    assert_eq!(init["result"]["relay"]["advertisedProtocolVersion"], 2);
    session
        .send(json!({"id": 2, "method": "session/new", "params": {"cwd": "/w", "mcpServers": []}}));
    session.recv();
    prompt(&mut session, 3);
    let early = session.recv();
    assert_eq!(early["id"], 3);
    let idle = session.recv();
    assert_eq!(idle["params"]["update"]["state"], "idle", "{idle}");
    assert_eq!(idle["replay"], false);
    assert_worker_asserted(&idle);
    prompt(&mut session, 4);
    let second = session.recv();
    assert_eq!(second["id"], 4);
    assert!(second.get("error").is_none(), "{second}");
    assert!(session.finish().0);
}

#[test]
fn an_unknown_session_update_kind_is_recorded_not_refused() {
    let large = "x".repeat(70 * 1024);
    let mut script = opening(v1_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"send": update("vendor_widget", json!({"payload": large}))}),
        json!({"send": update("agent_message_chunk", json!({"content": {"type": "text", "text": "after"}}))}),
        json!({"reply": "session/prompt", "result": {"stopReason": "end_turn"}}),
    ]);
    let mut session = Session::start(json!(script), default_args());
    open(&mut session);
    prompt_v1(&mut session, 3);
    let unknown = session.recv();
    assert_eq!(unknown["method"], "acp.update_unknown", "{unknown}");
    assert_eq!(unknown["params"]["kind"], "vendor_widget");
    assert_eq!(unknown["params"]["truncated"], true);
    assert!(unknown["params"]["raw"].as_str().unwrap().len() <= 64 * 1024);
    assert_worker_asserted(&unknown);
    let after = session.recv();
    assert_eq!(
        after["params"]["update"]["sessionUpdate"],
        "agent_message_chunk"
    );
    let end = session.recv();
    assert_eq!(v1_end(&end)["stopReason"], "end_turn");
    assert!(session.finish().0);
}

#[test]
fn cancel_behaviours_follow_the_tool_bundles_data() {
    // interrupt: the turn ends at once, the adapter's word; the tool's own
    // late end is dropped and the next prompt is relayed.
    let mut script = opening(v1_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"expect": "session/cancel"}),
        json!({"sleep_ms": 200}),
        json!({"reply": "session/prompt", "result": {"stopReason": "cancelled"}}),
        json!({"expect": "session/prompt"}),
        json!({"reply": "session/prompt", "result": {"stopReason": "end_turn"}}),
    ]);
    let mut session = Session::start(json!(script), args("interrupt", 5_000, &["session_resume"]));
    open(&mut session);
    prompt_v1(&mut session, 3);
    session.send(json!({"method": "session/cancel", "params": {"sessionId": "s1"}}));
    let end = session.recv();
    assert_eq!(v1_end(&end)["adapterCode"], "cancel_interrupt");
    assert_adapter_generated(&end);
    std::thread::sleep(Duration::from_millis(400));
    prompt_v1(&mut session, 4);
    let next = session.recv();
    assert_eq!(
        v1_end(&next)["stopReason"],
        "end_turn",
        "the tool's late end was relayed: {next}"
    );
    assert!(session.finish().0);

    // wait_for_prompt and queue_then_cancel against a tool that never shows
    // the prompt queued and never ends it: the first sends the cancel at once,
    // the second holds it; both end the turn at the timeout.
    for (behaviour, cancel_sent) in [("wait_for_prompt", true), ("queue_then_cancel", false)] {
        let mut script = opening(v1_init());
        script.extend([
            json!({"expect": "session/prompt"}),
            json!({"ignore_input": true}),
        ]);
        let mut session = Session::start(json!(script), args(behaviour, 300, &["session_resume"]));
        open(&mut session);
        prompt_v1(&mut session, 3);
        session.send(json!({"method": "session/cancel", "params": {"sessionId": "s1"}}));
        let end = session.recv();
        assert_eq!(
            v1_end(&end)["adapterCode"],
            "cancel_timeout",
            "{behaviour}: {end}"
        );
        assert_adapter_generated(&end);
        let (clean, log, _) = session.finish();
        assert!(
            !clean,
            "{behaviour}: the timeout stops the tool and the adapter"
        );
        assert_eq!(
            log.iter().any(|line| line["method"] == "session/cancel"),
            cancel_sent,
            "{behaviour}: {log:?}"
        );
    }

    // queue_then_cancel sends the held cancel once the prompt is queued.
    let mut script = opening(v1_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"sleep_ms": 200}),
        json!({"send": update("agent_message_chunk", json!({"content": {"type": "text", "text": "queued"}}))}),
        json!({"expect": "session/cancel"}),
        json!({"reply": "session/prompt", "result": {"stopReason": "cancelled"}}),
    ]);
    let mut session = Session::start(
        json!(script),
        args("queue_then_cancel", 5_000, &["session_resume"]),
    );
    open(&mut session);
    prompt_v1(&mut session, 3);
    session.send(json!({"method": "session/cancel", "params": {"sessionId": "s1"}}));
    let chunk = session.recv();
    assert_eq!(
        chunk["params"]["update"]["sessionUpdate"],
        "agent_message_chunk"
    );
    let end = session.recv();
    assert_eq!(v1_end(&end)["stopReason"], "cancelled");
    assert_worker_asserted(&end);
    assert!(session.finish().0);
}

#[test]
fn a_replayed_update_is_not_counted_as_a_new_turn() {
    // Resume readiness: replay ends with the resume response. A replayed idle
    // state ends no turn, and the next live turn still runs.
    let mut script = opening(v2_init());
    script.extend([
        json!({"expect": "session/resume"}),
        json!({"send": update("agent_message_chunk", json!({"content": {"type": "text", "text": "old"}}))}),
        json!({"send": update("state_update", json!({"state": "idle"}))}),
        json!({"reply": "session/resume", "result": {}}),
        json!({"expect": "session/prompt"}),
        json!({"reply": "session/prompt", "result": {}}),
        json!({"send": update("state_update", json!({"state": "idle"}))}),
    ]);
    let mut session = Session::start(json!(script), default_args());
    session.initialize();
    session
        .send(json!({"id": 2, "method": "session/new", "params": {"cwd": "/w", "mcpServers": []}}));
    session.recv();
    session.send(json!({"id": 5, "method": "session/load", "params": {"sessionId": "s1"}}));
    let old = session.recv();
    let old_idle = session.recv();
    for message in [&old, &old_idle] {
        assert_eq!(message["replay"], true, "{message}");
        assert_worker_asserted(message);
    }
    let loaded = session.recv();
    assert_eq!(loaded["id"], 5);
    prompt(&mut session, 6);
    let early = session.recv();
    assert_eq!(early["id"], 6);
    let idle = session.recv();
    assert_eq!(idle["replay"], false);
    let (clean, log, _) = session.finish();
    assert!(clean);
    // The second generation resumes with its own method.
    assert!(log.iter().any(|line| line["method"] == "session/resume"));

    // Quiet readiness: a tool whose resume never answers is declared loaded
    // after the quiet window, by the adapter.
    let mut script = opening(v2_init());
    script.extend([
        json!({"expect": "session/resume"}),
        json!({"send": update("agent_message_chunk", json!({"content": {"type": "text", "text": "old"}}))}),
        json!({"ignore_input": true}),
    ]);
    let mut session = Session::start(
        json!(script),
        args(
            "wait_for_prompt",
            5_000,
            &["quiet_is_loaded", "--replay-quiet-ms", "200"],
        ),
    );
    session.initialize();
    session
        .send(json!({"id": 2, "method": "session/new", "params": {"cwd": "/w", "mcpServers": []}}));
    session.recv();
    session.send(json!({"id": 5, "method": "session/load", "params": {"sessionId": "s1"}}));
    let old = session.recv();
    assert_eq!(old["replay"], true);
    let loaded = session.recv();
    assert_eq!(loaded["id"], 5);
    assert_adapter_generated(&loaded);
    drop(session);
}

#[test]
fn a_cancel_timeout_leaves_nothing_running() {
    let mut script = opening(v1_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"spawn_sleeper": true}),
        json!({"ignore_input": true}),
    ]);
    let mut session = Session::start(
        json!(script),
        args("wait_for_prompt", 300, &["session_resume"]),
    );
    open(&mut session);
    prompt_v1(&mut session, 3);
    let pid_file = session.dir.path().join("sleeper.pid");
    let deadline = Instant::now() + WAIT;
    let pids = loop {
        if let Ok(text) = std::fs::read_to_string(&pid_file)
            && let Some((group, sleeper)) = text.trim().split_once(' ')
        {
            break (
                group.parse::<u32>().unwrap(),
                sleeper.parse::<u32>().unwrap(),
            );
        }
        assert!(Instant::now() < deadline, "the tool started no sleeper");
        std::thread::sleep(Duration::from_millis(20));
    };
    session.send(json!({"method": "session/cancel", "params": {"sessionId": "s1"}}));
    let end = session.recv();
    assert_eq!(v1_end(&end)["adapterCode"], "cancel_timeout");
    assert_adapter_generated(&end);
    let (clean, _, _) = session.finish();
    assert!(!clean);
    // The tool's whole group is gone: the tool and the process it started.
    let deadline = Instant::now() + WAIT;
    loop {
        if lillux::group_presence(i64::from(pids.0), None, &[]) == lillux::GroupPresence::Absent {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the tool's group (sleeper {}) is still running",
            pids.1
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_v1_prompt_acknowledgement_never_ends_the_turn() {
    let mut script = opening(v1_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"sleep_ms": 300}),
        json!({"reply": "session/prompt", "result": {"stopReason": "end_turn"}}),
        json!({"expect": "session/prompt"}),
        json!({"reply": "session/prompt", "result": {"stopReason": "end_turn"}}),
    ]);
    let mut session = Session::start(json!(script), default_args());
    open(&mut session);
    prompt(&mut session, 3);
    let ack = session.recv();
    // Only the id, an empty result and the adapter's testimony: no stop
    // reason, no content, nothing a turn-end rule can read.
    let mut keys: Vec<&str> = ack
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["id", "result", "testimony"], "{ack}");
    assert_eq!(ack["result"], json!({}));
    assert_adapter_generated(&ack);
    // The turn is still running after the acknowledgement: a second prompt
    // is refused until the tool's own end arrives.
    prompt(&mut session, 4);
    let refused = session.recv();
    assert_eq!(refused["id"], 4);
    assert!(refused.get("error").is_some(), "{refused}");
    assert_adapter_generated(&refused);
    let end = session.recv();
    assert_eq!(v1_end(&end)["stopReason"], "end_turn");
    prompt_v1(&mut session, 5);
    assert_eq!(v1_end(&session.recv())["stopReason"], "end_turn");
    assert!(session.finish().0);
}

#[test]
fn the_relayed_v1_prompt_response_is_the_tools_own_and_worker_asserted() {
    let body = json!({
        "stopReason": "max_tokens",
        "usage": {"inputTokens": 3, "outputTokens": 5},
        "_meta": {"vendor": {"nested": [1, 2]}}
    });
    let mut script = opening(v1_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"reply": "session/prompt", "result": body.clone()}),
        json!({"expect": "session/prompt"}),
        // The adapter's ids run initialize 1, session/new 2, then one per
        // prompt: the second prompt is 4.
        json!({"send": {"id": 4, "error": {"code": -32000, "message": "model refused", "data": {"k": 1}}}}),
    ]);
    let mut session = Session::start(json!(script), default_args());
    open(&mut session);
    prompt_v1(&mut session, 3);
    let end = session.recv();
    assert_eq!(end["params"]["outcome"], "result");
    assert_eq!(v1_end(&end), &body);
    assert_worker_asserted(&end);
    prompt_v1(&mut session, 5);
    let failed = session.recv();
    assert_eq!(failed["method"], "acp.prompt_response");
    assert_eq!(failed["params"]["outcome"], "error");
    assert_eq!(
        failed["params"]["error"],
        json!({"code": -32000, "message": "model refused", "data": {"k": 1}})
    );
    assert_worker_asserted(&failed);
    assert!(session.finish().0);
}

#[test]
fn a_v1_tool_that_exits_mid_turn_ends_the_turn_adapter_generated() {
    for (step, code) in [
        (json!({"exit": 0}), "tool_exited_mid_turn"),
        (
            json!({"send_raw": "this is not a message"}),
            "tool_stream_broken",
        ),
    ] {
        let mut script = opening(v1_init());
        script.extend([
            json!({"expect": "session/prompt"}),
            step,
            json!({"ignore_input": true}),
        ]);
        let mut session = Session::start(json!(script), default_args());
        open(&mut session);
        prompt_v1(&mut session, 3);
        let end = session.recv();
        assert_eq!(v1_end(&end)["adapterCode"], code, "{end}");
        assert_eq!(v1_end(&end)["stopReason"], "cancelled");
        assert_adapter_generated(&end);
        assert!(session.output_closed(), "{code}");
        let (clean, _, _) = session.finish();
        assert!(!clean, "{code}: the adapter stops with its tool");
    }
}

#[test]
fn a_cancel_during_a_v1_turn_reaches_the_tool() {
    let mut script = opening(v1_init());
    script.extend([
        json!({"expect": "session/prompt"}),
        json!({"expect": "session/cancel"}),
        json!({"reply": "session/prompt", "result": {"stopReason": "cancelled"}}),
    ]);
    let mut session = Session::start(json!(script), default_args());
    open(&mut session);
    prompt_v1(&mut session, 3);
    // The prompt was acknowledged, so the bridge is free to dispatch its
    // cancel route while the turn runs; the adapter answers that request
    // itself and applies the declared behaviour.
    session.send(json!({"id": 6, "method": "session/cancel", "params": {"sessionId": "s1"}}));
    let answered = session.recv();
    assert_eq!(answered["id"], 6);
    assert_eq!(answered["result"], json!({}));
    assert_adapter_generated(&answered);
    let end = session.recv();
    assert_eq!(v1_end(&end)["stopReason"], "cancelled");
    assert_worker_asserted(&end);
    let (clean, log, _) = session.finish();
    assert!(clean);
    let cancels: Vec<&Value> = log
        .iter()
        .filter(|line| line["method"] == "session/cancel")
        .collect();
    assert_eq!(cancels.len(), 1, "{log:?}");
    assert_eq!(cancels[0]["params"]["sessionId"], "s1");
    assert!(
        cancels[0].get("id").is_none(),
        "a cancel is a notification to the tool"
    );
}
