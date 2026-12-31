//! A live persistent session for daemon tests that does not need the
//! process-scope lane.
//!
//! The lane exists for sessions whose cleanup authority is a qualified node
//! process scope. A session on the `trusted_structured_session` protocol is
//! cleaned up by its process group, which a node owner opts into in node
//! policy and which needs no isolation and no administrator test process.
//! This module plants one such session: a script worker that answers a start
//! command at once and holds a `session.turn` command until the test releases
//! it. The held turn is a file handshake, never a sleep: the worker writes
//! `turn-<n>.started` into the gates directory and answers when
//! `turn-<n>.release` exists, so a test drives the turn from the outside.
//!
//! This is test support only. It adds no production path and depends on no
//! daemon feature beyond `test-support`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

use super::DaemonHarness;
use super::fast_fixture::{self, FAST_FIXTURE_TIME, FastFixture};

const BUNDLE: &str = "live-session-fixture";
const WORKER_REF: &str = "worker:live-session-fixture/session";
const EXECUTION_REF: &str = "worker_execution:live-session-fixture/session";
const CREDENTIAL_PROFILE_ID: &str = "credential:live-session-fixture";
/// The id the worker gives its one session.
pub const SESSION_ID: &str = "live-session-fixture-session";
/// How long the worker holds a turn when the test never releases it. The
/// gate handle releases every turn when it drops, so this only bounds a
/// worker whose test process died; a turn that outlives it answers with an
/// error, never a success.
const HELD_TURN_LIMIT_SECS: u32 = 300;

const WORKER_SCRIPT: &str = r##"#!/usr/bin/python3
import json, os, struct, time
fd = int(os.environ['RYEOS_SESSION_FD'])
boot = os.environ['RYEOS_SESSION_BOOT_IDENTITY']
home = os.environ['RYEOS_WORKLOAD_HOME']
gates = '@@GATES@@'
session_id = '@@SESSION@@'
os.makedirs(os.path.join(home, 'sessions'), exist_ok=True)
with open(os.path.join(home, 'sessions', session_id + '.json'), 'w', encoding='utf-8') as state:
    json.dump({'session_id': session_id, 'sequence': 1}, state, separators=(',', ':'))
def read_exact(size):
    value = b''
    while len(value) < size:
        part = os.read(fd, size - len(value))
        if not part:
            raise SystemExit(0)
        value += part
    return value
def receive():
    return json.loads(read_exact(struct.unpack('>I', read_exact(4))[0]))
def send(kind, request_id, body):
    value = {'protocol':'ryeos.structured-session','version':2,'kind':kind,'request_id':request_id,'body':body}
    raw = json.dumps(value, separators=(',', ':'), allow_nan=False).encode()
    framed = struct.pack('>I', len(raw)) + raw
    offset = 0
    while offset < len(framed):
        offset += os.write(fd, framed[offset:])
send('ready', None, {'boot_identity':boot})
turns = 0
while True:
    frame = receive()
    if frame['kind'] == 'request':
        route = frame['body'].get('route_id') if isinstance(frame['body'], dict) else None
        if route == 'session.turn':
            turns += 1
            open(os.path.join(gates, 'turn-%d.started' % turns), 'w').close()
            release = os.path.join(gates, 'turn-%d.release' % turns)
            deadline = time.monotonic() + @@LIMIT@@
            while not os.path.exists(release) and time.monotonic() < deadline:
                time.sleep(0.02)
            if not os.path.exists(release):
                send('error', frame['request_id'], {'message':'turn %d was never released' % turns})
                continue
        send('final', frame['request_id'], {
            'response':{'result':{'session_id':session_id}},
            'session_observations':[{'kind':'remote_thread','id':session_id}],
            'result_retention':'durable'
        })
    elif frame['kind'] == 'cancel':
        send('error', frame['request_id'], {'message':'cancelled'})
"##;

fn source_directory_digest(files: &BTreeMap<String, Vec<u8>>) -> Result<String> {
    let entries = files
        .iter()
        .map(|(path, bytes)| ryeos_state::objects::SourceClosureFile {
            root: "source".to_owned(),
            path: path.clone(),
            blob_hash: lillux::sha256_hex(bytes),
            size: u64::try_from(bytes.len()).expect("fixture source length fits u64"),
            mode: ryeos_state::objects::SourceFileMode::ReadOnly,
        })
        .collect();
    ryeos_state::objects::SourceClosureManifest::new(
        vec![ryeos_state::objects::LogicalSourceRoot {
            id: "source".to_owned(),
        }],
        entries,
    )?
    .digest()
}

fn route(id: &str, effect: &str, request: &str, retention: &str, binding: Value) -> Value {
    json!({
        "id": id,
        "method": format!("fixture/{}", id.replace('.', "/")),
        "effect_class": effect,
        "request_schema": request,
        "response_schema": "schema/response.json",
        "fixed_params": {},
        "workspace_fields": [],
        "forbidden_non_null_fields": [],
        "response_predicates": [],
        "observations": [],
        "result_retention": retention,
        "ceremony": null,
        "session_binding": binding,
    })
}

fn worker_source() -> Result<BTreeMap<String, Vec<u8>>> {
    let required = json!({"action":"require","request_field":"session_id","response_pointer":null});
    let mut inspect = route(
        "session.inspect",
        "pure_read",
        "schema/session-request.json",
        "ephemeral",
        required.clone(),
    );
    inspect["audience"] = json!("runtime");
    let mut resume = route(
        "session.resume",
        "session_mutation",
        "schema/session-request.json",
        "ephemeral",
        json!({"action":"bind_expected","request_field":"session_id","response_pointer":"/result/session_id"}),
    );
    resume["audience"] = json!("runtime");
    let start = route(
        "session.start",
        "session_mutation",
        "schema/request.json",
        "durable",
        json!({"action":"bind_new","request_field":null,"response_pointer":"/result/session_id"}),
    );
    let turn = route(
        "session.turn",
        "session_mutation",
        "schema/session-request.json",
        "ephemeral",
        required,
    );
    let profile = serde_json::to_vec(&json!({
        "schema_version": ryeos_engine::structured_session_profile::STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION,
        "transport": "stdio_jsonrpc",
        "http_sse": null,
        "configuration_authority": "immutable_argv",
        "workload_realization_id": "live-session-fixture",
        "workload_executable": "fixture-worker",
        "workload_args": [],
        "workload_home_env": "RYEOS_WORKLOAD_HOME",
        "required_process_environment": [],
        "workload_client": null,
        "baseline_config": "baseline.conf",
        "baseline_destination": "fixture.conf",
        "auxiliary_configs": [],
        "runtime_configs": [],
        "configuration_absence": {"absolute_paths":[],"startup_ancestor_paths":[],"route_ancestor_paths":[]},
        "external_candidate": null,
        "portable_state": {
            "schema": 1,
            "restore_contract": "ryeos.worker_session.restore.v1",
            "max_depth": 8,
            "max_entries": 8,
            "max_file_bytes": 65536,
            "max_total_bytes": 65536,
            "selectors": [
                {"pattern":"fixture.conf","class":"forbidden_or_unknown","max_matches":1},
                {"pattern":"sessions/**","class":"forbidden_or_unknown","max_matches":8},
                {"pattern":"sessions/{session_id}.json","class":"portable_session_state","max_matches":1}
            ]
        },
        "credential_subject": {
            "schema": 1,
            "contract": "live-session-fixture.account.v1",
            "json_pointers": ["/email", "/type"]
        },
        "initialization": [{
            "method": "initialize",
            "effect_class": "pure_read",
            "params": {},
            "response_schema": "schema/init.json",
            "notification": null
        }],
        "recovery": {
            "resume_route": "session.resume",
            "inspect_route": "session.inspect",
            "route_sets": ["session"]
        },
        "route_sets": {"session": ["session.inspect", "session.resume", "session.start", "session.turn"]},
        "routes": [start, inspect, resume, turn],
        "notifications": [],
        "ignored_notifications": [],
        "server_requests": []
    }))?;
    Ok(BTreeMap::from([
        ("baseline.conf".to_owned(), b"fixture=true\n".to_vec()),
        ("profile.json".to_owned(), profile),
        ("schema/init.json".to_owned(), br#"{"type":"object"}"#.to_vec()),
        (
            "schema/request.json".to_owned(),
            br#"{"type":"object","additionalProperties":false}"#.to_vec(),
        ),
        (
            "schema/session-request.json".to_owned(),
            br#"{"type":"object","required":["session_id"],"properties":{"session_id":{"type":"string"}},"additionalProperties":false}"#.to_vec(),
        ),
        (
            "schema/response.json".to_owned(),
            br#"{"type":"object","required":["session_id"],"properties":{"session_id":{"type":"string"}},"additionalProperties":false}"#.to_vec(),
        ),
    ]))
}

fn write_signed(path: &Path, body: &str, fixture: &FastFixture) -> Result<()> {
    std::fs::create_dir_all(path.parent().context("fixture file has no parent")?)?;
    std::fs::write(
        path,
        lillux::signature::sign_content_at(body, &fixture.publisher, "#", None, FAST_FIXTURE_TIME),
    )?;
    Ok(())
}

/// Let the node's own host class accept trusted process-group sessions, the
/// way a node owner does in signed node policy. Nothing else in the policy
/// moves, and the seed must be the unmodified disabled-isolation one.
fn opt_in_trusted_sessions(state_path: &Path, node: &Ed25519SigningKey) -> Result<()> {
    let policy_path = state_path.join(".ryeos/node/policies/isolation.yaml");
    let signed = std::fs::read_to_string(&policy_path)?;
    let body = lillux::signature::strip_signature_lines(&signed);
    let mut policy: Value = serde_yaml::from_str(&body)?;
    let class = fast_fixture::fixture_host_class_of_policy(&policy)?;
    ensure!(
        policy.pointer(&format!("/policy/host_classes/{class}/mode")) == Some(&json!("disabled"))
            && policy.pointer(&format!(
                "/policy/host_classes/{class}/trusted_process_group_sessions"
            )) == Some(&json!(false)),
        "the live session fixture needs an unmodified disabled-isolation seed"
    );
    policy["policy"]["host_classes"][class]["trusted_process_group_sessions"] = json!(true);
    std::fs::write(
        &policy_path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&policy)?,
            node,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

/// Shorten online GC's park wait from the shipped minute to a few hundred
/// milliseconds, in the node's signed maintenance policy, so a held turn
/// refuses GC in seconds. The two fields stay required values of that policy;
/// only their numbers differ from the shipped ones.
fn set_gc_park_wait(state_path: &Path, node: &Ed25519SigningKey, wait_millis: u64) -> Result<()> {
    fn set(value: &mut Value, found: &mut u32, wait_millis: u64) {
        match value {
            Value::Object(map) => {
                for (key, child) in map.iter_mut() {
                    match key.as_str() {
                        "gc_park_wait_millis" => {
                            *child = json!(wait_millis);
                            *found += 1;
                        }
                        "gc_park_retries" => {
                            *child = json!(2);
                            *found += 1;
                        }
                        _ => set(child, found, wait_millis),
                    }
                }
            }
            Value::Array(items) => items
                .iter_mut()
                .for_each(|item| set(item, found, wait_millis)),
            _ => {}
        }
    }
    let path = state_path.join(".ryeos/node/policies/maintenance.yaml");
    let body = lillux::signature::strip_signature_lines(&std::fs::read_to_string(&path)?);
    let mut policy: Value = serde_yaml::from_str(&body)?;
    let mut found = 0;
    set(&mut policy, &mut found, wait_millis);
    ensure!(
        found == 2,
        "the maintenance policy names no GC park bound to shorten"
    );
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&policy)?,
            node,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

/// Plant the session lane any trusted worker's live session runs in: the
/// workflow bundles, the trusted-process-group opt-in and the short GC park.
/// A test that brings its own worker (a shipped worker item with a test
/// double, say) calls this, plants its worker bundle and a credential
/// profile with [`plant_credential_profile`], and drives the session with
/// [`launch`] and [`command`]. Call it from the `plant` closure of
/// [`DaemonHarness::start_fast_with`].
pub fn plant_lane(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    fast_fixture::register_workflow_bundles(state_path, fixture)?;
    opt_in_trusted_sessions(state_path, &fixture.node)?;
    set_gc_park_wait(state_path, &fixture.node, 300)
}

/// Lengthen online GC's park wait after [`plant`], for a test that needs GC
/// to be still waiting when its client goes away.
pub fn lengthen_gc_park(state_path: &Path, fixture: &FastFixture, wait_millis: u64) -> Result<()> {
    set_gc_park_wait(state_path, &fixture.node, wait_millis)
}

/// Plant the fixture: the session lane, the gated script worker's bundle and
/// an active credential profile owned by the fixture operator. Call it from
/// the `plant` closure of a harness start.
pub fn plant(state_path: &Path, fixture: &FastFixture, gates: &Path) -> Result<()> {
    plant_lane(state_path, fixture)?;
    let bundle_root = state_path.join(".ryeos/bundles").join(BUNDLE);
    let script = WORKER_SCRIPT
        .replace(
            "@@GATES@@",
            gates.to_str().context("gates path is not UTF-8")?,
        )
        .replace("@@SESSION@@", SESSION_ID)
        .replace("@@LIMIT@@", &HELD_TURN_LIMIT_SECS.to_string());
    fast_fixture::install_signed_bundle_binary(
        &bundle_root,
        "live-session-worker",
        script.as_bytes(),
        &fixture.publisher,
    )?;
    let source = worker_source()?;
    let source_root = bundle_root.join(".ryeos/workers/live-session-fixture/lib/portable");
    for (path, bytes) in &source {
        let destination = source_root.join(path);
        std::fs::create_dir_all(destination.parent().context("source path has no parent")?)?;
        std::fs::write(destination, bytes)?;
    }
    let protocol = "protocol:ryeos/core/trusted_structured_session";
    let worker_body = format!(
        r#"category: "live-session-fixture"
version: "1.0.0"
workload_profile: "worker:local-inference/persistent"
executor_id: "@subprocess"
description: "A persistent session that holds a turn until the test releases it."
execution_protocol: {protocol}
recording_depths:
  - {{ protocol: "{protocol}", depth: structured }}
external_product_slots: []
supported_target:
  os: linux
  arch: x86_64
source:
  root: "lib/portable"
  entry: "profile.json"
  digest: "{}"
external_content: []
config:
  command: "bin:{BUNDLE}/live-session-worker"
  args: ["${{source.entry}}"]
  env:
    PATH: ""
    LANG: "C"
    LC_ALL: "C"
  timeout_secs: 0
"#,
        source_directory_digest(&source)?,
    );
    write_signed(
        &bundle_root.join(".ryeos/workers/live-session-fixture/session.yaml"),
        &worker_body,
        fixture,
    )?;
    let execution_body = format!(
        r#"version: "1.0.0"
category: live-session-fixture
description: A live persistent session for daemon tests.
config:
  worker_ref: {WORKER_REF}
  environment_binding: null
  required_credential_state: active
  route_set: session
  route_acts:
    session.inspect: none
    session.resume: none
    session.start: none
    session.turn: followup
  allowed_effect_classes: [pure_read, session_mutation]
  credential_home_env: RYEOS_WORKLOAD_HOME
  workspace_env: RYEOS_WORKSPACE
  require_pinned_cow: true
  required_terminal_publication: retain_result
  max_lifetime_seconds: 3600
  recover_upstream_session: true
  mode:
    kind: session
  candidate_disposition: owner_decision
  workload_client_delegation_caps: []
  thread_acts:
    interrupt:
      mode: none
    followup:
      mode: none
    decline:
      reason: none
limits:
  duration_seconds: 3660
  spend_usd: "1"
requires:
  capabilities:
    declared:
      - ryeos.runtime.dedicated_session.start
      - ryeos.runtime.dedicated_session.command
      - ryeos.runtime.dedicated_session.terminate
"#
    );
    write_signed(
        &bundle_root.join(".ryeos/worker-executions/live-session-fixture/session.yaml"),
        &execution_body,
        fixture,
    )?;
    fast_fixture::register_fixture_bundle(state_path, BUNDLE, &bundle_root, fixture)?;
    plant_credential_profile(
        state_path,
        fixture,
        CREDENTIAL_PROFILE_ID,
        BUNDLE,
        &json!({"email":"fixture@example.test","type":"fixture"}),
    )
}

/// Plant an active credential profile `profile_id`, owned by the fixture
/// operator, whose private home is `home_id` (the worker's bundle) and whose
/// enrolled account is `subject`, which the worker's credential contract
/// reads.
pub fn plant_credential_profile(
    state_path: &Path,
    fixture: &FastFixture,
    profile_id: &str,
    home_id: &str,
    subject: &Value,
) -> Result<()> {
    use ryeos_app::runtime_db::{CredentialActivation, NewCredentialProfile};
    let owner_principal = format!("fp:{}", fixture.user_fp());
    let owner_principal = owner_principal.as_str();
    let identity = ryeos_node_runtime::identity::NodeIdentity::load(
        &state_path
            .join(ryeos_engine::AI_DIR)
            .join("node/identity/private_key.pem"),
    )?;
    let signer = Arc::new(ryeos_app::state_store::NodeIdentitySigner::from_identity(
        &identity,
    ));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_owned(),
        identity.verifying_key().clone(),
    );
    let store =
        ryeos_app::test_support::TestStateStore::open(state_path, signer, Arc::new(head_trust))?;
    ryeos_app::private_artifact_home::create(
        &state_path.join(ryeos_engine::AI_DIR).join("state"),
        home_id,
        &BTreeMap::new(),
    )?;
    let owner_identity = ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(
            owner_principal
                .strip_prefix("fp:")
                .unwrap_or(owner_principal),
        )
        .context("the fixture operator owns a principal")?
        .principal;
    store.create_credential_profile(NewCredentialProfile {
        activation: CredentialActivation::Ceremony,
        profile_id,
        owner_principal,
        owner_identity: &owner_identity,
        home_id,
    })?;
    let lock_id = format!("credential-enrollment:{home_id}");
    store.acquire_credential_profile(profile_id, owner_principal, &lock_id)?;
    let login_id = format!("credential-login:{home_id}");
    let epoch = store.begin_credential_enrollment(
        profile_id,
        &lock_id,
        &login_id,
        lillux::time::timestamp_millis() + 60_000,
    )?;
    store.complete_credential_enrollment(profile_id, &lock_id, &login_id, epoch, subject)?;
    store.release_credential_profile(profile_id, &lock_id)?;
    Ok(())
}

/// The test's handle on the fixture's gates directory.
pub struct Gates {
    dir: PathBuf,
}

impl Drop for Gates {
    fn drop(&mut self) {
        self.release_all();
    }
}

/// How long a test waits for one turn's answer before failing, naming it.
const TURN_ANSWER_LIMIT: Duration = Duration::from_secs(90);

impl Gates {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    /// Wait until the worker holds turn `n`, failing with what was waited for.
    pub async fn wait_started(&self, n: u32, within: Duration) -> Result<()> {
        let marker = self.dir.join(format!("turn-{n}.started"));
        let deadline = Instant::now() + within;
        while !marker.exists() {
            if Instant::now() >= deadline {
                self.release_all();
                anyhow::bail!("turn {n} never reached the worker within {within:?}");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }

    /// Let the worker answer turn `n`.
    pub fn release(&self, n: u32) -> Result<()> {
        std::fs::write(self.dir.join(format!("turn-{n}.release")), b"go")?;
        Ok(())
    }

    /// Release every turn the worker could hold, so no worker stays held
    /// past a failing test.
    pub fn release_all(&self) {
        for n in 1..=16 {
            let _ = std::fs::write(self.dir.join(format!("turn-{n}.release")), b"go");
        }
    }
}

/// Launch the session and run its first command, which proves the worker is
/// up and its session bound. Returns the chain root id.
pub async fn start(daemon: &mut DaemonHarness, project: &Path, launch_id: &str) -> Result<String> {
    std::fs::create_dir_all(project.join(".ryeos"))?;
    std::fs::write(project.join("fixture.txt"), b"live session fixture\n")?;
    let chain_root_id = launch(
        daemon,
        project,
        launch_id,
        EXECUTION_REF,
        json!({}),
        CREDENTIAL_PROFILE_ID,
    )
    .await?;
    let mut last = None;
    for _ in 0..300 {
        let response = command(daemon, &chain_root_id, "start", "session.start", json!({})).await?;
        if response.0 == reqwest::StatusCode::OK {
            return Ok(chain_root_id);
        }
        last = Some(response);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("the live session never accepted its start command: {last:?}")
}

/// Launch the session item `item_ref` on `project` under the credential
/// profile `credential_profile_id`, and return its chain root id. The worker
/// is not asked anything yet; the first command proves it is up.
pub async fn launch(
    daemon: &mut DaemonHarness,
    project: &Path,
    launch_id: &str,
    item_ref: &str,
    ref_bindings: Value,
    credential_profile_id: &str,
) -> Result<String> {
    let (status, launch) = daemon
        .post_json(
            "/execute/launch",
            json!({
                "launch_id": launch_id,
                "item_ref": item_ref,
                "ref_bindings": ref_bindings,
                "project_path": project.display().to_string(),
                "parameters": {"credential_profile_id": credential_profile_id},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
                    ryeos_app::execution_policy::ExecutionResponse::Accepted,
                ),
            }),
        )
        .await?;
    if !matches!(
        status,
        reqwest::StatusCode::OK | reqwest::StatusCode::ACCEPTED
    ) {
        let stderr = daemon.drain_stderr_nonblocking().await;
        anyhow::bail!("the session {item_ref} did not launch: {status}: {launch}\n{stderr}");
    }
    let chain_root_id = launch
        .get("thread_id")
        .or_else(|| launch.get("chain_root_id"))
        .or_else(|| launch.pointer("/result/thread_id"))
        .or_else(|| launch.pointer("/result/chain_root_id"))
        .or_else(|| launch.pointer("/thread/chain_root_id"))
        .and_then(Value::as_str)
        .with_context(|| format!("session launch returned no chain root: {launch}"))?
        .to_owned();
    Ok(chain_root_id)
}

/// One idempotent command through the session worker ledger.
pub async fn command(
    daemon: &DaemonHarness,
    chain_root_id: &str,
    key: &str,
    route_id: &str,
    payload: Value,
) -> Result<(reqwest::StatusCode, Value)> {
    daemon
        .post_execute(
            "service:worker-executions/command",
            ".",
            json!({
                "chain_root_id": chain_root_id,
                "idempotency_key": key,
                "route_id": route_id,
                "payload": payload,
            }),
        )
        .await
}

/// The `session.turn` command: the worker holds it until its gate is released.
pub async fn turn(
    daemon: &DaemonHarness,
    chain_root_id: &str,
    key: &str,
) -> Result<(reqwest::StatusCode, Value)> {
    tokio::time::timeout(
        TURN_ANSWER_LIMIT,
        command(
            daemon,
            chain_root_id,
            key,
            "session.turn",
            json!({"session_id": SESSION_ID}),
        ),
    )
    .await
    .with_context(|| format!("turn {key} was not answered within {TURN_ANSWER_LIMIT:?}"))?
}
