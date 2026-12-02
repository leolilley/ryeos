//! End-to-end: a worker session on the operator's own live checkout.
//!
//! A signed worker execution with `project_mode: live` opens a session whose
//! workspace is the operator's registered checkout itself, mounted as the
//! same descriptor-rooted live view a live run gets. These tests prove, on a
//! real daemon with isolation disabled (and, where named, enforced):
//!
//! - the session runs on the registered checkout (the worker's workspace is
//!   the checkout, and its write lands there);
//! - an unregistered or foreign checkout, a key that is not the node's
//!   operator, and a key without live write are refused before any effect;
//! - one live writer per checkout: a second session, a live run and a local
//!   apply are refused typed `live_checkout_held` while a session holds it;
//! - the hold is never released early (a daemon crash keeps it for the
//!   recovering session) and a killed session's hold does not strand the
//!   checkout;
//! - the session's end writes the honest record (no base, candidate or head,
//!   unmeasured and unattributed, the enclosure and, unenforced, the
//!   statement that the worker ran as the node's user) and publishes nothing;
//! - a changed signed `.ryeos/` item is recorded as no longer signed;
//! - no remover, reconcile or reset touches the checkout;
//! - a session that itself writes nothing leaves the checkout byte-identical
//!   on both host classes: RyeOS's runtime inputs never land there; with
//!   isolation disabled they sit in a node-owned admitted-input root, which
//!   the session holds and reconciliation reclaims after a kill.
//!
//! The session worker is a script that speaks the structured-session protocol
//! and reports its workspace into a directory owned by the test, outside the
//! node's state and outside the checkout.

#![cfg(unix)]
#![recursion_limit = "256"]

use ryeosd::test_support as common;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use lillux::crypto::SigningKey;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_app::runtime_db::NewCredentialProfile;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::{Value, json};

use common::DaemonHarness;

const BUNDLE_NAME: &str = "live-session-fixture";
const WORKER_REF: &str = "worker:live-session-fixture/portable";
const EXECUTION_REF: &str = "worker_execution:live-session-fixture/session-live";
const PINNED_EXECUTION_REF: &str = "worker_execution:live-session-fixture/session-pinned";
const ENVIRONMENT_REF: &str = "config:live-session-fixture/environments/default";
const CREDENTIAL_PROFILE_ID: &str = "credential:live-session-fixture";
const PROJECT_NAME: &str = "live-session-project";

/// The delivered name the fixture environment carries; the worker ignores it.
const SECRET_NAME: &str = "LIVE_SESSION_PROBE";
const SECRET_VALUE: &str = "live-session-probe-value-0123456789";

const HELD: &str = "live_checkout_held";
const STATEMENT: &str = "this worker ran as the node's user against your checkout";

/// Session worker. It reports its workspace, working directory and arguments,
/// writes one marker into the checkout's `.ryeos/knowledge` (unless the test
/// placed the quiet flag beside its report), then speaks the
/// structured-session protocol. Under enforced isolation the test's report
/// directory is outside the sandbox: the worker then neither reports nor
/// writes the marker.
const SESSION_WORKER_SCRIPT: &str = r##"#!/usr/bin/python3
import json, os, struct, sys
REPORT = '@@REPORT@@'
reachable = os.path.isdir(os.path.dirname(REPORT))
workspace = os.environ.get('RYEOS_WORKSPACE', '')
report = {'workspace': workspace, 'cwd': os.getcwd(), 'argv': sys.argv}
if reachable and not os.path.exists(REPORT + '.quiet'):
    try:
        os.makedirs(os.path.join(workspace, '.ryeos', 'knowledge'), exist_ok=True)
        with open(os.path.join(workspace, '.ryeos', 'knowledge', 'live-marker.md'), 'w', encoding='utf-8') as marker:
            marker.write('written by the live session worker\n')
        report['marker_written'] = True
    except OSError as error:
        report['marker_error'] = str(error)
if reachable:
    temporary = REPORT + '.tmp'
    with open(temporary, 'w', encoding='utf-8') as out:
        json.dump(report, out)
    os.replace(temporary, REPORT)

fd = int(os.environ['RYEOS_SESSION_FD'])
boot = os.environ['RYEOS_SESSION_BOOT_IDENTITY']
home = os.environ['RYEOS_WORKLOAD_HOME']
session_id = 'live-session-fixture-session'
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
while True:
    frame = receive()
    if frame['kind'] == 'request':
        send('final', frame['request_id'], {
            'response':{'result':{'session_id':session_id}},
            'session_observations':[{'kind':'remote_thread','id':session_id}],
            'result_retention':'durable'
        })
    elif frame['kind'] == 'cancel':
        send('error', frame['request_id'], {'message':'cancelled'})
"##;

fn principal_of(key: &SigningKey) -> String {
    format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&key.verifying_key())
    )
}

/// A second key: never the node's operator.
fn other_key() -> SigningKey {
    SigningKey::from_bytes(&[0x6b_u8; 32])
}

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

/// The admitted structured-session profile of the fixture worker.
fn worker_source() -> Result<BTreeMap<String, Vec<u8>>> {
    let route = |id: &str, method: &str, effect: &str, request: &str, binding: Value| {
        json!({
            "id": id,
            "method": method,
            "effect_class": effect,
            "request_schema": request,
            "response_schema": "schema/response.json",
            "fixed_params": {},
            "workspace_fields": [],
            "forbidden_non_null_fields": [],
            "response_predicates": [],
            "observations": [],
            "result_retention": if id == "session.start" { "durable" } else { "ephemeral" },
            "ceremony": null,
            "session_binding": binding,
        })
    };
    let mut start = route(
        "session.start",
        "fixture/session/start",
        "session_mutation",
        "schema/request.json",
        json!({"action":"bind_new","request_field":null,"response_pointer":"/result/session_id"}),
    );
    let mut inspect = route(
        "session.inspect",
        "fixture/session/inspect",
        "pure_read",
        "schema/session-request.json",
        json!({"action":"require","request_field":"session_id","response_pointer":null}),
    );
    inspect["audience"] = json!("runtime");
    let mut resume = route(
        "session.resume",
        "fixture/session/resume",
        "session_mutation",
        "schema/session-request.json",
        json!({"action":"bind_expected","request_field":"session_id","response_pointer":"/result/session_id"}),
    );
    resume["audience"] = json!("runtime");
    start
        .as_object_mut()
        .expect("route is an object")
        .remove("audience");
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
        "route_sets": {"session": ["session.inspect", "session.resume", "session.start"]},
        "routes": [start, inspect, resume],
        "notifications": [],
        "ignored_notifications": {},
        "server_requests": []
    }))?;
    Ok(BTreeMap::from([
        ("baseline.conf".to_owned(), b"fixture=true\n".to_vec()),
        ("profile.json".to_owned(), profile),
        (
            "schema/init.json".to_owned(),
            br#"{"type":"object"}"#.to_vec(),
        ),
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

fn open_daemon_state(state_path: &Path) -> Result<TestStateStore> {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let identity = NodeIdentity::load(&identity_path)
        .with_context(|| format!("load daemon identity {}", identity_path.display()))?;
    let signer = Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(identity.fingerprint().to_owned(), *identity.verifying_key());
    TestStateStore::open(state_path, signer, Arc::new(head_trust))
}

fn write_signed(
    path: &Path,
    body: &str,
    fixture: &common::fast_fixture::FastFixture,
) -> Result<()> {
    std::fs::create_dir_all(path.parent().context("fixture path has no parent")?)?;
    std::fs::write(
        path,
        lillux::signature::sign_content_at(
            body,
            &fixture.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

/// A worker execution item of the fixture bundle in `project_mode`.
fn execution_item(project_mode: &str, publication: &str) -> String {
    format!(
        r#"version: "1.0.0"
category: live-session-fixture
description: Session in project mode {project_mode}.
config:
  worker_ref: null
  environment_binding: environment
  required_credential_state: active
  route_set: session
  allowed_effect_classes: [pure_read, session_mutation]
  credential_home_env: RYEOS_WORKLOAD_HOME
  workspace_env: RYEOS_WORKSPACE
  project_mode: {project_mode}
  required_terminal_publication: {publication}
  max_lifetime_seconds: 3600
  recover_upstream_session: true
  mode:
    kind: session
  candidate_disposition: owner_decision
  workload_client_delegation_caps: []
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
    )
}

/// Install the fixture bundle (worker, profile, a live and a pinned worker
/// execution, environment) and the operator's credential profile.
fn plant_live_worker(
    state_path: &Path,
    fixture: &common::fast_fixture::FastFixture,
    report_path: &Path,
) -> Result<()> {
    common::fast_fixture::register_workflow_bundles(state_path, fixture)?;
    let bundle_root = state_path.join(".ryeos/bundles").join(BUNDLE_NAME);
    let script = SESSION_WORKER_SCRIPT.replace(
        "@@REPORT@@",
        report_path.to_str().context("report path is not UTF-8")?,
    );
    common::fast_fixture::install_signed_bundle_binary(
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
    let worker_body = format!(
        r#"category: "live-session-fixture"
version: "1.0.0"
executor_id: "@subprocess"
description: "Session worker for the live-session suite."
execution_protocol: protocol:ryeos/core/structured_session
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
  command: "bin:{BUNDLE_NAME}/live-session-worker"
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
        &bundle_root.join(".ryeos/workers/live-session-fixture/portable.yaml"),
        &worker_body,
        fixture,
    )?;
    write_signed(
        &bundle_root.join(".ryeos/worker-executions/live-session-fixture/session-live.yaml"),
        &execution_item("live", "none"),
        fixture,
    )?;
    write_signed(
        &bundle_root.join(".ryeos/worker-executions/live-session-fixture/session-pinned.yaml"),
        &execution_item("pinned_cow", "retain_result"),
        fixture,
    )?;
    let environment_body = format!(
        r#"category: live-session-fixture/environments
schema: ryeos.worker_environment.v7
worker_ref: {WORKER_REF}
external_product_slots: []
external_content: []
configuration:
  executable_search: []
  process_environment:
    {SECRET_NAME}: {{kind: delivered_secret, name: {SECRET_NAME}}}
credential_requirement:
  workload_family: live-session-fixture
  required_state: active
  subject_projection_contract: ryeos.credential.delivered_secret.v1
portable_state_contract: ryeos.worker_session.restore.v1
workload_client: null
"#
    );
    write_signed(
        &bundle_root.join(".ryeos/config/live-session-fixture/environments/default.yaml"),
        &environment_body,
        fixture,
    )?;
    common::fast_fixture::register_fixture_bundle(state_path, BUNDLE_NAME, &bundle_root, fixture)?;

    let operator = principal_of(&fixture.user);
    let store = open_daemon_state(state_path)?;
    ryeos_app::private_artifact_home::create(
        &state_path.join(ryeos_engine::AI_DIR).join("state"),
        BUNDLE_NAME,
        &BTreeMap::new(),
    )?;
    store.create_credential_profile(NewCredentialProfile {
        activation: ryeos_app::runtime_db::CredentialActivation::delivered_secret([SECRET_NAME])?,
        profile_id: CREDENTIAL_PROFILE_ID,
        owner_principal: &operator,
        home_id: BUNDLE_NAME,
    })?;
    // The delivered name: only the operator receives it.
    let vault_dir = state_path.join(ryeos_engine::AI_DIR).join("node/vault");
    let secret_key = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&vault_dir.join("private_key.pem"), &secret_key)?;
    let public_key = secret_key.public_key();
    lillux::vault::write_public_key(&vault_dir.join("public_key.pem"), &public_key)?;
    ryeos_app::vault::write_sealed_secrets(
        &ryeos_app::vault::default_sealed_store_path(state_path),
        &public_key,
        &HashMap::from([(SECRET_NAME.to_owned(), SECRET_VALUE.to_owned())]),
    )?;
    let list = json!({"principals": [operator], "capabilities": []});
    let names = serde_yaml::to_string(&json!({
        "schema": 1,
        "names": [{"name": SECRET_NAME, "recipients": list, "writers": list}],
    }))?;
    std::fs::write(
        state_path.join(".ryeos/node/policies/sealed_vault_names.yaml"),
        lillux::signature::sign_content(&names, &fixture.node, "#", None),
    )?;
    Ok(())
}

/// What the second key may do.
enum OtherKey {
    /// Every execution and dedicated-session capability and live write.
    WithLiveWrite,
    /// The same without live write.
    WithoutLiveWrite,
}

struct Node {
    daemon: DaemonHarness,
    operator: SigningKey,
    reports: tempfile::TempDir,
    checkout: tempfile::TempDir,
}

impl Node {
    fn report_path(&self) -> PathBuf {
        self.reports.path().join("report.json")
    }

    /// Placed before launch, the worker writes nothing into the checkout.
    fn quiet_worker(&self) -> Result<()> {
        std::fs::write(self.reports.path().join("report.json.quiet"), b"")?;
        Ok(())
    }

    /// The node-owned admitted-input root of the session rooted at
    /// `chain_root_id`, under the node's execution cache.
    fn admitted_input_root(&self, chain_root_id: &str) -> PathBuf {
        self.daemon
            .state_path
            .join(ryeos_engine::AI_DIR)
            .join("state/cache/executions")
            .join(format!("admitted-input-{chain_root_id}"))
    }

    fn checkout(&self) -> PathBuf {
        self.checkout
            .path()
            .canonicalize()
            .expect("canonical checkout")
    }
}

/// A checkout with a manifest, one signed `.ryeos/` item and one plain file.
fn plant_checkout(signer: &SigningKey) -> Result<tempfile::TempDir> {
    let checkout = common::process_scopes::tempdir()?;
    let root = checkout.path();
    std::fs::create_dir_all(root.join(".ryeos/config/demo"))?;
    std::fs::write(
        root.join(".ryeos/manifest.yaml"),
        format!("name: {PROJECT_NAME}\n"),
    )?;
    std::fs::write(
        root.join(".ryeos/config/demo/settings.yaml"),
        lillux::signature::sign_content("setting: original\n", signer, "#", None),
    )?;
    std::fs::write(root.join("work.txt"), b"the person's own work\n")?;
    Ok(checkout)
}

/// The host class a node runs under. The harness selects it by the authored
/// profile it initializes: Standard declares `local_unconfined`, whose
/// isolation is disabled; Development declares `local`, whose isolation is
/// enforced. The node's signed isolation policy is checked after start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostClass {
    Disabled,
    Enforced,
}

impl HostClass {
    fn isolation_mode(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Enforced => "enforce",
        }
    }
}

async fn start_node(other: Option<OtherKey>) -> Result<Node> {
    start_node_on(HostClass::Disabled, other).await
}

async fn start_node_on(class: HostClass, other: Option<OtherKey>) -> Result<Node> {
    let reports = common::process_scopes::tempdir()?;
    let report_path = reports.path().join("report.json");
    let plant = move |state_path: &Path,
                      _user: &Path,
                      fixture: &common::fast_fixture::FastFixture|
          -> Result<()> {
        plant_live_worker(state_path, fixture, &report_path)?;
        if let Some(other) = other.as_ref() {
            // The launched environment exposes the operator vault, so any
            // launching key must hold that capability before the live-session
            // rules this test targets are reached.
            let mut scopes = vec![
                "ryeos.use.vault.operator",
                "ryeos.execute.*",
                "ryeos.runtime.dedicated_session.start",
                "ryeos.runtime.dedicated_session.command",
                "ryeos.runtime.dedicated_session.terminate",
            ];
            if matches!(other, OtherKey::WithLiveWrite) {
                scopes.push(ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY);
            }
            common::fast_fixture::write_authorized_key_with_scopes(
                state_path,
                &other_key(),
                &fixture.node,
                &scopes,
            )?;
        }
        Ok(())
    };
    let (daemon, fixture) = match class {
        HostClass::Disabled => DaemonHarness::start_fast_with(plant, |_| {}).await?,
        HostClass::Enforced => DaemonHarness::start_fast_development_with(plant, |_| {}).await?,
    };
    let mode = common::fast_fixture::node_isolation_mode(&daemon.state_path)?;
    anyhow::ensure!(
        mode == class.isolation_mode(),
        "the {class:?} node runs isolation mode {mode}"
    );
    let operator = daemon
        .user_key
        .clone()
        .context("fast fixture operator key")?;
    let checkout = plant_checkout(&fixture.publisher)?;
    daemon.register_checkout_for_key(&operator, checkout.path(), PROJECT_NAME)?;
    Ok(Node {
        daemon,
        operator,
        reports,
        checkout,
    })
}

async fn execute_as(
    daemon: &DaemonHarness,
    key: &SigningKey,
    route: &str,
    body: Value,
) -> Result<(reqwest::StatusCode, Value)> {
    let bytes = serde_json::to_vec(&body)?;
    let node_key = daemon.node_key.as_ref().context("fast fixture node key")?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{route}", daemon.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", route, &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .context("request timed out")??;
    let status = response.status();
    Ok((status, response.json().await.unwrap_or(Value::Null)))
}

enum Launch {
    Started(String),
    /// The host cannot qualify process scopes; the caller skips.
    HostUnqualified,
    Rejected(String),
}

async fn launch_as(
    node: &mut Node,
    key: &SigningKey,
    item: &str,
    checkout: &Path,
    launch_id: &str,
) -> Result<Launch> {
    let body = json!({
        "launch_id": launch_id,
        "item_ref": item,
        "ref_bindings": {"environment": ENVIRONMENT_REF},
        "project_path": checkout.display().to_string(),
        "parameters": {"credential_profile_id": CREDENTIAL_PROFILE_ID},
        "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Accepted),
    });
    let (status, launch) = execute_as(&node.daemon, key, "/execute/launch", body).await?;
    if !matches!(
        status,
        reqwest::StatusCode::OK | reqwest::StatusCode::ACCEPTED
    ) {
        let stderr = node.daemon.drain_stderr_nonblocking().await;
        if stderr.contains("qualified node process-scope support") {
            common::process_scopes::skip_or_fail_unqualified(&format!(
                "live session suite: {launch}\n{stderr}"
            ));
            return Ok(Launch::HostUnqualified);
        }
        return Ok(Launch::Rejected(format!("{status}: {launch}\n{stderr}")));
    }
    let chain_root_id = launch
        .get("thread_id")
        .or_else(|| launch.get("chain_root_id"))
        .or_else(|| launch.pointer("/result/thread_id"))
        .or_else(|| launch.pointer("/thread/chain_root_id"))
        .and_then(Value::as_str)
        .with_context(|| format!("session launch returned no chain root: {launch}"))?;
    Ok(Launch::Started(chain_root_id.to_owned()))
}

async fn launch(node: &mut Node, launch_id: &str) -> Result<Launch> {
    let operator = node.operator.clone();
    let checkout = node.checkout();
    launch_as(node, &operator, EXECUTION_REF, &checkout, launch_id).await
}

/// Retry the first command until the worker accepted it: the session is up.
async fn first_session_command(daemon: &DaemonHarness, chain_root_id: &str) -> Result<Value> {
    let mut last = None;
    for _ in 0..300 {
        let response = daemon
            .post_execute(
                "service:worker-executions/command",
                ".",
                json!({
                    "chain_root_id": chain_root_id,
                    "idempotency_key": format!("{chain_root_id}-start"),
                    "route_id": "session.start",
                    "payload": {},
                }),
            )
            .await?;
        if response.0 == reqwest::StatusCode::OK {
            return Ok(response.1);
        }
        last = Some(response);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("session never accepted its first command: {last:?}")
}

/// Everything the node shows about a launch: the retained thread, the
/// session status and the daemon log.
async fn evidence(daemon: &mut DaemonHarness, chain_root_id: &str) -> String {
    let mut text = daemon.drain_stderr_nonblocking().await;
    text.push_str(&daemon.stderr_so_far());
    if let Ok(Some(thread)) = daemon.get_thread(chain_root_id).await {
        text.push_str(&thread.to_string());
    }
    if let Ok((_, status)) = daemon
        .post_execute(
            "service:worker-executions/status",
            ".",
            json!({"chain_root_id": chain_root_id}),
        )
        .await
    {
        text.push_str(&status.to_string());
    }
    text
}

/// Start a live session and wait until it is up. `None` when the host cannot
/// start sessions.
async fn running_session(node: &mut Node, launch_id: &str) -> Result<Option<String>> {
    let chain_root_id = match launch(node, launch_id).await? {
        Launch::Started(chain_root_id) => chain_root_id,
        Launch::HostUnqualified => return Ok(None),
        Launch::Rejected(text) => anyhow::bail!("live session launch was rejected: {text}"),
    };
    if let Err(error) = first_session_command(&node.daemon, &chain_root_id).await {
        anyhow::bail!(
            "{error:#}\n{}",
            evidence(&mut node.daemon, &chain_root_id).await
        );
    }
    Ok(Some(chain_root_id))
}

/// Launch as `key` and require that nothing starts and the evidence names
/// one of `codes`. Returns `false` when the host cannot start sessions.
async fn assert_refused(
    node: &mut Node,
    key: &SigningKey,
    item: &str,
    checkout: &Path,
    launch_id: &str,
    codes: &[&str],
) -> Result<bool> {
    let chain_root_id = match launch_as(node, key, item, checkout, launch_id).await? {
        Launch::HostUnqualified => return Ok(false),
        Launch::Rejected(text) => {
            anyhow::ensure!(
                codes.iter().any(|code| text.contains(code)),
                "launch was rejected without any of {codes:?}: {text}"
            );
            return Ok(true);
        }
        Launch::Started(chain_root_id) => chain_root_id,
    };
    let mut text = evidence(&mut node.daemon, &chain_root_id).await;
    for _ in 0..240 {
        if codes.iter().any(|code| text.contains(code)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        text = evidence(&mut node.daemon, &chain_root_id).await;
    }
    anyhow::ensure!(
        codes.iter().any(|code| text.contains(code)),
        "the launch never reported any of {codes:?}: {text}"
    );
    Ok(true)
}

async fn terminate(daemon: &DaemonHarness, chain_root_id: &str) -> Result<Value> {
    let (status, body) = daemon
        .post_execute(
            "service:worker-executions/terminate",
            ".",
            json!({"chain_root_id": chain_root_id, "reason": "cancelled"}),
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "session termination returned {status}: {body}"
    );
    Ok(body)
}

/// The root's `live_session_recorded` payload, waiting for it.
async fn live_record(daemon: &DaemonHarness, chain_root_id: &str) -> Result<Value> {
    for _ in 0..240 {
        if let Some(events) = daemon.thread_events(chain_root_id).await?
            && let Some((_, payload)) = events
                .into_iter()
                .find(|(event_type, _)| event_type == "live_session_recorded")
        {
            return Ok(payload);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("the live session root never carried live_session_recorded")
}

fn assert_checkout_intact(checkout: &Path) {
    assert_eq!(
        std::fs::read(checkout.join("work.txt")).expect("the person's file is still there"),
        b"the person's own work\n"
    );
    assert!(checkout.join(".ryeos/manifest.yaml").is_file());
}

/// Every entry under `root`, keyed by relative path: its full mode (type and
/// permission bits) and a file's sha256, a link's target, or `directory`.
fn checkout_tree(root: &Path) -> Result<BTreeMap<PathBuf, (u32, String)>> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut tree = BTreeMap::new();
    tree.insert(
        PathBuf::new(),
        (
            std::fs::symlink_metadata(root)?.permissions().mode(),
            "directory".to_owned(),
        ),
    );
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory)? {
            let path = entry?.path();
            let metadata = std::fs::symlink_metadata(&path)?;
            let content = if metadata.file_type().is_symlink() {
                format!("link:{}", std::fs::read_link(&path)?.display())
            } else if metadata.is_dir() {
                pending.push(path.clone());
                "directory".to_owned()
            } else {
                lillux::sha256_hex(&std::fs::read(&path)?)
            };
            tree.insert(
                path.strip_prefix(root)?.to_path_buf(),
                (metadata.permissions().mode(), content),
            );
        }
    }
    Ok(tree)
}

/// Wait until `path` no longer exists.
async fn wait_until_absent(path: &Path) -> Result<()> {
    for _ in 0..240 {
        if std::fs::symlink_metadata(path).is_err() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("{} was never reclaimed", path.display())
}

/// A stub live session that itself writes nothing leaves the checkout
/// byte-identical while it runs and after it ends; the worker started, so its
/// admitted source and realizations resolved. With isolation disabled the
/// worker reports its source entry: outside the checkout, in the session's
/// node-owned admitted-input root, which the session's end releases.
/// Enforced isolation delivers the entry into the sandbox namespace and
/// needs no such root.
async fn assert_live_session_writes_nothing(class: HostClass, launch_id: &str) -> Result<()> {
    let mut node = start_node_on(class, None).await?;
    node.quiet_worker()?;
    let checkout = node.checkout();
    let before = checkout_tree(&checkout)?;
    let Some(session) = running_session(&mut node, launch_id).await? else {
        return Ok(());
    };
    let admitted = node.admitted_input_root(&session);
    if class == HostClass::Disabled {
        assert_disabled_source_entry(&node, &checkout, &admitted).await?;
    } else {
        assert!(
            !admitted.exists(),
            "an enforced live session needs no admitted-input root: {}",
            admitted.display()
        );
    }
    assert_eq!(
        checkout_tree(&checkout)?,
        before,
        "the running live session changed the checkout"
    );
    terminate(&node.daemon, &session).await?;
    live_record(&node.daemon, &session).await?;
    wait_until_absent(&admitted).await?;
    assert_eq!(
        checkout_tree(&checkout)?,
        before,
        "the ended live session changed the checkout"
    );
    Ok(())
}

/// The disabled-isolation worker's report: its workspace is the checkout and
/// its source entry lies in the node-owned, mode-0700 admitted-input root.
async fn assert_disabled_source_entry(node: &Node, checkout: &Path, admitted: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let report = read_report(&node.report_path()).await?;
    assert_eq!(
        report["workspace"],
        json!(checkout.display().to_string()),
        "{report:#}"
    );
    assert!(report.get("marker_written").is_none(), "{report:#}");
    let entries: Vec<PathBuf> = report["argv"]
        .as_array()
        .context("the worker reports its arguments")?
        .iter()
        .filter_map(Value::as_str)
        .filter(|argument| argument.ends_with("profile.json"))
        .map(PathBuf::from)
        .collect();
    anyhow::ensure!(
        !entries.is_empty(),
        "the worker received no admitted source entry: {report:#}"
    );
    let admitted = admitted.canonicalize()?;
    let metadata = std::fs::metadata(&admitted)?;
    assert_eq!(
        metadata.permissions().mode() & 0o7777,
        0o700,
        "{}",
        admitted.display()
    );
    assert_eq!(
        std::os::unix::fs::MetadataExt::uid(&metadata),
        std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&node.daemon.state_path)?),
        "the admitted-input root is not owned by the node's account"
    );
    for entry in &entries {
        assert!(
            !entry.starts_with(checkout),
            "the source entry {} was delivered inside the checkout",
            entry.display()
        );
        let entry = entry.canonicalize()?;
        assert!(
            entry.starts_with(&admitted) && entry.is_file(),
            "the source entry {} is not in the admitted-input root {}",
            entry.display(),
            admitted.display()
        );
    }
    Ok(())
}

async fn read_report(path: &Path) -> Result<Value> {
    for _ in 0..200 {
        if let Ok(bytes) = std::fs::read(path) {
            return Ok(serde_json::from_slice(&bytes)?);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!("the worker never wrote its report")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_session_runs_on_the_operators_registered_checkout() -> Result<()> {
    let mut node = start_node(None).await?;
    let Some(chain_root_id) =
        running_session(&mut node, "L-553ed8c1ed0997531849546cca4f4ffb").await?
    else {
        return Ok(());
    };
    let report = read_report(&node.report_path()).await?;
    let checkout = node.checkout();
    assert_eq!(
        report["workspace"],
        json!(checkout.display().to_string()),
        "{report:#}"
    );
    assert_eq!(report["marker_written"], json!(true), "{report:#}");
    assert!(checkout.join(".ryeos/knowledge/live-marker.md").is_file());
    let (_, status) = node
        .daemon
        .post_execute(
            "service:worker-executions/status",
            ".",
            json!({"chain_root_id": chain_root_id}),
        )
        .await?;
    assert!(
        !status.to_string().contains("candidate_snapshot_hash\":\""),
        "a live session retains no candidate: {status:#}"
    );
    terminate(&node.daemon, &chain_root_id).await?;
    assert_checkout_intact(&checkout);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unregistered_or_foreign_checkout_is_refused_before_any_effect() -> Result<()> {
    let mut node = start_node(Some(OtherKey::WithLiveWrite)).await?;
    let other = other_key();
    // The operator's checkout is foreign to the second key.
    let foreign = node.checkout();
    let refused = assert_refused(
        &mut node,
        &other,
        EXECUTION_REF,
        &foreign,
        "L-d8752f9bd77d11b50b1b4d098db7b2c6",
        &["live_project_not_registered_to_caller"],
    )
    .await?;
    if !refused {
        return Ok(());
    }
    // A checkout nobody registered.
    let unregistered = plant_checkout(&node.operator)?;
    let unregistered_path = unregistered.path().canonicalize()?;
    assert_refused(
        &mut node,
        &other,
        EXECUTION_REF,
        &unregistered_path,
        "L-e26c52388d07e28624e17dad544b3f17",
        &["live_project_not_registered_to_caller"],
    )
    .await?;
    assert!(
        !node.report_path().exists(),
        "no worker may start for a refused checkout"
    );
    assert_checkout_intact(&foreign);
    assert_checkout_intact(&unregistered_path);
    assert!(!foreign.join(".ryeos/knowledge/live-marker.md").exists());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_operator_key_cannot_open_a_live_session() -> Result<()> {
    let mut node = start_node(Some(OtherKey::WithLiveWrite)).await?;
    let other = other_key();
    let own = plant_checkout(&node.operator)?;
    node.daemon
        .register_checkout_for_key(&other, own.path(), "other-live-project")?;
    let own_path = own.path().canonicalize()?;
    // The key's own registered checkout and live write: the session is still
    // refused, by the key's grant, before any secret, claim or worker.
    assert_refused(
        &mut node,
        &other,
        EXECUTION_REF,
        &own_path,
        "L-143d558e9fb26fb63c5e8c672f652663",
        &[
            "live_session_requires_operator",
            "no longer has exact admitted authority",
            "no longer has admitted authority",
        ],
    )
    .await?;
    assert!(!node.report_path().exists(), "no worker may start");
    assert!(!own_path.join(".ryeos/knowledge/live-marker.md").exists());
    assert_checkout_intact(&own_path);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_without_live_write_cannot_open_a_live_session() -> Result<()> {
    let mut node = start_node(Some(OtherKey::WithoutLiveWrite)).await?;
    let other = other_key();
    let own = plant_checkout(&node.operator)?;
    node.daemon
        .register_checkout_for_key(&other, own.path(), "narrowed-live-project")?;
    let own_path = own.path().canonicalize()?;
    assert_refused(
        &mut node,
        &other,
        EXECUTION_REF,
        &own_path,
        "L-0e2f6009ce03661f5c3c37fc61c41b6b",
        &[
            ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY,
            "live_session_requires_live_write",
        ],
    )
    .await?;
    assert!(!node.report_path().exists(), "no worker may start");
    assert_checkout_intact(&own_path);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_live_writer_on_the_checkout_is_refused() -> Result<()> {
    let mut node = start_node(None).await?;
    let Some(first) = running_session(&mut node, "L-7676a9348c736c289b276e5682f3f324").await?
    else {
        return Ok(());
    };
    let operator = node.operator.clone();
    let checkout = node.checkout();
    assert_refused(
        &mut node,
        &operator,
        EXECUTION_REF,
        &checkout,
        "L-1628c5a461832c891798ac0bcdafe44f",
        &[HELD],
    )
    .await?;
    terminate(&node.daemon, &first).await?;
    assert_checkout_intact(&checkout);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_execute_against_a_session_held_checkout_is_refused_typed() -> Result<()> {
    let mut node = start_node(None).await?;
    let Some(session) = running_session(&mut node, "L-68e605affe2df433ea8a1fc701f321b8").await?
    else {
        return Ok(());
    };
    // A live read-write /execute of a managed item takes the checkout shared
    // at its root launch; the session holds it exclusive.
    let checkout = node.checkout();
    let operator = node.operator.clone();
    let (status, body) = execute_as(
        &node.daemon,
        &operator,
        "/execute",
        json!({
            "item_ref": PINNED_EXECUTION_REF,
            "ref_bindings": {"environment": ENVIRONMENT_REF},
            "project_path": checkout.display().to_string(),
            "parameters": {"credential_profile_id": CREDENTIAL_PROFILE_ID},
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await?;
    let mut text = format!("{status}: {body}");
    text.push_str(&node.daemon.drain_stderr_nonblocking().await);
    assert!(text.contains(HELD), "{text}");
    terminate(&node.daemon, &session).await?;
    assert_checkout_intact(&checkout);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_waits_on_a_held_checkout_typed() -> Result<()> {
    let mut node = start_node(None).await?;
    let Some(session) = running_session(&mut node, "L-2bc56c309ef425208f5870c44c378547").await?
    else {
        return Ok(());
    };
    // The fence is taken before the published history is judged, so any
    // well-formed hashes reach it.
    let (status, body) = node
        .daemon
        .post_execute(
            "service:project/apply-published",
            ".",
            json!({
                "project_name": PROJECT_NAME,
                "base_snapshot_hash": "a".repeat(64),
                "result_snapshot_hash": "b".repeat(64),
            }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body:#}");
    assert!(body.to_string().contains(HELD), "{body:#}");
    terminate(&node.daemon, &session).await?;
    // Once the session ended, the same apply passes the fence and is judged
    // on its hashes instead.
    let (_, body) = node
        .daemon
        .post_execute(
            "service:project/apply-published",
            ".",
            json!({
                "project_name": PROJECT_NAME,
                "base_snapshot_hash": "a".repeat(64),
                "result_snapshot_hash": "b".repeat(64),
            }),
        )
        .await?;
    assert!(!body.to_string().contains(HELD), "{body:#}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_killed_sessions_lock_does_not_strand_the_checkout() -> Result<()> {
    let mut node = start_node(None).await?;
    let Some(first) = running_session(&mut node, "L-3e442d92472447a8dd2bbf06fd0e04cd").await?
    else {
        return Ok(());
    };
    // The daemon dies under the session; on restart the session waits to
    // recover. Ending it releases the checkout without a capture.
    node.daemon.kill_daemon().await?;
    node.daemon.respawn_with(|_| {}).await?;
    terminate(&node.daemon, &first).await?;
    let record = live_record(&node.daemon, &first).await?;
    assert!(record["candidate_snapshot_hash"].is_null(), "{record:#}");
    std::fs::remove_file(node.report_path()).ok();
    let Some(second) = running_session(&mut node, "L-43c475ef6569d0d69d42625b36614af8").await?
    else {
        return Ok(());
    };
    terminate(&node.daemon, &second).await?;
    assert_checkout_intact(&node.checkout());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_sessions_lock_is_never_released_early() -> Result<()> {
    let mut node = start_node(None).await?;
    let Some(first) = running_session(&mut node, "L-b332b8c493a3ab63992e3c47c512f796").await?
    else {
        return Ok(());
    };
    // A daemon crash does not end the session: after the restart its hold
    // still refuses a second writer and an apply.
    node.daemon.kill_daemon().await?;
    node.daemon.respawn_with(|_| {}).await?;
    let operator = node.operator.clone();
    let checkout = node.checkout();
    assert_refused(
        &mut node,
        &operator,
        EXECUTION_REF,
        &checkout,
        "L-aefeca411d6ccb01cfe76c9e4df8e688",
        &[HELD],
    )
    .await?;
    let (status, body) = node
        .daemon
        .post_execute(
            "service:project/apply-published",
            ".",
            json!({
                "project_name": PROJECT_NAME,
                "base_snapshot_hash": "a".repeat(64),
                "result_snapshot_hash": "b".repeat(64),
            }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body:#}");
    assert!(body.to_string().contains(HELD), "{body:#}");
    terminate(&node.daemon, &first).await?;
    assert_checkout_intact(&checkout);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_session_record_says_unmeasured_and_names_the_enclosure() -> Result<()> {
    let mut node = start_node(None).await?;
    let Some(session) = running_session(&mut node, "L-7ca4559c01d3e7f566a44a51da8a4a91").await?
    else {
        return Ok(());
    };
    terminate(&node.daemon, &session).await?;
    let record = live_record(&node.daemon, &session).await?;
    assert_eq!(record["project_mode"], json!("live"), "{record:#}");
    for absent in ["base_snapshot_hash", "candidate_snapshot_hash", "head"] {
        assert!(record[absent].is_null(), "{absent}: {record:#}");
    }
    assert_eq!(
        record["changes"],
        json!("unmeasured_unattributed"),
        "{record:#}"
    );
    assert_eq!(record["ai_writable"], json!(true), "{record:#}");
    // Isolation is disabled on this node: the enclosure is not enforced and
    // the record itself carries the plain statement.
    assert_eq!(
        record["enclosure"]["kind"],
        json!("not_enforced"),
        "{record:#}"
    );
    assert!(record["enclosure"]["host_class"].is_string(), "{record:#}");
    assert!(record["enclosure"]["mode"].is_string(), "{record:#}");
    assert_eq!(record["statement"], json!(STATEMENT), "{record:#}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_ai_item_is_recorded_as_unsigned() -> Result<()> {
    let mut node = start_node(None).await?;
    let Some(session) = running_session(&mut node, "L-8a05869d6071247dc2f831eb73c985e6").await?
    else {
        return Ok(());
    };
    let checkout = node.checkout();
    let item = checkout.join(".ryeos/config/demo/settings.yaml");
    let mut text = std::fs::read_to_string(&item)?;
    text.push_str("setting_added_during_the_session: true\n");
    std::fs::write(&item, text)?;
    terminate(&node.daemon, &session).await?;
    let record = live_record(&node.daemon, &session).await?;
    let unsigned: Vec<&str> = record["unsigned_ai_items"]
        .as_array()
        .context("record lists unsigned items")?
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert_eq!(
        unsigned,
        vec![".ryeos/config/demo/settings.yaml"],
        "{record:#}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_path_removes_or_discards_a_live_checkout_workspace() -> Result<()> {
    let mut node = start_node(None).await?;
    let Some(session) = running_session(&mut node, "L-7f7860d7f0813a672f97328a379422e3").await?
    else {
        return Ok(());
    };
    let checkout = node.checkout();
    // Session end, then a crash and restart (startup reconcile of every
    // workspace row), then the execution-history reset at an epoch cut: the
    // checkout stays exactly as the worker left it.
    terminate(&node.daemon, &session).await?;
    node.daemon.kill_daemon().await?;
    node.daemon.respawn_with(|_| {}).await?;
    assert_checkout_intact(&checkout);
    assert!(checkout.join(".ryeos/knowledge/live-marker.md").is_file());
    node.daemon.stop_gracefully().await?;
    // The reset at an epoch cut deletes journal rows only, the live
    // checkout row with them; it never removes a row's root.
    let output = tokio::process::Command::new(common::ryeos_binary())
        .args([
            "node",
            "reset",
            "execution-history",
            "--confirm",
            "--json",
            "--app-root",
        ])
        .arg(&node.daemon.state_path)
        .env("RYEOS_APP_ROOT", &node.daemon.state_path)
        .env("HOME", node.daemon.user_space.path())
        .stdin(std::process::Stdio::null())
        .output()
        .await?;
    anyhow::ensure!(
        output.status.success(),
        "execution-history reset failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_checkout_intact(&checkout);
    assert!(checkout.join(".ryeos/knowledge/live-marker.md").is_file());
    assert!(checkout.join(".ryeos/config/demo/settings.yaml").is_file());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_session_end_writes_the_record_and_publishes_nothing() -> Result<()> {
    let mut node = start_node(None).await?;
    let Some(session) = running_session(&mut node, "L-9f448fcbf39bb2c075040bb22d3616ce").await?
    else {
        return Ok(());
    };
    terminate(&node.daemon, &session).await?;
    live_record(&node.daemon, &session).await?;
    let (_, status) = node
        .daemon
        .post_execute(
            "service:worker-executions/status",
            ".",
            json!({"chain_root_id": session}),
        )
        .await?;
    let text = status.to_string();
    assert!(text.contains("ended_live"), "{status:#}");
    for published in ["retained_for_review", "\"retained\"", "published"] {
        assert!(!text.contains(published), "{published}: {status:#}");
    }
    assert_checkout_intact(&node.checkout());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_without_live_mode_admission_is_refused_before_any_mount() -> Result<()> {
    let mut node = start_node(None).await?;
    let checkout = node.checkout();
    // A live item launched under a pinned policy is not a live root: its
    // start is refused before any workspace, mount or worker exists.
    let body = json!({
        "launch_id": "L-45aa1ab9fd8274d52b6d260713a6bd99",
        "item_ref": EXECUTION_REF,
        "ref_bindings": {"environment": ENVIRONMENT_REF},
        "project_path": checkout.display().to_string(),
        "parameters": {"credential_profile_id": CREDENTIAL_PROFILE_ID},
        "execution_policy": ExecutionPolicy::local_pinned_capture(ExecutionResponse::Accepted),
    });
    let operator = node.operator.clone();
    let (status, launch) = execute_as(&node.daemon, &operator, "/execute/launch", body).await?;
    let mut text = format!("{status}: {launch}");
    if let Some(chain_root_id) = launch
        .get("thread_id")
        .or_else(|| launch.pointer("/result/thread_id"))
        .and_then(Value::as_str)
    {
        for _ in 0..240 {
            text.push_str(&evidence(&mut node.daemon, chain_root_id).await);
            if text.contains("a live worker session requires a live-project root") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    } else {
        text.push_str(&node.daemon.drain_stderr_nonblocking().await);
    }
    assert!(
        text.contains("a live worker session requires a live-project root")
            || text.contains("qualified node process-scope support"),
        "{text}"
    );
    assert!(!node.report_path().exists(), "no worker may start");
    assert!(!checkout.join(".ryeos/knowledge/live-marker.md").exists());
    assert_checkout_intact(&checkout);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_session_writes_nothing_into_the_checkout() -> Result<()> {
    assert_live_session_writes_nothing(HostClass::Disabled, "L-628f5fa6085c2929a7d1abee342010f3")
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enforced_live_session_writes_nothing_into_the_checkout() -> Result<()> {
    assert_live_session_writes_nothing(HostClass::Enforced, "L-7f51ea40f4c61a72e85c7ad251b710c5")
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_killed_live_sessions_input_workspace_is_reclaimed() -> Result<()> {
    let mut node = start_node(None).await?;
    node.quiet_worker()?;
    let Some(session) = running_session(&mut node, "L-b092a1542c9f43d47ac863013094667e").await?
    else {
        return Ok(());
    };
    let admitted = node.admitted_input_root(&session);
    assert!(
        admitted.is_dir(),
        "the running live session holds its admitted-input root {}",
        admitted.display()
    );
    // A killed daemon drops no lifeline: the root is left behind for
    // reconciliation, never for the checkout.
    node.daemon.kill_daemon().await?;
    assert!(admitted.is_dir(), "{}", admitted.display());
    node.daemon.respawn_with(|_| {}).await?;
    terminate(&node.daemon, &session).await?;
    live_record(&node.daemon, &session).await?;
    wait_until_absent(&admitted).await?;
    let executions = admitted.parent().context("admitted root has a parent")?;
    if executions.exists() {
        for entry in std::fs::read_dir(executions)? {
            let name = entry?.file_name();
            assert_ne!(
                name.to_string_lossy(),
                format!("admitted-input-{session}"),
                "the killed session's admitted-input root remains"
            );
        }
    }
    let checkout = node.checkout();
    assert_checkout_intact(&checkout);
    assert!(!checkout.join(".ryeos/cache").exists());
    Ok(())
}
