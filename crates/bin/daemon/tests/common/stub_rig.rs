//! Shared rig for daemon e2e tests that drive a directive against the scripted
//! `ryeos-chat-stub` server.
//!
//! Include with `#[path = "common/stub_rig.rs"] mod stub_rig;`. `start_rig`
//! boots a fast-fixture node whose `stub` model provider points at a loopback
//! stub running the given script, plants a project (routing, an optional
//! execution config, `noop`/`bulk`/`nap`/`marker` python tools and the
//! `directive:probe/run` directive) and returns a `Rig`. `launch_on` launches
//! the directive live, `wait_terminal` waits on the thread, and
//! `event_histogram`/`chain_events` read its events. Individual tests use a
//! subset of these helpers.

#![allow(dead_code)]

use ryeosd::test_support as common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::{DaemonHarness, build_signed_headers_for_bytes};
use lillux::crypto::Ed25519SigningKey;
use ryeos_chat_stub::{Script, StubServer};
use serde_json::{Value, json};

pub const TERMINAL: &[&str] = &[
    "completed",
    "failed",
    "cancelled",
    "killed",
    "timed_out",
    "continued",
];

pub fn trunc(text: &str, max: usize) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .collect();
    if flat.chars().count() <= max {
        flat
    } else {
        let head: String = flat.chars().take(max).collect();
        format!("{head}...")
    }
}

pub fn plant_provider(
    root: &Path,
    base_url: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_provider_priced(root, base_url, signer, false)
}

/// The stub provider with explicit-free pricing, or (`paid`) with a signed
/// tariff spend authority so a finite `limits.spend_usd` reserves and charges
/// money. At the default context window the reserved maximum per attempt is
/// $0.72768 (727_680_000 nanos).
pub fn plant_provider_priced(
    root: &Path,
    base_url: &str,
    signer: &Ed25519SigningKey,
    paid: bool,
) -> anyhow::Result<()> {
    plant_provider_with(root, base_url, signer, paid, "")
}

/// The stub provider as `plant_provider_priced`, with `schemas_extra` (YAML
/// whose top-level keys are children of `schemas:`, for example a `reasoning:`
/// block) spliced in after the fixed streaming and output-limit blocks.
pub fn plant_provider_with(
    root: &Path,
    base_url: &str,
    signer: &Ed25519SigningKey,
    paid: bool,
    schemas_extra: &str,
) -> anyhow::Result<()> {
    plant_provider_full(root, base_url, signer, paid, schemas_extra, "", "", false)
}

/// As `plant_provider_with`, plus `top_extra`: YAML spliced at the top level
/// of the provider entry, for example an `image_input:` declaration;
/// `usage_extra`: the lines of the streaming `metadata.usage` schema (empty
/// declares none, which leaves the built-in Chat Completions usage parser);
/// and `cache_tariff`: with `paid`, a tariff that also bills the cache read
/// and write dimensions.
#[allow(clippy::too_many_arguments)]
pub fn plant_provider_full(
    root: &Path,
    base_url: &str,
    signer: &Ed25519SigningKey,
    paid: bool,
    schemas_extra: &str,
    top_extra: &str,
    usage_extra: &str,
    cache_tariff: bool,
) -> anyhow::Result<()> {
    let usage_metadata: String = if usage_extra.trim().is_empty() {
        String::new()
    } else {
        let lines: String = usage_extra
            .lines()
            .map(|line| format!("        {line}\n"))
            .collect();
        format!("    metadata:\n      usage:\n{lines}")
    };
    let schemas_extra: String = schemas_extra
        .lines()
        .map(|line| format!("  {line}\n"))
        .collect();
    let top_extra: String = top_extra.lines().map(|line| format!("{line}\n")).collect();
    let pricing = if paid && cache_tariff {
        r#"pricing:
  input_per_million: "2"
  output_per_million: "10"
spend_authority:
  billing_principal: e2e-stub
  credential_authority_generation: gen-1
  pricing_contract_subject: e2e-stub-2026-11
  tariff:
    schema_version: 2
    unit: usd
    pricing_generation: e2e-2026-11
    input_per_million: "2"
    output_per_million: "10"
    cache_read_per_million: "0.2"
    cache_write_per_million: "2.5"
    covered_dimensions: [input_tokens, output_tokens, cache_read_tokens, cache_write_tokens]
"#
    } else if paid {
        r#"pricing:
  input_per_million: "2"
  output_per_million: "10"
spend_authority:
  billing_principal: e2e-stub
  credential_authority_generation: gen-1
  pricing_contract_subject: e2e-stub-2026-11
  tariff:
    schema_version: 2
    unit: usd
    pricing_generation: e2e-2026-11
    input_per_million: "2"
    output_per_million: "10"
    covered_dimensions: [input_tokens, output_tokens]
"#
    } else {
        r#"pricing:
  explicitly_free: true
  input_per_million: "0"
  output_per_million: "0"
"#
    };
    plant_provider_file(
        root,
        "stub",
        base_url,
        signer,
        &usage_metadata,
        &schemas_extra,
        &top_extra,
        pricing,
    )
}

/// A second, free stub provider named `name`, for a test that gives a child
/// run its own scripted model so parent and child do not race for one
/// script.
pub fn plant_named_provider(
    root: &Path,
    name: &str,
    base_url: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_provider_file(
        root,
        name,
        base_url,
        signer,
        "",
        "",
        "",
        "pricing:\n  explicitly_free: true\n  input_per_million: \"0\"\n  output_per_million: \"0\"\n",
    )
}

#[allow(clippy::too_many_arguments)]
fn plant_provider_file(
    root: &Path,
    name: &str,
    base_url: &str,
    signer: &Ed25519SigningKey,
    usage_metadata: &str,
    schemas_extra: &str,
    top_extra: &str,
    pricing: &str,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"family: chat_completions
capabilities: {{seed: true, temperature: true}}
reviewed: unreviewed
transport:
  kind: remote_http
  base_url: "{base_url}"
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
{usage_metadata}  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
{schemas_extra}{top_extra}{pricing}"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join(format!("{name}.yaml")), signed)?;
    Ok(())
}

/// The tier a rig's child stub serves, when the rig has one.
pub const CHILD_TIER: &str = "fast";

pub fn plant_routing(
    root: &Path,
    context_window: u64,
    child_stub: bool,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let child = if child_stub {
        format!(
            "  {CHILD_TIER}:\n    provider: stub_child\n    model: stub-model\n    context_window: {context_window}\n"
        )
    } else {
        String::new()
    };
    let body = format!(
        "tiers:\n  general:\n    provider: stub\n    model: stub-model\n    context_window: {context_window}\n{child}"
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("model_routing.yaml"), signed)?;
    Ok(())
}

pub fn plant_execution(root: &Path, yaml: &str, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let signed = lillux::signature::sign_content(yaml, signer, "#", None);
    std::fs::write(dir.join("execution.yaml"), signed)?;
    Ok(())
}

/// Plant the directive runtime's continuation config (the context threshold,
/// the carry bounds and the compaction policy) in the project.
pub fn plant_continuation(
    root: &Path,
    yaml: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let signed = lillux::signature::sign_content(yaml, signer, "#", None);
    std::fs::write(dir.join("continuation.yaml"), signed)?;
    Ok(())
}

/// The shipped execution defaults with only the request timeout changed.
pub fn execution_with_timeout(timeout_seconds: u64) -> String {
    format!(
        r#"category: "ryeos-runtime"
retries: 2
retry_status_codes: [429, 500, 502, 503]
never_retry: ["401", "403", "404"]
backoff_base_ms: 1000
timeout_seconds: {timeout_seconds}
max_provider_output_tokens_per_turn: 32768
max_stream_output_bytes_per_turn: 131072
max_provider_stream_frame_bytes: 1048576
accounting:
  failure_policy: auto
  budget_mode: settled
tool_preload: false
"#
    )
}

/// A python tool under `.ryeos/tools/<name>/<name>.py` whose body is `code`.
pub fn plant_python_tool(
    root: &Path,
    name: &str,
    code: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_python_tool_on(root, name, "script", code, signer)
}

/// A python tool run by the function runtime: `code` defines
/// `execute(params, project_path)`, and what it returns is the tool's result.
pub fn plant_python_function_tool(
    root: &Path,
    name: &str,
    code: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_python_tool_on(root, name, "function", code, signer)
}

/// A python script tool whose header also carries `schema_header`: header
/// lines such as a `config_schema` or `input_schema` block, each starting
/// `#   ` and ending in a newline.
pub fn plant_python_tool_with_header(
    root: &Path,
    name: &str,
    schema_header: &str,
    code: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_python_tool_headed(root, name, "script", schema_header, code, signer)
}

fn plant_python_tool_on(
    root: &Path,
    name: &str,
    runtime: &str,
    code: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_python_tool_headed(root, name, runtime, "", code, signer)
}

fn plant_python_tool_headed(
    root: &Path,
    name: &str,
    runtime: &str,
    header_extra: &str,
    code: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(format!(".ryeos/tools/{name}"));
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "{name}"
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/{runtime}"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "stub probe tool {name}"
{header_extra}
import json, os, time
{code}
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join(format!("{name}.py")), signed)?;
    Ok(())
}

/// Python for a tool that returns images in the `result_parts` envelope. Each
/// call makes a different 1x1 PNG (a counter file in `aux` varies its colour)
/// and appends its base64 to `aux/shots.log`, one line per good image, so a
/// test can compare what the model was sent with what the tool returned.
/// Variants: `good` (text and one PNG), `bad` (a GIF declared as PNG, then a
/// good PNG) and `big` (a PNG padded past the model's per-image limit) and `wide` (a PNG
/// just under the signed per-image default).
pub fn image_tool_code(aux: &Path, variant: &str) -> String {
    let counter = aux.join("shot.count");
    let log = aux.join("shots.log");
    let body = r#"
import zlib, struct, base64
def chunk(kind, data):
    out = struct.pack('>I', len(data)) + kind + data
    return out + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)
def png(r, g, b):
    raw = b'\x00' + bytes([r, g, b])
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b''))
n = 1
try:
    n = int(open(@COUNTER@).read()) + 1
except Exception:
    pass
open(@COUNTER@, 'w').write(str(n))
good = png((n * 37) % 256, 20, 200)
def part(media, data):
    return {'type': 'image', 'media_type': media, 'data_b64': base64.b64encode(data).decode()}
def log(data):
    with open(@LOG@, 'a') as f:
        f.write(base64.b64encode(data).decode() + '\n')
@VARIANT@
"#;
    let variant_code = match variant {
        "good" => {
            "log(good)
parts = [{'type': 'text', 'text': 'shot %d' % n}, part('image/png', good)]"
        }
        "bad" => {
            "log(good)
parts = [{'type': 'text', 'text': 'bad %d' % n}, part('image/png', b'GIF89a\\x01\\x00\\x01\\x00'), part('image/png', good)]"
        }
        "big" => {
            "parts = [{'type': 'text', 'text': 'big %d' % n}, part('image/png', good + b'\\x00' * 8000)]"
        }
        // A PNG padded to 1 KiB under the signed per-image default (2 MiB), so
        // the whole result is about 2.8 MB of JSON on the tool's stdout.
        "wide" => {
            "wide = good + b'\\x00' * (2 * 1024 * 1024 - 1024 - len(good))
log(wide)
parts = [{'type': 'text', 'text': 'wide %d' % n}, part('image/png', wide)]"
        }
        other => panic!("unknown image tool variant {other}"),
    };
    format!(
        "{}\nprint(json.dumps({{'result_parts': parts}}))",
        body.replace(
            "@COUNTER@",
            &format!("{:?}", counter.to_str().expect("utf-8 path"))
        )
        .replace("@LOG@", &format!("{:?}", log.to_str().expect("utf-8 path")))
        .replace("@VARIANT@", variant_code)
    )
}

pub fn plant_directive(
    root: &Path,
    header_extra: &str,
    limits: Option<(u64, u64)>,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_directive_with(root, header_extra, limits, None, signer)
}

/// The probe directive with an optional provider-neutral reasoning policy,
/// given as the lines under `model.reasoning:` (for example
/// `"mode: enabled\neffort: high"`).
pub fn plant_directive_with(
    root: &Path,
    header_extra: &str,
    limits: Option<(u64, u64)>,
    reasoning: Option<&str>,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let reasoning: String = reasoning
        .map(|lines| {
            let body: String = lines.lines().map(|line| format!("    {line}\n")).collect();
            format!("  reasoning:\n{body}")
        })
        .unwrap_or_default();
    let path = root.join(".ryeos/directives/probe/run.md");
    std::fs::create_dir_all(path.parent().expect("directive parent"))?;
    let limits = limits
        .map(|(turns, calls)| format!("limits:\n  turns: {turns}\n  tool_calls: {calls}\n"))
        .unwrap_or_default();
    let body = format!(
        r#"---
name: run
category: "probe"
description: "stub probe directive"
inputs:
  - name: name
    type: string
    required: false
model:
  tier: general
{reasoning}requires:
  capabilities:
    declared:
      - "ryeos.execute.tool.*"
{limits}{header_extra}---
Call the tools as the model directs, then report completion.
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "<!--", Some("-->"));
    std::fs::write(&path, signed)?;
    Ok(())
}

pub const DIRECTIVE_REF: &str = "directive:probe/run";

/// The runtime phase-cut gate, in a daemon built with
/// `crash-qualification-test-support`. Without the feature a rig has none and
/// asking for a stage is refused.
#[cfg(all(unix, feature = "crash-qualification-test-support"))]
pub type PhaseGate = common::runtime_phase_cut::RuntimePhaseCutGate;
#[cfg(all(unix, feature = "crash-qualification-test-support"))]
type PhaseChild = common::runtime_phase_cut::RuntimePhaseCutChild;
#[cfg(not(all(unix, feature = "crash-qualification-test-support")))]
pub type PhaseGate = ();
#[cfg(not(all(unix, feature = "crash-qualification-test-support")))]
type PhaseChild = ();

#[cfg(all(unix, feature = "crash-qualification-test-support"))]
fn make_phase_gate(
    stage: Option<&'static str>,
) -> anyhow::Result<(Option<PhaseGate>, Option<PhaseChild>)> {
    Ok(match stage {
        Some(stage) => {
            let (gate, child) = common::runtime_phase_cut::RuntimePhaseCutGate::pair(stage)?;
            (Some(gate), Some(child))
        }
        None => (None, None),
    })
}

#[cfg(not(all(unix, feature = "crash-qualification-test-support")))]
fn make_phase_gate(
    stage: Option<&'static str>,
) -> anyhow::Result<(Option<PhaseGate>, Option<PhaseChild>)> {
    anyhow::ensure!(
        stage.is_none(),
        "a phase cut needs a daemon built with crash-qualification-test-support"
    );
    Ok((None, None))
}

#[cfg(all(unix, feature = "crash-qualification-test-support"))]
fn configure_phase_child(
    child: Option<&mut PhaseChild>,
    stage: Option<&'static str>,
    cmd: &mut tokio::process::Command,
) {
    if let (Some(child), Some(stage)) = (child, stage) {
        child
            .configure_command(cmd, stage)
            .expect("configure the runtime phase-cut channel");
        cmd.env("RYEOS_DIRECTIVE_TEST_BLOCK_AT", stage);
    }
}

#[cfg(not(all(unix, feature = "crash-qualification-test-support")))]
fn configure_phase_child(
    _child: Option<&mut PhaseChild>,
    _stage: Option<&'static str>,
    _cmd: &mut tokio::process::Command,
) {
}

pub struct RigOptions<'a> {
    pub exec_yaml: Option<String>,
    /// The continuation runtime config, including the compaction policy.
    pub continuation_yaml: Option<String>,
    /// A runtime recovery stage the directive runtime reports and then blocks
    /// at (needs a daemon built with `crash-qualification-test-support`); the
    /// rig's `phase_gate` observes it.
    pub phase_cut: Option<&'static str>,
    pub context_window: u64,
    pub header_extra: &'a str,
    pub limits: Option<(u64, u64)>,
    pub nap_seconds: f64,
    pub marker_sleep_seconds: u64,
    /// Plant the provider with a signed tariff so spend limits reserve money.
    pub paid_provider: bool,
    /// Seal the key the graph runtime's preflight needs, for tests that launch
    /// a graph.
    pub graph_vault: bool,
    /// YAML spliced under the provider's `schemas:` (see
    /// `plant_provider_with`), for example a `reasoning:` capture and replay
    /// declaration. Empty plants the fixed provider unchanged.
    pub provider_schemas_extra: String,
    /// YAML spliced at the top level of the provider entry, for example an
    /// `image_input:` declaration. Empty declares none.
    pub provider_top_extra: String,
    /// The lines of the provider's streaming `metadata.usage` schema (see
    /// `plant_provider_full`). Empty declares none.
    pub provider_usage_extra: String,
    /// With `paid_provider`, a tariff that also bills cache read and write.
    pub provider_cache_tariff: bool,
    /// Plant the image-returning tools `shot`, `shot_bad` and `shot_big`.
    pub image_tools: bool,
    /// Plant the tools `big_text` (200 KB of text) and `small_text` (a fixed
    /// short answer).
    pub spill_tools: bool,
    /// Lines under the directive's `model.reasoning:`, when it sets a
    /// reasoning policy.
    pub directive_reasoning: Option<String>,
    /// Rewrite the node's signed native-capacity policy to a 300 s service
    /// window with a 60 s drain margin, so a planned rollover begins 180 s
    /// after the daemon starts.
    pub long_service_window: bool,
    /// A script for a second stub, routed from the `CHILD_TIER` tier, so a
    /// child directive on that tier has its own model.
    pub child_script: Option<String>,
    /// Environment values set on the daemon process, for test-support seams.
    pub daemon_env: Vec<(String, String)>,
}

impl Default for RigOptions<'_> {
    fn default() -> Self {
        Self {
            exec_yaml: None,
            continuation_yaml: None,
            phase_cut: None,
            context_window: 200_000,
            header_extra: "",
            limits: None,
            nap_seconds: 1.0,
            marker_sleep_seconds: 25,
            paid_provider: false,
            graph_vault: false,
            provider_schemas_extra: String::new(),
            provider_top_extra: String::new(),
            provider_usage_extra: String::new(),
            provider_cache_tariff: false,
            image_tools: false,
            spill_tools: false,
            directive_reasoning: None,
            long_service_window: false,
            child_script: None,
            daemon_env: Vec::new(),
        }
    }
}

pub struct Rig {
    pub h: DaemonHarness,
    pub stub: StubServer,
    /// The child stub, when `RigOptions::child_script` set one.
    pub child_stub: Option<StubServer>,
    pub project: tempfile::TempDir,
    pub aux: tempfile::TempDir,
    /// The key that signs everything planted in the fixture, for tests that
    /// plant more items into `project`.
    pub publisher: Ed25519SigningKey,
    /// Instants captured while the harness started the node: when the signed
    /// fixture state was ready (just before the daemon was spawned).
    pub spawn_at: Instant,
    pub started_at: Instant,
    /// Observes the runtime stage named by `RigOptions::phase_cut`.
    pub phase_gate: Option<PhaseGate>,
}

impl Rig {
    pub fn marker_path(&self) -> PathBuf {
        self.aux.path().join("marker.log")
    }

    pub fn marker_count(&self) -> usize {
        std::fs::read_to_string(self.marker_path())
            .map(|t| t.lines().filter(|l| *l == "executed").count())
            .unwrap_or(0)
    }

    pub fn project_str(&self) -> String {
        self.project
            .path()
            .to_str()
            .expect("utf-8 path")
            .to_string()
    }
}

/// Rewrite the fixture's signed native-capacity policy to a 300 s window with
/// the minimum 60 s cleanup occupancy and drain margin, so the planned
/// rollover begins 180 s after the daemon starts. The window must exceed the
/// margin plus the cleanup occupancy the reservation requires.
pub fn lengthen_short_service_window(
    state_path: &Path,
    node: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let path = state_path.join(".ryeos/node/policies/native_capacity.yaml");
    let raw = std::fs::read_to_string(&path)?;
    let body = lillux::signature::strip_signature_lines(&raw);
    let mut policy: serde_yaml::Value = serde_yaml::from_str(&body)?;
    let incarnation = policy["incarnation"]
        .as_mapping_mut()
        .ok_or_else(|| anyhow::anyhow!("native capacity policy has no incarnation envelope"))?;
    incarnation.insert("maximum_occupancy_ms".into(), 300_000u64.into());
    incarnation.insert("cleanup_occupancy_ms".into(), 60_000u64.into());
    incarnation.insert("rollover_drain_margin_ms".into(), 60_000u64.into());
    let body = serde_yaml::to_string(&policy)?;
    let signed = lillux::signature::sign_content_at(
        &body,
        node,
        "#",
        None,
        common::fast_fixture::FAST_FIXTURE_TIME,
    );
    std::fs::write(&path, signed)?;
    Ok(())
}

pub async fn start_rig(script_yaml: &str, opts: RigOptions<'_>) -> anyhow::Result<Rig> {
    // The project is made first so a script can name it: `{PROJECT_PATH}` in
    // the script is replaced with the project's path.
    let project = tempfile::tempdir()?;
    let script_yaml = script_yaml.replace(
        "{PROJECT_PATH}",
        project.path().to_str().expect("utf-8 path"),
    );
    let stub = StubServer::start(Script::from_yaml_str(&script_yaml)?).await;
    let url = stub.base_url.clone();
    let child_stub = match opts.child_script.as_deref() {
        Some(script) => Some(StubServer::start(Script::from_yaml_str(script)?).await),
        None => None,
    };
    let child_url = child_stub.as_ref().map(|stub| stub.base_url.clone());
    let paid_provider = opts.paid_provider;
    let graph_vault = opts.graph_vault;
    let schemas_extra = opts.provider_schemas_extra.clone();
    let top_extra = opts.provider_top_extra.clone();
    let usage_extra = opts.provider_usage_extra.clone();
    let cache_tariff = opts.provider_cache_tariff;
    let (phase_gate, mut phase_child) = make_phase_gate(opts.phase_cut)?;
    let phase_stage = opts.phase_cut;
    let long_service_window = opts.long_service_window;
    let daemon_env = opts.daemon_env.clone();
    let spawn_cell: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let spawn_cell_tweak = spawn_cell.clone();
    let started_at = Instant::now();
    let plant = move |state_path: &Path,
                      _user: &Path,
                      fixture: &FastFixture|
          -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        if long_service_window {
            lengthen_short_service_window(state_path, &fixture.node)?;
        }
        if graph_vault {
            plant_vault_with_zen_key(state_path)?;
        }
        register_config_fixture_bundle(
            state_path,
            "fixture-stub-model-config",
            fixture,
            |bundle_root| {
                plant_provider_full(
                    bundle_root,
                    &url,
                    &fixture.publisher,
                    paid_provider,
                    &schemas_extra,
                    &top_extra,
                    &usage_extra,
                    cache_tariff,
                )?;
                if let Some(child_url) = &child_url {
                    plant_named_provider(bundle_root, "stub_child", child_url, &fixture.publisher)?;
                }
                Ok(())
            },
        )
    };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, move |cmd| {
        if let Ok(filter) = std::env::var("PROBE_RUST_LOG") {
            cmd.env("RUST_LOG", filter);
        }
        configure_phase_child(phase_child.as_mut(), phase_stage, cmd);
        for (name, value) in &daemon_env {
            cmd.env(name, value);
        }
        *spawn_cell_tweak.lock().expect("spawn cell") = Some(Instant::now());
    })
    .await?;
    let spawn_at = spawn_cell.lock().expect("spawn cell").unwrap_or(started_at);

    let aux = tempfile::tempdir()?;
    let root = project.path();
    plant_routing(
        root,
        opts.context_window,
        child_stub.is_some(),
        &fixture.publisher,
    )?;
    if let Some(yaml) = &opts.exec_yaml {
        plant_execution(root, yaml, &fixture.publisher)?;
    }
    if let Some(yaml) = &opts.continuation_yaml {
        plant_continuation(root, yaml, &fixture.publisher)?;
    }
    plant_python_tool(
        root,
        "noop",
        &format!(
            "{}print(json.dumps({{'ok': True, 'n': n}}))",
            counter_code(aux.path(), "noop")
        ),
        &fixture.publisher,
    )?;
    plant_python_tool(
        root,
        "bulk",
        // Each call returns different content of the same length, numbered by
        // a locked per-run counter in `aux`: a scripted run that calls the tool
        // every turn then makes progress under the production loop guards, the
        // sequence is the same on every run and across a restart, and the 600
        // bytes the tests tune to are unchanged.
        &format!(
            "import fcntl\nfd = os.open({:?}, os.O_RDWR | os.O_CREAT)\nfcntl.flock(fd, fcntl.LOCK_EX)\nn = int(os.read(fd, 32).decode() or '0') + 1\nos.lseek(fd, 0, 0)\nos.ftruncate(fd, 0)\nos.write(fd, str(n).encode())\nos.close(fd)\nprint(json.dumps({{'ok': True, 'data': ('%08d' % n + 'x' * 600)[:600]}}))",
            aux.path().join("bulk.count").to_str().expect("utf-8 path")
        ),
        &fixture.publisher,
    )?;
    plant_python_tool(
        root,
        "nap",
        &format!(
            "{}time.sleep({})\nprint(json.dumps({{'ok': True, 'n': n}}))",
            counter_code(aux.path(), "nap"),
            opts.nap_seconds
        ),
        &fixture.publisher,
    )?;
    let marker = aux.path().join("marker.log");
    plant_python_tool(
        root,
        "marker",
        &format!(
            "{counter}with open({marker:?}, 'a') as f:\n    f.write('executed\\n')\n    f.flush()\n    os.fsync(f.fileno())\ntime.sleep({})\nprint(json.dumps({{'executed': True, 'n': n}}))",
            opts.marker_sleep_seconds,
            marker = marker.to_str().expect("utf-8 path"),
            counter = counter_code(aux.path(), "marker"),
        ),
        &fixture.publisher,
    )?;
    // Finish-check tools: each answers the `finish_check` hook with a verdict.
    for (name, body) in [
        (
            "verdict_once",
            "print(json.dumps({'verdict': 'reject', 'reason': 'unread'} if n == 1 else {'verdict': 'accept'}))",
        ),
        (
            "verdict_never",
            "print(json.dumps({'verdict': 'reject', 'reason': 'unread'}))",
        ),
        (
            "verdict_free",
            "print(json.dumps({'verdict': 'reject', 'reason': 'unread', 'text': 'FREE_TEXT_FROM_A_TOOL'}))",
        ),
        (
            "verdict_unknown",
            "print(json.dumps({'verdict': 'reject', 'reason': 'invented'}))",
        ),
        ("verdict_broken", "import sys\nsys.exit(3)"),
    ] {
        plant_python_tool(
            root,
            name,
            &format!("{}{body}", counter_code(aux.path(), name)),
            &fixture.publisher,
        )?;
    }
    plant_python_tool(
        root,
        "notice_always",
        "print(json.dumps({'notice': 'remind'}))",
        &fixture.publisher,
    )?;
    if opts.image_tools {
        for (name, variant) in [
            ("shot", "good"),
            ("shot_bad", "bad"),
            ("shot_big", "big"),
            ("shot_wide", "wide"),
        ] {
            plant_python_tool(
                root,
                name,
                &image_tool_code(aux.path(), variant),
                &fixture.publisher,
            )?;
        }
    }
    if opts.spill_tools {
        plant_python_tool(
            root,
            "small_text",
            "print(json.dumps({'ok': True}))",
            &fixture.publisher,
        )?;
        plant_python_tool(
            root,
            "big_text",
            "print(json.dumps({'text': 'abcdefghij' * 20000}))",
            &fixture.publisher,
        )?;
    }
    plant_directive_with(
        root,
        opts.header_extra,
        opts.limits,
        opts.directive_reasoning.as_deref(),
        &fixture.publisher,
    )?;
    Ok(Rig {
        h,
        stub,
        child_stub,
        project,
        aux,
        publisher: fixture.publisher.clone(),
        spawn_at,
        started_at,
        phase_gate,
    })
}

/// Python that numbers each call of a stub tool from a locked per-run counter
/// file in `aux` and leaves the number in `n`. A scripted run that repeats the
/// tool every turn then gets different results, so it makes progress under the
/// production loop guards; the sequence is the same on every run and across a
/// restart.
fn counter_code(aux: &std::path::Path, tool: &str) -> String {
    format!(
        "import fcntl\nfd = os.open({:?}, os.O_RDWR | os.O_CREAT)\nfcntl.flock(fd, fcntl.LOCK_EX)\nn = int(os.read(fd, 32).decode() or '0') + 1\nos.lseek(fd, 0, 0)\nos.ftruncate(fd, 0)\nos.write(fd, str(n).encode())\nos.close(fd)\n",
        aux.join(format!("{tool}.count"))
            .to_str()
            .expect("utf-8 path")
    )
}

// ── launching and observing ─────────────────────────────────────────────

pub async fn launch_live(
    bind: SocketAddr,
    user: &Ed25519SigningKey,
    node: &Ed25519SigningKey,
    project: &str,
) -> anyhow::Result<String> {
    launch_live_with(bind, user, node, project, json!({"name": "probe"})).await
}

/// Launch the probe directive with explicit launch parameters.
pub async fn launch_live_with(
    bind: SocketAddr,
    user: &Ed25519SigningKey,
    node: &Ed25519SigningKey,
    project: &str,
    parameters: Value,
) -> anyhow::Result<String> {
    launch_item_with(
        bind,
        user,
        node,
        project,
        DIRECTIVE_REF,
        json!({ "model": DIRECTIVE_REF }),
        parameters,
    )
    .await
}

/// Launch any item live with explicit reference bindings and parameters.
pub async fn launch_item_with(
    bind: SocketAddr,
    user: &Ed25519SigningKey,
    node: &Ed25519SigningKey,
    project: &str,
    item_ref: &str,
    ref_bindings: Value,
    parameters: Value,
) -> anyhow::Result<String> {
    launch_item_with_policy(
        bind,
        user,
        node,
        project,
        item_ref,
        ref_bindings,
        parameters,
        json!(ryeos_app::execution_policy::ExecutionPolicy::local_live(
            ryeos_app::execution_policy::ExecutionResponse::Accepted
        )),
    )
    .await
}

/// Launch any item with an explicit execution policy (which must answer
/// `Accepted`).
#[allow(clippy::too_many_arguments)]
pub async fn launch_item_with_policy(
    bind: SocketAddr,
    user: &Ed25519SigningKey,
    node: &Ed25519SigningKey,
    project: &str,
    item_ref: &str,
    ref_bindings: Value,
    parameters: Value,
    execution_policy: Value,
) -> anyhow::Result<String> {
    let path = "/execute/launch";
    let body = json!({
        "item_ref": item_ref,
        "launch_id": format!("L-{}", uuid::Uuid::new_v4().simple()),
        "ref_bindings": ref_bindings,
        "project_path": project,
        "parameters": parameters,
        "execution_policy": execution_policy,
    });
    let bytes = serde_json::to_vec(&body)?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{bind}{path}"))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in build_signed_headers_for_bytes(user, node, "POST", path, &bytes) {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let value: Value = response.json().await.unwrap_or_else(|_| json!({}));
    anyhow::ensure!(
        status == reqwest::StatusCode::ACCEPTED,
        "launch answered {status}: {}",
        trunc(&value.to_string(), 300)
    );
    value
        .get("thread_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("accepted launch carried no thread_id: {value}"))
}

pub async fn launch_on(rig: &Rig) -> anyhow::Result<String> {
    launch_live(
        rig.h.bind,
        rig.h.user_key.as_ref().expect("user key"),
        rig.h.node_key.as_ref().expect("node key"),
        &rig.project_str(),
    )
    .await
}

/// Launch the probe directive with extra launch parameters merged over the
/// default `{"name": "probe"}`.
pub async fn launch_on_with(rig: &Rig, extra: Value) -> anyhow::Result<String> {
    let mut parameters = json!({"name": "probe"});
    if let (Some(base), Some(extra)) = (parameters.as_object_mut(), extra.as_object()) {
        base.extend(extra.clone());
    }
    launch_live_with(
        rig.h.bind,
        rig.h.user_key.as_ref().expect("user key"),
        rig.h.node_key.as_ref().expect("node key"),
        &rig.project_str(),
        parameters,
    )
    .await
}

/// Launch a graph live on the rig's node, optionally with launch parameters.
pub async fn launch_graph_on(
    rig: &Rig,
    item_ref: &str,
    parameters: Value,
) -> anyhow::Result<String> {
    launch_item_with(
        rig.h.bind,
        rig.h.user_key.as_ref().expect("user key"),
        rig.h.node_key.as_ref().expect("node key"),
        &rig.project_str(),
        item_ref,
        json!({}),
        parameters,
    )
    .await
}

/// Seal the key the graph runtime's preflight requires.
pub fn plant_vault_with_zen_key(state_path: &Path) -> anyhow::Result<()> {
    use std::collections::HashMap;
    let pub_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("public_key.pem");
    let pub_key = lillux::vault::read_public_key(&pub_path)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    let secrets = HashMap::from([(
        "ZEN_API_KEY".to_string(),
        "test-zen-api-key-value".to_string(),
    )]);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pub_key, &secrets)?;
    Ok(())
}

/// Plant a signed graph under `.ryeos/graphs/<name>.yaml` in the rig's project.
pub fn plant_graph(rig: &Rig, name: &str, body: &str) -> anyhow::Result<()> {
    let dir = rig.project.path().join(".ryeos/graphs");
    std::fs::create_dir_all(&dir)?;
    let signed = lillux::signature::sign_content(body, &rig.publisher, "#", None);
    std::fs::write(dir.join(format!("{name}.yaml")), signed)?;
    Ok(())
}

pub async fn status_of(h: &DaemonHarness, thread_id: &str) -> String {
    match h.get_thread(thread_id).await {
        Ok(Some(v)) => v
            .pointer("/thread/status")
            .and_then(Value::as_str)
            .unwrap_or("no-status")
            .to_string(),
        Ok(None) => "unknown-thread".to_string(),
        Err(e) => format!("unreadable({})", trunc(&format!("{e:#}"), 80)),
    }
}

pub async fn wait_terminal(
    h: &DaemonHarness,
    thread_id: &str,
    max: Duration,
) -> (String, Duration) {
    let start = Instant::now();
    loop {
        let status = status_of(h, thread_id).await;
        if TERMINAL.contains(&status.as_str()) {
            return (status, start.elapsed());
        }
        if start.elapsed() >= max {
            return (format!("timeout(last={status})"), start.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub async fn event_histogram(h: &DaemonHarness, chain_root: &str) -> String {
    match h.chain_events(chain_root).await {
        Ok(Some(events)) => {
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            let mut threads: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
            for (thread, kind, _) in &events {
                *counts.entry(kind.as_str()).or_default() += 1;
                threads.insert(thread.as_str());
            }
            let body = counts
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "threads={} total={} {{{body}}}",
                threads.len(),
                events.len()
            )
        }
        Ok(None) => "none".to_string(),
        Err(e) => format!("error({})", trunc(&format!("{e:#}"), 120)),
    }
}

/// Every persisted event of one chain as `(thread_id, event_type, payload)`
/// in chain order; empty when the daemon does not know the chain yet or the
/// read fails.
pub async fn chain_event_list(h: &DaemonHarness, chain_root: &str) -> Vec<(String, String, Value)> {
    h.chain_events(chain_root)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// The payloads of one chain's events of `event_type`, in chain order.
pub async fn chain_payloads(h: &DaemonHarness, chain_root: &str, event_type: &str) -> Vec<Value> {
    chain_event_list(h, chain_root)
        .await
        .into_iter()
        .filter(|(_, kind, _)| kind == event_type)
        .map(|(_, _, payload)| payload)
        .collect()
}

pub async fn thread_detail(h: &DaemonHarness, thread_id: &str, max: usize) -> String {
    match h.get_thread(thread_id).await {
        Ok(Some(v)) => trunc(&v.to_string(), max),
        other => format!("{other:?}"),
    }
}

pub async fn node_status_compact(h: &DaemonHarness, max: usize) -> String {
    match h.post_execute("service:node/status", ".", json!({})).await {
        Ok((_, body)) => trunc(&body.to_string(), max),
        Err(e) => format!("error({e:#})"),
    }
}

/// Stop the node, then summarise its accounting ledger. Falls back to a hard
/// kill when the orderly stop is refused.
pub async fn stop_and_ledger(h: &mut DaemonHarness) -> String {
    let stopped = match h.stop_gracefully().await {
        Ok(()) => "graceful".to_string(),
        Err(e) => {
            let _ = h.kill_daemon().await;
            format!("killed(graceful failed: {})", trunc(&format!("{e:#}"), 100))
        }
    };
    let db = h
        .state_path
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join(ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ryeos_app::test_support::read_existing_accounting(&db, |connection| {
            let mut attempts = connection.prepare(
                "SELECT state, COUNT(*), MAX(attempt_number) FROM provider_attempt_reservation GROUP BY state",
            )?;
            let attempts = attempts
                .query_map([], |row| {
                    Ok(format!(
                        "{}:{}(max_attempt={})",
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let mut operations = connection.prepare(
                "SELECT operation_kind, COUNT(*) FROM accounting_operation GROUP BY operation_kind",
            )?;
            let operations = operations
                .query_map([], |row| {
                    Ok(format!(
                        "{}:{}",
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(format!(
                "attempt_states=[{}] operations=[{}]",
                attempts.join(","),
                operations.join(",")
            ))
        })
    }));
    let ledger = outcome.unwrap_or_else(|_| "ledger unreadable".to_string());
    format!("stop={stopped} ledger={ledger}")
}

pub fn stderr_hits(h: &DaemonHarness, needles: &[&str], limit: usize) -> String {
    let log = h.stderr_so_far();
    let hits: Vec<String> = log
        .lines()
        .filter(|l| {
            let lower = l.to_lowercase();
            needles.iter().any(|n| lower.contains(n))
        })
        .take(limit)
        .map(|l| trunc(l, 220))
        .collect();
    format!("{hits:?}")
}
