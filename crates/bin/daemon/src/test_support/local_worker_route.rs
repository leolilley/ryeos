//! A contract fixture for a provider route that runs through an admitted
//! local worker, for daemon tests that need no model and no network.
//!
//! The bundle plants one signed provider record whose transport is
//! `admitted_local_worker`, the signed worker it names (a test executable that
//! speaks the persistent-session wire protocol) and nothing else. A
//! `persistent_session` worker must be a static executable, because its
//! enclosure mounts no system directories; the CI step builds it statically.
//! It is a contract fixture, not a model: it checks the route's records, never a model's output. Each answer names the
//! worker's process, the clock and the request's position in it, so a replayed answer is
//! the only way two runs can carry equal bytes.
//!
//! This is test support only. It adds no production path.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use super::fast_fixture::{self, FAST_FIXTURE_TIME, FastFixture};

pub const BUNDLE: &str = "local-worker-route-fixture";
/// The provider id a directive's `model.provider` names.
pub const PROVIDER_ID: &str = "local-route-fixture";
/// What every answer of the worker starts with.
pub const ANSWER_PREFIX: &str = "local route fixture answer";
/// The provider id of the second route: another model and another worker item.
pub const PROVIDER_ID_B: &str = "local-route-fixture-b";
/// The `model.name` a directive names for each route.
pub const MODEL_A: &str = "fixture";
pub const MODEL_B: &str = "fixture-b";

/// One signed route: a provider record and the worker item it names. The two
/// routes share the static executable and nothing signed: each has its own
/// worker item (its own source tree and digest), provider record and model.
struct Route {
    provider_id: &'static str,
    worker: &'static str,
    source_dir: &'static str,
    source_text: &'static [u8],
}

const ROUTES: [Route; 2] = [
    Route {
        provider_id: PROVIDER_ID,
        worker: "route",
        source_dir: "portable",
        source_text: b"fixture=true\n",
    },
    Route {
        provider_id: PROVIDER_ID_B,
        worker: "route-b",
        source_dir: "portable-b",
        source_text: b"fixture=true\nroute=b\n",
    },
];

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

fn write_signed(path: &Path, body: &str, fixture: &FastFixture) -> Result<()> {
    std::fs::create_dir_all(path.parent().context("fixture file has no parent")?)?;
    std::fs::write(
        path,
        lillux::signature::sign_content_at(body, &fixture.publisher, "#", None, FAST_FIXTURE_TIME),
    )?;
    Ok(())
}

/// Name of the worker executable in `RYEOS_TEST_STATIC_BIN_DIR`.
pub const WORKER_BIN: &str = "ryeos-synthetic-local-route-worker";

/// The worker executable the CI step built statically. A worker of a
/// `persistent_session` route runs with the captured-execution ceiling, which
/// mounts no system directory, so a dynamically linked program cannot start.
pub fn worker_binary() -> Result<PathBuf> {
    let dir = std::env::var_os("RYEOS_TEST_STATIC_BIN_DIR").context(
        "set RYEOS_TEST_STATIC_BIN_DIR to the directory holding the statically built fixture workers",
    )?;
    let path = PathBuf::from(dir).join(WORKER_BIN);
    ensure!(
        path.is_file(),
        "{} is not a built worker executable",
        path.display()
    );
    Ok(path)
}

/// Plant the fixture bundle. Call it from the `plant` closure of a harness start, after the workflow
/// bundles are registered.
pub fn plant(state_path: &Path, fixture: &FastFixture, worker_binary: &Path) -> Result<()> {
    let bundle_root = state_path.join(".ryeos/bundles").join(BUNDLE);
    fast_fixture::install_signed_bundle_binary(
        &bundle_root,
        "local-route-worker",
        &std::fs::read(worker_binary)
            .with_context(|| format!("read worker executable {}", worker_binary.display()))?,
        &fixture.publisher,
    )?;
    for route in &ROUTES {
        plant_route(&bundle_root, fixture, route)?;
    }
    fast_fixture::register_fixture_bundle(state_path, BUNDLE, &bundle_root, fixture)
}

/// Plant one route's worker item and provider record under `bundle_root`.
fn plant_route(bundle_root: &Path, fixture: &FastFixture, route: &Route) -> Result<()> {
    let worker = route.worker;
    let source = BTreeMap::from([("baseline.conf".to_owned(), route.source_text.to_vec())]);
    let source_root = bundle_root
        .join(".ryeos/workers/local-worker-route-fixture/lib")
        .join(route.source_dir);
    for (path, bytes) in &source {
        let destination = source_root.join(path);
        std::fs::create_dir_all(destination.parent().context("source path has no parent")?)?;
        std::fs::write(destination, bytes)?;
    }
    let worker_body = format!(
        r#"category: "local-worker-route-fixture"
version: "1.0.0"
workload_profile: "worker:local-inference/persistent"
executor_id: "@subprocess"
description: "A contract fixture worker that answers every request with one fixed text."
execution_protocol: protocol:ryeos/core/persistent_session
external_product_slots: []
supported_target:
  os: linux
  arch: x86_64
  resources: []
source:
  root: "lib/{}"
  entry: "baseline.conf"
  digest: "{}"
external_content: []
config:
  command: "bin:{BUNDLE}/local-route-worker"
  args: ["${{source.entry}}"]
  env:
    PATH: ""
    LANG: "C"
    LC_ALL: "C"
  timeout_secs: 0
"#,
        route.source_dir,
        source_directory_digest(&source)?,
    );
    write_signed(
        &bundle_root.join(format!(
            ".ryeos/workers/local-worker-route-fixture/{}.yaml",
            route.worker
        )),
        &worker_body,
        fixture,
    )?;
    let provider_body = format!(
        r#"# Contract fixture only: a route that exercises the provider contract; it is not a model.
category: "ryeos-runtime/model-providers"
family: chat_completions
capabilities: {{seed: true, temperature: true}}
reviewed: unreviewed
transport:
  kind: admitted_local_worker
  execute: worker:{BUNDLE}/{worker}
  effect_class_ceiling: recorded
auth: {{}}
schemas:
  accounting: {{require_usage: true}}
  messages:
    role_map: {{user: user, assistant: assistant, system: system, tool: tool}}
    content_key: content
    system_message: {{mode: message_role}}
    tool_result:
      role: tool
      wrap_mode: direct
      block_template:
        tool_call_id: "{{tool_call_id}}"
        content: "{{content}}"
    tool_call_block_template:
      id: "{{id}}"
      type: function
      function:
        name: "{{name}}"
        arguments: "{{input_json}}"
  tools:
    template:
      type: function
      function:
        name: "{{name}}"
        description: "{{description}}"
        parameters: "{{schema}}"
  streaming:
    mode: delta_merge
    metadata:
      usage:
        path: usage
        input_tokens_path: input_tokens
        output_tokens_path: output_tokens
        reasoning_tokens_path: reasoning_tokens
        reasoning_included_in_output: true
        aggregation: latest_snapshot
        single_snapshot: true
      finish_reason_path: finish_reason
      response_id_path: response_id
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
  reasoning:
    mode:
      path: enable_thinking
      values: {{enabled: true, disabled: false}}
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
  stream_options:
    include_usage: true
body_extra:
  max_tokens: 256
pricing:
  explicitly_free: true
  input_per_million: "0"
  output_per_million: "0"
"#
    );
    write_signed(
        &bundle_root.join(format!(
            ".ryeos/config/ryeos-runtime/model-providers/{}.yaml",
            route.provider_id
        )),
        &provider_body,
        fixture,
    )?;
    Ok(())
}

/// Plant a directive at `<project>/.ryeos/directives/<rel>.md` that names the
/// fixture route and asks for one turn.
pub fn plant_directive(project: &Path, rel: &str, fixture: &FastFixture) -> Result<PathBuf> {
    plant_directive_on(project, rel, fixture, PROVIDER_ID, MODEL_A)
}

/// The same directive on another route: it names that route's provider id and model.
pub fn plant_directive_on(
    project: &Path,
    rel: &str,
    fixture: &FastFixture,
    provider_id: &str,
    model: &str,
) -> Result<PathBuf> {
    plant_directive_saying(project, rel, fixture, provider_id, model, "Say anything.")
}

/// The same directive with its own prompt: a request the other prompts'
/// recorded answers do not cover.
pub fn plant_directive_saying(
    project: &Path,
    rel: &str,
    fixture: &FastFixture,
    provider_id: &str,
    model: &str,
    prompt: &str,
) -> Result<PathBuf> {
    let path = project.join(format!(".ryeos/directives/{rel}.md"));
    std::fs::create_dir_all(path.parent().context("directive has no parent")?)?;
    let stem = Path::new(rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .context("directive has no name")?;
    let body = format!(
        r#"---
name: {stem}
category: ""
description: "Runs one turn through the local worker route fixture."
model:
  provider: {provider_id}
  name: {model}
  context_window: 2048
  reasoning:
    mode: disabled
effects: recorded
limits:
  turns: 1
  tokens: 512
  spend_usd: "0.01"
continuation: false
---
{prompt}
"#
    );
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            &body,
            &fixture.publisher,
            "<!--",
            Some("-->"),
            FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(path)
}

/// The signed provider record names this worker: checked from the record.
pub fn assert_transport(state_path: &Path) -> Result<()> {
    let path = state_path.join(".ryeos/bundles").join(BUNDLE).join(format!(
        ".ryeos/config/ryeos-runtime/model-providers/{PROVIDER_ID}.yaml"
    ));
    let signed = std::fs::read_to_string(&path)?;
    let record: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(&signed))?;
    ensure!(
        record.pointer("/transport/kind") == Some(&json!("admitted_local_worker")),
        "the fixture provider record does not name an admitted local worker"
    );
    Ok(())
}

#[cfg(test)]
#[path = "local_worker_route_tests.rs"]
mod tests;
