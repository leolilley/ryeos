//! Pins the Python tool subprocess runtime contract: working directory,
//! `project_path` delivery, async `execute`, stdin JSON params, and the
//! missing-`execute` error surface.
//!
//! Interpreter resolution order (env var → project `.venv` → PATH) is
//! pinned separately as fast unit tests in
//! `ryeos_engine::runtime::handlers::env_config::interpreter_resolution_tests`.
//! sys.path isolation (project root NOT importable, bundle-local imports
//! work) is pinned in `hello_world_python.rs`.
//!
//! These are engine-level e2e tests (resolve → verify → build_plan →
//! execute_plan), mirroring `hello_world_python.rs`; each launches a real
//! `python3`. The full contract is documented in
//! `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/runtimes/python-runtime-contract.md`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::composers::ComposerRegistry;
use ryeos_engine::contracts::{
    EffectivePrincipal, EngineContext, ExecutionCompletion, ExecutionHints, LaunchMode,
    PlanContext, Principal, ProjectContext, ThreadTerminalStatus,
};
use ryeos_engine::engine::Engine;
use ryeos_engine::item_resolution::RegisteredBundleRoot;
use ryeos_engine::kind_registry::KindRegistry;
use ryeos_engine::parsers::{ParserDispatcher, ParserRegistry};
use serde_json::Value;

fn isolation_app_root() -> PathBuf {
    let root = tempfile::tempdir().unwrap().keep();
    let fixtures = root.join(".ryeos/test-fixtures");
    fs::create_dir_all(&fixtures).unwrap();
    // A disabled (non-enforcing) policy in the current schema, narrowed to
    // the verified code and project roots these tests exercise.
    let mut policy = ryeos_engine::isolation::IsolationPolicy::disabled_for_authoring();
    policy.filesystem.readable = vec!["{verified_code}".to_string()];
    policy.filesystem.writable = vec!["{project}".to_string()];
    policy.network.mode = ryeos_engine::isolation::IsolationNetworkMode::Isolated;
    policy.limits.open_files = Some(128);
    fs::write(
        fixtures.join("isolation-policy.yaml"),
        serde_yaml::to_string(&policy).unwrap(),
    )
    .unwrap();
    root
}

fn workspace_root() -> PathBuf {
    ryeos_engine::test_support::workspace_root()
}

fn build_engine_against_bundle() -> Engine {
    let trust_store = ryeosd::test_support::fixture_trust_store();

    let bundle_root = workspace_root().join("bundles/core");
    let kinds_dir = bundle_root.join(".ryeos/node/engine/kinds");
    let kinds =
        KindRegistry::load_base(&[kinds_dir], &trust_store).expect("live bundle kinds load");

    let (parser_tools, _dups) =
        ParserRegistry::load_base(std::slice::from_ref(&bundle_root), &trust_store, &kinds)
            .expect("live bundle parser tools load");
    let native_handlers = ryeos_engine::test_support::load_live_handler_registry();
    let parser_dispatcher =
        ParserDispatcher::new(parser_tools, std::sync::Arc::clone(&native_handlers));

    let composers = ComposerRegistry::from_kinds(&kinds, &native_handlers)
        .expect("composer registry derives from live bundle kinds");

    Engine::new(kinds, parser_dispatcher, vec![bundle_root.clone()])
        .with_trust_store(trust_store.clone())
        .with_node_trust_store(trust_store)
        .with_composers(composers)
        .with_registered_bundle_roots(vec![RegisteredBundleRoot {
            owned_namespaces: Vec::new(),
            name: "core".to_owned(),
            canonical_root: bundle_root,
        }])
}

fn unique_project_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ryeos_pyrt_contract_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write a Python tool file with the given runtime executor_id, returning
/// the project root. `rel` is the path under `.ryeos/tools` (e.g.
/// `probe/probe`), `runtime` is the script/function runtime ref tail.
fn write_python_tool(project_dir: &Path, rel: &str, runtime: &str, body: &str) {
    let tool_path = project_dir
        .join(".ryeos")
        .join("tools")
        .join(format!("{rel}.py"));
    fs::create_dir_all(tool_path.parent().unwrap()).unwrap();
    let header = format!(
        "#!/usr/bin/env python3\n\
         # ryeos-tool:\n\
         #   category: probe\n\
         #   version: \"1.0.0\"\n\
         #   executor_id: \"tool:ryeos/core/runtimes/python/{runtime}\"\n\
         #   description: \"runtime contract probe\"\n\n"
    );
    fs::write(&tool_path, format!("{header}{body}")).unwrap();
}

/// resolve → verify → build_plan → execute_plan against the live bundle.
fn run_tool(project_dir: &Path, item_ref: &str, params: Value) -> ExecutionCompletion {
    run_tool_with_hints(project_dir, item_ref, params, ExecutionHints::default())
}

fn run_tool_with_hints(
    project_dir: &Path,
    item_ref: &str,
    params: Value,
    hints: ExecutionHints,
) -> ExecutionCompletion {
    ryeos_tracing::test::prime_callsites();
    let engine = build_engine_against_bundle();

    let plan_ctx = PlanContext {
        logical_project: ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
        ),
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: "fp:test".into(),
            scopes: vec!["execute".into()],
        }),
        project_context: ProjectContext::LocalPath {
            path: project_dir.to_path_buf(),
        },
        subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
        current_site_id: "site:test".into(),
        origin_site_id: "site:test".into(),
        execution_hints: hints,
        scheduled_fire: None,
        validate_only: false,
    };

    let item = CanonicalRef::parse(item_ref).expect("canonical ref parses");
    let resolved = engine.resolve(&plan_ctx, &item).expect("resolve tool");
    let verified = engine
        .verify(&plan_ctx, resolved)
        .expect("verify tool (unsigned allowed)");
    let mut plan = engine
        .build_plan(
            &plan_ctx,
            &verified,
            &params,
            &plan_ctx.execution_hints,
            None,
            ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            None,
        )
        .expect("build_plan walks to subprocess terminal");

    let app_root = isolation_app_root();
    let isolation = Arc::new(
        ryeos_engine::isolation::IsolationRuntime::load(&app_root)
            .expect("load disabled isolation fixture"),
    );
    let engine_ctx = EngineContext {
        isolation_target_channels: Vec::new(),
        isolation_target_sealed_payloads: Vec::new(),
        app_root,
        isolation,
        isolation_project_authority: ryeos_engine::isolation::IsolationProjectAuthority::External,
        isolation_immutable_project: None,
        isolation_workspace_view: None,
        isolation_filesystem_authority_ceiling:
            ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
        isolation_network_authority_ceiling:
            ryeos_engine::isolation::IsolationNetworkAuthorityCeiling::NodePolicy,
        isolation_live_access_authority: Some(
            ryeos_engine::isolation::IsolationLiveAccessAuthority::UnconfinedHost {
                authorized_write_namespaces: vec!["project".to_string()],
            },
        ),
        isolation_state_root: None,
        isolation_bundle_state_home: None,
        isolation_checkpoint_dir: None,
        isolation_checkpoint_authority: None,
        isolation_daemon_socket_path: None,
        isolation_captured_callback_socket: false,
        isolation_bundle_roots: Vec::new(),
        isolation_verified_code: vec![ryeos_engine::isolation::IsolationVerifiedCode {
            source_path: verified.resolved.source_path.clone(),
            content_hash: verified.resolved.content_hash.clone(),
        }],
        isolation_verified_command: None,
        isolation_external_read_only_mounts: Vec::new(),
        isolation_writable_runtime_view_mounts: Vec::new(),
        isolation_workspace: None,
        subprocess_limits: None,
        inherited_fds: Vec::new(),
        thread_id: "thread:test".into(),
        chain_root_id: "chain:test".into(),
        current_site_id: "site:test".into(),
        origin_site_id: "site:test".into(),
        upstream_site_id: None,
        upstream_thread_id: None,
        continuation_from_id: None,
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: "fp:test".into(),
            scopes: vec!["execute".into()],
        }),
        project_context: ProjectContext::LocalPath {
            path: project_dir.to_path_buf(),
        },
        launch_mode: LaunchMode::Wait,
        secret_env: None,
    };

    ryeos_engine::external_content::select_host_slot_arms_for_test(&mut plan)
        .expect("take the host arm a launch takes under the shipped host line");

    engine
        .execute_plan(&engine_ctx, plan)
        .expect("execute_plan runs the subprocess")
}

#[test]
fn debug_raw_attaches_resolved_subprocess_and_raw_stdio() {
    let project_dir = unique_project_dir("debugraw");
    write_python_tool(
        &project_dir,
        "probe/debug",
        "script",
        "import json\nprint(json.dumps({\"ok\": True}))\n",
    );

    let mut hints = ExecutionHints::default();
    hints
        .values
        .insert("debug_raw".into(), serde_json::json!(true));
    let completion = run_tool_with_hints(&project_dir, "tool:probe/debug", Value::Null, hints);

    let debug = completion
        .metadata
        .as_ref()
        .expect("completion metadata")
        .get("debug")
        .expect("debug block present under --debug-raw")
        .clone();
    assert_eq!(debug["exit_code"], 0, "debug: {debug}");
    assert!(
        debug["cmd"].as_str().is_some_and(|c| !c.is_empty()),
        "debug must carry the resolved interpreter cmd: {debug}"
    );
    assert!(debug["args"].as_array().is_some(), "debug: {debug}");
    assert!(
        debug["stdout"].as_str().unwrap_or_default().contains("ok"),
        "debug must carry raw stdout: {debug}"
    );
    assert!(debug["env_keys"].as_array().is_some(), "debug: {debug}");
}

#[test]
fn debug_raw_absent_by_default() {
    let project_dir = unique_project_dir("nodebugraw");
    write_python_tool(
        &project_dir,
        "probe/nodebug",
        "script",
        "import json\nprint(json.dumps({\"ok\": True}))\n",
    );
    let completion = run_tool(&project_dir, "tool:probe/nodebug", Value::Null);
    assert!(
        completion
            .metadata
            .as_ref()
            .and_then(|m| m.get("debug"))
            .is_none(),
        "no debug block without the hint"
    );
}

#[test]
fn cwd_is_project_root() {
    let project_dir = unique_project_dir("cwd");
    write_python_tool(
        &project_dir,
        "probe/cwd",
        "script",
        "import os, json\nprint(json.dumps({\"cwd\": os.getcwd()}))\n",
    );

    let completion = run_tool(&project_dir, "tool:probe/cwd", Value::Null);
    let expected = fs::canonicalize(&project_dir).unwrap();
    let _ = fs::remove_dir_all(&project_dir);

    assert_eq!(
        completion.status,
        ThreadTerminalStatus::Completed,
        "{completion:?}"
    );
    let result = completion.result.expect("captured stdout");
    let cwd = result["cwd"].as_str().expect("cwd string");
    assert_eq!(
        Path::new(cwd),
        expected,
        "subprocess cwd must be the project root"
    );
}

#[test]
fn function_receives_project_path_as_arg_and_in_params() {
    // The function runtime always gets the admitted project root as the 2nd
    // arg of `execute(params, project_path)`. Project context is never
    // injected into tool input implicitly: params without `project_path`
    // reach the tool unchanged, while an explicit caller-supplied
    // `project_path` key is rebound to the admitted project root.
    let project_dir = unique_project_dir("pp");
    write_python_tool(
        &project_dir,
        "probe/pp",
        "function",
        "def execute(params, project_path):\n\
         \x20   return {\"arg\": project_path, \"in_params\": params.get(\"project_path\")}\n",
    );
    let expected = fs::canonicalize(&project_dir).unwrap();

    let implicit = run_tool(&project_dir, "tool:probe/pp", serde_json::json!({}));
    assert_eq!(
        implicit.status,
        ThreadTerminalStatus::Completed,
        "{implicit:?}"
    );
    let implicit = implicit.result.expect("captured stdout");
    let arg = fs::canonicalize(implicit["arg"].as_str().expect("arg string")).unwrap();
    assert_eq!(arg, expected);
    assert_eq!(
        implicit["in_params"],
        Value::Null,
        "project context must not be injected into tool input"
    );

    let explicit = run_tool(
        &project_dir,
        "tool:probe/pp",
        serde_json::json!({"project_path": "/caller-controlled"}),
    );
    assert_eq!(
        explicit.status,
        ThreadTerminalStatus::Completed,
        "{explicit:?}"
    );
    let explicit = explicit.result.expect("captured stdout");
    let arg = fs::canonicalize(explicit["arg"].as_str().expect("arg string")).unwrap();
    let in_params =
        fs::canonicalize(explicit["in_params"].as_str().expect("in_params string")).unwrap();
    let _ = fs::remove_dir_all(&project_dir);

    assert_eq!(arg, expected);
    assert_eq!(in_params, expected);
}

#[test]
fn async_execute_is_supported() {
    // The function runtime awaits an `async def execute`.
    let project_dir = unique_project_dir("async");
    write_python_tool(
        &project_dir,
        "probe/aio",
        "function",
        "import asyncio\n\
         async def execute(params, project_path):\n\
         \x20   await asyncio.sleep(0)\n\
         \x20   return {\"async_ran\": True}\n",
    );

    let completion = run_tool(&project_dir, "tool:probe/aio", Value::Null);
    let _ = fs::remove_dir_all(&project_dir);

    assert_eq!(
        completion.status,
        ThreadTerminalStatus::Completed,
        "{completion:?}"
    );
    let result = completion.result.expect("captured stdout");
    assert_eq!(result["async_ran"], true);
}

#[test]
fn stdin_json_params_delivered_to_function() {
    // Caller params arrive as a JSON object on stdin and are parsed into
    // the `params` dict.
    let project_dir = unique_project_dir("params");
    write_python_tool(
        &project_dir,
        "probe/echo",
        "function",
        "def execute(params, project_path):\n\
         \x20   return {\"echoed\": params.get(\"message\")}\n",
    );

    let completion = run_tool(
        &project_dir,
        "tool:probe/echo",
        serde_json::json!({"message": "ping"}),
    );
    let _ = fs::remove_dir_all(&project_dir);

    assert_eq!(
        completion.status,
        ThreadTerminalStatus::Completed,
        "{completion:?}"
    );
    let result = completion.result.expect("captured stdout");
    assert_eq!(result["echoed"], "ping");
}

#[test]
fn function_missing_execute_fails_loudly() {
    // A function-runtime tool with no `execute` must fail, not silently
    // succeed — the bootstrap exits non-zero with a clear message.
    let project_dir = unique_project_dir("noexec");
    write_python_tool(
        &project_dir,
        "probe/noexec",
        "function",
        "x = 1  # no execute() defined\n",
    );

    let completion = run_tool(&project_dir, "tool:probe/noexec", Value::Null);
    let _ = fs::remove_dir_all(&project_dir);

    assert_ne!(
        completion.status,
        ThreadTerminalStatus::Completed,
        "missing execute() must not be a clean completion: {completion:?}"
    );
    // The failure envelope carries the bootstrap's stderr.
    let detail = serde_json::to_string(&completion.error).unwrap_or_default();
    assert!(
        detail.contains("execute"),
        "error should mention the missing execute(): {detail}"
    );
}

#[test]
fn function_stdout_noise_is_isolated_from_json_result() {
    // A function tool (and its imports) may print to stdout — logging,
    // banners, progress. None of it may corrupt the JSON result: the
    // runtime redirects tool stdout to stderr and emits only the `execute`
    // return value on the result channel.
    let project_dir = unique_project_dir("noise");
    write_python_tool(
        &project_dir,
        "probe/noise",
        "function",
        "import sys\n\
         print(\"INFO: loading model\")\n\
         sys.stdout.write(\"banner: ready\\n\")\n\
         def execute(params, project_path):\n\
         \x20   print(\"INFO: running\")\n\
         \x20   return {\"answer\": 42, \"label\": \"ok\"}\n",
    );

    let completion = run_tool(&project_dir, "tool:probe/noise", Value::Null);
    let _ = fs::remove_dir_all(&project_dir);

    assert_eq!(
        completion.status,
        ThreadTerminalStatus::Completed,
        "{completion:?}"
    );
    let result = completion.result.expect("captured stdout");
    assert!(
        result.is_object(),
        "result must be structured JSON, not a noise-wrapped string: {result:?}"
    );
    assert_eq!(result["answer"], 42);
    assert_eq!(result["label"], "ok");
}

#[test]
fn function_dependency_stdout_write_does_not_corrupt_result() {
    // Simulate a dependency that writes to stdout at import time. The
    // structured result must still survive intact.
    let project_dir = unique_project_dir("depnoise");
    write_python_tool(
        &project_dir,
        "probe/depnoise",
        "function",
        "import sys\n\
         sys.stdout.write(\"dep banner line 1\\n\")\n\
         sys.stdout.flush()\n\
         def execute(params, project_path):\n\
         \x20   return {\"ok\": True, \"n\": params.get(\"n\")}\n",
    );

    let completion = run_tool(
        &project_dir,
        "tool:probe/depnoise",
        serde_json::json!({"n": 7}),
    );
    let _ = fs::remove_dir_all(&project_dir);

    assert_eq!(
        completion.status,
        ThreadTerminalStatus::Completed,
        "{completion:?}"
    );
    let result = completion.result.expect("captured stdout");
    assert_eq!(result["ok"], true);
    assert_eq!(result["n"], 7);
}

#[test]
fn function_noisy_tool_failure_surfaces_stderr() {
    // A tool that prints noise to stdout and then raises: the result
    // channel stays clean (stdout empty), the process exits non-zero, and
    // the traceback reaches the failure envelope via stderr — which is what
    // feeds the graph runtime's `describe_subprocess_failure`.
    let project_dir = unique_project_dir("noisyfail");
    write_python_tool(
        &project_dir,
        "probe/noisyfail",
        "function",
        "print(\"INFO: starting\")\n\
         def execute(params, project_path):\n\
         \x20   print(\"about to fail\")\n\
         \x20   raise RuntimeError(\"boom-xyzzy\")\n",
    );

    let completion = run_tool(&project_dir, "tool:probe/noisyfail", Value::Null);
    let _ = fs::remove_dir_all(&project_dir);

    assert_ne!(
        completion.status,
        ThreadTerminalStatus::Completed,
        "a raising tool must not be a clean completion: {completion:?}"
    );
    let detail = serde_json::to_string(&completion.error).unwrap_or_default();
    assert!(
        detail.contains("boom-xyzzy"),
        "failure envelope must carry the tool's stderr traceback: {detail}"
    );
}
