//! End-to-end proof: the engine pipeline executes a Python tool from a
//! project space and the daemon's dispatch layer captures stdout.
//!
//! Mirrors `ryeos_app::thread_lifecycle::spawn_item`'s shape
//! (resolve → verify → build_plan → execute_plan), skipping HTTP, the
//! thread DB, and the spawn/wait split. We call execute_plan directly
//! so we can inspect the captured stdout in the returned
//! `ExecutionCompletion.result` field.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::composers::ComposerRegistry;
use ryeos_engine::contracts::{
    EffectivePrincipal, EngineContext, ExecutionHints, LaunchMode, PlanContext, PlanNode,
    Principal, ProjectContext, ThreadTerminalStatus,
};
use ryeos_engine::engine::Engine;
use ryeos_engine::item_resolution::RegisteredBundleRoot;
use ryeos_engine::kind_registry::KindRegistry;
use ryeos_engine::parsers::{ParserDispatcher, ParserRegistry};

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

fn isolation_context() -> (PathBuf, Arc<ryeos_engine::isolation::IsolationRuntime>) {
    let app_root = isolation_app_root();
    let isolation = Arc::new(
        ryeos_engine::isolation::IsolationRuntime::load(&app_root)
            .expect("load disabled isolation fixture"),
    );
    (app_root, isolation)
}

fn workspace_root() -> PathBuf {
    ryeos_engine::test_support::workspace_root()
}

fn synth_project_with_hello() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let project_dir = std::env::temp_dir().join(format!(
        "ryeos_hello_world_test_{}_{}",
        std::process::id(),
        nanos
    ));
    let tools_dir = project_dir.join(".ryeos").join("tools");
    fs::create_dir_all(&tools_dir).unwrap();

    // Tool kind schema's .py format declares `after_shebang: true` for
    // its signature envelope — meaning the signature line lives AFTER
    // the shebang. This test calls the engine's build_plan/execute_plan
    // directly, below the daemon's launch trust gate, so the tool is left
    // unsigned; through the daemon an unsigned tool is refused before it
    // runs.
    //
    // The ryeos-tool header below matches the kind schema's `metadata.rules`:
    //   executor_id → routes to the python script runtime, which itself
    //                 targets `@subprocess` (alias).
    let body = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: hello
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   description: "Hello world demo"

import sys
print("hello world")
sys.exit(0)
"#;
    let tool_dir = tools_dir.join("hello");
    fs::create_dir_all(&tool_dir).unwrap();
    fs::write(tool_dir.join("hello.py"), body).unwrap();
    project_dir
}

fn synth_project_with_bundle_local_imports() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let project_dir = std::env::temp_dir().join(format!(
        "ryeos_python_import_test_{}_{}",
        std::process::id(),
        nanos
    ));
    // A tool's source closure is its own directory, `lib/` included, so the
    // helpers it imports live beside it.
    let bundle_root = project_dir
        .join(".ryeos")
        .join("tools")
        .join("example")
        .join("system");
    fs::create_dir_all(bundle_root.join("lib")).unwrap();
    fs::create_dir_all(bundle_root.join("campaign")).unwrap();
    fs::write(
        project_dir.join("json.py"),
        "raise RuntimeError('project-root json.py should not be importable')\n",
    )
    .unwrap();

    fs::write(
        bundle_root.join("lib").join("util.py"),
        "def message():\n    return 'ok'\n",
    )
    .unwrap();
    fs::write(
        bundle_root.join("campaign").join("_lifecycle.py"),
        "def suffix():\n    return 'campaign'\n",
    )
    .unwrap();

    let body = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: example/system
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   description: "Bundle-local import health check"

import json
from lib.util import message
from campaign._lifecycle import suffix

print(json.dumps({"message": message(), "suffix": suffix()}))
"#;
    fs::write(bundle_root.join("health.py"), body).unwrap();
    project_dir
}

fn synth_project_with_function_bundle_local_imports() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let project_dir = std::env::temp_dir().join(format!(
        "ryeos_python_function_import_test_{}_{}",
        std::process::id(),
        nanos
    ));
    let bundle_root = project_dir
        .join(".ryeos")
        .join("tools")
        .join("example")
        .join("function");
    fs::create_dir_all(bundle_root.join("lib")).unwrap();
    fs::write(
        project_dir.join("json.py"),
        "raise RuntimeError('project-root json.py should not be importable')\n",
    )
    .unwrap();

    fs::write(
        bundle_root.join("lib").join("util.py"),
        "def message():\n    return 'ok'\n",
    )
    .unwrap();

    let body = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: example/function
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/function"
#   description: "Bundle-local import function health check"

from lib.util import message

def execute(params, project_path):
    return {"message": message(), "project_path_seen": bool(project_path)}
"#;
    fs::write(bundle_root.join("health.py"), body).unwrap();
    project_dir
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

#[test]
fn daemon_executes_python_hello_world_end_to_end() {
    ryeos_tracing::test::prime_callsites();
    let engine = build_engine_against_bundle();
    let project_dir = synth_project_with_hello();

    let plan_ctx = PlanContext {
        logical_project: ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
        ),
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: "fp:test".into(),
            scopes: vec!["execute".into()],
        }),
        project_context: ProjectContext::LocalPath {
            path: project_dir.clone(),
        },
        subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
        current_site_id: "site:test".into(),
        origin_site_id: "site:test".into(),
        execution_hints: ExecutionHints::default(),
        scheduled_fire: None,
        validate_only: false,
    };

    let item = CanonicalRef::parse("tool:hello/hello").expect("canonical ref parses");

    // Mirror spawn_item: resolve → verify → build_plan → execute_plan
    let resolved = engine
        .resolve(&plan_ctx, &item)
        .expect("resolve hello.py from project space");

    // Sanity: the kind schema must have extracted executor_id from header metadata.
    assert_eq!(
        resolved.metadata.executor_id.as_deref(),
        Some("tool:ryeos/core/runtimes/python/script"),
        "extraction rules failed to pull executor_id from hello.py"
    );

    let verified = engine
        .verify(&plan_ctx, resolved)
        .expect("verify hello.py (unsigned is allowed)");

    let mut plan = engine
        .build_plan(
            &plan_ctx,
            &verified,
            &serde_json::Value::Null,
            &plan_ctx.execution_hints,
            None,
            ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            None,
        )
        .expect("build_plan walks executor chain to subprocess terminal");

    // The chain MUST traverse: hello → tool:ryeos/core/runtimes/python/script
    //                         → @subprocess → tool:ryeos/core/subprocess/execute
    assert!(
        plan.executor_chain
            .iter()
            .any(|e| e == "tool:ryeos/core/runtimes/python/script"),
        "executor_chain missing python runtime: {:?}",
        plan.executor_chain
    );
    assert!(
        plan.executor_chain.iter().any(|e| e == "@subprocess"),
        "executor_chain missing @subprocess alias hop: {:?}",
        plan.executor_chain
    );

    let (app_root, isolation) = isolation_context();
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
            path: project_dir.clone(),
        },
        launch_mode: LaunchMode::Wait,
        secret_env: None,
    };

    ryeos_engine::external_content::select_host_slot_arms_for_test(&mut plan)
        .expect("take the host arm a launch takes under the shipped host line");

    let completion = engine
        .execute_plan(&engine_ctx, plan)
        .expect("dispatch.execute_plan runs the subprocess");

    // Cleanup before assertions so a failed run still leaves /tmp clean.
    let _ = fs::remove_dir_all(&project_dir);

    assert_eq!(
        completion.status,
        ThreadTerminalStatus::Completed,
        "subprocess did not complete cleanly: {completion:?}"
    );

    // dispatch::translate_result tries JSON-parse first, falls back to
    // String when stdout isn't JSON. "hello world\n" is not valid JSON
    // → result lands as a plain string.
    let result = completion.result.expect("captured stdout in result");
    let stdout_text = result
        .as_str()
        .expect("non-JSON stdout becomes a JSON string");
    assert!(
        stdout_text.contains("hello world"),
        "expected 'hello world' in captured stdout, got {stdout_text:?}"
    );
}

#[test]
fn python_script_runtime_supports_bundle_local_imports_without_pythonpath() {
    ryeos_tracing::test::prime_callsites();
    let engine = build_engine_against_bundle();
    let project_dir = synth_project_with_bundle_local_imports();

    let plan_ctx = PlanContext {
        logical_project: ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
        ),
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: "fp:test".into(),
            scopes: vec!["execute".into()],
        }),
        project_context: ProjectContext::LocalPath {
            path: project_dir.clone(),
        },
        subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
        current_site_id: "site:test".into(),
        origin_site_id: "site:test".into(),
        execution_hints: ExecutionHints::default(),
        scheduled_fire: None,
        validate_only: false,
    };

    let item = CanonicalRef::parse("tool:example/system/health").expect("canonical ref parses");
    let resolved = engine
        .resolve(&plan_ctx, &item)
        .expect("resolve direct Python tool from project space");
    assert_eq!(
        resolved.metadata.executor_id.as_deref(),
        Some("tool:ryeos/core/runtimes/python/script"),
        "extraction rules failed to pull executor_id from health.py"
    );

    let verified = engine
        .verify(&plan_ctx, resolved)
        .expect("verify health.py (unsigned is allowed)");
    let mut plan = engine
        .build_plan(
            &plan_ctx,
            &verified,
            &serde_json::Value::Null,
            &plan_ctx.execution_hints,
            None,
            ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            None,
        )
        .expect("build_plan walks executor chain to subprocess terminal");

    let dispatch = plan
        .nodes
        .iter()
        .find_map(|node| match node {
            PlanNode::DispatchSubprocess { spec, .. } => Some(spec),
            _ => None,
        })
        .expect("plan should have a DispatchSubprocess node");
    assert!(
        !dispatch.env.contains_key("PYTHONPATH"),
        "python runtime must not emit PYTHONPATH env mutation"
    );
    assert!(
        !dispatch.env_sources.contains_key("PYTHONPATH"),
        "python runtime must not tag PYTHONPATH as RuntimePathMutation"
    );

    let (app_root, isolation) = isolation_context();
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
            path: project_dir.clone(),
        },
        launch_mode: LaunchMode::Wait,
        secret_env: None,
    };

    ryeos_engine::external_content::select_host_slot_arms_for_test(&mut plan)
        .expect("take the host arm a launch takes under the shipped host line");

    let completion = engine
        .execute_plan(&engine_ctx, plan)
        .expect("dispatch.execute_plan runs the subprocess");

    let _ = fs::remove_dir_all(&project_dir);

    assert_eq!(
        completion.status,
        ThreadTerminalStatus::Completed,
        "subprocess did not complete cleanly: {completion:?}"
    );
    let result = completion.result.expect("captured stdout in result");
    assert_eq!(result["message"], "ok");
    assert_eq!(result["suffix"], "campaign");
}

#[test]
fn python_function_runtime_supports_bundle_local_imports_without_pythonpath() {
    ryeos_tracing::test::prime_callsites();
    let engine = build_engine_against_bundle();
    let project_dir = synth_project_with_function_bundle_local_imports();

    let plan_ctx = PlanContext {
        logical_project: ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
        ),
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: "fp:test".into(),
            scopes: vec!["execute".into()],
        }),
        project_context: ProjectContext::LocalPath {
            path: project_dir.clone(),
        },
        subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
        current_site_id: "site:test".into(),
        origin_site_id: "site:test".into(),
        execution_hints: ExecutionHints::default(),
        scheduled_fire: None,
        validate_only: false,
    };

    let item = CanonicalRef::parse("tool:example/function/health").expect("canonical ref parses");
    let resolved = engine
        .resolve(&plan_ctx, &item)
        .expect("resolve direct Python function tool from project space");
    assert_eq!(
        resolved.metadata.executor_id.as_deref(),
        Some("tool:ryeos/core/runtimes/python/function"),
        "extraction rules failed to pull executor_id from health.py"
    );

    let verified = engine
        .verify(&plan_ctx, resolved)
        .expect("verify health.py (unsigned is allowed)");
    let mut plan = engine
        .build_plan(
            &plan_ctx,
            &verified,
            &serde_json::Value::Null,
            &plan_ctx.execution_hints,
            None,
            ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            None,
        )
        .expect("build_plan walks executor chain to subprocess terminal");

    let dispatch = plan
        .nodes
        .iter()
        .find_map(|node| match node {
            PlanNode::DispatchSubprocess { spec, .. } => Some(spec),
            _ => None,
        })
        .expect("plan should have a DispatchSubprocess node");
    assert!(
        !dispatch.env.contains_key("PYTHONPATH"),
        "python runtime must not emit PYTHONPATH env mutation"
    );
    assert!(
        !dispatch.env_sources.contains_key("PYTHONPATH"),
        "python runtime must not tag PYTHONPATH as RuntimePathMutation"
    );

    let (app_root, isolation) = isolation_context();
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
            path: project_dir.clone(),
        },
        launch_mode: LaunchMode::Wait,
        secret_env: None,
    };

    ryeos_engine::external_content::select_host_slot_arms_for_test(&mut plan)
        .expect("take the host arm a launch takes under the shipped host line");

    let completion = engine
        .execute_plan(&engine_ctx, plan)
        .expect("dispatch.execute_plan runs the subprocess");

    let _ = fs::remove_dir_all(&project_dir);

    assert_eq!(
        completion.status,
        ThreadTerminalStatus::Completed,
        "subprocess did not complete cleanly: {completion:?}"
    );
    let result = completion.result.expect("captured stdout in result");
    assert_eq!(result["message"], "ok");
    assert_eq!(result["project_path_seen"], true);
}

/// Trace-capture test: the engine's resolve → verify → build_plan
/// path produces a structured `engine:*` span tree, and the runtime
/// handler pipeline running inside `build_plan` emits per-handler
/// spans (`engine:env_config`, `engine:config_resolve`, etc.) under it.
///
/// Sibling test [`daemon_executes_python_hello_world_end_to_end`]
/// exercises the same engine code paths without a capture subscriber;
/// without [`prime_callsites`] this test would flake when run in
/// parallel because callsite interest would cache as `Interest::never`
/// before the per-thread capture subscriber gets installed.
#[test]
fn engine_pipeline_emits_resolve_verify_build_plan_span_tree() {
    ryeos_tracing::test::prime_callsites();
    let engine = build_engine_against_bundle();
    let project_dir = synth_project_with_hello();

    let plan_ctx = PlanContext {
        logical_project: ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
        ),
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: "fp:test".into(),
            scopes: vec!["execute".into()],
        }),
        project_context: ProjectContext::LocalPath {
            path: project_dir.clone(),
        },
        subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
        current_site_id: "site:test".into(),
        origin_site_id: "site:test".into(),
        execution_hints: ExecutionHints::default(),
        scheduled_fire: None,
        validate_only: false,
    };
    let item = CanonicalRef::parse("tool:hello/hello").expect("canonical ref parses");

    let (_, spans) = ryeos_tracing::test::capture_traces(|| {
        let resolved = engine.resolve(&plan_ctx, &item).expect("resolve");
        let verified = engine.verify(&plan_ctx, resolved).expect("verify");
        let _plan = engine
            .build_plan(
                &plan_ctx,
                &verified,
                &serde_json::Value::Null,
                &plan_ctx.execution_hints,
                None,
                ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
                None,
            )
            .expect("build_plan");
    });

    let _ = fs::remove_dir_all(&project_dir);

    fn collect_names(s: &ryeos_tracing::test::RecordedSpan, out: &mut Vec<String>) {
        out.push(s.name.clone());
        for c in &s.children {
            collect_names(c, out);
        }
    }
    let mut names: Vec<String> = Vec::new();
    for s in &spans {
        collect_names(s, &mut names);
    }

    let resolve_span = ryeos_tracing::test::find_span(&spans, "engine:resolve_ref")
        .unwrap_or_else(|| panic!("expected engine:resolve_ref in {:?}", names));
    assert_eq!(
        resolve_span.field("ref"),
        Some("tool:hello/hello"),
        "engine:resolve_ref should carry the original ref field"
    );

    let verify_span = ryeos_tracing::test::find_span(&spans, "engine:verify_item")
        .unwrap_or_else(|| panic!("expected engine:verify_item in {:?}", names));
    assert!(
        verify_span.field("canonical_ref").is_some(),
        "engine:verify_item should carry canonical_ref"
    );

    let build_plan_span = ryeos_tracing::test::find_span(&spans, "engine:build_plan")
        .unwrap_or_else(|| panic!("expected engine:build_plan in {:?}", names));
    assert!(
        build_plan_span.field("canonical_ref").is_some(),
        "engine:build_plan should carry canonical_ref"
    );

    // The python script chain declares config_resolve + env_config + config
    // (runtime_config). Adjacent-source policy is projected before compilation,
    // not dispatched as a runtime handler. At least one per-handler span must
    // appear as a descendant of build_plan.
    let handler_present = ryeos_tracing::test::find_span(&spans, "engine:env_config")
        .or_else(|| ryeos_tracing::test::find_span(&spans, "engine:config_resolve"))
        .or_else(|| ryeos_tracing::test::find_span(&spans, "engine:runtime_config"))
        .is_some();
    assert!(
        handler_present,
        "expected at least one engine:* handler span; got {:?}",
        names
    );
}
