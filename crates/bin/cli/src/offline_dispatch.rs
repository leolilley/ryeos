//! Engine-backed local and stopped-node command dispatch.
//!
//! Commands whose service descriptor declares `availability: local`,
//! `stopped_node`, or `both` can run without a daemon. Client and tool descriptors are also dispatchable
//! offline when the command's `execute` field targets them directly.
//!
//! The engine resolves items (tools, services, clients) through the same pipeline
//! the daemon uses: kind-agnostic resolution, trust verification, composition.
//! The CLI reads dispatch fields generically from the composed value — no
//! schema-specific structs needed.
//!
//! Command descriptors are node configuration (not engine kinds), so they are
//! loaded from the verified node-config snapshot. Unsigned, tampered, or untrusted
//! node config fails before any offline execution path is selected.

mod params;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::engine::EffectiveItem;
use ryeos_runtime::{CommandAvailability, CommandDef, CommandDispatch, CommandRegistry};
use serde_json::Value;

use crate::error::CliError;
use params::{bind_params_minimal, bind_params_with_schema, expand_template};

#[derive(Debug)]
pub enum OfflineDispatchOutcome {
    Json(Value),
    Silent,
}

enum ServiceDispatchOutcome {
    Handled(Option<OfflineDispatchOutcome>),
    Standalone { service_ref: String, params: Value },
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Try to dispatch a command through the offline descriptor path.
///
/// Returns `Ok(Some(result))` if the command was handled offline.
/// Returns `Ok(None)` if the command is not offline-capable (caller should fall
/// through to daemon dispatch). Returns `Err` if the command is offline-capable
/// but something went wrong.
pub async fn try_offline_dispatch(
    argv: &[String],
    app_root: &Path,
    project_path: &str,
    _snapshot: &ryeos_app::node_config::NodeConfigSnapshot,
) -> Result<Option<OfflineDispatchOutcome>, CliError> {
    // Freeze one registered generation before consuming command or bundle
    // records. The caller's earlier snapshot is only a fast dispatch hint; a
    // standalone execution re-verifies it with the retained trust snapshot.
    let node_config =
        ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
            app_root: Some(app_root.to_path_buf()),
            ..Default::default()
        })
        .map_err(local_err)?;
    let isolation = ryeos_node_runtime::engine_init::load_locked_registered_definition_isolation(
        &node_config.app_root,
    )
    .map_err(|error| CliError::Local {
        detail: format!("load node isolation policy: {error:#}"),
        fix: crate::error::fix::NODE.into(),
    })?;
    // One generation operation spans descriptor resolution, binary capture,
    // and any direct client/tool exec handoff. A TUI/help launch must never
    // resolve its surface under one installed generation and execute a client
    // from a replacement generation. Standalone services are different: the
    // child daemon independently re-admits the canonical service under its own
    // state and bundle-generation locks, so the parent releases this read
    // generation before spawning it.
    let _generation_guard = isolation
        .begin_registered_generation_operation()
        .map_err(|error| local_err(anyhow::Error::new(error)))?;
    let node_trust = isolation
        .registered_generation_node_trust()
        .ok_or_else(|| CliError::Local {
            detail: "retained isolation generation omitted node trust".to_string(),
            fix: crate::error::fix::BUG.into(),
        })?;
    let snapshot = crate::node_descriptors::load_verified_snapshot_with_trust(app_root, node_trust)
        .map_err(local_err)?;
    let node_policy =
        crate::node_descriptors::load_verified_policy_snapshot_with_trust(app_root, node_trust)
            .map_err(local_err)?;
    let command_registration = node_policy
        .require::<ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority>()
        .map_err(local_err)?;

    // 1. Consume bundle and command records from that same generation.
    let bundle_roots: Vec<PathBuf> = snapshot
        .bundles
        .iter()
        .map(|record| record.path.clone())
        .collect();
    if bundle_roots.is_empty() {
        return Ok(None);
    }

    // 2. Resolve the command from the verified snapshot.
    let registry =
        CommandRegistry::from_records(&snapshot.commands, &command_registration.runtime_policy())
            .map_err(|error| CliError::Local {
            detail: format!("load verified node commands: {error:#}"),
            fix: crate::error::fix::NODE.into(),
        })?;
    let Ok(matched) = registry.resolve(argv) else {
        return Ok(None);
    };
    let CommandDispatch::ExecuteRef {
        execute,
        availability,
    } = &matched.command.dispatch
    else {
        return Ok(None);
    };
    if *availability == CommandAvailability::Daemon {
        return Ok(None);
    }
    if *availability == CommandAvailability::Both
        && prefer_live_daemon_for_dual_mode(app_root).await?
    {
        return Ok(None);
    }
    // 3. Parse the command's execute ref for the engine. Kind semantics stay in
    //    the engine; dispatch below is based on composed fields.
    let execute_ref = execute;
    let canonical = CanonicalRef::parse(execute_ref).map_err(|e| CliError::Local {
        detail: format!(
            "command '{}' has invalid execute ref '{}': {e}",
            matched.command.name, execute_ref
        ),
        fix: crate::error::fix::BUNDLE.into(),
    })?;

    // 4. Boot engine (lazy — only reached when we know we have a match)
    let engine = boot_engine(
        &node_config,
        project_path,
        &bundle_roots,
        std::sync::Arc::clone(&isolation),
        node_policy
            .require::<ryeos_node_runtime::node_policy::sections::execution::NodeExecutionAdmissionPolicy>()
            .map_err(local_err)?,
    )?;

    // 5. Resolve once through the engine, then dispatch by composed fields.
    let item = effective_item(&engine, app_root, canonical, project_path, execute_ref)?;
    // `--live-project` is the same explicit intent the daemon path carries:
    // strip it from the parameter tail, enforce it where the tool runs.
    let live_flags: Vec<_> = matched
        .command
        .control_flags
        .iter()
        .filter(|flag| flag.binding == ryeos_runtime::ControlFlagBinding::LiveProject)
        .cloned()
        .collect();
    let mut stripped_tail = argv[matched.consumed..].to_vec();
    let demands_live = ryeos_app::command_invocation::strip_declared_control_flags(
        &mut stripped_tail,
        &live_flags,
    )
    .map_err(|detail| CliError::Local {
        detail,
        fix: crate::error::fix::USAGE.into(),
    })?
    .live_project;
    let tail = &stripped_tail[..];

    // Auto commands inherit their resolved service's dual-mode placement.
    // Do not start a standalone state owner while the live daemon owns it.
    if *availability == CommandAvailability::Auto
        && item
            .composed_value
            .get("availability")
            .and_then(Value::as_str)
            == Some("both")
        && prefer_live_daemon_for_dual_mode(app_root).await?
    {
        return Ok(None);
    }

    // Discovery never acquires controller authority. Only direct executable
    // dispatch re-admits execution, while the original generation guard still
    // prevents replacement. Rebuild/re-resolve under that execution snapshot;
    // never retry failed execution admission using the definition-only one.
    let (engine, isolation, item) = if has_launch_binary_ref(&item.composed_value)
        || has_tool_command(&item.composed_value)
        || item
            .composed_value
            .get("local_execute")
            .and_then(Value::as_str)
            .is_some()
    {
        let execution_isolation =
            ryeos_node_runtime::engine_init::load_locked_registered_isolation(
                &node_config.app_root,
            )
            .map_err(local_err)?;
        let execution_engine = boot_engine(
            &node_config,
            project_path,
            &bundle_roots,
            std::sync::Arc::clone(&execution_isolation),
            node_policy.require::<ryeos_node_runtime::node_policy::sections::execution::NodeExecutionAdmissionPolicy>()
                .map_err(local_err)?,
        )?;
        let execution_item = effective_item(
            &execution_engine,
            app_root,
            CanonicalRef::parse(execute_ref).map_err(|error| CliError::Local {
                detail: format!("invalid execute ref '{execute_ref}': {error}"),
                fix: crate::error::fix::BUNDLE.into(),
            })?,
            project_path,
            execute_ref,
        )?;
        (execution_engine, execution_isolation, execution_item)
    } else {
        (engine, isolation, item)
    };

    let refuse_unenforceable_demand = |what: &str| -> Result<(), CliError> {
        if demands_live {
            return Err(CliError::Local {
                detail: format!(
                    "--live-project is enforced only for offline tool execution; {what} cannot honour it"
                ),
                fix: "run it without --live-project".into(),
            });
        }
        Ok(())
    };

    if has_launch_binary_ref(&item.composed_value) {
        refuse_unenforceable_demand("an offline client launch")?;
        return exec_client(
            &engine,
            item,
            &matched.command,
            tail,
            app_root,
            project_path,
            &isolation,
        )
        .await
        .map(Some);
    }

    if has_service_local_dispatch(&item.composed_value) {
        let service = dispatch_service(
            &engine,
            item,
            &matched.command,
            tail,
            app_root,
            project_path,
            &isolation,
            demands_live,
        )?;
        return match service {
            ServiceDispatchOutcome::Handled(outcome) => Ok(outcome),
            ServiceDispatchOutcome::Standalone {
                service_ref,
                params,
            } => {
                // No pre-resolved program, artifact path, or mutable engine
                // authority crosses this boundary. The child receives only the
                // canonical service request and performs fresh verified
                // admission. Retaining the parent's shared registry guard while
                // waiting for that child would deadlock any standalone service
                // that reconciles or mutates the registry.
                refuse_unenforceable_demand("a standalone service")?;
                drop(engine);
                drop(_generation_guard);
                drop(isolation);
                run_standalone_service(&service_ref, params, app_root).map(Some)
            }
        };
    }

    if has_tool_command(&item.composed_value) {
        let params = bind_params_minimal(tail, &matched.command, project_path)?;
        return exec_tool(
            &engine,
            &item,
            execute_ref,
            params,
            app_root,
            project_path,
            &isolation,
            demands_live,
        )
        .map(|result| result.map(OfflineDispatchOutcome::Json));
    }

    Ok(None)
}

// ---------------------------------------------------------------------------
// Engine boot
// ---------------------------------------------------------------------------

fn boot_engine(
    config: &ryeos_node_runtime::config::Config,
    project_path: &str,
    bundle_roots: &[PathBuf],
    isolation: std::sync::Arc<ryeos_engine::isolation::IsolationRuntime>,
    execution_policy: &ryeos_node_runtime::node_policy::sections::execution::NodeExecutionAdmissionPolicy,
) -> Result<ryeos_engine::engine::Engine, CliError> {
    let project_root = if project_path == "." {
        None
    } else {
        Some(PathBuf::from(project_path))
    };

    ryeos_node_runtime::engine_init::build_registered_engine_for_roots(
        config,
        bundle_roots,
        project_root.as_deref(),
        isolation,
        execution_policy,
    )
    .map_err(local_err)
}

fn effective_item(
    engine: &ryeos_engine::engine::Engine,
    app_root: &Path,
    canonical: CanonicalRef,
    project_path: &str,
    execute_ref: &str,
) -> Result<EffectiveItem, CliError> {
    effective_item_from_project_root(
        engine,
        app_root,
        canonical,
        project_root(project_path),
        execute_ref,
    )
}

/// The project identity a live checkout states for this node's local
/// operator: `Stated` only when the operator registered the checkout under its
/// own owner and the tree declares that name. An unreadable registry or
/// identity states nothing.
pub(crate) fn operator_live_project(
    app_root: &Path,
    checkout: &Path,
) -> ryeos_engine::contracts::LogicalProject {
    let stated = || -> anyhow::Result<ryeos_engine::contracts::LogicalProject> {
        let operator =
            ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)?;
        let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)?;
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
            .map_err(|error| anyhow::anyhow!("load the node signer registry: {error}"))?;
        ryeos_app::project_registry::live_signer_project(
            app_root,
            &node_key,
            &trust,
            &operator.principal_id(),
            true,
            checkout,
        )
    };
    stated().unwrap_or(ryeos_engine::contracts::LogicalProject::Absent(
        ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
    ))
}

fn effective_item_from_project_root(
    engine: &ryeos_engine::engine::Engine,
    app_root: &Path,
    canonical: CanonicalRef,
    project_root: Option<PathBuf>,
    execute_ref: &str,
) -> Result<EffectiveItem, CliError> {
    let signer_project = match project_root.as_deref() {
        Some(root) => operator_live_project(app_root, root),
        None => ryeos_engine::contracts::unestablished_project(
            &ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        ),
    };
    let request = ryeos_engine::engine::EffectiveItemRequest {
        logical_project: signer_project,
        item_ref: canonical,
        expected_kind: None,
        subject_resolution_authority:
            ryeos_engine::contracts::SubjectResolutionAuthority::for_live_project_root(
                project_root.as_deref(),
            ),
        project_root,
    };

    engine.effective_item(request).map_err(|e| CliError::Local {
        detail: format!("resolve '{execute_ref}': {e}"),
        fix: crate::error::fix::NODE.into(),
    })
}

fn project_root(project_path: &str) -> Option<PathBuf> {
    if project_path == "." {
        None
    } else {
        Some(PathBuf::from(project_path))
    }
}

fn has_launch_binary_ref(value: &Value) -> bool {
    value
        .get("launch")
        .and_then(|v| v.get("binary_ref"))
        .and_then(|v| v.as_str())
        .is_some()
}

fn has_service_local_dispatch(value: &Value) -> bool {
    value
        .get("local_execute")
        .and_then(|v| v.as_str())
        .is_some()
        || matches!(
            value.get("availability").and_then(|v| v.as_str()),
            Some("local" | "stopped_node" | "both")
        )
}

fn has_tool_command(value: &Value) -> bool {
    value
        .get("config")
        .and_then(|v| v.get("command"))
        .and_then(|v| v.as_str())
        .is_some()
}

// ---------------------------------------------------------------------------
// Client dispatch
// ---------------------------------------------------------------------------

async fn exec_client(
    engine: &ryeos_engine::engine::Engine,
    item: EffectiveItem,
    command_def: &CommandDef,
    tail: &[String],
    app_root: &Path,
    project_path: &str,
    _isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> Result<OfflineDispatchOutcome, CliError> {
    let item_ref = item.canonical_ref.clone();

    if client_requires_daemon(&item.composed_value) {
        crate::daemon_preflight::lifecycle_preflight(app_root).await?;
    }

    let launch = item
        .composed_value
        .get("launch")
        .ok_or_else(|| CliError::Local {
            detail: format!("item '{item_ref}' composed value missing launch block"),
            fix: crate::error::fix::BUNDLE.into(),
        })?;

    let mode = launch
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("cli_exec");
    if mode != "cli_exec" {
        return Err(CliError::Local {
            detail: format!(
                "offline launch for '{item_ref}' only supports cli_exec mode, got {mode:?}"
            ),
            fix: crate::error::fix::BUNDLE.into(),
        });
    }

    // Read launch.binary_ref from composed value.
    let binary_ref = launch
        .get("binary_ref")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CliError::Local {
            detail: format!("item '{item_ref}' composed value missing launch.binary_ref"),
            fix: crate::error::fix::BUNDLE.into(),
        })?;

    // Resolve binary via engine's binary resolver
    let bundle_root = item
        .source
        .bundle_root
        .as_ref()
        .ok_or_else(|| CliError::Local {
            detail: format!("item '{item_ref}' not from an installed bundle"),
            fix: "offline commands run only items from installed bundles: install its bundle, or start the node with `ryeos start` and run it there".into(),
        })?;

    let captured = ryeos_engine::binary_resolver::capture_bundle_binary_ref(
        binary_ref,
        bundle_root,
        &engine.node_trust_store,
    )
    .map_err(|e| CliError::Local {
        detail: format!("resolve client binary '{binary_ref}': {e}"),
        fix: crate::error::fix::BUNDLE.into(),
    })?;

    let args = client_args_from_launch(launch, command_def, tail, project_path)?;

    // The client replaces this process using the captured executable. Reuse
    // Lillux's retained inheritance owner and exec mechanics; never reopen the
    // display path or manipulate descriptor flags in the CLI.
    let mut command = std::process::Command::new(captured.handle.path());
    command.args(&args);
    command
        .env("RYEOS_CLIENT_PROJECT_PATH", project_path)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit());

    lillux::configure_inherited_descriptor_authorities(
        &mut command,
        std::slice::from_ref(&captured.handle),
    )
    .map_err(|error| CliError::Local {
        detail: format!("retain captured client executable: {error}"),
        fix: crate::error::fix::NODE.into(),
    })?;
    let error = lillux::replace_current_process(&mut command);
    Err(CliError::Local {
        detail: format!("exec client '{item_ref}' from verified descriptor: {error}"),
        fix: crate::error::fix::NODE.into(),
    })
}

fn client_requires_daemon(value: &Value) -> bool {
    value
        .get("capabilities")
        .and_then(|v| v.get("requires_daemon"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn client_args_from_launch(
    launch: &Value,
    command_def: &CommandDef,
    tail: &[String],
    project_path: &str,
) -> Result<Vec<String>, CliError> {
    let Some(arg_map) = launch.get("args").and_then(|value| value.as_object()) else {
        return Ok(tail.to_vec());
    };
    let params = bind_params_minimal(tail, command_def, project_path)?;
    let Some(params) = params.as_object() else {
        return Ok(Vec::new());
    };

    let mut args = Vec::new();
    for (field, flag) in arg_map {
        let Some(flag) = flag.as_str().filter(|flag| !flag.is_empty()) else {
            continue;
        };
        let Some(value) = params.get(field) else {
            continue;
        };
        append_client_arg(&mut args, flag, value);
    }
    Ok(args)
}

fn append_client_arg(args: &mut Vec<String>, flag: &str, value: &Value) {
    match value {
        Value::Null | Value::Bool(false) => {}
        Value::Bool(true) => args.push(flag.to_string()),
        Value::String(value) => {
            args.push(flag.to_string());
            args.push(value.clone());
        }
        Value::Number(value) => {
            args.push(flag.to_string());
            args.push(value.to_string());
        }
        Value::Array(values) => {
            for value in values {
                append_client_arg(args, flag, value);
            }
        }
        Value::Object(_) => {
            args.push(flag.to_string());
            args.push(value.to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// Tool dispatch
// ---------------------------------------------------------------------------

struct OfflineProjectIsolationAuthority {
    // Retain the durable policy result beside the compiled engine authority so
    // this composition root cannot lose the source confinement facts.
    _project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    project: ryeos_engine::isolation::IsolationProjectAuthority,
    live_access: Option<ryeos_engine::isolation::IsolationLiveAccessAuthority>,
}

fn resolve_offline_project_isolation_authority(
    project_path: &Path,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    intent: ryeos_engine::execution_contract::LiveIntent,
) -> Result<OfflineProjectIsolationAuthority, CliError> {
    // A foreground offline subprocess is an explicit local-operator action.
    // Preserve the historical mutable-project contract, but express it through
    // the same closed policy resolver used by daemon execution rather than
    // manufacturing `External` authority at the launch call site.
    let project_authority =
        ryeos_app::execution_policy::resolve_offline_local_live_project_authority(
            project_path,
            isolation,
            intent,
        )
        .map_err(|error| CliError::Local {
            detail: format!("resolve offline project authority: {error:#}"),
            fix: crate::error::fix::NODE.into(),
        })?;
    let project = ryeos_app::execution_provenance::isolation_project_authority_for_project(
        &project_authority,
    );
    let live_access = ryeos_app::execution_provenance::isolation_live_access_authority_for_project(
        &project_authority,
    )
    .map_err(|error| CliError::Local {
        detail: format!("compile offline project confinement: {error:#}"),
        fix: crate::error::fix::NODE.into(),
    })?;
    Ok(OfflineProjectIsolationAuthority {
        _project_authority: project_authority,
        project,
        live_access,
    })
}

/// An explicit live demand is refused wherever the tool would not get the
/// live project, by the same guard the daemon applies. The offline path never
/// builds a private root, so a tool that retains filesystem bindings is
/// exactly the case the daemon would have put in one.
fn enforce_live_demand(
    derived: &HashMap<String, Value>,
    tool_ref: &str,
    executor_id: &str,
    demands_live: bool,
) -> Result<(), CliError> {
    use ryeos_engine::execution_contract::{
        ProcessInputRootSelection, derived_has_filesystem_bindings, live_project_refusal_applies,
        live_project_unavailable_error,
    };
    let root = if derived_has_filesystem_bindings(derived).map_err(|error| CliError::Local {
        detail: format!("offline tool `{tool_ref}`: {error:#}"),
        fix: crate::error::fix::BUNDLE.into(),
    })? {
        ProcessInputRootSelection::SparsePrivate
    } else {
        ProcessInputRootSelection::Existing
    };
    if live_project_refusal_applies(root, demands_live) {
        return Err(CliError::Local {
            detail: live_project_unavailable_error(
                tool_ref,
                executor_id,
                derived.contains_key(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY),
                "read_write",
            )
            .to_string(),
            fix: "run it with `--pin-project` instead of --live-project, or without either".into(),
        });
    }
    Ok(())
}

fn exec_tool(
    engine: &ryeos_engine::engine::Engine,
    item: &EffectiveItem,
    tool_ref_str: &str,
    params: Value,
    app_root: &Path,
    project_path: &str,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    demands_live: bool,
) -> Result<Option<Value>, CliError> {
    // A host-authority tool runs only through the daemon, under the node
    // lane, the operator's exact grant and the configured operator. The
    // offline path admits none of that, so it refuses rather than running the
    // item confined or on the host.
    let posture = engine
        .kinds
        .get(&item.kind)
        .and_then(|schema| schema.execution.as_ref())
        .map(|execution| execution.project_execution_posture(&item.composed_value))
        .transpose()
        .map_err(|error| CliError::Local {
            detail: format!("offline tool `{tool_ref_str}`: {error}"),
            fix: crate::error::fix::BUNDLE.into(),
        })?;
    if posture.is_some_and(|posture| posture.is_host_direct()) {
        return Err(CliError::Local {
            detail: format!(
                "offline tool `{tool_ref_str}` declares host_authority: required, so it cannot run offline"
            ),
            fix: "start the node with `ryeos start` and run it as the configured operator under a host_access grant".into(),
        });
    }
    // Check executor_id
    let executor_id = item
        .composed_value
        .get("executor_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match executor_id {
        "@subprocess" | "tool:ryeos/core/subprocess/execute" => {}
        other => {
            return Err(CliError::Local {
                detail: format!(
                    "offline tool `{tool_ref_str}` must use @subprocess executor, got {other:?}"
                ),
                fix: crate::error::fix::BUNDLE.into(),
            });
        }
    }

    // Offline engine resolution may accept a cwd-relative spelling, but the
    // enforced namespace contract uses one stable absolute destination for
    // templates, cwd, and mount authority.
    let project_path_buf =
        std::fs::canonicalize(project_path).map_err(|error| CliError::Local {
            detail: format!("resolve offline project path `{project_path}`: {error}"),
            fix: format!("check that the project directory `{project_path}` exists and is readable, then retry"),
        })?;
    let project_path_owned = project_path_buf.to_string_lossy().into_owned();
    let project_path = project_path_owned.as_str();
    enforce_live_demand(&item.derived, tool_ref_str, executor_id, demands_live)?;
    let project_authority = resolve_offline_project_isolation_authority(
        &project_path_buf,
        isolation,
        if demands_live {
            ryeos_engine::execution_contract::LiveIntent::Live
        } else {
            ryeos_engine::execution_contract::LiveIntent::Default
        },
    )?;

    let config = item
        .composed_value
        .get("config")
        .ok_or_else(|| CliError::Local {
            detail: format!("offline tool `{tool_ref_str}` missing config block"),
            fix: crate::error::fix::BUNDLE.into(),
        })?;

    let command_template = config
        .get("command")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CliError::Local {
            detail: format!("offline tool `{tool_ref_str}` missing config.command"),
            fix: crate::error::fix::BUNDLE.into(),
        })?;

    if !command_template.starts_with("bin:") && !command_template.starts_with("bin/") {
        return Err(CliError::Local {
            detail: format!(
                "offline subprocess tools may only execute trusted `bin:` or `bin/` commands, got `{command_template}`"
            ),
            fix: crate::error::fix::BUNDLE.into(),
        });
    }

    let bundle_root = item
        .source
        .bundle_root
        .as_ref()
        .ok_or_else(|| CliError::Local {
            detail: format!("tool '{tool_ref_str}' not from an installed bundle"),
            fix: "offline commands run only items from installed bundles: install its bundle, or start the node with `ryeos start` and run it there".into(),
        })?;

    let params_json = serde_json::to_string(&params).map_err(|e| CliError::Local {
        detail: e.to_string(),
        fix: crate::error::fix::BUG.into(),
    })?;

    // Resolve binary
    let cmd = expand_template(command_template, &params_json, project_path)?;
    let captured = ryeos_engine::binary_resolver::capture_bundle_binary_ref(
        &cmd,
        bundle_root,
        &engine.node_trust_store,
    )
    .map_err(|e| CliError::Local {
        detail: format!("resolve offline binary `{cmd}`: {e}"),
        fix: crate::error::fix::BUNDLE.into(),
    })?;

    // Build args
    let authored_args: Vec<ryeos_engine::runtime::RuntimeArgument> = config
        .get("args")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|error| CliError::Local {
            detail: format!("offline tool `{tool_ref_str}` has invalid config.args: {error}"),
            fix: crate::error::fix::BUNDLE.into(),
        })?
        .unwrap_or_default();
    let args = authored_args
        .into_iter()
        .map(|argument| match argument {
            ryeos_engine::runtime::RuntimeArgument::Template(template) => {
                expand_template(&template, &params_json, project_path)
            }
            ryeos_engine::runtime::RuntimeArgument::Literal(literal) => Ok(literal.literal),
            ryeos_engine::runtime::RuntimeArgument::SourceMember(_)
            | ryeos_engine::runtime::RuntimeArgument::ExecutionProjectFile(_) => {
                Err(CliError::Local {
                    detail: "offline execution cannot redeem admitted source member arguments"
                        .to_owned(),
                    fix: "start the node with `ryeos start` and run it there".into(),
                })
            }
        })
        .collect::<Result<Vec<_>, _>>()?;

    let stdin_data = config
        .get("input_data")
        .and_then(|v| v.as_str())
        .map(|t| expand_template(t, &params_json, project_path))
        .transpose()?;

    let expanded_cwd = match config.get("cwd").and_then(|v| v.as_str()) {
        Some(cwd) => expand_template(cwd, &params_json, project_path)?,
        None => project_path.to_string(),
    };
    let cwd = Some(resolve_offline_cwd(
        tool_ref_str,
        &expanded_cwd,
        &project_path_buf,
    )?);

    let inherit_stdio = config
        .get("inherit_stdio")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let inherit_env = config
        .get("inherit_env")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let timeout = config
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(60);

    let mut envs: Vec<(String, String)> = config
        .get("env")
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| {
                    v.as_str().map(|s| {
                        expand_template(s, &params_json, project_path).map(|v| (k.clone(), v))
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();

    envs.push(("RYEOS_APP_ROOT".to_string(), app_root.display().to_string()));

    if inherit_env {
        for (key, value) in std::env::vars() {
            if !envs.iter().any(|(configured, _)| configured == &key) {
                envs.push((key, value));
            }
        }
    }

    let verified_command = ryeos_engine::isolation::IsolationVerifiedCode {
        source_path: captured.identity.absolute_path.clone(),
        content_hash: captured.identity.content_hash.clone(),
    };
    let isolation_verified_code = [
        ryeos_engine::isolation::IsolationVerifiedCode {
            source_path: item.source.path.clone(),
            content_hash: item.source.content_hash.clone(),
        },
        verified_command.clone(),
    ];
    let base_request = lillux::SubprocessRequest {
        cmd: captured
            .identity
            .absolute_path
            .to_string_lossy()
            .into_owned(),
        argv0: None,
        args,
        cwd,
        envs,
        stdin_data,
        timeout: timeout as f64,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    };
    let mut request = isolation
        .apply(
            base_request,
            ryeos_engine::isolation::IsolationLaunchContext {
                immutable_project: None,
                workspace_view: None,
                project_path: Path::new(project_path),
                project_authority: project_authority.project,
                filesystem_authority_ceiling:
                    ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
                network_authority_ceiling:
                    ryeos_engine::isolation::IsolationNetworkAuthorityCeiling::NodePolicy,
                live_access: project_authority.live_access.as_ref(),
                state_root: None,
                bundle_state_home: None,
                checkpoint_dir: None,
                checkpoint_authority: None,
                daemon_socket_path: None,
                captured_callback_socket: false,
                bundle_roots: std::slice::from_ref(bundle_root),
                verified_code: &isolation_verified_code,
                verified_command: Some(&verified_command),
                // Offline dispatch admits no launch capsule, so there is no
                // realization to bind; declaring kinds refuse at finalization.
                external_read_only_mounts: &[],
                writable_runtime_view_mounts: &[],
                producer_prepared_mounts: &[],
                target_channels: &[],
                target_sealed_payloads: &[],
                item_ref: tool_ref_str,
                thread_id: "offline-cli",
                verbatim_env_names: &[],
            },
        )
        .map_err(|error| CliError::Local {
            detail: format!("offline tool isolation refused execution: {error}"),
            fix: crate::error::fix::NODE.into(),
        })?;

    if inherit_stdio {
        // Terminal streams are not retained by ryeos, so captured-output byte
        // limits are inapplicable. Lillux rejects them on inherited-stdio
        // requests unless this composition root explicitly removes them;
        // timeout, RLIMIT_NOFILE, target identity, and group cleanup remain.
        if let Some(limits) = request.limits.as_mut() {
            limits.max_stdout_bytes = None;
            limits.max_stderr_bytes = None;
        }
        let result = lillux::run_inherited_stdio(request);
        if !result.success {
            return Err(CliError::Local {
                detail: format!(
                    "offline tool `{tool_ref_str}` failed with exit {:?}: {}",
                    result.exit_code, result.stderr
                ),
                fix: crate::error::fix::RESULT.into(),
            });
        }
        return Ok(Some(serde_json::json!({ "status": "ok" })));
    }

    let result = lillux::run(request);

    if !result.success {
        return Err(CliError::Local {
            detail: format!(
                "offline tool `{tool_ref_str}` failed with exit {:?}\nstdout:\n{}\nstderr:\n{}",
                result.exit_code, result.stdout, result.stderr
            ),
            fix: crate::error::fix::RESULT.into(),
        });
    }

    Ok(Some(
        serde_json::from_str(&result.stdout)
            .unwrap_or_else(|_| Value::String(result.stdout.clone())),
    ))
}

// ---------------------------------------------------------------------------
// Service dispatch
// ---------------------------------------------------------------------------

fn dispatch_service(
    engine: &ryeos_engine::engine::Engine,
    item: EffectiveItem,
    command: &CommandDef,
    tail: &[String],
    app_root: &Path,
    project_path: &str,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    demands_live: bool,
) -> Result<ServiceDispatchOutcome, CliError> {
    // Check availability
    let availability = item
        .composed_value
        .get("availability")
        .and_then(|v| v.as_str())
        .unwrap_or("daemon_only");

    let is_offline = matches!(availability, "local" | "stopped_node" | "both");
    if !is_offline {
        // A descriptor that names an offline tool while staying daemon-only
        // is contradicting itself; routing to the daemon here would silently
        // ignore the declared offline dispatch. Fail at the source instead.
        // (An explicit null is "absent", matching the resolution below.)
        if item
            .composed_value
            .get("local_execute")
            .and_then(Value::as_str)
            .is_some()
        {
            return Err(CliError::Local {
                detail: format!(
                    "service '{}' declares local_execute but availability is \
                     '{availability}'",
                    item.canonical_ref
                ),
                fix: "its bundle must set availability to local or drop local_execute: update \
                      the bundle, or report it to its publisher"
                    .into(),
            });
        }
        return Ok(ServiceDispatchOutcome::Handled(None));
    }

    // Resolve offline tool ref
    let local_execute = item
        .composed_value
        .get("local_execute")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| match &command.dispatch {
            CommandDispatch::ExecuteRef { execute, .. } if execute.starts_with("tool:") => {
                Some(execute.clone())
            }
            _ => None,
        });

    // Get service schema for param validation
    let service_schema = item
        .composed_value
        .get("schema")
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();

    // Bind params with service schema
    let mut params = bind_params_with_schema(tail, command, &service_schema, project_path)?;

    // Strip internal routing fields before passing to the subprocess tool.
    if let Some(obj) = params.as_object_mut() {
        obj.retain(|key, _| !key.starts_with('_'));
    }

    let Some(tool_ref) = local_execute else {
        return Ok(ServiceDispatchOutcome::Standalone {
            service_ref: item.canonical_ref,
            params,
        });
    };

    // Dispatch tool
    let canonical = CanonicalRef::parse(&tool_ref).map_err(|e| CliError::Local {
        detail: format!("invalid offline tool ref '{tool_ref}': {e}"),
        fix: crate::error::fix::BUNDLE.into(),
    })?;
    let tool_item = effective_item(engine, app_root, canonical, project_path, &tool_ref)?;
    exec_tool(
        engine,
        &tool_item,
        &tool_ref,
        params,
        app_root,
        project_path,
        isolation,
        demands_live,
    )
    .map(|result| ServiceDispatchOutcome::Handled(result.map(OfflineDispatchOutcome::Json)))
}

fn run_standalone_service(
    service_ref: &str,
    params: Value,
    app_root: &Path,
) -> Result<OfflineDispatchOutcome, CliError> {
    ensure_daemon_stopped_for_standalone(app_root)?;

    let params_json = serde_json::to_string(&params).map_err(|error| CliError::Local {
        detail: format!("encode standalone service params: {error}"),
        fix: crate::error::fix::BUG.into(),
    })?;
    let ryeosd = resolve_ryeosd_binary();
    let output = std::process::Command::new(&ryeosd)
        .arg("--app-root")
        .arg(app_root)
        .arg("run-service")
        .arg(service_ref)
        .arg("--params")
        .arg(params_json)
        .output()
        .with_context(|| {
            format!(
                "run standalone service `{service_ref}` via {}",
                ryeosd.display()
            )
        })
        .map_err(local_err)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        return Err(CliError::Local {
            detail: format!(
                "standalone service `{service_ref}` failed with exit {:?}: {detail}",
                output.status.code()
            ),
            fix: crate::error::fix::RESULT.into(),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if stdout.is_empty() {
        return Ok(OfflineDispatchOutcome::Silent);
    }
    match serde_json::from_str::<Value>(&stdout) {
        Ok(value) => Ok(OfflineDispatchOutcome::Json(value)),
        Err(_) => {
            crate::tty::write_raw(&stdout)?;
            Ok(OfflineDispatchOutcome::Silent)
        }
    }
}

fn ensure_daemon_stopped_for_standalone(app_root: &Path) -> Result<(), CliError> {
    let lock_path = ryeos_node_runtime::state_lock::default_lock_path(app_root);
    match ryeos_node_runtime::state_lock::StateLock::acquire(&lock_path) {
        Ok(lock) => {
            drop(lock);
            Ok(())
        }
        Err(error) => Err(CliError::Local {
            detail: format!(
                "this command requires stopped-node authority and the daemon appears to be running ({error:#})"
            ),
            fix: "run `ryeos stop`, then retry".into(),
        }),
    }
}

/// Dual-mode commands use the live daemon whenever it owns this node, and
/// fall back to the exact standalone service only when lifecycle state proves
/// the node is stopped. Starting/unresponsive state is deliberately routed to
/// normal daemon preflight so it produces the authoritative wait/refusal
/// instead of racing a second state owner.
async fn prefer_live_daemon_for_dual_mode(app_root: &Path) -> Result<bool, CliError> {
    if std::env::var_os("RYEOSD_URL").is_some() {
        return Ok(true);
    }
    let env =
        ryeos_node::LocalLifecycleEnv::load(Some(app_root.to_path_buf())).map_err(|error| {
            CliError::Local {
                detail: format!("resolve local node lifecycle state: {error:#}"),
                fix: crate::error::fix::NODE.into(),
            }
        })?;
    let controller = ryeos_node::LifecycleController::from_env(env);
    match controller.status().await.map_err(|error| CliError::Local {
        detail: format!("read local node lifecycle state: {error:#}"),
        fix: crate::error::fix::NODE.into(),
    })? {
        ryeos_node::LifecycleStatus::Running { .. }
        | ryeos_node::LifecycleStatus::Starting { .. }
        | ryeos_node::LifecycleStatus::Unresponsive { .. } => Ok(true),
        ryeos_node::LifecycleStatus::Stopped { .. }
        | ryeos_node::LifecycleStatus::NotInitialized { .. } => Ok(false),
        ryeos_node::LifecycleStatus::Stale { diagnostics, .. } => Err(CliError::NodeState {
            state: crate::error::NodeUnready::NotRunning,
            detail: format!(
                "dual-mode command refused because node lifecycle ownership is stale: {}",
                diagnostics.message
            ),
            fix: "run `ryeos start` to take ownership again, then retry".into(),
        }),
        ryeos_node::LifecycleStatus::Failed { startup, .. } => Err(CliError::NodeState {
            state: crate::error::NodeUnready::NotRunning,
            detail: format!(
                "dual-mode command refused because node startup failed during {}: {}",
                startup.phase.as_str(),
                startup
                    .error
                    .as_deref()
                    .unwrap_or("unknown startup failure")
            ),
            fix: "run `ryeos node doctor` for the cause, then `ryeos start`".into(),
        }),
    }
}

fn resolve_ryeosd_binary() -> PathBuf {
    if let Ok(current_exe) = std::env::current_exe()
        && let Some(parent) = current_exe.parent()
    {
        let sibling = parent.join("ryeosd");
        if sibling.exists() {
            return sibling;
        }
    }
    PathBuf::from("ryeosd")
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A failure loading or using the node's own registered state.
fn local_err(error: anyhow::Error) -> CliError {
    CliError::Local {
        detail: format!("{error:#}"),
        fix: crate::error::fix::NODE.into(),
    }
}

fn resolve_offline_cwd(
    tool_ref: &str,
    expanded_cwd: &str,
    project_root: &Path,
) -> Result<String, CliError> {
    let configured = Path::new(expanded_cwd);
    let candidate = if configured.is_absolute() {
        configured.to_path_buf()
    } else {
        project_root.join(configured)
    };
    let canonical = std::fs::canonicalize(&candidate).map_err(|error| CliError::Local {
        detail: format!(
            "offline tool `{tool_ref}` cwd `{expanded_cwd}` does not resolve to an existing directory: {error}"
        ), fix: "run it from a project that holds the directory the tool's cwd names, or correct the tool's cwd in its bundle".into(),
    })?;
    let metadata = std::fs::metadata(&canonical).map_err(|error| CliError::Local {
        detail: format!(
            "inspect offline tool `{tool_ref}` cwd `{}`: {error}",
            canonical.display()
        ), fix: "run it from a project that holds the directory the tool's cwd names, or correct the tool's cwd in its bundle".into(),
    })?;
    if !metadata.is_dir() {
        return Err(CliError::Local {
            detail: format!(
                "offline tool `{tool_ref}` cwd `{expanded_cwd}` resolves to `{}`, which is not a directory",
                canonical.display()
            ), fix: "run it from a project that holds the directory the tool's cwd names, or correct the tool's cwd in its bundle".into(),
        });
    }

    Ok(canonical.to_string_lossy().into_owned())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "offline_dispatch_node_hooks_tests.rs"]
mod node_hooks_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::Ed25519SigningKey;

    #[test]
    fn inherited_exec_rejects_invalid_limits_before_spawn() {
        let limits = lillux::SubprocessLimits {
            max_open_files: Some(u64::MAX),
            ..lillux::SubprocessLimits::default()
        };

        let result = lillux::run_inherited_stdio(lillux::SubprocessRequest {
            cmd: "unused".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: None,
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: Some(limits),
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        });

        assert!(result.stderr.contains("resource limits"));
    }

    #[test]
    fn offline_cwd_resolves_relative_to_canonical_project_root() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let nested = project.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let project = std::fs::canonicalize(project).unwrap();

        let resolved = resolve_offline_cwd("tool:test/cwd", "nested", &project).unwrap();

        assert_eq!(
            PathBuf::from(resolved),
            std::fs::canonicalize(nested).unwrap()
        );
    }

    #[test]
    fn offline_cwd_canonicalizes_absolute_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let nested = project.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let project = std::fs::canonicalize(project).unwrap();
        let spelling = nested.join("..").join("nested");

        let resolved =
            resolve_offline_cwd("tool:test/cwd", spelling.to_str().unwrap(), &project).unwrap();

        assert_eq!(
            PathBuf::from(resolved),
            std::fs::canonicalize(nested).unwrap()
        );
    }

    #[test]
    fn offline_cwd_rejects_non_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("file"), "not a directory").unwrap();
        let project = std::fs::canonicalize(project).unwrap();

        let error = resolve_offline_cwd("tool:test/cwd", "file", &project).unwrap_err();

        assert!(error.to_string().contains("not a directory"));
    }

    fn expect_json(outcome: OfflineDispatchOutcome) -> Value {
        match outcome {
            OfflineDispatchOutcome::Json(value) => value,
            OfflineDispatchOutcome::Silent => panic!("expected JSON offline dispatch outcome"),
        }
    }

    #[test]
    fn disabled_offline_project_authority_is_explicitly_unconfined() {
        let project = tempfile::tempdir().unwrap();
        let authority = resolve_offline_project_isolation_authority(
            project.path(),
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            ryeos_engine::execution_contract::LiveIntent::Default,
        )
        .unwrap();
        assert!(!authority._project_authority.demands_live_project());
        let demanded = resolve_offline_project_isolation_authority(
            project.path(),
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            ryeos_engine::execution_contract::LiveIntent::Live,
        )
        .unwrap();
        assert!(demanded._project_authority.demands_live_project());

        assert_eq!(
            authority.project,
            ryeos_engine::isolation::IsolationProjectAuthority::External
        );
        assert!(matches!(
            authority.live_access,
            Some(ryeos_engine::isolation::IsolationLiveAccessAuthority::UnconfinedHost {
                authorized_write_namespaces,
            }) if authorized_write_namespaces == vec!["project".to_string()]
        ));
    }

    pub(super) struct Fixture {
        _tmp: tempfile::TempDir,
        pub(super) system: PathBuf,
        project: PathBuf,
        bundle: PathBuf,
        pub(super) key: Ed25519SigningKey,
        node_key: Ed25519SigningKey,
    }

    impl Fixture {
        pub(super) fn new() -> Self {
            // Exec tests are re-entered in a subprocess. Their parent owns
            // cleanup because successful exec cannot run Rust destructors.
            let tmp = match std::env::var_os("RYEOS_CLIENT_EXEC_TEST_ROOT") {
                Some(root) => tempfile::tempdir_in(root).unwrap(),
                None => tempfile::tempdir().unwrap(),
            };
            let system = tmp.path().join("system");
            let project = tmp.path().join("project");
            std::fs::create_dir_all(project.join(ryeos_engine::AI_DIR)).unwrap();
            let key = Ed25519SigningKey::generate();
            let node_key = Ed25519SigningKey::generate();
            let node_identity_dir = system
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("identity");
            std::fs::create_dir_all(&node_identity_dir).unwrap();
            std::fs::write(
                node_identity_dir.parent().unwrap().join("isolation.yaml"),
                "version: 1\nmode: disabled\nbackend: null\n\
                 filesystem:\n  writable:\n    - \"{project}\"\n  readable:\n    - \"{node_public_identity}\"\n\
                 network:\n  mode: isolated\nenvironment:\n  allow:\n    - \"*\"\n\
                 limits:\n  open_files: 128\n  stdout_bytes: 8388608\n  stderr_bytes: 8388608\n  verified_artifact_file_bytes: 67108864\n  verified_artifact_total_bytes: 268435456\n  verified_artifact_files: 4096\n",
            )
            .unwrap();
            let pem = node_key.to_pkcs8_pem().unwrap();
            std::fs::write(node_identity_dir.join("private_key.pem"), pem.as_bytes()).unwrap();
            ryeos_engine::test_support::pin_signer(
                &system,
                &key.public_key(),
                "test",
                ryeos_engine::trust::SignerRole::Publisher,
                ryeos_engine::trust::SignerScope::everywhere(),
            );
            let dev_trust = std::fs::read_to_string(
                workspace_root()
                    .join(".dev-keys")
                    .join("PUBLISHER_DEV_TRUST.toml"),
            )
            .unwrap();
            let dev_trust = ryeos_engine::trust::PublisherTrustDoc::parse(&dev_trust).unwrap();
            let dev_key = dev_trust.decode_verifying_key().unwrap();
            ryeos_engine::test_support::pin_signer(
                &system,
                &dev_key,
                "RyeOS Development",
                ryeos_engine::trust::SignerRole::Publisher,
                ryeos_engine::trust::SignerScope::everywhere(),
            );
            let core_key_pem = std::fs::read_to_string(
                workspace_root().join(".dev-keys").join("PUBLISHER_DEV.pem"),
            )
            .unwrap();
            let core_key = Ed25519SigningKey::from_pkcs8_pem(&core_key_pem).unwrap();
            assert_eq!(
                core_key.public_key(),
                dev_key,
                "fixture core signer must match the copied bundle's pinned publisher"
            );
            let bundle = system
                .join(ryeos_engine::AI_DIR)
                .join("bundles")
                .join("test");
            std::fs::create_dir_all(bundle.join(ryeos_engine::AI_DIR)).unwrap();
            let core_bundle = system
                .join(ryeos_engine::AI_DIR)
                .join("bundles")
                .join("core");
            copy_dir_all(&workspace_root().join("bundles").join("core"), &core_bundle).unwrap();

            let this = Self {
                _tmp: tmp,
                system,
                project,
                bundle,
                key,
                node_key,
            };
            this.resign_node_commands(&core_bundle, &core_key);
            this.write_signed_with(
                &core_bundle
                    .join(ryeos_engine::AI_DIR)
                    .join("protocols")
                    .join("ryeos")
                    .join("core")
                    .join("cli_exec.yaml"),
                "kind: protocol\nname: cli_exec\ncategory: ryeos/core\nabi_version: v1\ndescription: Direct exec with argv flags and inherited stdio.\nstdin:\n  shape: opaque\nstdout:\n  shape: opaque_bytes\n  mode: terminal\nenv_injections:\n  - { name: RYEOS_PROJECT_PATH, source: project_path }\ncapabilities:\n  allows_pushed_head: false\n  allows_target_site: false\n  allows_detached: false\nlifecycle:\n  mode: managed\ncallback_channel: none\nrecording_depth: opaque\n",
                &core_key,
            );
            this.write_manifest();
            this.write_node_policy_generation();
            this.write_registration();
            this.write_core_bundle_registration(&core_bundle);
            // Exercise the real signed identity composer, including its current
            // policy-fact contract. Only parser I/O is mocked by this fixture.
            for handler_bin in [
                "rye-parser-regex-kv",
                "rye-parser-yaml-document",
                "rye-parser-yaml-header-document",
            ] {
                this.write_bin_in_bundle(
                    &core_bundle,
                    handler_bin,
                    fixture_handler_script().as_bytes(),
                    &core_key,
                );
            }
            this.write_echo_bin();
            this.write_standard_descriptors(Some("local_execute: tool:custom/echo\n"));
            this
        }

        fn resign_node_commands(&self, bundle: &Path, signer: &Ed25519SigningKey) {
            let root = bundle
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("commands");
            if !root.is_dir() {
                return;
            }
            let mut stack = vec![root];
            while let Some(dir) = stack.pop() {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let entry = entry.unwrap();
                    let path = entry.path();
                    if path.is_dir() {
                        stack.push(path);
                    } else if path.extension().and_then(|ext| ext.to_str()) == Some("yaml") {
                        let content = std::fs::read_to_string(&path).unwrap();
                        let body = lillux::signature::strip_signature_lines(&content);
                        self.write_signed_with(&path, &body, signer);
                    }
                }
            }
        }

        fn write_standard_descriptors(&self, local_execute_line: Option<&str>) {
            self.write_signed(
                &self
                    .bundle
                    .join(ryeos_engine::AI_DIR)
                    .join("node")
                    .join("commands")
                    .join("custom.yaml"),
                "tokens: [\"custom\"]\ndescription: Custom offline command\nforms:\n  - slots:\n      - field: name\ndispatch:\n  kind: execute_ref\n  execute: service:custom\n",
            );
            let local_execute_line = local_execute_line.unwrap_or("");
            self.write_signed(
                &self
                    .bundle
                    .join(ryeos_engine::AI_DIR)
                    .join("services")
                    .join("custom.yaml"),
                &format!(
                    "kind: service\nendpoint: custom\nowner: {{none: true}}\nissues_authority: false\nrequires_fresh_act: false\navailability: local\n{local_execute_line}schema:\n  name: string?\n  project_path: string?\n"
                ),
            );
            self.write_signed(
                &self
                    .bundle
                    .join(ryeos_engine::AI_DIR)
                    .join("tools")
                    .join("custom")
                    .join("echo.yaml"),
                "category: custom\nname: echo\nexecutor_id: \"@subprocess\"\nconfig:\n  command: \"bin:echo-json\"\n  input_data: \"${params_json}\"\n",
            );
        }

        fn write_manifest(&self) {
            self.write_signed(
                &self
                    .bundle
                    .join(ryeos_engine::AI_DIR)
                    .join("manifest.yaml"),
                "name: test\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
            );
        }

        fn write_registration(&self) {
            self.write_bundle_registration("test", &self.bundle);
        }

        fn write_node_policy_generation(&self) {
            let source = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../bundles/.ryeos/node/init/profiles/standard.yaml");
            let raw = std::fs::read_to_string(&source).unwrap();
            let body = lillux::signature::strip_signature_lines(&raw);
            let profile: ryeos_node_runtime::node_policy::generation::NodeInitProfile =
                serde_yaml::from_str(&body).unwrap();
            // Offline dispatch is not about the sandbox: the node runs under
            // the profile's unconfined class.
            let profile = profile.for_host_class("local_unconfined").unwrap();
            for (name, source_policy) in profile.policies() {
                let policy = source_policy.clone();
                self.write_signed(
                    &self
                        .system
                        .join(ryeos_engine::AI_DIR)
                        .join("node")
                        .join("policies")
                        .join(format!("{name}.yaml")),
                    &serde_yaml::to_string(&policy).unwrap(),
                );
            }
        }

        fn write_core_bundle_registration(&self, core_bundle: &Path) {
            self.write_bundle_registration("core", core_bundle);
        }

        fn write_bundle_registration(&self, id: &str, bundle_root: &Path) {
            let path = self
                .system
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("bundles")
                .join(format!("{id}.yaml"));
            let body = format!("kind: node\npath: {}\n", bundle_root.display());
            self.write_signed(&path, &body);
        }

        fn write_echo_bin(&self) {
            self.write_bin("echo-json", b"#!/bin/sh\ncat\n");
        }

        fn write_capture_bin(&self, capture_file: &Path) {
            let quoted = format!(
                "'{}'",
                capture_file.to_string_lossy().replace('\'', "'\"'\"'")
            );
            let script = format!(
                "#!/bin/sh\nprintf '%s\\n' \"$RYEOS_CLIENT_PROJECT_PATH\" > {}\nprintf '%s\\n' \"$@\" >> {}\n",
                quoted, quoted
            );
            self.write_bin("capture-client", script.as_bytes());
        }

        fn write_bin(&self, name: &str, script: &[u8]) {
            self.write_bin_in_bundle(&self.bundle, name, script, &self.key);
        }

        fn write_bin_in_bundle(
            &self,
            bundle: &Path,
            name: &str,
            script: &[u8],
            signer: &Ed25519SigningKey,
        ) {
            let triple = host_triple();
            let ai_dir = bundle.join(ryeos_engine::AI_DIR);
            let bin_path = ai_dir.join("bin").join(triple).join(name);
            std::fs::create_dir_all(bin_path.parent().unwrap()).unwrap();
            std::fs::write(&bin_path, script).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }

            let cas = lillux::CasStore::new(ai_dir.join("objects"));
            let content_blob_hash = lillux::sha256_hex(script);
            let stored_blob_hash = cas.store_blob(script).unwrap();
            assert_eq!(
                stored_blob_hash, content_blob_hash,
                "fixture CAS must address the exact installed binary bytes"
            );
            let item_ref = format!("bin/{triple}/{name}");
            let item_source = serde_json::json!({
                "kind": "item_source",
                "item_ref": item_ref,
                "content_blob_hash": content_blob_hash,
                "integrity": format!("sha256:{content_blob_hash}"),
                "signature_info": null,
                "mode": 0o755,
            });
            let sidecar_body = lillux::cas::canonical_json(&item_source).unwrap();
            let sidecar = lillux::signature::sign_content(&sidecar_body, signer, "#", None);
            std::fs::write(
                bin_path.with_file_name(format!("{name}.item_source.json")),
                sidecar,
            )
            .unwrap();
            let item_source_hash = cas.store_object(&item_source).unwrap();
            let ref_path = ai_dir.join("refs").join("bundles").join("manifest");
            let mut item_source_hashes = if ref_path.exists() {
                let signed_ref = std::fs::read_to_string(&ref_path).unwrap();
                let trust_store =
                    ryeos_engine::trust::TrustStore::load_node_registry(&self.system).unwrap();
                let verified_ref =
                    ryeos_engine::executor_resolution::verify_signed_executor_manifest_ref(
                        &signed_ref,
                        |candidate| {
                            trust_store
                                .get(candidate)
                                .map(|signer| signer.verifying_key.clone())
                        },
                        ryeos_engine::resolution::TrustClass::TrustedBundle,
                    )
                    .unwrap();
                assert_eq!(
                    verified_ref.signer_fingerprint,
                    lillux::signature::compute_fingerprint(&signer.public_key()),
                    "fixture must not extend an executor manifest owned by another signer"
                );
                let manifest = cas
                    .get_object(&verified_ref.manifest_hash)
                    .unwrap()
                    .expect("fixture executor manifest object must exist in CAS");
                ryeos_engine::executor_resolution::verify_executor_manifest_object(
                    &manifest,
                    &verified_ref.manifest_hash,
                )
                .unwrap()
            } else {
                HashMap::new()
            };
            item_source_hashes.insert(item_ref, item_source_hash);
            let manifest = serde_json::json!({
                "kind": "source_manifest",
                "item_source_hashes": item_source_hashes,
            });
            let manifest_hash = cas.store_object(&manifest).unwrap();
            std::fs::create_dir_all(ref_path.parent().unwrap()).unwrap();
            let signed_ref = lillux::signature::sign_content(
                &format!(
                    "{}\n{manifest_hash}\n",
                    ryeos_engine::executor_resolution::EXECUTOR_MANIFEST_REF_DOMAIN
                ),
                signer,
                "#",
                None,
            );
            std::fs::write(ref_path, signed_ref).unwrap();
        }

        fn write_client_kind_schema(&self) {
            let path = workspace_root()
                .join("bundles")
                .join("ryeos-ui")
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("engine")
                .join("kinds")
                .join("client")
                .join("client.kind-schema.yaml");
            let content = std::fs::read_to_string(path).unwrap();
            self.write_signed(
                &self
                    .bundle
                    .join(ryeos_engine::AI_DIR)
                    .join("node")
                    .join("engine")
                    .join("kinds")
                    .join("client")
                    .join("client.kind-schema.yaml"),
                &lillux::signature::strip_signature_lines(&content),
            );
            self.write_signed(
                &self
                    .bundle
                    .join(ryeos_engine::AI_DIR)
                    .join("manifest.yaml"),
                "name: test\nversion: '1.0'\nprovides_kinds: [client]\nrequires_kinds: []\nuses_kinds: []\n",
            );
        }

        /// Sign node documents (under `<system>/.ryeos/node/`) with the node key
        /// and everything else with the fixture publisher key.
        fn write_signed(&self, path: &Path, body: &str) {
            let node_dir = self.system.join(ryeos_engine::AI_DIR).join("node");
            let signer = if path.starts_with(&node_dir) {
                &self.node_key
            } else {
                &self.key
            };
            self.write_signed_with(path, body, signer);
        }

        fn write_signed_with(&self, path: &Path, body: &str, signer: &Ed25519SigningKey) {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let signed = lillux::signature::sign_content(body, signer, "#", None);
            std::fs::write(path, signed).unwrap();
        }

        fn project_str(&self) -> String {
            self.project.to_string_lossy().into_owned()
        }
    }

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .unwrap()
            .to_path_buf()
    }

    fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_all(&entry.path(), &dst_path)?;
            } else if ty.is_file() {
                std::fs::copy(entry.path(), dst_path)?;
            }
        }
        Ok(())
    }

    fn fixture_handler_script() -> &'static str {
        r#"#!/usr/bin/python3
import json
import sys

envelope = json.load(sys.stdin)
assert envelope["schema_version"] == 6
req = envelope["request"]

def emit(response):
    print(json.dumps({"schema_version": 6, "response": response}))
cmd = req.get("command")

if cmd == "validate_parser_config":
    emit({"result": "validate_ok"})
elif cmd == "parse":
    try:
        import yaml
        value = yaml.safe_load(req.get("content") or "")
        if value is None:
            value = {}
        emit({"result": "parse_ok", "value": value})
    except Exception as exc:
        emit({"result": "parse_err", "kind": "syntax", "message": str(exc)})

else:
    emit({"result": "validate_err", "message": "unknown command"})
"#
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    fn host_triple() -> &'static str {
        "x86_64-unknown-linux-gnu"
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "musl"))]
    fn host_triple() -> &'static str {
        "x86_64-unknown-linux-musl"
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux", target_env = "gnu"))]
    fn host_triple() -> &'static str {
        "aarch64-unknown-linux-gnu"
    }

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    fn host_triple() -> &'static str {
        "aarch64-apple-darwin"
    }

    #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
    fn host_triple() -> &'static str {
        "x86_64-apple-darwin"
    }

    /// Write the node-signed admission record of every registered bundle, as
    /// an install's act leaves it, so the commands each carries register.
    fn admit_registered_bundles(app_root: &std::path::Path) {
        let node = ryeos_node_runtime::identity::NodeIdentity::load(
            &app_root
                .join(ryeos_engine::AI_DIR)
                .join("node/identity/private_key.pem"),
        )
        .expect("the fixture node identity");
        let registrations = app_root.join(ryeos_engine::AI_DIR).join("node/bundles");
        let Ok(read) = std::fs::read_dir(&registrations) else {
            return;
        };
        for entry in read {
            let file = entry.unwrap().path();
            let text = std::fs::read_to_string(&file).unwrap();
            let Some(root) = text
                .lines()
                .find_map(|line| line.strip_prefix("path: "))
                .map(PathBuf::from)
            else {
                continue;
            };
            let name = file.file_stem().unwrap().to_string_lossy().into_owned();
            let installer = format!("pid:v1:{}", "ab".repeat(32)).parse().unwrap();
            let act = ryeos_node_runtime::bundle_admission::admission_act(
                app_root,
                node.signing_key(),
                &name,
                &root,
                installer,
                &[],
            )
            .unwrap();
            let write = &act.writes[0];
            let target = app_root.join(&write.target);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            let ryeos_node_runtime::act_applier::Change::Put(bytes) = &write.change else {
                panic!("a record is put");
            };
            std::fs::write(target, bytes).unwrap();
        }
    }

    /// Tests exercise the public entry point with the snapshot loaded
    /// the same way `dispatcher::run` does.
    fn try_offline_dispatch_for_test(
        argv: &[String],
        app_root: &std::path::Path,
        project_path: &str,
    ) -> Result<Option<OfflineDispatchOutcome>, CliError> {
        admit_registered_bundles(app_root);
        let snapshot =
            crate::node_descriptors::load_verified_snapshot(app_root).map_err(local_err)?;
        tokio::runtime::Runtime::new()
            .expect("create test runtime")
            .block_on(try_offline_dispatch(
                argv,
                app_root,
                project_path,
                &snapshot,
            ))
    }

    #[test]
    fn help_shows_node_metadata_only_for_an_explicitly_selected_node() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        admit_registered_bundles(&fixture.system);
        let tokens = vec!["custom".to_string()];
        let help = crate::help_source::HelpCommands {
            commands: Vec::new(),
            refused: Vec::new(),
            source: crate::help_source::HelpSource::BuiltinOnly,
        };
        let node = crate::help::SelectedNode {
            app_root: &fixture.system,
            project_path: ".",
        };

        let selected = crate::help::build_command_help(&tokens, &help, Some(node));
        assert!(
            selected
                .sections
                .iter()
                .any(|section| section.heading.as_deref() == Some("dispatch")),
            "{selected:?}"
        );

        let unselected = crate::help::build_command_help(&tokens, &help, None);
        assert!(
            unselected
                .title
                .as_deref()
                .is_some_and(|title| title.contains("no local help available")),
            "{unselected:?}"
        );
    }

    #[test]
    fn offline_dispatch_executes_descriptor_declared_tool() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        let argv = vec!["custom".to_string(), "leo".to_string()];

        let result = expect_json(
            try_offline_dispatch_for_test(&argv, &fixture.system, &fixture.project_str())
                .unwrap()
                .expect("handled offline"),
        );

        assert_eq!(result["name"], "leo");
        assert_eq!(result["project_path"], fixture.project_str());
    }

    #[test]
    fn live_project_flag_is_carried_off_the_parameter_tail_and_runs_a_live_tool() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        fixture.write_standard_descriptors(Some("local_execute: tool:custom/echo\n"));
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("commands")
                .join("custom.yaml"),
            "tokens: [\"custom\"]\ndescription: Custom offline command\nforms:\n  - slots:\n      - field: name\ndispatch:\n  kind: execute_ref\n  execute: service:custom\ncontrol_flags:\n  - flag: live-project\n    help: demand the live project\n    binding: live_project\n",
        );
        let argv = vec![
            "custom".to_string(),
            "leo".to_string(),
            "--live-project".to_string(),
        ];
        let result = expect_json(
            try_offline_dispatch_for_test(&argv, &fixture.system, &fixture.project_str())
                .unwrap()
                .expect("handled offline"),
        );
        assert_eq!(result["name"], "leo");
        assert!(
            result.get("live_project").is_none(),
            "the demand is a control, never a tool parameter: {result}"
        );
    }

    #[test]
    fn explicit_live_demand_is_refused_for_a_tool_that_retains_bindings_and_only_then() {
        let sourced = HashMap::from([(
            ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY.to_string(),
            serde_json::json!({}),
        )]);
        let plain = HashMap::new();

        let err = enforce_live_demand(&sourced, "tool:acme/sweep", "tool:py", true).unwrap_err();
        let CliError::Local { detail, .. } = err else {
            panic!("typed local refusal")
        };
        assert!(
            detail.starts_with(ryeos_engine::execution_contract::LIVE_PROJECT_UNAVAILABLE_CODE),
            "{detail}"
        );
        assert!(detail.contains("tool:acme/sweep"), "{detail}");
        // Defaulted request and a live-capable tool are not refused.
        enforce_live_demand(&sourced, "tool:acme/sweep", "tool:py", false).unwrap();
        enforce_live_demand(&plain, "tool:acme/sweep", "@subprocess", true).unwrap();
    }

    #[test]
    fn daemon_only_execute_ref_bypasses_offline_tool_dispatch() {
        let fixture = Fixture::new();
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("commands")
                .join("custom.yaml"),
            "tokens: [\"custom\"]\ndescription: Daemon-owned command\nforms:\n  - slots:\n      - field: name\ndispatch:\n  kind: execute_ref\n  execute: service:custom\n  availability: daemon\n",
        );

        let outcome = try_offline_dispatch_for_test(
            &["custom".to_string(), "leo".to_string()],
            &fixture.system,
            &fixture.project_str(),
        )
        .unwrap();

        assert!(outcome.is_none(), "daemon-only command ran offline");
    }

    #[test]
    fn a_registered_engine_refuses_a_project_at_the_node_config_directory() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        let roots: Vec<PathBuf> = crate::node_descriptors::load_verified_snapshot(&fixture.system)
            .unwrap()
            .bundles
            .iter()
            .map(|record| record.path.clone())
            .collect();
        let build = |project: &Path| {
            crate::effective_metadata::build_effective_item_engine(
                &fixture.system,
                Some(project),
                &roots,
            )
        };

        let refused =
            build(&fixture.system).expect_err("a project at the node-config directory must refuse");
        assert!(
            matches!(
                refused.downcast_ref::<ryeos_engine::error::EngineError>(),
                Some(ryeos_engine::error::EngineError::ConfigRootAmbiguous { spaces, .. })
                    if spaces == "node, project"
            ),
            "{refused:#}"
        );

        // A project under the node's `.ryeos` is not the node-config
        // directory: the daemon's workspaces are such projects.
        let under = fixture
            .system
            .join(ryeos_engine::AI_DIR)
            .join("state/cache/executions/one");
        std::fs::create_dir_all(under.join(ryeos_engine::AI_DIR)).unwrap();
        build(&under).unwrap();
        build(&fixture.project).unwrap();
    }

    #[test]
    fn registered_definition_discovery_retains_generation_fencing() {
        let fixture = Fixture::new();
        let definitions =
            ryeos_node_runtime::engine_init::load_locked_registered_definition_isolation(
                &fixture.system,
            )
            .unwrap();
        let guard = definitions.begin_registered_generation_operation().unwrap();
        assert!(definitions.registered_generation_node_trust().is_some());
        assert!(
            definitions
                .inspection()
                .process_scope_capabilities
                .is_empty()
        );
        assert!(
            definitions
                .plan_process_scope("cli-must-not-control")
                .is_err()
        );
        let execution =
            ryeos_node_runtime::engine_init::load_locked_registered_isolation(&fixture.system)
                .unwrap();
        assert_eq!(definitions.digest(), execution.digest());
        definitions.ensure_registered_generation_current().unwrap();
        drop(guard);

        fixture.write_signed(
            &fixture.bundle.join(ryeos_engine::AI_DIR).join("node/commands/custom.yaml"),
            "tokens: [custom]\ndescription: Daemon-owned fixture\ndispatch:\n  kind: execute_ref\n  execute: service:custom\n  availability: daemon\n",
        );
        let outcome = try_offline_dispatch_for_test(
            &["custom".to_string()],
            &fixture.system,
            &fixture.project_str(),
        )
        .unwrap();
        assert!(
            outcome.is_none(),
            "discovery must route to the actual controller"
        );

        // A metadata runtime must not lose the installed generation lifeline.
        // Deliberately tamper outside the registry owner to exercise its check.
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("manifest.yaml"),
            "name: test\nversion: '2.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        assert!(definitions.ensure_registered_generation_current().is_err());
    }

    #[test]
    fn offline_service_without_tool_impl_dispatches_standalone_service() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        fixture.write_standard_descriptors(None);

        let err = try_offline_dispatch_for_test(
            &["custom".to_string(), "leo".to_string()],
            &fixture.system,
            ".",
        )
        .unwrap_err();

        match err {
            CliError::Local { detail, .. } => {
                assert!(
                    detail.contains("standalone service `service:custom`"),
                    "{detail}"
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn offline_dispatch_maps_project_flag_to_project_path_schema() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();

        let result = expect_json(
            try_offline_dispatch_for_test(
                &[
                    "custom".to_string(),
                    "leo".to_string(),
                    "--project".to_string(),
                    "/tmp/project".to_string(),
                ],
                &fixture.system,
                ".",
            )
            .unwrap()
            .expect("handled offline"),
        );

        assert_eq!(result["project_path"], "/tmp/project");
        assert!(result.get("project").is_none());
    }

    #[test]
    fn duplicate_command_tokens_error_loudly() {
        let fixture = Fixture::new();
        let second_bundle = fixture
            .system
            .join(ryeos_engine::AI_DIR)
            .join("bundles")
            .join("second");
        std::fs::create_dir_all(second_bundle.join(ryeos_engine::AI_DIR)).unwrap();
        fixture.write_signed(
            &second_bundle
                .join(ryeos_engine::AI_DIR)
                .join("manifest.yaml"),
            "name: second\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        fixture.write_signed(
            &fixture
                .system
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("bundles")
                .join("second.yaml"),
            &format!("kind: node\npath: {}\n", second_bundle.display()),
        );
        fixture.write_signed(
            &second_bundle
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("commands")
                .join("other-custom.yaml"),
            "tokens: [\"custom\"]\ndescription: Other offline command\ndispatch:\n  kind: execute_ref\n  execute: service:other\n",
        );

        let err = try_offline_dispatch_for_test(&["custom".to_string()], &fixture.system, ".")
            .unwrap_err();
        match err {
            CliError::Local { detail, .. } => {
                assert!(detail.contains("command token collision"), "{detail}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn offline_tool_rejects_non_bin_command() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("tools")
                .join("custom")
                .join("echo.yaml"),
            "category: custom\nname: echo\nexecutor_id: \"@subprocess\"\nconfig:\n  command: \"cat\"\n  input_data: \"${params_json}\"\n",
        );

        let err = try_offline_dispatch_for_test(
            &["custom".to_string(), "leo".to_string()],
            &fixture.system,
            ".",
        )
        .unwrap_err();
        match err {
            CliError::Local { detail, .. } => {
                assert!(
                    detail.contains("trusted `bin:` or `bin/` commands"),
                    "{detail}"
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn offline_tool_accepts_path_style_binary_ref() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("tools")
                .join("custom")
                .join("echo.yaml"),
            "category: custom\nname: echo\nexecutor_id: \"@subprocess\"\nconfig:\n  command: \"bin/{triple}/echo-json\"\n  input_data: \"${params_json}\"\n",
        );

        let result = expect_json(
            try_offline_dispatch_for_test(
                &["custom".to_string(), "leo".to_string()],
                &fixture.system,
                ".",
            )
            .unwrap()
            .expect("handled offline"),
        );

        assert_eq!(result["name"], "leo");
    }

    #[test]
    fn offline_tool_rejects_removed_runtime_interpolation() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("tools")
                .join("custom")
                .join("echo.yaml"),
            "category: custom\nname: echo\nexecutor_id: \"@subprocess\"\nconfig:\n  command: \"bin:echo-json\"\n  input_data: \"{params_json}\"\n",
        );

        let error = try_offline_dispatch_for_test(
            &["custom".to_string(), "leo".to_string()],
            &fixture.system,
            ".",
        )
        .unwrap_err();
        match error {
            CliError::Local { detail, .. } => {
                assert!(detail.contains("removed"), "{detail}");
                assert!(detail.contains("${params_json}"), "{detail}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn offline_tool_rejects_invalid_runtime_argument_shape() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("tools")
                .join("custom")
                .join("echo.yaml"),
            "category: custom\nname: echo\nexecutor_id: \"@subprocess\"\nconfig:\n  command: \"bin:echo-json\"\n  args:\n    - template: \"${project_path}\"\n  input_data: \"${params_json}\"\n",
        );

        let error = try_offline_dispatch_for_test(
            &["custom".to_string(), "leo".to_string()],
            &fixture.system,
            ".",
        )
        .unwrap_err();
        match error {
            CliError::Local { detail, .. } => {
                assert!(detail.contains("invalid config.args"), "{detail}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn offline_tool_preserves_literal_runtime_argument() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        fixture.write_bin(
            "capture-arg",
            b"#!/bin/sh\nprintf '{\"arg\":\"%s\"}\\n' \"$1\"\n",
        );
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("tools")
                .join("custom")
                .join("echo.yaml"),
            "category: custom\nname: echo\nexecutor_id: \"@subprocess\"\nconfig:\n  command: \"bin:capture-arg\"\n  args:\n    - literal: \"print(f'{tool_path}')\"\n",
        );

        let result = expect_json(
            try_offline_dispatch_for_test(
                &["custom".to_string(), "leo".to_string()],
                &fixture.system,
                ".",
            )
            .unwrap()
            .expect("handled offline"),
        );

        assert_eq!(result["arg"], "print(f'{tool_path}')");
    }

    fn run_client_exec_test(name: &str) -> Option<(String, String)> {
        if std::env::var_os("RYEOS_CLIENT_EXEC_TEST_ROOT").is_some() {
            return None;
        }
        let root = tempfile::Builder::new()
            .prefix("ryeos client's exec ")
            .tempdir()
            .unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("offline_dispatch::tests::{name}"),
                "--nocapture",
            ])
            .env("RYEOS_CLIENT_EXEC_TEST_ROOT", root.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Some((
            std::fs::read_to_string(root.path().join("expected-project")).unwrap(),
            std::fs::read_to_string(root.path().join("capture")).unwrap(),
        ))
    }

    fn client_exec_capture(fixture: &Fixture) -> PathBuf {
        let root = PathBuf::from(std::env::var_os("RYEOS_CLIENT_EXEC_TEST_ROOT").unwrap());
        std::fs::write(root.join("expected-project"), fixture.project_str()).unwrap();
        root.join("capture")
    }

    #[test]
    fn offline_client_exec_forwards_tail() {
        ryeos_engine::skip_without_live_bundles!();
        if let Some((project, captured)) = run_client_exec_test("offline_client_exec_forwards_tail")
        {
            let lines: Vec<&str> = captured.lines().collect();
            assert_eq!(lines[0], project);
            assert!(
                lines[1..]
                    .windows(2)
                    .any(|pair| pair == ["--surface", "main"])
            );
            assert!(lines[1..].contains(&"--mock"));
            return;
        }
        let fixture = Fixture::new();
        fixture.write_client_kind_schema();
        let capture_file = client_exec_capture(&fixture);
        fixture.write_capture_bin(&capture_file);
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("commands")
                .join("capture.yaml"),
            "tokens: [\"capture\"]\ndescription: Capture offline client command\ndispatch:\n  kind: execute_ref\n  execute: client:custom/capture\n",
        );
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("clients")
                .join("custom")
                .join("capture.yaml"),
            "launch:\n  mode: cli_exec\n  binary_ref: bin/{triple}/capture-client\n  args:\n    surface: \"--surface\"\n    mock: \"--mock\"\nserves:\n  kind: surface\n",
        );

        let _ = try_offline_dispatch_for_test(
            &[
                "capture".to_string(),
                "--surface".to_string(),
                "main".to_string(),
                "--mock".to_string(),
            ],
            &fixture.system,
            &fixture.project_str(),
        )
        .unwrap()
        .expect("handled offline");

        panic!("a successful client must replace the child process");
    }

    #[test]
    fn offline_client_maps_command_defaults_through_launch_args() {
        ryeos_engine::skip_without_live_bundles!();
        if let Some((project, captured)) =
            run_client_exec_test("offline_client_maps_command_defaults_through_launch_args")
        {
            let lines: Vec<&str> = captured.lines().collect();
            assert_eq!(lines[0], project);
            assert_eq!(lines[1..], ["--surface", "surface:demo/base"]);
            return;
        }
        let fixture = Fixture::new();
        fixture.write_client_kind_schema();
        let capture_file = client_exec_capture(&fixture);
        fixture.write_capture_bin(&capture_file);
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("commands")
                .join("capture-base.yaml"),
            "tokens: [\"capture\", \"base\"]\ndescription: Capture base client command\ndefaults:\n  surface: surface:demo/base\ndispatch:\n  kind: execute_ref\n  execute: client:custom/capture\n",
        );
        fixture.write_signed(
            &fixture
                .bundle
                .join(ryeos_engine::AI_DIR)
                .join("clients")
                .join("custom")
                .join("capture.yaml"),
            "launch:\n  mode: cli_exec\n  binary_ref: bin/{triple}/capture-client\n  args:\n    surface: \"--surface\"\nserves:\n  kind: surface\n",
        );

        let _ = try_offline_dispatch_for_test(
            &["capture".to_string(), "base".to_string()],
            &fixture.system,
            &fixture.project_str(),
        )
        .unwrap()
        .expect("handled offline");

        panic!("a successful client must replace the child process");
    }

    const SIGNABLE_TOOL: &str = r#"category: example
name: runtime
version: "1.0.0"
executor_id: "@subprocess"
execution_protocol: protocol:ryeos/core/opaque
effects: live
filesystem_authority: captured_execution
network_authority: isolated
source_scope:
  location: item_namespace
  load_roots: [item_directory, namespace_root, namespace_lib]
  materialization: read_only
config:
  command: /bin/false
  args: []
  input_data: "${params_json}"
  timeout_secs: 10
"#;

    fn write_signable_project_tool(fixture: &Fixture) -> PathBuf {
        let item = fixture
            .project
            .join(ryeos_engine::AI_DIR)
            .join("tools/example/runtime.yaml");
        std::fs::create_dir_all(item.parent().unwrap()).unwrap();
        std::fs::write(&item, SIGNABLE_TOOL).unwrap();
        item
    }

    /// The fixture node holds its own identity key under the app root. The
    /// operator key passed to signing is a different key, so a signature
    /// carrying the operator's fingerprint cannot have come from a key file
    /// found under the app root.
    #[test]
    fn project_sign_uses_exactly_the_selected_key() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        let item = write_signable_project_tool(&fixture);
        let selected_fingerprint =
            lillux::signature::compute_fingerprint(&fixture.key.public_key());
        let node_fingerprint =
            lillux::signature::compute_fingerprint(&fixture.node_key.public_key());
        assert_ne!(selected_fingerprint, node_fingerprint);
        assert!(
            fixture
                .system
                .join(ryeos_engine::AI_DIR)
                .join("node/identity/private_key.pem")
                .is_file(),
            "the fixture node must hold a different key file under the app root"
        );

        let report = ryeos_core_tools::actions::sign::run_sign_batch(
            &fixture.system,
            &["tool:example/runtime".to_owned()],
            Some(&fixture.project),
            ryeos_core_tools::actions::sign::SignSource::Project,
            &fixture.key,
        )
        .unwrap_or_else(|error| panic!("project sign failed: {error:#}"));
        assert!(report.is_total_success(), "{report:?}");

        let body = std::fs::read_to_string(&item).unwrap();
        let first_line = body.lines().next().unwrap_or_default();
        assert!(
            lillux::signature::parse_signature_line(first_line, "#", None).is_some(),
            "the item must carry a signature line: {first_line}"
        );
        assert!(
            first_line.contains(&selected_fingerprint),
            "the item must be signed by the selected key {selected_fingerprint}: {first_line}"
        );
        assert!(
            !first_line.contains(&node_fingerprint),
            "the node's own key must not sign the item: {first_line}"
        );
    }

    #[test]
    fn project_sign_refuses_an_untrusted_selected_key() {
        ryeos_engine::skip_without_live_bundles!();
        let fixture = Fixture::new();
        let item = write_signable_project_tool(&fixture);
        let untrusted = Ed25519SigningKey::generate();

        let error = ryeos_core_tools::actions::sign::run_sign_batch(
            &fixture.system,
            &["tool:example/runtime".to_owned()],
            Some(&fixture.project),
            ryeos_core_tools::actions::sign::SignSource::Project,
            &untrusted,
        )
        .expect_err("a key the node does not trust must be refused");
        assert!(
            format!("{error:#}").contains("operator signing key is not trusted"),
            "{error:#}"
        );
        assert_eq!(
            std::fs::read_to_string(&item).unwrap(),
            SIGNABLE_TOOL,
            "a refused signing key must leave the item untouched"
        );
    }
}
