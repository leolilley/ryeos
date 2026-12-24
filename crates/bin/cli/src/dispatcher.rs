use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ryeos_runtime::{CommandDef, CommandDispatch, CommandRegistry};
use serde_json::Value;

#[cfg(test)]
use ryeos_runtime::{
    CommandParameterBindingMode, CommandProjectResolution, InvocationInputContract,
};

use crate::error::CliError;
use crate::lifecycle_commands;
use crate::presenter::Presenter;

/// CLI struct for clap argument parsing.
#[derive(clap::Parser)]
#[command(
    name = "ryeos",
    about = "CLI for Rye OS",
    version,
    disable_help_flag = true,
    disable_help_subcommand = true,
    trailing_var_arg = true
)]
pub struct Cli {
    /// Project root (overrides cwd).
    #[arg(short, long, conflicts_with = "no_project")]
    project: Option<PathBuf>,

    /// Resolve against installed bundles without a project.
    #[arg(long, conflicts_with = "project")]
    no_project: bool,

    /// Verbose tracing output.
    #[arg(long)]
    pub debug: bool,

    /// Command tokens + tail (everything after globals).
    #[arg(trailing_var_arg = true)]
    pub rest: Vec<String>,
}

/// Handle every help form. Returns `None` when the invocation is not help.
///
/// Help never resolves the default app root. Its command list comes from the
/// install beside the binary (or the built-in verbs); node-backed features
/// run only when a node is explicitly selected (`--app-root`, or a readable
/// `RYEOS_APP_ROOT`).
async fn run_help(cli: &Cli, console: &crate::tty::Console) -> Option<Result<(), CliError>> {
    let is_help = cli.rest.iter().any(|t| t == "--help" || t == "-h")
        || cli.rest == ["commands"]
        || cli.rest.first().is_some_and(|token| token == "help");
    if !is_help {
        return None;
    }
    let app_root = crate::help_source::explicit_app_root(&cli.rest);
    let project_path = cli
        .project
        .as_ref()
        .and_then(|path| path.to_str())
        .unwrap_or(".");
    let node = app_root
        .as_deref()
        .map(|app_root| crate::help::SelectedNode {
            app_root,
            project_path,
        });
    let rest = crate::help_source::without_app_root_flag(&cli.rest);
    if let Some(help_idx) = rest.iter().position(|t| t == "--help" || t == "-h") {
        let command_tokens = &rest[..help_idx];
        return Some(if command_tokens.is_empty() {
            crate::help::print_quick_help(console, &crate::help_source::load_help_commands())
                .map_err(CliError::from)
        } else {
            crate::help::print_command_help(
                console,
                command_tokens,
                &crate::help_source::load_help_commands(),
                node,
            )
        });
    }

    if rest == ["commands"] {
        return Some(
            crate::help::print_help(console, &crate::help_source::load_help_commands(), node)
                .map_err(CliError::from),
        );
    }

    // Explicit `ryeos help` is the bounded interactive command browser. Its
    // plain and redirected forms preserve deterministic one-shot output.
    if rest.first().is_some_and(|token| token == "help") {
        let force_plain = rest.iter().any(|token| token == "--plain");
        let exhaustive = rest.iter().any(|token| token == "--all");
        let help_tokens = rest[1..]
            .iter()
            .filter(|token| !matches!(token.as_str(), "--plain" | "--all"))
            .cloned()
            .collect::<Vec<_>>();
        if exhaustive && !help_tokens.is_empty() {
            return Some(Err(CliError::Local {
                detail: "`ryeos help --all` cannot be combined with command tokens".to_string(),
                fix: "run `ryeos help --all` alone, or `ryeos help <command>`".into(),
            }));
        }
        let help = crate::help_source::load_help_commands();
        if !exhaustive
            && !force_plain
            && console.capabilities().interactive()
            && crate::tty::help_flow::supported_geometry()
        {
            return Some(
                crate::tty::help_flow::run(
                    console,
                    &help,
                    node.map(|node| node.app_root),
                    project_path,
                    (!help_tokens.is_empty()).then_some(help_tokens.as_slice()),
                )
                .await,
            );
        }
        return Some(if help_tokens.is_empty() {
            crate::help::print_help(console, &help, node).map_err(CliError::from)
        } else {
            crate::help::print_command_help(console, &help_tokens, &help, node)
        });
    }
    None
}

/// Main dispatch flow.
pub async fn run(cli: Cli, console: &crate::tty::Console) -> Result<(), CliError> {
    // Help is presentation, including for lifecycle commands. It reads the
    // command list from the install beside this binary and never resolves an
    // app root, a project or a node identity, so it is handled first.
    if let Some(result) = run_help(&cli, console).await {
        return result;
    }

    // A package verb with no installed package is refused here, naming where
    // the package was looked for, before any app root or node config is read.
    let package = crate::help_source::load_installed_package_commands();
    crate::package_dispatch::refuse_package_verb_without_install(
        &cli.rest,
        &package,
        crate::help_source::installed_share_dir().as_deref(),
    )?;
    let load_package = || package.clone();

    // 1. Project root
    let body_project_path = cli
        .project
        .as_ref()
        .map(|path| {
            path.to_str().map(str::to_owned).ok_or_else(|| {
                CliError::ProjectResolution("project path is not valid UTF-8".to_string())
            })
        })
        .transpose()?;

    // 2. App root
    let app_root = discover_app_root();

    // A node app root or project whose only control directory is the
    // superseded one is refused before any command reads or writes it. The CLI
    // never renames it.
    ryeos_engine::control_directory::refuse_superseded_control_directory(&app_root).map_err(
        |refused| CliError::Local {
            detail: refused.to_string(),
            fix: crate::error::fix::NODE.into(),
        },
    )?;
    let project_root = match &cli.project {
        Some(path) => path.clone(),
        None => std::env::current_dir()?,
    };
    ryeos_engine::control_directory::refuse_superseded_control_directory(&project_root)
        .map_err(|refused| CliError::ProjectResolution(refused.to_string()))?;

    // Items that resolve from the installed package (the lifecycle verbs
    // among them) run before any built-in and before any node config loads,
    // with or without a node. See `package_dispatch`.
    if let Some(result) = crate::package_dispatch::dispatch_package_items(
        &app_root,
        &cli.rest,
        &load_package,
        &crate::package_dispatch::FsReads,
        crate::package_dispatch::BOOTSTRAP_HANDLERS,
        console,
    )? {
        print_package_result(result, console, &cli.rest)?;
        return Ok(());
    }

    // 3. Hardcoded lifecycle/bootstrap commands (must work before daemon exists):
    //      ryeos identity                   — print local node identity
    //      ryeos init                       — bootstrap operator state
    //      ryeos setup                      — configure provider/model state
    //      ryeos start/stop                 — manage the local daemon
    //      ryeos node status                — inspect lifecycle state
    if lifecycle_commands::try_dispatch(&cli.rest, console).await? {
        return Ok(());
    }

    // With no node (no `<app_root>/.ryeos/node`), a command runs from the
    // installed package's verified command items or is refused there; with a
    // node, the node's own registry below is the only path.
    if !cli.rest.is_empty()
        && let Some(result) = crate::package_dispatch::dispatch_before_node(
            &app_root,
            &cli.rest,
            &load_package,
            &crate::package_dispatch::FsReads,
            crate::package_dispatch::BOOTSTRAP_HANDLERS,
            console,
        )?
    {
        print_package_result(result, console, &cli.rest)?;
        return Ok(());
    }

    if should_show_tty_screen(&cli.rest, console.capabilities().tty()) {
        let screen = tty_screen_for(&cli.rest);
        crate::tty::run(console, &app_root, cli.project.as_deref(), screen).await?;
        return Ok(());
    }

    // Load the verified node-config snapshot once per invocation; help,
    // offline dispatch, and daemon resolution all reuse it instead of
    // re-reading and re-verifying node config from disk. Local commands
    // above must not need it so `ryeos init` works before any node
    // config exists. Help degrades gracefully on load failure; dispatch
    // paths fail hard below.
    let snapshot = crate::node_descriptors::load_verified_snapshot(&app_root);

    // 4. No command = help
    if cli.rest.is_empty() {
        crate::help::print_help(
            console,
            &crate::help_source::load_help_commands(),
            crate::help_source::explicit_app_root(&cli.rest)
                .as_deref()
                .map(|app_root| crate::help::SelectedNode {
                    app_root,
                    project_path: body_project_path.as_deref().unwrap_or("."),
                }),
        )?;
        return Ok(());
    }

    // Past help: offline and daemon dispatch require verified node config.
    let snapshot = match &snapshot {
        Ok(snapshot) => snapshot,
        Err(err) => {
            return Err(CliError::from_local_chain(
                Some("load verified node config"),
                err.as_ref(),
                format!("{err:#}"),
                crate::error::fix::NODE,
            ));
        }
    };
    let node_policy =
        crate::node_descriptors::load_verified_policy_snapshot(&app_root).map_err(|error| {
            CliError::from_local_chain(
                Some("load verified node policy"),
                error.as_ref(),
                format!("{error:#}"),
                crate::error::fix::NODE,
            )
        })?;
    let command_registration = node_policy
        .require::<ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority>()
        .map_err(|error| CliError::Local {
            detail: format!("load command-registration policy: {error:#}"),
            fix: crate::error::fix::NODE.into(),
        })?;
    let command_registration_policy = command_registration.runtime_policy();

    // `--project` and `--no-project` are global selectors when written before
    // the command, while descriptor binding also accepts them after the
    // command. Normalize the global no-project choice into the same tail form
    // so every dispatch path observes one data-driven project policy.
    let dispatch_rest = rest_with_global_no_project(&cli.rest, cli.no_project);

    // `codex login device` is a client composite: it sequences verified node
    // commands and needs the terminal for the device code and confirmation.
    // Every step is an ordinary signed request the daemon authorizes itself.
    if crate::codex_device_login::matches(&cli.rest) {
        return crate::codex_device_login::run(
            &cli.rest[crate::codex_device_login::TOKENS.len()..],
            &app_root,
            snapshot,
            &command_registration_policy,
            console,
        )
        .await;
    }

    // `external-content product publish` is a client composite too: it
    // sequences the verified produce, capture, admit and push commands.
    if crate::product_publish::matches(&cli.rest) {
        return crate::product_publish::run(
            &cli.rest[crate::product_publish::TOKENS.len()..],
            &app_root,
            cli.project.as_deref(),
            snapshot,
            &command_registration_policy,
            console,
        )
        .await;
    }

    // Node-registered client handlers own local byte-oriented UX that cannot
    // be represented as an `/execute` JSON result. The verified command is
    // still only routing: the handler's signed daemon requests carry the
    // operator authority and are independently authorized server-side.
    if let Some(outcome) = try_dispatch_client_handler(
        &dispatch_rest,
        console,
        &app_root,
        snapshot,
        &command_registration_policy,
        cli.project.as_deref(),
    )
    .await?
    {
        if let ClientHandlerOutcome::Json(result) = outcome {
            let mut presenter = Presenter::for_console(console);
            print_result(result, &mut presenter, &cli.rest, 0)?;
        }
        return Ok(());
    }

    // 5. Descriptor-driven offline dispatch.
    //    Local/stopped-node services run through the local descriptor path;
    //    dual-mode services prefer the live daemon and fall back only when the
    //    node is provably stopped. Returns None to fall through to daemon.
    let mut presenter = Presenter::for_console(console);

    if let Some(outcome) = crate::offline_dispatch::try_offline_dispatch(
        &dispatch_rest,
        &app_root,
        body_project_path.as_deref().unwrap_or("."),
        snapshot,
    )
    .await?
    {
        if let crate::offline_dispatch::OfflineDispatchOutcome::Json(result) = outcome {
            print_result(result, &mut presenter, &cli.rest, 0)?;
        }
        return Ok(());
    }

    // 6. Resolve the verified command, bind typed parameters once, and apply
    //    its declared project policy before authenticated daemon dispatch.
    //    The CLI owns canonicalization against the caller's cwd; the daemon
    //    revalidates the requested item and authority. Keep JSON typed across
    //    this boundary instead of manufacturing a second argv representation.

    let resolved = resolve_command_for_daemon(
        &dispatch_rest,
        snapshot,
        &command_registration_policy,
        cli.project.as_deref(),
    )?;
    let mut presenter = Presenter::for_console(console);
    let mut body = daemon_execute_body(&resolved)?;

    // Stream a live execution log for `execute` runs on a terminal, unless the
    // caller opted out. Piped/redirected output and `--no-stream`/`--json` get
    // the buffered JSON result (machine-friendly, unchanged behavior).
    // Projectless execution is a first-class typed policy on both buffered and
    // streaming routes. `--stream`/`--no-stream` force the choice; otherwise
    // auto-detect a terminal.
    // A state-root override is carried only by the buffered `/execute` route
    // (whose response also echoes both roots as execution diagnostics), so it
    // forces the buffered path; forcing the stream on alongside it is a
    // contradiction worth failing loudly.
    if resolved.state_root.is_some() && resolved.stream == Some(true) {
        return Err(CliError::Local {
            detail: "--state-root is not supported with --stream (the override rides the \
                     buffered /execute route)"
                .into(),
            fix: "run it without --state-root, or without --stream".into(),
        });
    }
    let want_stream = resolved
        .stream
        .unwrap_or_else(|| console.capabilities().tty());
    let stream_live = should_stream_direct_execute(
        resolved.direct_execute,
        resolved.async_launch,
        resolved.validate_only,
        resolved.state_root.is_some(),
        want_stream,
    );
    let command_label = resolved.command_label.clone();
    if stream_live {
        return post_to_daemon_streaming(
            &app_root,
            &body,
            std::slice::from_ref(&command_label),
            presenter,
        )
        .await;
    }

    let route_path = if resolved.async_launch {
        "/execute/launch"
    } else {
        "/execute"
    };
    let launch_id = resolved
        .async_launch
        .then(|| format!("L-{}", uuid::Uuid::new_v4().simple()));
    if let Some(launch_id) = launch_id.as_ref() {
        body["launch_id"] = Value::String(launch_id.clone());
        // Publish the recovery coordinate before network contact. If the CLI
        // is interrupted after the daemon accepts but before it acknowledges,
        // the terminal/log still retains the exact owner-bound lookup key.
        console.info(&crate::tty::Diagnostic::info(format!(
            "launch request coordinate (pending daemon acknowledgement): {launch_id}"
        )))?;
    }
    let rendered_lines = presenter.loading(&command_label, route_path)?;
    let busy_wait = |wait: std::time::Duration| {
        console
            .info(&crate::tty::Diagnostic::info(format!(
                "process creation is busy on the node; retrying in {} ms",
                wait.as_millis()
            )))
            .map_err(CliError::Io)
    };
    let result = match post_to_daemon(&app_root, route_path, &body, busy_wait).await {
        Ok(result) => result,
        Err(error) if launch_id.is_some() && accepted_launch_delivery_is_uncertain(&error) => {
            let launch_id = launch_id.expect("guarded accepted launch id");
            return Err(CliError::Local {
                detail: format!(
                    "{error}; launch acknowledgement was not received for request {launch_id}, which may still be in flight or accepted"
                ),
                fix: format!(
                    "query the authenticated owner route GET /launches/{launch_id} before relaunching; a missing status while the request may still be in flight does not prove rejection"
                ),
            });
        }
        Err(error) => return Err(error),
    };
    if let Some(expected_launch_id) = launch_id.as_deref()
        && result.get("launch_id").and_then(Value::as_str) != Some(expected_launch_id)
    {
        return Err(CliError::Local {
            detail: format!(
                "accepted launch response did not echo caller-retained request coordinate {expected_launch_id}"
            ),
            fix: format!(
                "query the authenticated owner route GET /launches/{expected_launch_id}; do not relaunch unless that exact request is known not to have been accepted"
            ),
        });
    }

    // A service may resolve to a live stream rather than a buffered value: the
    // daemon mediates by returning a stream descriptor (the signed SSE route to
    // open), keeping itself out of the byte path. Any such command (e.g.
    // `thread tail`) is followed here by opening the stream and rendering it. A
    // descriptor that is present but unsupported/unsafe errors loudly rather than
    // being misread as an ordinary JSON result and exiting zero.
    if let Some((path, braid)) = stream_descriptor_path(&result)? {
        return follow_stream_descriptor(
            &app_root,
            &path,
            braid,
            &command_label,
            rendered_lines,
            presenter,
        )
        .await;
    }

    print_result(
        result,
        &mut presenter,
        std::slice::from_ref(&command_label),
        rendered_lines,
    )?;
    Ok(())
}

/// The signed `/execute` body for one verified, compiled command. Every
/// daemon dispatch, including client composites, builds its request here.
fn daemon_execute_body(resolved: &CliResolvedExecute) -> Result<Value, CliError> {
    // A current-head run names the caller's own head by the name the checkout
    // declares now.
    let current_head_name = match (
        &resolved.project_path,
        resolved.pin_current_head_at_admission,
    ) {
        (Some(root), true) => Some(
            ryeos_state::project_identity::ProjectDeclaration::declared_name(root)
                .map_err(|error| CliError::ProjectResolution(format!("{error:#}")))?
                .ok_or_else(|| {
                    CliError::ProjectResolution(format!(
                        "project_manifest_missing: --current-head needs {} to have a {} whose `name:` is the project's name",
                        root.display(),
                        ryeos_state::project_identity::PROJECT_DECLARATION_PATH
                    ))
                })?,
        ),
        _ => None,
    };
    let mut body = serde_json::json!({
        "item_ref": resolved.item_ref,
        "ref_bindings": resolved.ref_bindings,
        "product_selections": resolved.product_selections,
        "parameters": resolved.parameters,
        "parameter_encoding": "command",
        "validate_only": resolved.validate_only,
        "execution_policy": execution_policy_value_with_snapshot(
            resolved.project_path.is_some(),
            resolved.async_launch,
            resolved.pin_project_at_admission,
            resolved.pin_current_head_at_admission,
            resolved.project_snapshot.clone(),
            resolved.retain_child_results,
            resolved.exclude_operator_vault,
            resolved.live_project,
            current_head_name.as_ref(),
        ),
    });
    insert_source_observation_scope(&mut body, resolved.validation_scope);
    if let Some(project_path) = &resolved.project_path {
        body["project_path"] = Value::String(
            project_path
                .to_str()
                .ok_or_else(|| {
                    CliError::ProjectResolution(
                        "canonical project path is not valid UTF-8".to_string(),
                    )
                })?
                .to_owned(),
        );
    }
    if resolved.debug_raw {
        body["debug_raw"] = Value::Bool(true);
    }
    if let Some(state_root) = &resolved.state_root {
        body["state_root"] = Value::String(
            state_root
                .to_str()
                .ok_or_else(|| {
                    CliError::ProjectResolution("state root is not valid UTF-8".to_string())
                })?
                .to_owned(),
        );
    }
    // Method dispatch: a `--method`/`--args` selector lands in `call`, the
    // control-plane block distinct from data-plane `parameters`.
    if resolved.call_method.is_some() || resolved.call_args.is_some() {
        let mut call = serde_json::Map::new();
        if let Some(method) = &resolved.call_method {
            call.insert("method".to_string(), Value::String(method.clone()));
        }
        if let Some(args) = &resolved.call_args {
            call.insert("args".to_string(), args.clone());
        }
        body["call"] = Value::Object(call);
    }
    Ok(body)
}

/// Resolve one verified command and send it exactly as the CLI would,
/// returning the authored result. An `--async` command returns the accepted
/// launch acknowledgement, whose echoed coordinate is checked.
pub(crate) async fn execute_verified_command(
    app_root: &Path,
    snapshot: &ryeos_app::node_config::NodeConfigSnapshot,
    command_registration_policy: &ryeos_runtime::CommandRegistrationPolicy,
    argv: &[String],
) -> Result<Value, CliError> {
    execute_verified_command_in(app_root, snapshot, command_registration_policy, argv, None).await
}

/// [`execute_verified_command`] with the project a command defaults to when
/// its argv names none.
pub(crate) async fn execute_verified_command_in(
    app_root: &Path,
    snapshot: &ryeos_app::node_config::NodeConfigSnapshot,
    command_registration_policy: &ryeos_runtime::CommandRegistrationPolicy,
    argv: &[String],
    default_project: Option<&Path>,
) -> Result<Value, CliError> {
    let resolved =
        resolve_command_for_daemon(argv, snapshot, command_registration_policy, default_project)?;
    let mut body = daemon_execute_body(&resolved)?;
    if resolved.async_launch {
        let launch_id = format!("L-{}", uuid::Uuid::new_v4().simple());
        body["launch_id"] = Value::String(launch_id.clone());
        let acknowledgement = match post_to_daemon(app_root, "/execute/launch", &body, |_| Ok(()))
            .await
        {
            Ok(acknowledgement) => acknowledgement,
            Err(error) if accepted_launch_delivery_is_uncertain(&error) => {
                return Err(CliError::Local {
                    detail: format!(
                        "{error}; launch acknowledgement was not received for request {launch_id}"
                    ),
                    fix: format!("query GET /launches/{launch_id} before opening another session"),
                });
            }
            Err(error) => return Err(error),
        };
        if acknowledgement.get("launch_id").and_then(Value::as_str) != Some(launch_id.as_str()) {
            return Err(CliError::Local {
                detail: format!(
                    "accepted launch response did not echo request coordinate {launch_id}"
                ),
                fix: format!("query GET /launches/{launch_id} before opening another session"),
            });
        }
        return Ok(acknowledgement);
    }
    let payload = post_to_daemon(app_root, "/execute", &body, |_| Ok(())).await?;
    if let Some(detail) = crate::tty::structured_result_failure(&payload) {
        return Err(CliError::Local {
            detail,
            fix: crate::error::fix::RESULT.into(),
        });
    }
    Ok(payload.get("result").cloned().unwrap_or(payload))
}

/// What a local client handler leaves for the dispatcher to do.
enum ClientHandlerOutcome {
    /// A machine result for the ordinary result presenter.
    Json(Value),
    /// The handler already wrote its output.
    Rendered,
}

impl ClientHandlerOutcome {
    fn json(value: Value) -> Option<Self> {
        Some(Self::Json(value))
    }
}

async fn try_dispatch_client_handler(
    rest: &[String],
    console: &crate::tty::Console,
    app_root: &Path,
    snapshot: &ryeos_app::node_config::NodeConfigSnapshot,
    command_registration_policy: &ryeos_runtime::CommandRegistrationPolicy,
    default_project: Option<&Path>,
) -> Result<Option<ClientHandlerOutcome>, CliError> {
    let registry = CommandRegistry::from_records(&snapshot.commands, command_registration_policy)
        .map_err(|error| CliError::Local {
        detail: format!("load verified node commands: {error:#}"),
        fix: crate::error::fix::NODE.into(),
    })?;
    let Ok(matched) = registry.resolve(rest) else {
        return Ok(None);
    };
    let CommandDispatch::LocalHandler { handler, .. } = &matched.command.dispatch else {
        return Ok(None);
    };
    let mut parameters =
        bind_command_parameters_for_daemon(&rest[matched.consumed..], &matched.command)?;
    match handler.as_str() {
        "artifact_export" => {
            authorize_exact_core_client_handler(
                &matched.command,
                snapshot,
                "artifact-export.yaml",
            )?;
            crate::client_handlers::export_artifact(app_root, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "runtime_snapshot_run" => {
            authorize_exact_core_client_handler(
                &matched.command,
                snapshot,
                "external-content-runtime-snapshot-run.yaml",
            )?;
            crate::runtime_snapshot_run::run(app_root, snapshot, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "admission_claim" => {
            authorize_exact_core_client_handler(
                &matched.command,
                snapshot,
                "admission-claim.yaml",
            )?;
            crate::client_handlers::admission_claim(app_root, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "remote_admit" => {
            authorize_exact_core_client_handler(&matched.command, snapshot, "remote-admit.yaml")?;
            crate::client_handlers::remote_admit(app_root, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "remote_delegate" => {
            authorize_exact_core_client_handler(
                &matched.command,
                snapshot,
                "remote-delegate.yaml",
            )?;
            crate::client_handlers::remote_delegate(app_root, &matched.command, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "endorse_items" => {
            authorize_exact_core_client_handler(&matched.command, snapshot, "endorse.yaml")?;
            apply_project_policy(&matched.command, &mut parameters, default_project)?;
            crate::client_handlers::endorse_items(app_root, console, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "publish_bundle" => {
            authorize_exact_core_client_handler(&matched.command, snapshot, "publish.yaml")?;
            crate::client_handlers::publish_bundle(app_root, console, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "sign_items" => {
            authorize_exact_core_client_handler(&matched.command, snapshot, "sign.yaml")?;
            apply_project_policy(&matched.command, &mut parameters, default_project)?;
            crate::client_handlers::sign_items(app_root, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "bundle_sign" => {
            authorize_exact_core_client_handler(&matched.command, snapshot, "bundle-sign.yaml")?;
            crate::client_handlers::bundle_sign(app_root, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "item_remove" => {
            authorize_exact_core_client_handler(&matched.command, snapshot, "item-remove.yaml")?;
            apply_project_policy(&matched.command, &mut parameters, default_project)?;
            crate::client_handlers::item_remove(app_root, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "content_pin" => {
            authorize_exact_core_client_handler(&matched.command, snapshot, "content-pin.yaml")?;
            apply_project_policy(&matched.command, &mut parameters, default_project)?;
            crate::client_handlers::content_pin(app_root, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "external_content_export_qualification_testimony" => {
            authorize_exact_core_client_handler(
                &matched.command,
                snapshot,
                "external-content-export-qualification-testimony.yaml",
            )?;
            crate::client_handlers::export_qualification_testimony(app_root, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "thread_verify_attestation" => {
            authorize_exact_core_client_handler(
                &matched.command,
                snapshot,
                "thread-verify-attestation.yaml",
            )?;
            crate::client_handlers::thread_verify_attestation(app_root, &parameters)
                .await
                .map(ClientHandlerOutcome::json)
        }
        "threads_timeline" => {
            authorize_exact_core_client_handler(
                &matched.command,
                snapshot,
                "threads-timeline.yaml",
            )?;
            crate::client_handlers::threads_timeline(app_root, console, &parameters)
                .await
                .map(|rendered| {
                    Some(match rendered {
                        Some(response) => ClientHandlerOutcome::Json(response),
                        None => ClientHandlerOutcome::Rendered,
                    })
                })
        }
        other => Err(CliError::Local {
            detail: format!("unknown verified local client handler `{other}`"),
            fix: crate::error::fix::BUNDLE.into(),
        }),
    }
}

fn authorize_exact_core_client_handler(
    command: &CommandDef,
    snapshot: &ryeos_app::node_config::NodeConfigSnapshot,
    source_name: &str,
) -> Result<(), CliError> {
    let core = snapshot
        .bundles
        .iter()
        .find(|bundle| bundle.name == "core")
        .ok_or_else(|| CliError::Local {
            detail: "node has no uniquely registered core bundle".to_string(),
            fix: crate::error::fix::NODE.into(),
        })?;
    if snapshot
        .bundles
        .iter()
        .filter(|bundle| bundle.name == "core")
        .count()
        != 1
    {
        return Err(CliError::Local {
            detail: "node has contradictory core bundle registrations".to_string(),
            fix: crate::error::fix::NODE.into(),
        });
    }
    let expected = core.path.join(".ryeos/node/commands").join(source_name);
    if command.provenance.origin != ryeos_runtime::CommandOrigin::InstalledBundle
        || command.source_file != expected
    {
        return Err(CliError::Local {
            detail: "local client handler authority is not the exact registered core command"
                .to_string(),
            fix: crate::error::fix::NODE.into(),
        });
    }
    Ok(())
}

fn accepted_launch_delivery_is_uncertain(error: &CliError) -> bool {
    matches!(
        error,
        CliError::Dispatch(crate::error::CliDispatchError::Transport(
            crate::error::CliTransportError::Unreachable { .. }
                | crate::error::CliTransportError::BodyDecode { .. }
        ))
    ) || matches!(
        error,
        CliError::Dispatch(crate::error::CliDispatchError::Transport(
            crate::error::CliTransportError::HttpError { status, .. }
        )) if *status == 408 || *status >= 500
    )
}

#[cfg(test)]
fn execution_policy_value(
    project_backed: bool,
    accepted: bool,
    pin_project_at_admission: bool,
    pin_current_head_at_admission: bool,
    retain_child_results: bool,
    exclude_operator_vault: bool,
) -> Value {
    let test_name = ryeos_state::project_identity::ProjectName::new("demo").unwrap();
    execution_policy_value_with_snapshot(
        project_backed,
        accepted,
        pin_project_at_admission,
        pin_current_head_at_admission,
        None,
        retain_child_results,
        exclude_operator_vault,
        false,
        pin_current_head_at_admission.then_some(&test_name),
    )
}

fn execution_policy_value_with_snapshot(
    project_backed: bool,
    accepted: bool,
    pin_project_at_admission: bool,
    pin_current_head_at_admission: bool,
    project_snapshot: Option<String>,
    retain_child_results: bool,
    exclude_operator_vault: bool,
    live_project: bool,
    current_head_name: Option<&ryeos_state::project_identity::ProjectName>,
) -> Value {
    let controls = ryeos_app::command_invocation::CommandInvocationControls {
        async_launch: accepted,
        pin_project_at_admission,
        pin_current_head_at_admission,
        project_snapshot,
        retain_child_results,
        exclude_operator_vault,
        live_project,
        ..Default::default()
    };
    serde_json::to_value(
        ryeos_app::command_invocation::command_execution_policy(
            project_backed,
            current_head_name,
            &controls,
        )
        .expect("compiled command has valid execution policy"),
    )
    .expect("typed execution policy serialization cannot fail")
}

fn should_stream_direct_execute(
    direct_execute: bool,
    async_launch: bool,
    validate_only: bool,
    has_state_root: bool,
    want_stream: bool,
) -> bool {
    direct_execute && !async_launch && !validate_only && !has_state_root && want_stream
}

/// Keep the default field absent: the ordinary streaming ingress intentionally
/// rejects source-observation controls rather than accepting that new scope.
fn insert_source_observation_scope(
    body: &mut Value,
    scope: ryeos_runtime::command::ValidationScope,
) {
    if scope == ryeos_runtime::command::ValidationScope::SourceObservation {
        body["validation_scope"] =
            serde_json::to_value(scope).expect("closed validation scope serialization cannot fail");
    }
}

/// A package item's result: a handler that rendered its own output returns
/// null, which prints nothing.
fn print_package_result(
    result: Value,
    console: &crate::tty::Console,
    rest: &[String],
) -> Result<(), CliError> {
    if result.is_null() {
        return Ok(());
    }
    let mut presenter = Presenter::for_console(console);
    print_result(result, &mut presenter, rest, 0)
}

fn should_show_tty_screen(rest: &[String], stdout_is_tty: bool) -> bool {
    stdout_is_tty && rest.is_empty()
}

fn rest_with_global_no_project(rest: &[String], no_project: bool) -> Vec<String> {
    let mut normalized = rest.to_vec();
    if no_project && !normalized.iter().any(|token| token == "--no-project") {
        normalized.push("--no-project".to_string());
    }
    normalized
}

/// Whether the command line asks for the structured `--json` output, so a
/// failure is rendered as the whole of stdout.
pub fn json_output_requested(rest: &[String]) -> bool {
    // Tokens after `--` are values, never flags.
    rest.iter()
        .take_while(|token| token.as_str() != "--")
        .any(|token| {
            token
                .strip_prefix("--json")
                .is_some_and(|tail| tail.is_empty() || tail == "=true")
        })
}

pub fn forces_plain_output(rest: &[String]) -> bool {
    rest.iter().any(|token| plain_output_flag_is_on(token))
}

fn plain_output_flag_is_on(token: &str) -> bool {
    let Some(rest) = token.strip_prefix("--") else {
        return false;
    };
    let (name, inline) = match rest.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (rest, None),
    };
    let plain_flag = matches!(name, "json" | "raw" | "plain" | "no-tty" | "no-stream");
    plain_flag && inline != Some("false")
}

fn tty_screen_for(rest: &[String]) -> crate::tty::TtyScreen {
    if rest == ["help"] || rest == ["--help"] || rest == ["-h"] {
        crate::tty::TtyScreen::Help
    } else {
        crate::tty::TtyScreen::Home
    }
}

/// Parse a stream descriptor from an `/execute` response into `(path, braid)`.
///
/// The service envelope nests the handler's value under `result`, so the
/// descriptor is `result.stream` = `{ transport, method, path, follow }`.
/// Returns `Ok(None)` when there is no descriptor (an ordinary result),
/// `Ok(Some((path, braid)))` for a valid, followable, safe descriptor (`braid`
/// = chain follow), and `Err` when a descriptor is present but malformed, an
/// unsupported transport/method/follow, or an unsafe path — so a broken stream
/// contract never silently prints as JSON and exits zero.
fn stream_descriptor_path(response: &Value) -> Result<Option<(String, bool)>, CliError> {
    let Some(stream) = response.get("result").and_then(|r| r.get("stream")) else {
        return Ok(None);
    };
    let transport = stream
        .get("transport")
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::Local {
            detail: "stream descriptor missing 'transport'".into(),
            fix: crate::error::fix::BUNDLE.into(),
        })?;
    if transport != "sse" {
        return Err(CliError::Local {
            detail: format!("unsupported stream transport '{transport}' (expected 'sse')"),
            fix: crate::error::fix::BUNDLE.into(),
        });
    }
    let method = stream
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::Local {
            detail: "stream descriptor missing 'method'".into(),
            fix: crate::error::fix::BUNDLE.into(),
        })?;
    if !method.eq_ignore_ascii_case("GET") {
        return Err(CliError::Local {
            detail: format!("unsupported stream method '{method}' (expected 'GET')"),
            fix: crate::error::fix::BUNDLE.into(),
        });
    }
    let path = stream
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::Local {
            detail: "stream descriptor missing 'path'".into(),
            fix: crate::error::fix::BUNDLE.into(),
        })?;
    validate_descriptor_path(path)?;
    // `follow` selects the completion policy: a single thread stops at its
    // terminal; a chain (braid) follows continuations until the stream closes.
    // Absent defaults to `thread`; an unknown mode errors loudly.
    let braid = match stream.get("follow").and_then(Value::as_str) {
        None | Some("thread") => false,
        Some("chain") => true,
        Some(other) => {
            return Err(CliError::Local {
                detail: format!(
                    "unsupported stream follow mode '{other}' (expected 'thread' or 'chain')"
                ),
                fix: crate::error::fix::BUNDLE.into(),
            });
        }
    };
    Ok(Some((path.to_string(), braid)))
}
/// Reject any descriptor path that is not a safe, node-relative path before it is
/// signed and opened. The daemon currently only emits safe paths, but this is a
/// generic descriptor consumer, so it must be self-protecting against a scheme,
/// authority, fragment, control/whitespace chars, or a missing leading slash.
fn validate_descriptor_path(path: &str) -> Result<(), CliError> {
    let reject = |why: &str| {
        Err(CliError::Local {
            detail: format!("unsafe stream descriptor path '{path}': {why}"),
            fix: crate::error::fix::BUNDLE.into(),
        })
    };
    if !path.starts_with('/') {
        return reject("must be node-relative (start with '/')");
    }
    if path.starts_with("//") {
        return reject("must not carry an authority");
    }
    if path.contains("://") {
        return reject("must not be a full URL");
    }
    if path.contains('#') {
        return reject("must not contain a fragment");
    }
    if path.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return reject("must not contain control or whitespace characters");
    }
    Ok(())
}

/// Sign and follow a daemon-issued stream descriptor: GET the SSE route and
/// render events with the shared renderer. Completion differs from
/// `execute --stream`: a tail can end on a clean EOF with no terminal event
/// (e.g. a running thread the user Ctrl-Cs), so only a failing terminal — or a
/// transport/auth error — is non-zero; Done / clean EOF exit 0.
///
/// `braid` follows the whole chain across continuations: it renders each
/// thread's terminal as it passes but never stops on one — the braid keeps
/// going to the next turn — ending only on clean EOF / interrupt (exit 0).
async fn follow_stream_descriptor(
    app_root: &Path,
    path: &str,
    braid: bool,
    command_label: &str,
    previous_lines: usize,
    mut presenter: Presenter,
) -> Result<(), CliError> {
    use crate::exec_stream::StreamOutcome;

    let daemon_url = crate::transport::http::resolve_daemon_url(app_root).await?;
    let signer = crate::transport::signing::Signer::resolve(app_root)?;
    let discovered = crate::transport::discovery::discover_audience(&daemon_url).await?;

    let headers = signer.sign("GET", path, &[], &discovered.principal_id)?;
    let url = format!("{}{path}", discovered.base_url.trim_end_matches('/'));

    let mut terminal: Option<Result<(), StreamTerminalFailure>> = None;
    presenter.stream_with_previous(
        if command_label.trim().is_empty() {
            path
        } else {
            command_label
        },
        previous_lines,
    )?;
    let transport = crate::transport::http::get_streaming(&url, &headers, |ev| {
        let outcome = match presenter.stream_event(ev) {
            Ok(outcome) => outcome,
            Err(err) => {
                terminal = Some(Err(StreamTerminalFailure::Io(err)));
                return true;
            }
        };
        match outcome {
            StreamOutcome::Continue => false,
            // A braid follows continuations: a per-thread terminal is rendered
            // but does not stop the stream — only EOF / interrupt ends it.
            StreamOutcome::Done if braid => false,
            StreamOutcome::Failed(_) if braid => false,
            StreamOutcome::Done => {
                terminal = Some(Ok(()));
                true
            }
            StreamOutcome::Failed(detail) => {
                terminal = Some(Err(StreamTerminalFailure::Outcome(detail)));
                true
            }
        }
    })
    .await;
    presenter.finish_stream().await?;
    transport?;

    match terminal {
        Some(Err(StreamTerminalFailure::Io(error))) => Err(CliError::Io(error)),
        Some(Err(StreamTerminalFailure::Outcome(detail))) => Err(CliError::Reported { detail }),
        Some(Ok(())) | None => Ok(()),
    }
}

enum StreamTerminalFailure {
    Io(std::io::Error),
    Outcome(String),
}

struct CliResolvedExecute {
    validation_scope: ryeos_runtime::command::ValidationScope,
    item_ref: String,
    ref_bindings: BTreeMap<String, String>,
    product_selections: Value,
    parameters: Value,
    project_path: Option<PathBuf>,
    async_launch: bool,
    /// Capture the complete local project at admission and execute from a
    /// retained daemon-owned COW generation.
    pin_project_at_admission: bool,
    /// Resolve the caller's principal project HEAD at admission and execute
    /// from a retained daemon-owned COW generation.
    pin_current_head_at_admission: bool,
    /// Exact published project snapshot selected for immutable read-only execution.
    project_snapshot: Option<String>,
    /// Give project-backed child roots independent COW generations retained
    /// for explicit owner disposition.
    retain_child_results: bool,
    /// Exclude the operator vault from project-environment resolution.
    exclude_operator_vault: bool,
    /// `--live-project`: demand the live project (`project.intent: live`).
    live_project: bool,
    /// Typed command-dispatch intent. Validation uses the existing no-spawn
    /// execution boundary and is never inferred from item parameters.
    validate_only: bool,
    /// True when this is the `execute` command (`direct_execute_item_ref`) —
    /// the only path that streams a live execution log.
    direct_execute: bool,
    /// Streaming preference: `None` = auto (TTY-detect), `Some(true)` =
    /// `--stream` (force on), `Some(false)` = `--no-stream`/`--json` (force off).
    stream: Option<bool>,
    /// `--debug-raw`: request the debug block on the execution result.
    debug_raw: bool,
    /// Method selector for method-dispatch kinds → request `call.method`.
    call_method: Option<String>,
    /// Method args (parsed JSON) → request `call.args`.
    call_args: Option<Value>,
    /// `--state-root <path>`: runtime state-root override → request
    /// `state_root` (absolutized against the CLI's cwd).
    state_root: Option<PathBuf>,
    /// Human-facing command text with descriptor-declared sensitive fields
    /// replaced before it reaches any presenter.
    command_label: String,
}

/// Outcome of stripping a command's declared control flags from its tail.
/// Each field is a routing destination from the generic `ControlFlagBinding`
/// vocabulary; the dispatcher applies these to the request body / display.
#[cfg(test)]
type ResolvedControlFlags = ryeos_app::command_invocation::CommandInvocationControls;

fn resolve_command_for_daemon(
    rest: &[String],
    snapshot: &ryeos_app::node_config::NodeConfigSnapshot,
    command_registration_policy: &ryeos_runtime::CommandRegistrationPolicy,
    default_project: Option<&Path>,
) -> Result<CliResolvedExecute, CliError> {
    // A typed command the registry does not know but the node set aside is
    // named as set aside; every other refusal (a bad argument of a registered
    // command, a malformed registry) stays as it is.
    if let Ok(registry) =
        CommandRegistry::from_records(&snapshot.commands, command_registration_policy)
        && registry.resolve(rest).is_err()
        && let Some(command) =
            ryeos_app::node_config::set_aside_command(&snapshot.unadmitted_commands, rest)
    {
        return Err(CliError::Local {
            detail: command.set_aside_text(),
            fix: command.fix(),
        });
    }
    resolve_command_for_daemon_with_commands(
        rest,
        &snapshot.commands,
        command_registration_policy,
        default_project,
    )
}

fn resolve_command_for_daemon_with_commands(
    rest: &[String],
    commands: &[CommandDef],
    policy: &ryeos_runtime::CommandRegistrationPolicy,
    default_project: Option<&Path>,
) -> Result<CliResolvedExecute, CliError> {
    let registry =
        CommandRegistry::from_records(commands, policy).map_err(|error| CliError::Local {
            detail: format!("load verified node commands: {error:#}"),
            fix: crate::error::fix::NODE.into(),
        })?;
    let matched = registry.resolve(rest).map_err(|error| CliError::Local {
        detail: error.to_string(),
        fix: "run `ryeos help` to see the commands this node serves".into(),
    })?;
    let command_label = command_display_label(rest, &matched);
    let cwd =
        std::env::current_dir().map_err(|e| CliError::ProjectResolution(format!("cwd: {e}")))?;
    let compiled = ryeos_app::command_invocation::compile_command_invocation(
        &matched.command,
        &rest[matched.consumed..],
        &Value::Null,
        default_project,
        Some(&cwd),
        load_command_input,
    )
    .map_err(|error| {
        command_compilation_error(relabel_invoked_command(
            error,
            &matched.command,
            &rest[..matched.consumed],
        ))
    })?;
    let control = compiled.controls;
    Ok(CliResolvedExecute {
        item_ref: compiled.item_ref,
        ref_bindings: control.ref_bindings,
        product_selections: control
            .product_selections
            .unwrap_or_else(|| serde_json::json!([])),
        parameters: compiled.parameters,
        project_path: compiled.project_path,
        async_launch: control.async_launch,
        pin_project_at_admission: control.pin_project_at_admission,
        pin_current_head_at_admission: control.pin_current_head_at_admission,
        project_snapshot: control.project_snapshot,
        retain_child_results: control.retain_child_results,
        exclude_operator_vault: control.exclude_operator_vault,
        live_project: control.live_project,
        validate_only: compiled.validate_only,
        validation_scope: control.validation_scope,
        direct_execute: compiled.direct_execute,
        stream: control.stream,
        debug_raw: control.debug_raw,
        call_method: control.call_method,
        call_args: control.call_args,
        state_root: control.state_root.map(PathBuf::from),
        command_label,
    })
}

/// Binder errors name the descriptor's canonical tokens (`s`); show the
/// tokens the caller actually typed (`sign`) instead.
fn relabel_invoked_command(
    error: ryeos_app::command_invocation::CommandProjectPolicyError,
    command: &CommandDef,
    invoked: &[String],
) -> ryeos_app::command_invocation::CommandProjectPolicyError {
    use ryeos_app::command_invocation::CommandProjectPolicyError;
    let canonical = format!("{:?}", command.tokens.join(" "));
    let typed = format!("{:?}", invoked.join(" "));
    match error {
        CommandProjectPolicyError::Invalid(detail) => {
            CommandProjectPolicyError::Invalid(detail.replace(&canonical, &typed))
        }
        other => other,
    }
}

fn command_compilation_error(
    error: ryeos_app::command_invocation::CommandProjectPolicyError,
) -> CliError {
    use ryeos_app::command_invocation::CommandProjectPolicyError;
    match error {
        CommandProjectPolicyError::Invalid(detail) => CliError::ProjectResolution(detail),
        CommandProjectPolicyError::ProjectRequired(detail) => CliError::ProjectRequired(detail),
        refusal @ CommandProjectPolicyError::ItemKindMismatch { .. } => CliError::Local {
            detail: refusal.to_string(),
            fix: crate::error::fix::BUNDLE.into(),
        },
    }
}

fn load_command_input(source: &str) -> Result<Value, String> {
    crate::arg_bind::parse_input_arg(&["--input".into(), source.into()])
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing input source".into())
}

fn command_display_label(tokens: &[String], matched: &ryeos_runtime::MatchedCommand) -> String {
    if matched.command.sensitive_fields.is_empty() {
        return tokens.join(" ");
    }

    let sensitive = matched
        .command
        .sensitive_fields
        .iter()
        .map(|field| field.replace('-', "_"))
        .collect::<std::collections::BTreeSet<_>>();
    let mut tail = tokens[matched.consumed..].to_vec();
    let mut supplied_fields = std::collections::BTreeSet::new();
    let mut positional_indices = Vec::new();
    let mut index = 0;
    while index < tail.len() {
        let token = tail[index].clone();
        let Some(flag) = token.strip_prefix("--") else {
            positional_indices.push(index);
            index += 1;
            continue;
        };
        if flag.is_empty() {
            index += 1;
            continue;
        }
        if let Some((name, _)) = flag.split_once('=') {
            let field = name.replace('-', "_");
            supplied_fields.insert(field.clone());
            if sensitive.contains(&field) {
                tail[index] = format!("--{name}=<redacted>");
            }
            index += 1;
            continue;
        }

        let field = flag.replace('-', "_");
        supplied_fields.insert(field.clone());
        if index + 1 < tail.len() && !tail[index + 1].starts_with("--") {
            if sensitive.contains(&field) {
                tail[index + 1] = "<redacted>".to_string();
            }
            index += 2;
        } else {
            index += 1;
        }
    }

    if let Some(form) = matched.command.forms.iter().find(|form| {
        form.slots
            .iter()
            .filter(|slot| !supplied_fields.contains(&slot.field.replace('-', "_")))
            .count()
            == positional_indices.len()
    }) {
        let positional_slots = form
            .slots
            .iter()
            .filter(|slot| !supplied_fields.contains(&slot.field.replace('-', "_")));
        for (slot, index) in positional_slots.zip(positional_indices) {
            if sensitive.contains(&slot.field.replace('-', "_")) {
                tail[index] = "<redacted>".to_string();
            }
        }
    }

    let mut display = tokens[..matched.consumed].to_vec();
    display.extend(tail);
    display.join(" ")
}

/// Strip a command's DECLARED control flags (`command.control_flags`) from the
/// tail and route each into [`ResolvedControlFlags`] per its generic
/// `ControlFlagBinding`. No flag spellings or destinations are hardcoded — the
/// command data names the flags and the runtime knows only the binding
/// vocabulary. Presence flags accept `--flag`, `--flag=true`, `--flag=false`;
/// value flags take `--flag value` or `--flag=v`.
#[cfg(test)]
fn strip_declared_control_flags(
    tail: &mut Vec<String>,
    declared: &[ryeos_runtime::CommandControlFlag],
) -> Result<ResolvedControlFlags, CliError> {
    ryeos_app::command_invocation::strip_declared_control_flags(tail, declared).map_err(|detail| {
        CliError::Local {
            detail,
            fix: crate::error::fix::USAGE.into(),
        }
    })
}

fn bind_command_parameters_for_daemon(
    tail: &[String],
    command: &CommandDef,
) -> Result<Value, CliError> {
    let direct_command;
    let command = if matches!(
        command.dispatch,
        CommandDispatch::DirectExecuteItemRef { .. }
    ) {
        direct_command = CommandDef {
            forms: Vec::new(),
            ..command.clone()
        };
        &direct_command
    } else {
        command
    };
    ryeos_app::command_invocation::bind_command_input(
        command,
        tail,
        &Value::Null,
        &load_command_input,
    )
    .map_err(CliError::ProjectResolution)
}

/// Bind only project-control fields in place. Offline dispatch shares this
/// owner so project resolution never round-trips already typed parameters
/// through argv (which loses numeric/default/structured value identity).
pub(crate) fn apply_project_policy(
    command: &CommandDef,
    parameters: &mut Value,
    default_project: Option<&Path>,
) -> Result<Option<PathBuf>, CliError> {
    let cwd =
        std::env::current_dir().map_err(|e| CliError::ProjectResolution(format!("cwd: {e}")))?;
    ryeos_app::command_invocation::apply_project_policy(command, parameters, default_project, &cwd)
        .map_err(|error| {
            match error {
            ryeos_app::command_invocation::CommandProjectPolicyError::Invalid(detail) => {
                CliError::ProjectResolution(detail)
            }
            ryeos_app::command_invocation::CommandProjectPolicyError::ProjectRequired(detail) => {
                CliError::ProjectRequired(detail)
            }
            refusal @ ryeos_app::command_invocation::CommandProjectPolicyError::ItemKindMismatch {
                ..
            } => CliError::Local {
                detail: refusal.to_string(),
                fix: crate::error::fix::BUNDLE.into(),
            },
        }
        })
}

/// Remove `-p`/`--project`/`--project=…`/`-p=…`/`--no-project` (and the value
/// following the bare `-p`/`--project` form) from a command tail. Used for
/// commands that take no project, so a project selector placed after the verb
/// is accepted and dropped rather than leaking to the handler.
#[cfg(test)]
fn strip_project_control_flags(tail: &[String]) -> Vec<String> {
    ryeos_app::command_invocation::strip_project_control_flags(tail)
}

/// How long the CLI keeps reissuing a request the daemon refused as
/// `process_creation_busy`. Matches the control-plane request bound.
const PROCESS_CREATION_BUSY_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// Bounds on a daemon-supplied retry hint.
const PROCESS_CREATION_BUSY_MIN_WAIT: std::time::Duration = std::time::Duration::from_millis(50);
const PROCESS_CREATION_BUSY_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The wait before reissuing a request the daemon refused with the typed
/// `process_creation_busy` 503. The daemon raises that refusal only before it
/// admits the request, so nothing ran and reissuing the same request is safe.
/// Returns `None` for any other failure, a refusal not marked retryable, or a
/// wait that does not fit in what is left of the retry budget.
fn process_creation_busy_wait(
    error: &crate::error::CliDispatchError,
    remaining: std::time::Duration,
) -> Option<std::time::Duration> {
    let crate::error::CliDispatchError::Transport(crate::error::CliTransportError::HttpError {
        status: 503,
        body,
    }) = error
    else {
        return None;
    };
    let body: Value = serde_json::from_str(body).ok()?;
    if body.get("code").and_then(Value::as_str) != Some("process_creation_busy")
        || body.get("retryable").and_then(Value::as_bool) != Some(true)
    {
        return None;
    }
    let wait = body
        .get("retry_after_ms")
        .and_then(Value::as_u64)
        .map_or(
            PROCESS_CREATION_BUSY_MIN_WAIT,
            std::time::Duration::from_millis,
        )
        .clamp(
            PROCESS_CREATION_BUSY_MIN_WAIT,
            PROCESS_CREATION_BUSY_MAX_WAIT,
        );
    (wait < remaining).then_some(wait)
}

/// Execute one node service on the running daemon over the buffered
/// `/execute` route, returning its authored result.
pub(crate) async fn execute_service(
    app_root: &std::path::Path,
    item_ref: &str,
    parameters: Value,
) -> Result<Value, CliError> {
    let body = serde_json::json!({
        "item_ref": item_ref,
        "ref_bindings": {},
        "product_selections": [],
        "parameters": parameters,
        "parameter_encoding": "command",
        "validate_only": false,
        "execution_policy": execution_policy_value_with_snapshot(
            false, false, false, false, None, false, false, false, None,
        ),
    });
    let payload = post_to_daemon(app_root, "/execute", &body, |_| Ok(())).await?;
    if let Some(detail) = crate::tty::structured_result_failure(&payload) {
        return Err(CliError::Reported { detail });
    }
    Ok(payload.get("result").cloned().unwrap_or(payload))
}

/// POST a JSON body to a daemon execute route and return the response.
///
/// A typed `process_creation_busy` refusal is reissued, freshly signed, within
/// [`PROCESS_CREATION_BUSY_RETRY_BUDGET`]; `on_busy_wait` reports each wait.
/// Every other failure is returned at once.
async fn post_to_daemon(
    app_root: &std::path::Path,
    route_path: &str,
    body: &Value,
    mut on_busy_wait: impl FnMut(std::time::Duration) -> Result<(), CliError>,
) -> Result<Value, CliError> {
    crate::daemon_preflight::lifecycle_preflight(app_root).await?;
    let daemon_url = crate::transport::http::resolve_daemon_url(app_root).await?;
    let signer = crate::transport::signing::Signer::resolve(app_root)?;

    // Discover the daemon's principal_id at the exact validated base URL.
    // Discovery and signed dispatch both refuse redirects.
    let discovered = crate::transport::discovery::discover_audience(&daemon_url).await?;

    let body_bytes = serde_json::to_vec(body).expect("infallible: Value serialization");
    let url = format!("{}{}", discovered.base_url, route_path);
    let retry_until = std::time::Instant::now() + PROCESS_CREATION_BUSY_RETRY_BUDGET;
    let over_socket = crate::transport::socket::selected()?;
    loop {
        // Each attempt carries its own nonce and timestamp.
        let headers = signer.sign("POST", route_path, &body_bytes, &discovered.principal_id)?;
        let sent = if over_socket {
            crate::transport::socket::post_json(app_root, route_path, &headers, &body_bytes).await
        } else {
            crate::transport::http::post_json(&url, &headers, &body_bytes).await
        };
        match sent {
            Ok(payload) => return Ok(payload),
            Err(error) => {
                let remaining = retry_until.saturating_duration_since(std::time::Instant::now());
                let Some(wait) = process_creation_busy_wait(&error, remaining) else {
                    return Err(error.into());
                };
                on_busy_wait(wait)?;
                tokio::time::sleep(wait).await;
            }
        }
    }
}

/// Timeline responses from `service:threads/timeline` on the node, signed as
/// the operator.
struct NodeTimelineSource {
    signer: std::sync::Arc<crate::transport::signing::Signer>,
    base_url: String,
    audience: String,
}

impl crate::exec_stream::TimelineSource for NodeTimelineSource {
    fn fetch(
        &self,
        chain_root_id: &str,
        since: Option<i64>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, String>> + Send + '_>>
    {
        let mut parameters = serde_json::json!({ "chain_root_id": chain_root_id });
        if let Some(since) = since {
            parameters["since_chain_seq"] = Value::from(since);
        }
        Box::pin(async move {
            crate::client_handlers::call_timeline_service(
                &self.signer,
                &self.base_url,
                &self.audience,
                parameters,
            )
            .await
            .map_err(|error| error.to_string())
        })
    }
}

/// POST to the gateway `/execute/stream`, render the live execution log to
/// stdout, then (on success) fetch and print the final thread result so the
/// terminal path keeps parity with `/execute`. Same signing/audience flow as
/// [`post_to_daemon`]. Returns a non-zero error on a failing/errored run.
async fn post_to_daemon_streaming(
    app_root: &std::path::Path,
    body: &Value,
    command_tokens: &[String],
    mut presenter: Presenter,
) -> Result<(), CliError> {
    use crate::exec_stream::StreamOutcome;

    crate::daemon_preflight::lifecycle_preflight(app_root).await?;
    let daemon_url = crate::transport::http::resolve_daemon_url(app_root).await?;
    let signer = std::sync::Arc::new(crate::transport::signing::Signer::resolve(app_root)?);
    let discovered = crate::transport::discovery::discover_audience(&daemon_url).await?;

    // The run's timeline comes from the node's own projection of the chain, so
    // the plain stream prints entries and their state changes, not raw events.
    presenter.attach_timeline(std::sync::Arc::new(NodeTimelineSource {
        signer: signer.clone(),
        base_url: discovered.base_url.clone(),
        audience: discovered.principal_id.clone(),
    }));

    let route_path = "/execute/stream";
    let body_bytes = serde_json::to_vec(body).expect("infallible: Value serialization");
    let headers = signer.sign("POST", route_path, &body_bytes, &discovered.principal_id)?;
    let url = format!("{}{route_path}", discovered.base_url);

    // Track the explicit terminal outcome: `Some(Ok)` success, `Some(Err)`
    // failure, `None` means the stream ended without any terminal event.
    let mut terminal: Option<Result<(), StreamTerminalFailure>> = None;
    let mut thread_id: Option<String> = None;
    let command_label = command_tokens.join(" ");
    presenter.stream_with_previous(
        if command_label.trim().is_empty() {
            "execute"
        } else {
            command_label.as_str()
        },
        0,
    )?;
    let transport =
        crate::transport::http::post_json_streaming(&url, &headers, &body_bytes, |ev| {
            if ev.event == "stream_started"
                && let Ok(v) = serde_json::from_str::<Value>(&ev.data)
            {
                thread_id = v
                    .get("thread_id")
                    .and_then(|t| t.as_str())
                    .map(String::from);
            }
            let outcome = match presenter.stream_event(ev) {
                Ok(outcome) => outcome,
                Err(err) => {
                    terminal = Some(Err(StreamTerminalFailure::Io(err)));
                    return true;
                }
            };
            match outcome {
                StreamOutcome::Continue => false,
                StreamOutcome::Done => {
                    terminal = Some(Ok(()));
                    true
                }
                StreamOutcome::Failed(detail) => {
                    terminal = Some(Err(StreamTerminalFailure::Outcome(detail)));
                    true
                }
            }
        })
        .await;
    presenter.finish_stream().await?;
    transport?;

    match terminal {
        Some(Err(StreamTerminalFailure::Io(error))) => return Err(CliError::Io(error)),
        Some(Err(StreamTerminalFailure::Outcome(detail))) => {
            return Err(CliError::Reported { detail });
        }
        None => {
            return Err(CliError::Local {
                detail: "execute stream ended before a terminal event".into(),
                fix: "the run may still be going: follow it with `ryeos thread tail` and the thread printed above".into(),
            });
        }
        Some(Ok(())) => {}
    }

    // Parity with `/execute`: print the final result after a successful run.
    // Missing thread_id or a failed fetch is an error, not a silent exit-0.
    let tid = thread_id.ok_or_else(|| CliError::Local {
        detail: "execute stream completed but stream_started carried no thread_id".into(),
        fix: crate::error::fix::BUG.into(),
    })?;
    let result_path = format!("/threads/{tid}");
    let headers = signer.sign("GET", &result_path, &[], &discovered.principal_id)?;
    let url = format!("{}{result_path}", discovered.base_url);
    let payload = crate::transport::http::get_json(&url, &headers)
        .await
        .map_err(|e| CliError::ResultFetchLost {
            detail: format!(
                "execute stream completed but final result fetch failed for {tid}: {e}"
            ),
            fix: format!("the run finished: see its record with `ryeos thread tail {tid}`"),
        })?;
    print_result(
        thread_get_payload_to_execute_result(payload),
        &mut presenter,
        command_tokens,
        0,
    )?;
    Ok(())
}

/// Normalize a `GET /threads/{id}` payload into the `/execute` result envelope
/// (`{ "result": { outcome_code, result, error, artifacts } }`) so the streamed
/// TTY path prints the same shape `/execute` does — including `artifacts`, which
/// `threads.get` returns as a sibling of `result` (a `ThreadResultRecord`).
fn thread_get_payload_to_execute_result(payload: Value) -> Value {
    let result = payload.get("result").cloned().unwrap_or(Value::Null);
    let artifacts = payload
        .get("artifacts")
        .cloned()
        .unwrap_or_else(|| Value::Array(vec![]));
    serde_json::json!({
        "result": {
            "outcome_code": result.get("outcome_code").cloned().unwrap_or(Value::Null),
            "result": result.get("result").cloned().unwrap_or(Value::Null),
            "error": result.get("error").cloned().unwrap_or(Value::Null),
            "artifacts": artifacts,
        }
    })
}

fn print_result(
    mut payload: serde_json::Value,
    presenter: &mut Presenter,
    command_tokens: &[String],
    previous_lines: usize,
) -> Result<(), CliError> {
    surface_continuation_identity(&mut payload);
    let command = command_tokens.join(" ");
    let machine_failure = crate::tty::structured_result_failure(&payload);
    match presenter.structured_result(&command, &payload, previous_lines)? {
        crate::presenter::StructuredPresentation::Rendered => return Ok(()),
        crate::presenter::StructuredPresentation::Failed(detail) => {
            return Err(CliError::Local {
                detail,
                fix: crate::error::fix::RESULT.into(),
            });
        }
        crate::presenter::StructuredPresentation::Machine => {}
    }

    // A state-root override echoes both roots as top-level `execution`
    // diagnostics; surface them on stderr so stdout stays the bare result
    // for scripts.
    if let Some(execution) = payload.get("execution")
        && let (Some(source), Some(state)) = (
            execution.get("source_root").and_then(|v| v.as_str()),
            execution.get("state_root").and_then(|v| v.as_str()),
        )
    {
        crate::tty::write_machine_diagnostics(&[
            format!("source_root: {source}"),
            format!("state_root:  {state}"),
        ])?;
    }
    let result = payload.get("result").cloned().unwrap_or(payload);
    crate::tty::write_json(&result)?;
    match machine_failure {
        Some(detail) => Err(CliError::Reported { detail }),
        None => Ok(()),
    }
}

/// `/execute` returns durable thread identity beside the authored result. The
/// plain CLI normally unwraps that result for script-friendly output, but doing
/// so for a continued segment would discard the only exact way to follow its
/// successor. Copy only the continuation coordinates into the displayed result;
/// they remain presentation evidence and never enter execution/effect records.
fn surface_continuation_identity(payload: &mut Value) {
    let Some((is_continued, thread_id, chain_root_id, successor_thread_id)) = payload
        .get("thread")
        .and_then(Value::as_object)
        .map(|thread| {
            (
                thread.get("status").and_then(Value::as_str) == Some("continued"),
                thread.get("thread_id").cloned(),
                thread.get("chain_root_id").cloned(),
                thread
                    .get("successor_thread_id")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            )
        })
    else {
        return;
    };
    if !is_continued {
        return;
    }

    let Some(result) = payload.get_mut("result").and_then(Value::as_object_mut) else {
        return;
    };
    if let Some(thread_id) = thread_id {
        result.insert("thread_id".to_string(), thread_id);
    }
    if let Some(chain_root_id) = chain_root_id {
        result.insert("chain_root_id".to_string(), chain_root_id);
    }
    if let Some(successor_thread_id) = successor_thread_id {
        result.insert(
            "successor_thread_id".to_string(),
            Value::String(successor_thread_id),
        );
    }
}

/// The engine's one app-root resolution (see `ryeos_engine::roots::app_root`).
fn discover_app_root() -> PathBuf {
    ryeos_engine::roots::app_root().expect("could not determine XDG data directory")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;
    use ryeos_runtime::CommandArgumentKind;

    fn http_refusal(status: u16, body: Value) -> crate::error::CliDispatchError {
        crate::error::CliDispatchError::Transport(crate::error::CliTransportError::HttpError {
            status,
            body: body.to_string(),
        })
    }

    #[test]
    fn busy_refusal_is_retried_within_budget() {
        let refusal = http_refusal(
            503,
            serde_json::json!({
                "code": "process_creation_busy",
                "error": "process creation is busy; retry after 250 ms",
                "retryable": true,
                "retry_after_ms": 250,
            }),
        );
        assert_eq!(
            process_creation_busy_wait(&refusal, std::time::Duration::from_secs(30)),
            Some(std::time::Duration::from_millis(250))
        );
        // The wait must fit in what is left of the budget.
        assert_eq!(
            process_creation_busy_wait(&refusal, std::time::Duration::from_millis(100)),
            None
        );
        // A hint outside the bounds is clamped.
        let unbounded = http_refusal(
            503,
            serde_json::json!({
                "code": "process_creation_busy",
                "retryable": true,
                "retry_after_ms": 3_600_000,
            }),
        );
        assert_eq!(
            process_creation_busy_wait(&unbounded, std::time::Duration::from_secs(30)),
            Some(PROCESS_CREATION_BUSY_MAX_WAIT)
        );
    }

    #[test]
    fn other_refusals_are_not_retried() {
        let budget = std::time::Duration::from_secs(30);
        for refusal in [
            // Another bounded-resource refusal.
            http_refusal(
                503,
                serde_json::json!({"code": "service_unavailable", "retryable": true}),
            ),
            // Not marked retryable by the daemon.
            http_refusal(
                503,
                serde_json::json!({"code": "process_creation_busy", "retryable": false}),
            ),
            // The code under another status is not the typed refusal.
            http_refusal(
                500,
                serde_json::json!({"code": "process_creation_busy", "retryable": true}),
            ),
            crate::error::CliDispatchError::Transport(crate::error::CliTransportError::HttpError {
                status: 503,
                body: "not json".to_string(),
            }),
            crate::error::CliDispatchError::Transport(
                crate::error::CliTransportError::Unreachable {
                    bind: "127.0.0.1:1".to_string(),
                    detail: "refused".to_string(),
                },
            ),
        ] {
            assert_eq!(
                process_creation_busy_wait(&refusal, budget),
                None,
                "{refusal}"
            );
        }
    }

    #[test]
    fn no_project_is_a_global_selector_before_the_command() {
        let cli = Cli::try_parse_from(["ryeos", "--no-project", "execute", "service:node/status"])
            .expect("global --no-project should parse before the command");
        assert!(cli.no_project);
        assert_eq!(cli.rest, s(&["execute", "service:node/status"]));
        assert_eq!(
            rest_with_global_no_project(&cli.rest, cli.no_project),
            s(&["execute", "service:node/status", "--no-project"])
        );
    }

    #[test]
    fn global_no_project_does_not_duplicate_trailing_selector() {
        assert_eq!(
            rest_with_global_no_project(&s(&["execute", "item:x", "--no-project"]), true),
            s(&["execute", "item:x", "--no-project"])
        );
    }

    #[test]
    fn direct_execute_streaming_is_project_agnostic_and_respects_typed_controls() {
        // Project selection is deliberately absent from this decision: both
        // project-backed and projectless direct execution use the same live
        // route when the execution controls permit it.
        assert!(should_stream_direct_execute(
            true, false, false, false, true
        ));
        assert!(!should_stream_direct_execute(
            false, false, false, false, true
        ));
        assert!(!should_stream_direct_execute(
            true, true, false, false, true
        ));
        assert!(!should_stream_direct_execute(
            true, false, true, false, true
        ));
        assert!(!should_stream_direct_execute(
            true, false, false, true, true
        ));
        assert!(!should_stream_direct_execute(
            true, false, false, false, false
        ));
    }

    #[test]
    fn accepted_launch_reports_coordinate_only_for_uncertain_delivery() {
        use crate::error::{CliDispatchError, CliTransportError};

        assert!(accepted_launch_delivery_is_uncertain(&CliError::Dispatch(
            CliDispatchError::Transport(CliTransportError::Unreachable {
                bind: "http://127.0.0.1:7400/execute/launch".to_string(),
                detail: "connection closed".to_string(),
            })
        )));
        assert!(accepted_launch_delivery_is_uncertain(&CliError::Dispatch(
            CliDispatchError::Transport(CliTransportError::BodyDecode {
                detail: "empty body".to_string(),
            })
        )));
        for status in [408, 500, 504] {
            assert!(accepted_launch_delivery_is_uncertain(&CliError::Dispatch(
                CliDispatchError::Transport(CliTransportError::HttpError {
                    status,
                    body: "uncertain".to_string(),
                })
            )));
        }
        assert!(!accepted_launch_delivery_is_uncertain(&CliError::Dispatch(
            CliDispatchError::Transport(CliTransportError::HttpError {
                status: 400,
                body: "refused".to_string(),
            })
        )));
        assert!(!accepted_launch_delivery_is_uncertain(&CliError::Local {
            detail: "request never submitted".to_string(),
            fix: "".into(),
        }));
    }

    #[test]
    fn continued_plain_result_retains_exact_chain_coordinates() {
        let mut payload = serde_json::json!({
            "thread": {
                "thread_id": "T-root",
                "chain_root_id": "T-root",
                "status": "continued",
                "successor_thread_id": "T-successor"
            },
            "result": {
                "success": false,
                "status": "continued",
                "result": null
            }
        });

        surface_continuation_identity(&mut payload);

        assert_eq!(
            payload.pointer("/result/thread_id"),
            Some(&serde_json::json!("T-root"))
        );
        assert_eq!(
            payload.pointer("/result/chain_root_id"),
            Some(&serde_json::json!("T-root"))
        );
        assert_eq!(
            payload.pointer("/result/successor_thread_id"),
            Some(&serde_json::json!("T-successor"))
        );
        assert_eq!(
            payload.pointer("/result/status"),
            Some(&serde_json::json!("continued"))
        );
    }

    #[test]
    fn ordinary_terminal_result_is_not_given_execution_identity() {
        let mut payload = serde_json::json!({
            "thread": {
                "thread_id": "T-complete",
                "chain_root_id": "T-complete",
                "status": "completed",
                "successor_thread_id": null
            },
            "result": {"answer": 42}
        });

        let original = payload.clone();
        surface_continuation_identity(&mut payload);
        assert_eq!(payload, original);
    }

    #[test]
    fn plain_output_flags_force_plain_tty_presentation() {
        assert!(plain_output_flag_is_on("--json"));
        assert!(plain_output_flag_is_on("--json=true"));
        assert!(plain_output_flag_is_on("--no-stream"));
        assert!(plain_output_flag_is_on("--raw"));
        assert!(plain_output_flag_is_on("--plain"));
        assert!(plain_output_flag_is_on("--no-tty"));
        assert!(!plain_output_flag_is_on("--json=false"));
        assert!(!plain_output_flag_is_on("--stream"));
        assert!(!plain_output_flag_is_on("value"));
    }

    #[test]
    fn strip_execute_control_flags_parses_stream_prefs() {
        let cf = execute_control_flags();
        let mut tail = vec![
            "item:x".to_string(),
            "--async".to_string(),
            "--retain-child-results".to_string(),
            "--no-operator-vault".to_string(),
            "--no-stream".to_string(),
            "--keep".to_string(),
        ];
        let flags = strip_declared_control_flags(&mut tail, &cf).unwrap();
        assert!(flags.async_launch);
        assert!(flags.retain_child_results);
        assert!(flags.exclude_operator_vault);
        assert_eq!(flags.stream, Some(false));
        // Non-control tokens survive untouched.
        assert_eq!(tail, vec!["item:x".to_string(), "--keep".to_string()]);

        // --json is an alias for force-off.
        let mut json_tail = vec!["--json".to_string()];
        assert_eq!(
            strip_declared_control_flags(&mut json_tail, &cf)
                .unwrap()
                .stream,
            Some(false)
        );

        // --stream forces on.
        let mut stream_tail = vec!["--stream".to_string()];
        assert_eq!(
            strip_declared_control_flags(&mut stream_tail, &cf)
                .unwrap()
                .stream,
            Some(true)
        );

        // Undeclared flags pass through untouched; nothing set.
        let mut plain = vec!["--other".to_string()];
        let flags = strip_declared_control_flags(&mut plain, &cf).unwrap();
        assert_eq!(flags.stream, None);
        assert!(!flags.async_launch);
        assert_eq!(plain, vec!["--other".to_string()]);

        // Conflicting flags error.
        let mut conflict = vec!["--stream".to_string(), "--no-stream".to_string()];
        assert!(strip_declared_control_flags(&mut conflict, &cf).is_err());

        // Value flags route to call.method / call.args (both `--flag value`
        // and `--flag=value` forms).
        let mut method_tail = vec![
            "knowledge:notes".to_string(),
            "--method".to_string(),
            "query".to_string(),
            "--args".to_string(),
            r#"{"query":"needle"}"#.to_string(),
        ];
        let flags = strip_declared_control_flags(&mut method_tail, &cf).unwrap();
        assert_eq!(flags.call_method.as_deref(), Some("query"));
        assert_eq!(
            flags.call_args,
            Some(serde_json::json!({"query": "needle"}))
        );
        assert_eq!(method_tail, vec!["knowledge:notes".to_string()]);

        // A value flag with no value is an error.
        let mut dangling = vec!["--method".to_string()];
        assert!(strip_declared_control_flags(&mut dangling, &cf).is_err());

        // Malformed JSON for --args is an error.
        let mut bad_args = vec!["--args".to_string(), "not-json".to_string()];
        assert!(strip_declared_control_flags(&mut bad_args, &cf).is_err());
    }

    #[test]
    fn thread_get_payload_normalizes_to_execute_result_shape() {
        let threads_get = serde_json::json!({
            "thread": {"thread_id": "T-1"},
            "result": {
                "outcome_code": "success",
                "result": {"text": "hi"},
                "error": null,
                "metadata": {}
            },
            "artifacts": [{"uri": "cas://x"}],
            "facets": []
        });
        let normalized = thread_get_payload_to_execute_result(threads_get);
        let result = normalized.get("result").expect("result envelope");
        assert_eq!(result.get("outcome_code").unwrap(), "success");
        assert_eq!(
            result.get("result").unwrap(),
            &serde_json::json!({"text": "hi"})
        );
        // artifacts (a sibling in threads.get) are carried into the envelope.
        assert_eq!(
            result.get("artifacts").unwrap(),
            &serde_json::json!([{"uri": "cas://x"}])
        );
        assert!(result.get("error").unwrap().is_null());
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    fn command(
        tokens: &[&str],
        forms: Vec<Vec<(&str, CommandArgumentKind)>>,
        project_resolution: CommandProjectResolution,
    ) -> CommandDef {
        CommandDef {
            name: tokens.join("-"),
            tokens: s(tokens),
            description: String::new(),
            aliases: Vec::new(),
            help: None,
            arguments: Vec::new(),
            forms: forms
                .into_iter()
                .map(|slots| ryeos_runtime::CommandArgumentForm {
                    slots: slots
                        .into_iter()
                        .map(|(field, matcher)| ryeos_runtime::CommandArgumentSlot {
                            field: field.to_string(),
                            matcher,
                        })
                        .collect(),
                })
                .collect(),
            sensitive_fields: Vec::new(),
            defaults: Default::default(),
            parameter_binding: None,
            control_flags: Vec::new(),
            project: Some(ryeos_runtime::CommandProjectPolicy {
                resolution: project_resolution,
                default: ryeos_runtime::CommandProjectDefault::None,
                no_project_flag: false,
                request_project_path: false,
                pin_at_admission: false,
                bind_parameter: None,
                bind_no_project_parameter: None,
            }),
            dispatch: ryeos_runtime::CommandDispatch::ExecuteRef {
                execute: "tool:test/command".into(),
                availability: ryeos_runtime::CommandAvailability::Auto,
            },
            source_file: PathBuf::new(),
            provenance: ryeos_runtime::CommandProvenance::default(),
        }
    }

    /// Guard: `--input` must NOT short-circuit binding unless the
    /// command's parameter_binding declares an input flag. The old
    /// offline path honored it unconditionally; both paths now share
    /// `arg_bind::bind_declared_shortcuts`, which is descriptor-gated.
    #[test]
    fn undeclared_input_flag_does_not_short_circuit_binding() {
        let cmd = command(&["custom"], vec![], CommandProjectResolution::None);
        assert!(cmd.parameter_binding.is_none());
        let tail = s(&["--input", "/nonexistent/params.json"]);
        let result = crate::arg_bind::bind_declared_shortcuts(&tail, &cmd)
            .expect("undeclared --input must not be parsed at all");
        assert!(
            result.is_none(),
            "--input short-circuited without a declared input flag"
        );
    }

    #[test]
    fn declared_input_overlays_positional_identity_slots() {
        let mut cmd = command(
            &["worker", "command"],
            vec![vec![
                ("session_id", CommandArgumentKind::String),
                ("idempotency_key", CommandArgumentKind::String),
                ("route_id", CommandArgumentKind::String),
            ]],
            CommandProjectResolution::None,
        );
        cmd.parameter_binding = Some(ryeos_runtime::CommandParameterBinding {
            mode: ryeos_runtime::CommandParameterBindingMode::TailObject,
            input_flag: Some("input".into()),
            single_json_object_arg: true,
            flag_key_normalization: ryeos_runtime::FlagKeyNormalization::HyphenToUnderscore,
        });
        let tail = s(&[
            "T-one",
            "command-one",
            "session.start",
            "--input",
            r#"{"payload":{}}"#,
        ]);

        let bound = crate::arg_bind::bind_declared_shortcuts(&tail, &cmd)
            .expect("declared input binding")
            .expect("declared input shortcut");
        assert_eq!(bound["session_id"], "T-one");
        assert_eq!(bound["idempotency_key"], "command-one");
        assert_eq!(bound["route_id"], "session.start");
        assert_eq!(bound["payload"], serde_json::json!({}));
        assert!(bound.get("input").is_none());
        assert!(bound.get("_args").is_none());
    }

    #[test]
    fn strip_project_control_flags_removes_all_forms() {
        // bare `-p`/`--project` consume their following value
        assert_eq!(
            super::strip_project_control_flags(&s(&["-p", "/proj", "extra"])),
            s(&["extra"])
        );
        assert!(super::strip_project_control_flags(&s(&["--project", "/proj"])).is_empty());
        // `=` forms and `--no-project` are bare; other tokens pass through
        assert_eq!(
            super::strip_project_control_flags(&s(&[
                "--project=/p",
                "x",
                "-p=/q",
                "--no-project",
                "y"
            ])),
            s(&["x", "y"])
        );
        // trailing bare `-p` with no value
        assert!(super::strip_project_control_flags(&s(&["-p"])).is_empty());
    }

    #[test]
    fn no_project_command_strips_trailing_dash_p() {
        // A forms-empty, no-project command (e.g. `scheduler list`) must accept
        // `-p <path>` after the verb and not forward it to the handler.
        let cmd = command(
            &["scheduler", "list"],
            vec![],
            CommandProjectResolution::None,
        );
        let rest = s(&["scheduler", "list", "-p", "/data/projects/snap-track"]);
        let out = resolve_command_for_daemon_with_commands(
            &rest,
            &[cmd],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .expect("dispatch should accept -p after the verb");
        assert_eq!(out.parameters, serde_json::json!({}));
    }

    /// A shipped core command item, read the way the CLI reads it.
    fn shipped_core_command(name: &str) -> CommandDef {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/core/.ryeos/node/commands")
            .join(format!("{name}.yaml"));
        let text = std::fs::read_to_string(&path).expect("a shipped command item");
        let mut command: CommandDef = serde_yaml::from_str(&text).expect("a command item");
        command.name = name.to_owned();
        command
    }

    #[test]
    fn worker_session_evaluate_binds_its_four_slots_and_the_json_object() {
        let hash = |c: char| c.to_string().repeat(64);
        let rest = s(&[
            "worker",
            "session",
            "evaluate",
            "T-1",
            &hash('a'),
            &hash('b'),
            "tool:ryeos/core/evaluate/unchecked",
            "--input",
            r#"{"launch_id":"L-0123456789abcdef0123456789abcdef","evaluator_parameters":{"accept_unchecked":true}}"#,
        ]);
        let resolved = resolve_command_for_daemon_with_commands(
            &rest,
            &[shipped_core_command("worker-session-evaluate")],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .expect("the four positional slots and the JSON object bind");
        assert_eq!(
            resolved.item_ref,
            "service:worker-executions/start-candidate-evaluation"
        );
        assert_eq!(
            resolved.parameters,
            serde_json::json!({
                "chain_root_id": "T-1",
                "candidate_snapshot_hash": hash('a'),
                "candidate_validation_hash": hash('b'),
                "evaluator_item_ref": "tool:ryeos/core/evaluate/unchecked",
                "launch_id": "L-0123456789abcdef0123456789abcdef",
                "evaluator_parameters": {"accept_unchecked": true},
            })
        );
    }

    #[test]
    fn worker_session_qualify_binds_its_six_slots() {
        let hash = |c: char| c.to_string().repeat(64);
        let rest = s(&[
            "worker",
            "session",
            "qualify",
            "T-1",
            &hash('a'),
            &hash('b'),
            "T-eval",
            "T-eval",
            "tool:ryeos/core/evaluate/unchecked",
        ]);
        let resolved = resolve_command_for_daemon_with_commands(
            &rest,
            &[shipped_core_command("worker-session-qualify")],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .expect("the six positional slots bind");
        assert_eq!(
            resolved.item_ref,
            "service:worker-executions/qualify-candidate"
        );
        assert_eq!(
            resolved.parameters,
            serde_json::json!({
                "chain_root_id": "T-1",
                "candidate_snapshot_hash": hash('a'),
                "candidate_validation_hash": hash('b'),
                "evaluator_chain_root_id": "T-eval",
                "evaluator_terminal_thread_id": "T-eval",
                "evaluator_item_ref": "tool:ryeos/core/evaluate/unchecked",
            })
        );
    }

    #[test]
    fn worker_session_integrate_binds_its_four_slots_launch_id_and_the_shipped_wrapper() {
        let hash = |c: char| c.to_string().repeat(64);
        let rest = s(&[
            "worker",
            "session",
            "integrate",
            "T-1",
            &hash('a'),
            &hash('b'),
            &hash('c'),
            "--launch-id",
            "L-0123456789abcdef0123456789abcdef",
        ]);
        let resolved = resolve_command_for_daemon_with_commands(
            &rest,
            &[shipped_core_command("worker-session-integrate")],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .expect("the four positional slots and --launch-id bind");
        assert_eq!(
            resolved.item_ref,
            "service:worker-executions/start-candidate-integration"
        );
        assert_eq!(
            resolved.parameters,
            serde_json::json!({
                "chain_root_id": "T-1",
                "candidate_snapshot_hash": hash('a'),
                "candidate_validation_hash": hash('b'),
                "accepted_evaluation_hash": hash('c'),
                "launch_id": "L-0123456789abcdef0123456789abcdef",
                "authoring_wrapper_item_ref": "tool:ryeos/core/integrate/accept-candidate-tree",
            })
        );
    }

    #[test]
    fn projectless_form_consumes_global_no_project_before_service_payload() {
        let mut cmd = command(
            &["external-content", "capture-product"],
            vec![vec![("thread_id", CommandArgumentKind::String)]],
            CommandProjectResolution::None,
        );
        cmd.project = None;
        let rest = rest_with_global_no_project(
            &s(&["external-content", "capture-product", "T-fixture"]),
            true,
        );
        let out = resolve_command_for_daemon_with_commands(
            &rest,
            &[cmd],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .expect("intrinsically projectless command accepts the global selector");
        assert_eq!(out.parameters, serde_json::json!({"thread_id":"T-fixture"}));
    }

    #[test]
    fn projectless_policy_refuses_malformed_selector_without_mutation() {
        let mut cmd = command(&["inspect"], vec![], CommandProjectResolution::None);
        cmd.project = None;
        for value in [
            Value::Null,
            serde_json::json!("true"),
            serde_json::json!([]),
        ] {
            let mut parameters = serde_json::json!({"no_project":value,"subject":"exact"});
            let original = parameters.clone();
            assert!(apply_project_policy(&cmd, &mut parameters, None).is_err());
            assert_eq!(parameters, original);
        }
        for value in [false, true] {
            let mut parameters = serde_json::json!({"no_project":value,"subject":"exact"});
            assert_eq!(
                apply_project_policy(&cmd, &mut parameters, None).unwrap(),
                None
            );
            assert_eq!(parameters, serde_json::json!({"subject":"exact"}));
        }
    }

    /// The execute command's control flags, mirroring
    /// `bundles/core/.ryeos/node/commands/execute.yaml`. Kept in sync with that
    /// data file; both declare the same flag→binding routing.
    fn execute_control_flags() -> Vec<ryeos_runtime::CommandControlFlag> {
        use ryeos_runtime::{CommandControlFlag as F, ControlFlagBinding as B};
        vec![
            F {
                flag: "async".into(),
                help: "Accepted/background launch; returns a thread_id".into(),
                binding: B::LaunchModeAccepted,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "stream".into(),
                help: "Force the live execution stream on".into(),
                binding: B::StreamOn,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "no-stream".into(),
                help: "Print the buffered JSON result instead of streaming".into(),
                binding: B::StreamOff,
                ref_binding_name: None,
                aliases: vec!["json".into()],
            },
            F {
                flag: "debug-raw".into(),
                help: "Attach a debug block to the result".into(),
                binding: B::DebugRaw,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "pin-project".into(),
                help: "Capture the project at admission and execute from a retained COW generation"
                    .into(),
                binding: B::PinProjectAtAdmission,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "current-head".into(),
                help:
                    "Execute from the current principal project HEAD in a retained COW generation"
                        .into(),
                binding: B::PinCurrentHeadAtAdmission,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "project-snapshot".into(),
                help: "Execute an exact published snapshot read-only".into(),
                binding: B::ProjectSnapshot,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "live-project".into(),
                help: "Demand the live project; refuse a tool that cannot get it".into(),
                binding: B::LiveProject,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "retain-child-results".into(),
                help: "Retain independent private COW results for project-backed child roots"
                    .into(),
                binding: B::RetainChildResults,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "no-operator-vault".into(),
                help: "Exclude the operator vault from project-environment authority".into(),
                binding: B::ExcludeOperatorVault,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "method".into(),
                help: "Method selector for method-dispatch kinds (call.method)".into(),
                binding: B::CallMethod,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "args".into(),
                help: "Method args as a JSON object (call.args)".into(),
                binding: B::CallArgs,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "state-root".into(),
                help: "Place runtime state under an explicit path".into(),
                binding: B::StateRoot,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "ref-binding".into(),
                help: "Bind a secondary execution ref".into(),
                binding: B::RefBinding,
                ref_binding_name: None,
                aliases: vec![],
            },
            F {
                flag: "product-selections".into(),
                help: "Select admitted product witnesses with a closed typed JSON list".into(),
                binding: B::ProductSelections,
                ref_binding_name: None,
                aliases: vec![],
            },
        ]
    }

    #[test]
    fn source_observation_wire_control_keeps_normal_stream_body_unchanged() {
        let mut body =
            serde_json::json!({"item_ref": "worker:example/session", "validate_only": false});
        let ordinary = body.clone();
        insert_source_observation_scope(
            &mut body,
            ryeos_runtime::command::ValidationScope::CompleteExecution,
        );
        assert_eq!(body, ordinary);
        assert!(should_stream_direct_execute(
            true, false, false, false, true
        ));
        body["validate_only"] = serde_json::json!(true);
        insert_source_observation_scope(
            &mut body,
            ryeos_runtime::command::ValidationScope::SourceObservation,
        );
        assert_eq!(body["validation_scope"], "source_observation");
        assert!(!should_stream_direct_execute(
            true, false, true, false, true
        ));
    }

    #[test]
    fn product_selections_control_is_one_bounded_typed_json_list() {
        let controls = execute_control_flags();
        let selector = serde_json::json!([{
            "target": {"kind": "content_dependency", "binding": "environment"},
            "selection": {
                "declaration_id": "runtime",
                "witness_hash": "a".repeat(64),
                "witness_source": {"kind":"local_capture"},
                "qualification_hash": null, "remote_testimony": null,
            }
        }]);
        let encoded = serde_json::to_string(&selector).unwrap();
        let mut tail = vec!["--product-selections".to_string(), encoded];
        let flags = strip_declared_control_flags(&mut tail, &controls).unwrap();
        assert!(tail.is_empty());
        assert_eq!(flags.product_selections, Some(selector));

        for values in [
            vec!["--product-selections".to_string(), "{}".to_string()],
            vec!["--product-selections".to_string(), "not-json".to_string()],
            vec![
                "--product-selections={}".to_string(),
                "--product-selections={}".to_string(),
            ],
        ] {
            let mut values = values;
            assert!(strip_declared_control_flags(&mut values, &controls).is_err());
        }
    }

    #[test]
    fn strip_ref_bindings_requires_unique_strict_name_ref_pairs() {
        let cf = execute_control_flags();
        let mut tail = s(&[
            "--ref-binding",
            "model=directive:models/fast",
            "--ref-binding=guard_2=tool:guards/check",
        ]);
        let flags = strip_declared_control_flags(&mut tail, &cf).unwrap();
        assert!(tail.is_empty());
        assert_eq!(
            flags.ref_bindings.get("model").map(String::as_str),
            Some("directive:models/fast")
        );
        assert_eq!(
            flags.ref_bindings.get("guard_2").map(String::as_str),
            Some("tool:guards/check")
        );

        for invalid in [
            s(&[
                "--ref-binding",
                "model=tool:a",
                "--ref-binding",
                "model=tool:a",
            ]),
            s(&["--ref-binding", "Model=tool:a"]),
            s(&["--ref-binding", "model"]),
            s(&["--ref-binding", "model=not-a-ref"]),
        ] {
            let mut invalid = invalid;
            assert!(strip_declared_control_flags(&mut invalid, &cf).is_err());
        }
    }

    #[test]
    fn fixed_ref_binding_flag_routes_its_value_under_the_declared_name() {
        use ryeos_runtime::{CommandControlFlag as F, ControlFlagBinding as B};
        let controls = [F {
            flag: "environment".into(),
            help: "Select environment".into(),
            binding: B::RefBinding,
            ref_binding_name: Some("environment".into()),
            aliases: vec![],
        }];
        let mut tail = s(&[
            "profile",
            "--environment",
            "config:example/environments/default",
        ]);
        let flags = strip_declared_control_flags(&mut tail, &controls).unwrap();
        assert_eq!(tail, s(&["profile"]));
        assert_eq!(
            flags.ref_bindings.get("environment").map(String::as_str),
            Some("config:example/environments/default")
        );
    }

    fn direct_execute_command() -> CommandDef {
        CommandDef {
            name: "execute".into(),
            tokens: s(&["execute"]),
            description: "Execute an item".into(),
            aliases: Vec::new(),
            help: None,
            arguments: Vec::new(),
            forms: vec![ryeos_runtime::CommandArgumentForm {
                slots: vec![ryeos_runtime::CommandArgumentSlot {
                    field: "item_ref".into(),
                    matcher: ryeos_runtime::CommandArgumentKind::CanonicalRef,
                }],
            }],
            sensitive_fields: Vec::new(),
            defaults: Default::default(),
            parameter_binding: Some(ryeos_runtime::CommandParameterBinding {
                mode: ryeos_runtime::CommandParameterBindingMode::TailObject,
                input_flag: Some("input".into()),
                single_json_object_arg: true,
                flag_key_normalization: ryeos_runtime::FlagKeyNormalization::HyphenToUnderscore,
            }),
            control_flags: execute_control_flags(),
            project: Some(ryeos_runtime::CommandProjectPolicy {
                resolution: ryeos_runtime::CommandProjectResolution::Optional,
                default: ryeos_runtime::CommandProjectDefault::DiscoverUpwardAi,
                no_project_flag: true,
                request_project_path: true,
                pin_at_admission: false,
                bind_parameter: None,
                bind_no_project_parameter: None,
            }),
            dispatch: ryeos_runtime::CommandDispatch::DirectExecuteItemRef {
                item_ref_arg: "item_ref".into(),
                item_kinds: None,
                validate_only: false,
                availability: ryeos_runtime::CommandAvailability::Both,
            },
            source_file: PathBuf::new(),
            provenance: ryeos_runtime::CommandProvenance::default(),
        }
    }

    fn snapshot_with_set_aside(
        commands: Vec<CommandDef>,
    ) -> ryeos_app::node_config::NodeConfigSnapshot {
        ryeos_app::node_config::NodeConfigSnapshot {
            stale_bindings: Vec::new(),
            unadmitted_commands: vec![ryeos_app::node_config::UnadmittedCommand {
                bundle: "core".into(),
                item: "status".into(),
                tokens: s(&["status"]),
                required_caps: vec!["ryeos.register.command.status".into()],
                file: "status.yaml".into(),
                digest: "d".into(),
            }],
            external_execution: Vec::new(),
            runtime_snapshot_production: Vec::new(),
            guest_runtime_materialization: Vec::new(),
            runtime_snapshot_qualification: Vec::new(),
            bundles: Vec::new(),
            routes: Vec::new(),
            commands,
        }
    }

    // No admit step runs: a node started before `ryeos init` has registered
    // nothing, and the typed command is named as set aside with its repair.
    #[test]
    fn a_set_aside_command_is_named_where_the_registry_has_no_match() {
        let policy = ryeos_runtime::CommandRegistrationPolicy::default();
        let snapshot = snapshot_with_set_aside(Vec::new());
        let Err(CliError::Local { detail, fix }) =
            resolve_command_for_daemon(&s(&["status", "--json"]), &snapshot, &policy, None)
        else {
            panic!("a local refusal");
        };
        assert!(
            detail.contains("is set aside") && detail.contains("bundle `core`"),
            "{detail}"
        );
        assert!(fix.contains("ryeos.register.command.status"), "{fix}");
        let Err(CliError::Local { detail, .. }) =
            resolve_command_for_daemon(&s(&["other"]), &snapshot, &policy, None)
        else {
            panic!("a local refusal");
        };
        assert!(!detail.contains("is set aside"), "{detail}");
    }

    // A registered command that fails on its own argument is never reported
    // as set aside, even when a set-aside command has the same tokens.
    #[test]
    fn a_registered_command_with_a_bad_argument_is_not_reported_as_set_aside() {
        let policy = ryeos_runtime::CommandRegistrationPolicy::default();
        let mut registered = direct_execute_command();
        registered.name = "status".into();
        registered.tokens = s(&["status"]);
        let snapshot = snapshot_with_set_aside(vec![registered]);
        let error =
            resolve_command_for_daemon(&s(&["status", "--no-such-flag"]), &snapshot, &policy, None)
                .err()
                .expect("a bad argument is refused");
        assert!(!format!("{error:?}").contains("is set aside"), "{error:?}");
    }

    #[test]
    fn local_artifact_handler_requires_exact_registered_core_command() {
        let root = tempfile::tempdir().unwrap();
        let core = root.path().join("core");
        let expected = core.join(".ryeos/node/commands/artifact-export.yaml");
        let snapshot = ryeos_app::node_config::NodeConfigSnapshot {
            stale_bindings: Vec::new(),
            unadmitted_commands: Vec::new(),
            external_execution: Vec::new(),
            runtime_snapshot_production: Vec::new(),
            guest_runtime_materialization: Vec::new(),
            runtime_snapshot_qualification: Vec::new(),
            bundles: vec![ryeos_node_runtime::node_config_source::BundleRecord {
                name: "core".into(),
                lane: None,
                path: core,
                source_file: root.path().join("core-registration.yaml"),
            }],
            routes: Vec::new(),
            commands: Vec::new(),
        };
        let mut command = direct_execute_command();
        command.source_file = expected;
        command.provenance.origin = ryeos_runtime::CommandOrigin::InstalledBundle;
        authorize_exact_core_client_handler(&command, &snapshot, "artifact-export.yaml").unwrap();

        command.provenance.origin = ryeos_runtime::CommandOrigin::SourceLocal;
        assert!(
            authorize_exact_core_client_handler(&command, &snapshot, "artifact-export.yaml")
                .is_err()
        );
        command.provenance.origin = ryeos_runtime::CommandOrigin::InstalledBundle;
        command.source_file = root.path().join("other/artifact-export.yaml");
        assert!(
            authorize_exact_core_client_handler(&command, &snapshot, "artifact-export.yaml")
                .is_err()
        );
    }

    #[test]
    fn the_shipped_publication_commands_dispatch_to_the_handler_and_service_the_arms_name() {
        let commands = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/core/.ryeos/node/commands");
        let load = |file: &str| -> serde_yaml::Value {
            let text = std::fs::read_to_string(commands.join(file)).unwrap();
            serde_yaml::from_str(&text).unwrap()
        };
        // The `publish_bundle` arm authorizes exactly `publish.yaml`; that
        // file must name the same handler.
        let publish = load("publish.yaml");
        assert_eq!(publish["dispatch"]["kind"], "local_handler");
        assert_eq!(publish["dispatch"]["handler"], "publish_bundle");
        // The pull is a service call, not a local handler.
        let pull = load("pull.yaml");
        assert_eq!(pull["dispatch"]["kind"], "execute_ref");
        assert_eq!(pull["dispatch"]["execute"], "service:bundle/pull");
    }

    #[test]
    fn live_project_execute_is_daemon_owned_and_restart_recoverable() {
        let wait = execution_policy_value(true, false, false, false, false, false);
        let accepted = execution_policy_value(true, true, false, false, false, false);
        for policy in [&wait, &accepted] {
            assert_eq!(policy["ownership"], "daemon_owned");
            assert_eq!(policy["recovery"], "restart_recoverable");
            assert_eq!(policy["project"]["kind"], "live_direct");
        }
        assert_eq!(wait["response"], "wait");
        assert_eq!(accepted["response"], "accepted");
        assert_eq!(wait["project"], accepted["project"]);
    }

    #[test]
    fn live_project_flag_demands_live_intent_and_default_does_not() {
        let default = execution_policy_value(true, false, false, false, false, false);
        assert!(default["project"].get("intent").is_none(), "{default}");
        let demanded = execution_policy_value_with_snapshot(
            true, false, false, false, None, false, false, true, None,
        );
        assert_eq!(demanded["project"]["kind"], "live_direct");
        assert_eq!(demanded["project"]["intent"], "live");
    }

    #[test]
    fn projectless_execute_can_be_restart_recoverable() {
        let wait = execution_policy_value(false, false, false, false, false, false);
        let accepted = execution_policy_value(false, true, false, false, false, false);
        for policy in [&wait, &accepted] {
            assert_eq!(policy["ownership"], "daemon_owned");
            assert_eq!(policy["recovery"], "restart_recoverable");
            assert_eq!(policy["project"]["kind"], "projectless");
        }
        assert_eq!(wait["response"], "wait");
        assert_eq!(accepted["response"], "accepted");
    }

    #[test]
    fn pinned_local_execute_captures_to_cow_and_retains_result() {
        let policy = execution_policy_value(true, false, true, false, false, false);
        assert_eq!(policy["ownership"], "daemon_owned");
        assert_eq!(policy["recovery"], "restart_recoverable");
        assert_eq!(policy["project"]["kind"], "pinned");
        assert_eq!(policy["project"]["source"]["kind"], "capture_live");
        assert_eq!(policy["project"]["source"]["scope"], "full_project");
        assert_eq!(policy["project"]["realization"]["kind"], "cow");
        assert_eq!(
            policy["project"]["realization"]["terminal_publication"]["kind"],
            "retain_result"
        );
    }

    #[test]
    fn pinned_current_head_execute_retains_exact_publication_boundary() {
        let policy = execution_policy_value(true, true, false, true, false, false);
        assert_eq!(policy["ownership"], "daemon_owned");
        assert_eq!(policy["recovery"], "restart_recoverable");
        assert_eq!(policy["response"], "accepted");
        assert_eq!(policy["project"]["kind"], "pinned");
        assert_eq!(policy["project"]["source"]["kind"], "current_head");
        assert_eq!(policy["project"]["realization"]["kind"], "cow");
        assert_eq!(
            policy["project"]["realization"]["terminal_publication"]["kind"],
            "retain_current_head"
        );
    }

    #[test]
    fn retained_child_results_compile_to_private_cow_without_head_grant() {
        let policy = execution_policy_value(true, true, false, true, true, false);
        assert_eq!(policy["project"]["child_policy"]["kind"], "pin_at_spawn");
        assert_eq!(
            policy["project"]["child_policy"]["realization"],
            "cow_retain_result"
        );
        assert_eq!(
            policy["project"]["realization"]["terminal_publication"]["kind"],
            "retain_current_head"
        );
    }

    #[test]
    fn operator_vault_can_be_explicitly_removed_from_project_environment() {
        let policy = execution_policy_value(true, true, false, true, true, true);
        assert_eq!(policy["environment"]["kind"], "project_overlay");
        assert_eq!(policy["environment"]["include_operator_vault"], false);
    }

    #[test]
    fn direct_execute_async_before_item_is_control_flag() {
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["execute", "--async", "tool:test/run", "--batch-size", "50"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();

        assert!(resolved.async_launch);
        assert_eq!(resolved.item_ref, "tool:test/run");
        assert_eq!(resolved.parameters["batch_size"], serde_json::json!("50"));
        assert!(resolved.parameters.get("async").is_none());
    }

    #[test]
    fn direct_execute_async_after_item_is_control_flag() {
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["execute", "tool:test/run", "--async", "--provider", "zen"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();

        assert!(resolved.async_launch);
        assert_eq!(resolved.item_ref, "tool:test/run");
        assert_eq!(resolved.parameters["provider"], serde_json::json!("zen"));
        assert!(resolved.parameters.get("async").is_none());
    }

    #[test]
    fn direct_execute_without_async_uses_foreground_execute() {
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["execute", "tool:test/run", "--provider", "zen"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();

        assert!(!resolved.async_launch);
        assert_eq!(resolved.item_ref, "tool:test/run");
        assert_eq!(resolved.parameters["provider"], serde_json::json!("zen"));
    }

    #[test]
    fn direct_execute_preserves_typed_validation_intent() {
        let mut command = direct_execute_command();
        let ryeos_runtime::CommandDispatch::DirectExecuteItemRef { validate_only, .. } =
            &mut command.dispatch
        else {
            panic!("fixture must use direct_execute_item_ref");
        };
        *validate_only = true;

        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["execute", "graph:test/run"]),
            &[command],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();

        assert!(resolved.validate_only);
        assert!(resolved.parameters.get("validate").is_none());
    }

    #[test]
    fn direct_execute_uses_global_project_default() {
        let tmp = tempfile::tempdir().unwrap();
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["execute", "tool:test/run"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(tmp.path()),
        )
        .unwrap();

        assert_eq!(resolved.item_ref, "tool:test/run");
        assert_eq!(resolved.project_path.as_deref(), Some(tmp.path()));
    }

    #[test]
    fn runtime_bound_project_parameter_cannot_override_project_selector() {
        let tmp = tempfile::tempdir().unwrap();
        let mut command = direct_execute_command();
        command.project.as_mut().unwrap().bind_parameter = Some("project_path".into());
        let error = match resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "tool:test/run",
                "--project-path",
                "/tmp/other-project",
            ]),
            &[command],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(tmp.path()),
        ) {
            Ok(_) => panic!("injected runtime project binding must be refused"),
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("--project-path is a runtime-bound service field")
        );
    }

    #[test]
    fn authored_external_binding_command_uses_only_canonical_project_selection() {
        let tmp = tempfile::tempdir().unwrap();
        let command: CommandDef = serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/node/commands/external-content-bind.yaml"
        )))
        .unwrap();
        let mut project_args = s(&[
            "external-content",
            "bind",
            "stage",
            "request",
            "manifest",
            "tool:fixture/build",
            "pinned_project",
            "snapshot",
            "--project",
        ]);
        project_args.push(tmp.path().to_str().unwrap().into());
        let resolved = resolve_command_for_daemon_with_commands(
            &project_args,
            std::slice::from_ref(&command),
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(resolved.item_ref, "service:external-content/bind");
        assert_eq!(
            resolved.parameters["project_path"],
            tmp.path().to_str().unwrap()
        );
        assert_eq!(resolved.parameters["project_snapshot_hash"], "snapshot");
        let installed = resolve_command_for_daemon_with_commands(
            &s(&[
                "external-content",
                "bind",
                "stage",
                "request",
                "manifest",
                "worker:fixture/hosted",
                "installed_bundle",
                "--no-project",
            ]),
            std::slice::from_ref(&command),
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(tmp.path()),
        )
        .unwrap();
        assert!(installed.parameters.get("project_path").is_none());
        assert!(installed.parameters.get("project_snapshot_hash").is_none());

        let identity = format!("pid:v1:{}/fixture", "c".repeat(64));
        let project_product = resolve_command_for_daemon_with_commands(
            &s(&[
                "external-content",
                "bind",
                "stage",
                "request",
                "manifest",
                "project_product",
                "--project-identity",
                identity.as_str(),
                "--no-project",
            ]),
            std::slice::from_ref(&command),
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(tmp.path()),
        )
        .unwrap();
        assert_eq!(
            project_product.parameters["consumer_kind"],
            "project_product"
        );
        assert_eq!(
            project_product.parameters["project_identity"],
            identity.as_str()
        );
        assert!(project_product.parameters.get("consumer_ref").is_none());
        assert!(project_product.parameters.get("project_path").is_none());

        let selections = serde_json::json!([{
            "declaration_id":"runtime",
            "witness_hash":"a".repeat(64),
            "witness_source":{"kind":"local_capture"},
            "qualification_hash":null, "remote_testimony": null
        }]);
        let selections_arg = selections.to_string();
        let product_owner = format!("fp:{}", "b".repeat(64));
        let selected = resolve_command_for_daemon_with_commands(
            &s(&[
                "external-content",
                "bind",
                "stage",
                "request",
                "manifest",
                "worker:fixture/hosted",
                "installed_bundle",
                "--product-selections",
                &selections_arg,
                "--product-owner-principal",
                &product_owner,
                "--no-project",
            ]),
            std::slice::from_ref(&command),
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(tmp.path()),
        )
        .unwrap();
        assert_eq!(selected.parameters["product_selections"], selections);
        assert_eq!(
            selected.parameters["product_owner_principal"],
            product_owner
        );
        assert!(selected.parameters.get("project_path").is_none());
    }

    #[test]
    fn project_named_binding_accepts_canonical_project_selector() {
        let tmp = tempfile::tempdir().unwrap();
        let mut command = command(
            &["remote", "push"],
            vec![vec![("remote", CommandArgumentKind::String)]],
            CommandProjectResolution::Required,
        );
        command.project.as_mut().unwrap().bind_parameter = Some("project".into());

        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "remote",
                "push",
                "hosted",
                "--project",
                &tmp.path().to_string_lossy(),
            ]),
            &[command],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();

        assert_eq!(resolved.project_path, None);
        assert_eq!(resolved.parameters["remote"], "hosted");
        assert_eq!(
            resolved.parameters["project"],
            tmp.path()
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .as_ref()
        );
    }

    #[test]
    fn direct_execute_pin_project_is_typed_control_not_item_input() {
        let tmp = tempfile::tempdir().unwrap();
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "--pin-project",
                "graph:test/run",
                "--profile",
                "fast",
            ]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(tmp.path()),
        )
        .unwrap();

        assert!(resolved.pin_project_at_admission);
        assert!(!resolved.pin_current_head_at_admission);
        assert_eq!(resolved.project_path.as_deref(), Some(tmp.path()));
        assert_eq!(resolved.parameters["profile"], "fast");
        assert!(resolved.parameters.get("pin_project").is_none());
    }

    #[test]
    fn direct_execute_current_head_is_typed_control_not_item_input() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join(".ryeos")).unwrap();
        std::fs::write(tmp.path().join(".ryeos/manifest.yaml"), "name: fixture\n").unwrap();
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "--current-head",
                "graph:test/run",
                "--profile",
                "fast",
            ]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(tmp.path()),
        )
        .unwrap();

        assert!(!resolved.pin_project_at_admission);
        assert!(resolved.pin_current_head_at_admission);
        assert_eq!(resolved.project_path.as_deref(), Some(tmp.path()));
        assert_eq!(resolved.parameters["profile"], "fast");
        assert!(resolved.parameters.get("current_head").is_none());
    }

    #[test]
    fn direct_execute_exact_project_snapshot_is_pinned_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let commands = vec![direct_execute_command()];
        let hash = "2e17ce199aeeff755d46b78894a5fb4ab7436dbd5a7666c4be7d5a86a60f3c13";
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["execute", "--project-snapshot", hash, "graph:test/run"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(tmp.path()),
        )
        .unwrap();

        assert_eq!(resolved.project_snapshot.as_deref(), Some(hash));
        assert_eq!(resolved.project_path.as_deref(), Some(tmp.path()));
        assert!(resolved.parameters.get("project_snapshot").is_none());
        let policy = execution_policy_value_with_snapshot(
            true,
            false,
            false,
            false,
            resolved.project_snapshot,
            false,
            false,
            false,
            None,
        );
        assert_eq!(policy["project"]["kind"], "pinned");
        assert_eq!(policy["project"]["source"]["kind"], "snapshot");
        assert_eq!(policy["project"]["source"]["hash"], hash);
        assert_eq!(policy["project"]["realization"]["kind"], "read_only");
        assert_eq!(policy["project"]["child_policy"]["kind"], "inherit");
    }

    #[test]
    fn direct_execute_snapshot_requires_project_and_excludes_other_pinning_modes() {
        let commands = vec![direct_execute_command()];
        let hash = "a".repeat(64);
        let no_project = resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "--project-snapshot",
                &hash,
                "--no-project",
                "graph:test/run",
            ]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        );
        let no_project_error = match no_project {
            Ok(_) => panic!("snapshot execution without a project root must fail"),
            Err(error) => error,
        };
        assert!(
            no_project_error.to_string().contains("project"),
            "projectless snapshot request should fail for project authority: {no_project_error}"
        );

        let tmp = tempfile::tempdir().unwrap();
        for args in [
            vec![
                "execute",
                "--project-snapshot",
                hash.as_str(),
                "--pin-project",
                "graph:test/run",
            ],
            vec![
                "execute",
                "--project-snapshot",
                hash.as_str(),
                "--current-head",
                "graph:test/run",
            ],
            vec![
                "execute",
                "--project-snapshot",
                hash.as_str(),
                "--state-root",
                ".state",
                "graph:test/run",
            ],
        ] {
            let error = resolve_command_for_daemon_with_commands(
                &args
                    .iter()
                    .map(|value| (*value).to_string())
                    .collect::<Vec<_>>(),
                &commands,
                &ryeos_runtime::CommandRegistrationPolicy::default(),
                Some(tmp.path()),
            );
            assert!(
                error.is_err(),
                "conflicting snapshot controls must fail closed"
            );
        }
    }

    #[test]
    fn signed_validate_command_uses_existing_pinned_admission_controls() {
        let path = ryeos_engine::test_support::core_bundle_root()
            .join(".ryeos/node/commands/validate.yaml");
        let body = std::fs::read_to_string(path).expect("read signed validate command");
        let mut command: CommandDef =
            serde_yaml::from_str(&body).expect("parse signed validate command");
        command.name = "validate".to_string();
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos")).unwrap();
        std::fs::write(
            project.path().join(".ryeos/manifest.yaml"),
            "name: fixture\n",
        )
        .unwrap();
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "validate",
                "worker:test/session",
                "--current-head",
                "--no-operator-vault",
                "--profile",
                "bounded",
            ]),
            &[command],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(project.path()),
        )
        .unwrap();

        assert!(resolved.validate_only);
        assert!(!resolved.async_launch);
        assert!(resolved.pin_current_head_at_admission);
        assert!(!resolved.pin_project_at_admission);
        assert_eq!(
            resolved.parameters,
            serde_json::json!({"profile": "bounded"})
        );
        assert_eq!(
            execution_policy_value(true, false, false, true, false, true),
            serde_json::to_value(
                ryeos_app::execution_policy::ExecutionPolicy::local_pinned_current_head(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                    ryeos_state::project_identity::PushedProject::test_named("demo")
                )
                .exclude_operator_vault()
            )
            .unwrap(),
        );
    }

    #[test]
    fn direct_execute_pin_project_requires_project_authority() {
        let commands = vec![direct_execute_command()];
        let error = match resolve_command_for_daemon_with_commands(
            &s(&["execute", "--pin-project", "graph:test/run", "--no-project"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        ) {
            Ok(_) => panic!("projectless pinned execution must be refused"),
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("--pin-project requires a project root")
        );
    }

    #[test]
    fn direct_execute_pin_project_refuses_caller_owned_state_root() {
        let tmp = tempfile::tempdir().unwrap();
        let commands = vec![direct_execute_command()];
        let error = match resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "--pin-project",
                "--state-root",
                ".runtime",
                "graph:test/run",
            ]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(tmp.path()),
        ) {
            Ok(_) => panic!("pinned execution with caller-owned state must be refused"),
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("--pin-project cannot be combined with --state-root")
        );
    }

    #[test]
    fn direct_execute_canonicalizes_relative_global_project_default() {
        let _g = crate::test_env::lock();
        let saved = std::env::current_dir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["execute", "tool:test/run"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(Path::new(".")),
        )
        .unwrap();
        std::env::set_current_dir(saved).unwrap();

        assert_eq!(
            resolved.project_path,
            Some(tmp.path().canonicalize().unwrap())
        );
    }

    #[test]
    fn direct_execute_tail_project_wins_over_global_project_default() {
        let global = tempfile::tempdir().unwrap();
        let tail = tempfile::tempdir().unwrap();
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "tool:test/run",
                "--project",
                &tail.path().to_string_lossy(),
            ]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(global.path()),
        )
        .unwrap();

        assert_eq!(resolved.project_path.as_deref(), Some(tail.path()));
    }

    #[test]
    fn direct_execute_structured_payload_is_not_project_control() {
        let outer = tempfile::tempdir().unwrap();
        let input = outer.path().join("params.json");
        for payload in [
            serde_json::json!({"project":"/not-a-local-selector", "no_project":false, "project_path":"verbatim"}),
            serde_json::json!({"project":{"kind":"pinned"}, "no_project":true, "nested":[null, 7, false]}),
        ] {
            let json = payload.to_string();
            std::fs::write(&input, &json).unwrap();
            for input_tail in [
                s(&[&json]),
                s(&["--input", &json]),
                s(&["--input", input.to_str().unwrap()]),
            ] {
                for project_tail in [
                    s(&["--no-project"]),
                    s(&["--project", outer.path().to_str().unwrap()]),
                    s(&[]),
                ] {
                    let mut argv = s(&["execute", "service:test/operation"]);
                    argv.extend(input_tail.clone());
                    argv.extend(project_tail.clone());
                    let resolved = resolve_command_for_daemon_with_commands(
                        &argv,
                        &[direct_execute_command()],
                        &ryeos_runtime::CommandRegistrationPolicy::default(),
                        Some(outer.path()),
                    )
                    .unwrap();
                    assert_eq!(resolved.parameters, payload);
                    assert_eq!(
                        resolved.project_path.as_deref(),
                        if project_tail == s(&["--no-project"]) {
                            None
                        } else {
                            Some(outer.path())
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn direct_execute_structured_payload_does_not_hide_invalid_selectors() {
        for tail in [
            s(&["--project", "--no-project"]),
            s(&["--project="]),
            s(&["--no-project=invalid"]),
            s(&["--project", ".", "--no-project"]),
            s(&["--project=", "--project=."]),
            s(&["--no-project=invalid", "--no-project"]),
            s(&["--limit", "4"]),
            s(&["--input={}"]),
        ] {
            let mut argv = s(&[
                "execute",
                "tool:test/run",
                "--input",
                "{\"project\":\"payload\"}",
            ]);
            argv.extend(tail);
            assert!(
                resolve_command_for_daemon_with_commands(
                    &argv,
                    &[direct_execute_command()],
                    &ryeos_runtime::CommandRegistrationPolicy::default(),
                    None,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn direct_execute_input_preserves_tail_project_flag() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("params.json");
        std::fs::write(&input, r#"{"provider":"zen"}"#).unwrap();
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "tool:test/run",
                "--project",
                &dir.path().to_string_lossy(),
                "--input",
                &input.to_string_lossy(),
            ]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();

        assert_eq!(resolved.project_path.as_deref(), Some(dir.path()));
        assert_eq!(resolved.parameters["provider"], serde_json::json!("zen"));
        assert!(resolved.parameters.get("project").is_none());
    }

    #[test]
    fn direct_execute_input_canonicalizes_relative_tail_project_flag() {
        let _g = crate::test_env::lock();
        let saved = std::env::current_dir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::env::set_current_dir(dir.path()).unwrap();
        let input = dir.path().join("params.json");
        std::fs::write(&input, r#"{"provider":"zen"}"#).unwrap();
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "tool:test/run",
                "--project",
                ".",
                "--input",
                &input.to_string_lossy(),
            ]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();
        std::env::set_current_dir(saved).unwrap();

        assert_eq!(
            resolved.project_path,
            Some(dir.path().canonicalize().unwrap())
        );
    }

    #[test]
    fn direct_execute_input_rejects_tail_project_without_value() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("params.json");
        std::fs::write(&input, r#"{"provider":"zen"}"#).unwrap();
        let commands = vec![direct_execute_command()];
        let result = resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "tool:test/run",
                "--input",
                &input.to_string_lossy(),
                "--project",
            ]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        );
        let Err(err) = result else {
            panic!("expected --project without value to fail");
        };

        assert!(format!("{err}").contains("--project requires a value"));
    }

    #[test]
    fn direct_execute_input_no_project_suppresses_global_project_default() {
        let global = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("params.json");
        std::fs::write(&input, r#"{"provider":"zen"}"#).unwrap();
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "tool:test/run",
                "--input",
                &input.to_string_lossy(),
                "--no-project",
            ]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(global.path()),
        )
        .unwrap();

        assert_eq!(resolved.project_path, None);
        assert!(
            resolved.parameters.get("no_project").is_none(),
            "--no-project is execute control data, not a service parameter"
        );
    }

    #[test]
    fn direct_execute_async_false_keeps_foreground_execute() {
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["execute", "--async=false", "tool:test/run"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();

        assert!(!resolved.async_launch);
        assert_eq!(resolved.item_ref, "tool:test/run");
        assert!(resolved.parameters.get("async").is_none());
    }

    #[test]
    fn direct_execute_async_invalid_value_errors() {
        let commands = vec![direct_execute_command()];
        let result = resolve_command_for_daemon_with_commands(
            &s(&["execute", "--async=maybe", "tool:test/run"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        );

        match result {
            Ok(_) => panic!("invalid --async value unexpectedly succeeded"),
            Err(err) => {
                assert!(format!("{err}").contains("invalid value for --async"));
            }
        }
    }

    #[test]
    fn non_direct_command_async_remains_parameter() {
        let commands = vec![command(
            &["demo"],
            Vec::new(),
            CommandProjectResolution::None,
        )];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["demo", "--async"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();

        assert!(!resolved.async_launch);
        assert_eq!(resolved.item_ref, "tool:test/command");
        assert_eq!(resolved.parameters["async"], serde_json::json!(true));
    }

    #[test]
    fn remote_threads_positional_remote_is_normalized() {
        let commands = vec![command(
            &["remote", "threads"],
            vec![vec![("remote", CommandArgumentKind::String)]],
            CommandProjectResolution::None,
        )];
        let out = resolve_command_for_daemon_with_commands(
            &s(&["remote", "threads", "railway"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(out.parameters, serde_json::json!({"remote": "railway"}));
    }

    #[test]
    fn remote_project_status_positional_remote_is_normalized() {
        let mut commands = vec![command(
            &["remote", "project-status"],
            vec![vec![("remote", CommandArgumentKind::String)]],
            CommandProjectResolution::Required,
        )];
        commands[0].project.as_mut().unwrap().request_project_path = true;
        let out = resolve_command_for_daemon_with_commands(
            &s(&["remote", "project-status", "railway", "--project", "/tmp"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(out.parameters, serde_json::json!({"remote": "railway"}));
        assert_eq!(
            out.project_path,
            Some(Path::new("/tmp").canonicalize().unwrap())
        );
    }

    #[test]
    fn signed_remote_execute_command_binds_qualification_objects() {
        let mut command: CommandDef = serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/node/commands/remote-execute.yaml"
        )))
        .expect("signed remote-execute command descriptor");
        command.name = "remote-execute".to_string();
        let project = tempfile::tempdir().unwrap();

        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "remote",
                "execute",
                "stronger",
                "tool:qualification/run",
                "--ref-bindings",
                r#"{"model":"worker:models/qualified"}"#,
                "--parameters",
                r#"{"probe":true}"#,
            ]),
            &[command],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(project.path()),
        )
        .unwrap();
        let service: Value = serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/services/remote/execute.yaml"
        )))
        .expect("signed remote-execute service descriptor");
        let contract = InvocationInputContract::from_lightweight_schema_value(&service["schema"])
            .unwrap()
            .unwrap();
        let parameters = ryeos_runtime::arg_binder::normalize_params_with_contract(
            resolved.parameters,
            Some(&contract),
        )
        .unwrap();

        assert_eq!(resolved.item_ref, "service:remote/execute");
        assert!(resolved.ref_bindings.is_empty());
        assert_eq!(parameters["remote"], "stronger");
        assert_eq!(parameters["item_ref"], "tool:qualification/run");
        assert_eq!(
            parameters["ref_bindings"],
            serde_json::json!({"model": "worker:models/qualified"})
        );
        assert_eq!(parameters["parameters"], serde_json::json!({"probe": true}));
        assert_eq!(parameters["execution_policy"]["schema_version"], 2);
        assert_eq!(
            parameters["execution_policy"]["project"]["source"]["scope"],
            "full_project"
        );
        assert_eq!(
            parameters["project"],
            project
                .path()
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .as_ref()
        );
        assert!(parameters.get("no_stream").is_none());
        assert!(parameters.get("_args").is_none());
    }

    #[test]
    fn signed_remote_worker_run_binds_both_forms_and_task_envelope() {
        let mut command: CommandDef = serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/node/commands/remote-worker-run.yaml"
        )))
        .expect("signed remote-worker run command descriptor");
        command.name = "remote-worker-run".to_string();
        let project = tempfile::tempdir().unwrap();

        for (argv, expected_remote) in [
            (
                s(&[
                    "remote",
                    "worker",
                    "run",
                    "production",
                    "config:development/remote-worker",
                    "example-main",
                    "--input",
                    r#"{"task":{"goal":"fix the tests"},"target_product_selections":[]}"#,
                ]),
                "production",
            ),
            (
                s(&[
                    "remote",
                    "worker",
                    "run",
                    "config:development/remote-worker",
                    "example-main",
                    "--input",
                    r#"{"task":{"goal":"fix the tests"},"target_product_selections":[]}"#,
                ]),
                "default",
            ),
        ] {
            let resolved = resolve_command_for_daemon_with_commands(
                &argv,
                std::slice::from_ref(&command),
                &ryeos_runtime::CommandRegistrationPolicy::default(),
                Some(project.path()),
            )
            .unwrap();

            assert_eq!(resolved.item_ref, "service:remote-worker-workflows/start");
            assert_eq!(resolved.parameters["remote"], expected_remote);
            assert_eq!(
                resolved.parameters["workflow_ref"],
                "config:development/remote-worker"
            );
            assert_eq!(resolved.parameters["credential_profile_id"], "example-main");
            assert_eq!(
                resolved.parameters["task"],
                serde_json::json!({"goal": "fix the tests"})
            );
            assert_eq!(
                resolved.parameters["target_product_selections"],
                serde_json::json!([])
            );
            assert!(!resolved.async_launch);
            assert!(resolved.pin_project_at_admission);
            assert_eq!(
                resolved.project_path.as_deref(),
                Some(project.path().canonicalize().unwrap().as_path())
            );
        }
    }

    #[test]
    fn signed_remote_worker_run_accepts_complete_yaml_file_input() {
        let source = std::fs::read_to_string(
            ryeos_engine::test_support::core_bundle_root()
                .join(".ryeos/node/commands/remote-worker-run.yaml"),
        )
        .unwrap();
        let mut command: CommandDef = serde_yaml::from_str(&source).unwrap();
        command.name = "remote-worker-run".to_string();
        let project = tempfile::tempdir().unwrap();
        let input = project.path().join("remote-worker-launch.yaml");
        std::fs::write(
            &input,
            r#"remote: qualification
workflow_ref: config:development/ryeos/remote-worker
credential_profile_id: personal
source_snapshot_hash: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
target_product_selections: []
task:
  goal: fix the focused test
"#,
        )
        .unwrap();

        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "remote",
                "worker",
                "run",
                "--input",
                input.to_str().unwrap(),
            ]),
            &[command],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            Some(project.path()),
        )
        .unwrap();

        assert_eq!(resolved.item_ref, "service:remote-worker-workflows/start");
        assert_eq!(resolved.parameters["remote"], "qualification");
        assert_eq!(
            resolved.parameters["workflow_ref"],
            "config:development/ryeos/remote-worker"
        );
        assert_eq!(resolved.parameters["credential_profile_id"], "personal");
        assert_eq!(
            resolved.parameters["source_snapshot_hash"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            resolved.parameters["target_product_selections"],
            serde_json::json!([])
        );
        assert_eq!(
            resolved.parameters["task"],
            serde_json::json!({"goal": "fix the focused test"})
        );
        assert_eq!(
            resolved.project_path.as_deref(),
            Some(project.path().canonicalize().unwrap().as_path())
        );
    }

    #[test]
    fn signed_remote_worker_recovery_commands_accept_only_source_work_id() {
        for (file, tokens, service_ref) in [
            (
                "remote-worker-resume.yaml",
                s(&["remote", "worker", "resume"]),
                "service:remote-worker-workflows/resume",
            ),
            (
                "remote-worker-status.yaml",
                s(&["remote", "worker", "status"]),
                "service:remote-worker-workflows/query",
            ),
        ] {
            let source = std::fs::read_to_string(
                ryeos_engine::test_support::workspace_root()
                    .join("bundles/core/.ryeos/node/commands")
                    .join(file),
            )
            .unwrap();
            let mut command: CommandDef = serde_yaml::from_str(&source).unwrap();
            command.name = file.to_string();
            let mut argv = tokens;
            argv.push("T-source-work".to_string());

            let resolved = resolve_command_for_daemon_with_commands(
                &argv,
                &[command],
                &ryeos_runtime::CommandRegistrationPolicy::default(),
                None,
            )
            .unwrap();
            assert_eq!(resolved.item_ref, service_ref);
            assert_eq!(
                resolved.parameters,
                serde_json::json!({
                    "source_work_id": "T-source-work"
                })
            );
            assert!(!resolved.async_launch);
            assert!(resolved.project_path.is_none());
        }
    }

    #[test]
    fn project_aware_aliases_preserve_typed_defaults_and_explicit_selectors() {
        let project = tempfile::tempdir().unwrap();
        let explicit = tempfile::tempdir().unwrap();
        let command: CommandDef = serde_yaml::from_str(
            r#"
tokens: [inspect]
description: Inspect a project fixture
aliases:
  - tokens: [show]
forms:
  - slots:
      - field: name
sensitive_fields: [name]
defaults:
  limit: 37
  enabled: false
  nullable: null
  items: [1, false, {nested: []}]
  empty_items: []
  settings: {ratio: 0.5}
project:
  resolution: required
  request_project_path: true
  bind_parameter: project_path
dispatch:
  kind: execute_ref
  execute: tool:test/inspect
"#,
        )
        .unwrap();
        for (mut argv, expected_path) in [
            (s(&["inspect", "private-value"]), project.path()),
            (s(&["show", "--name=private-value"]), explicit.path()),
            (s(&["inspect", "--name", "private-value"]), explicit.path()),
        ] {
            if expected_path == explicit.path() {
                if argv.len() == 2 {
                    argv.push(format!("--project={}", explicit.path().display()));
                } else {
                    argv.extend([
                        "--project".into(),
                        explicit.path().to_string_lossy().into_owned(),
                    ]);
                }
            }
            let resolved = resolve_command_for_daemon_with_commands(
                &argv,
                std::slice::from_ref(&command),
                &ryeos_runtime::CommandRegistrationPolicy::default(),
                Some(project.path()),
            )
            .unwrap();
            assert_eq!(resolved.item_ref, "tool:test/inspect");
            assert_eq!(resolved.parameters["name"], "private-value");
            for (field, expected) in &command.defaults {
                assert_eq!(&resolved.parameters[field], expected, "default {field}");
            }
            let expected_path = expected_path.canonicalize().unwrap();
            assert_eq!(
                resolved.project_path.as_deref(),
                Some(expected_path.as_path())
            );
            assert_eq!(
                resolved.parameters["project_path"],
                expected_path.to_string_lossy().as_ref()
            );
            assert!(!resolved.command_label.contains("private-value"));
            assert!(resolved.command_label.contains("<redacted>"));
        }
    }

    #[test]
    fn remote_execute_forms_preserve_declared_optional_project() {
        let command: CommandDef = serde_yaml::from_str(
            &std::fs::read_to_string(
                ryeos_engine::test_support::workspace_root()
                    .join("bundles/core/.ryeos/node/commands/remote-execute.yaml"),
            )
            .unwrap(),
        )
        .unwrap();
        for (argv, expected) in [
            (
                s(&[
                    "remote",
                    "execute",
                    "host",
                    "service:health/status",
                    "--no-project",
                ]),
                serde_json::json!({"remote":"host","item_ref":"service:health/status","no_project":true}),
            ),
            (
                s(&["remote", "execute", "service:health/status", "--no-project"]),
                serde_json::json!({"item_ref":"service:health/status","no_project":true}),
            ),
            (
                s(&[
                    "remote",
                    "execute",
                    "--remote=host",
                    "--item-ref=service:health/status",
                    "--no-project",
                ]),
                serde_json::json!({"remote":"host","item_ref":"service:health/status","no_project":true}),
            ),
        ] {
            let resolved = resolve_command_for_daemon_with_commands(
                &argv,
                std::slice::from_ref(&command),
                &ryeos_runtime::CommandRegistrationPolicy::default(),
                None,
            )
            .unwrap();
            let mut expected_fields = command.defaults.clone();
            expected_fields.extend(expected.as_object().unwrap().clone());
            assert_eq!(
                resolved.parameters,
                serde_json::to_value(expected_fields).unwrap()
            );
            assert!(resolved.project_path.is_none());
        }
    }

    #[test]
    fn commands_without_positional_forms_refuse_positional_tail() {
        let command = command(&["status"], Vec::new(), CommandProjectResolution::None);
        let error = resolve_command_for_daemon_with_commands(
            &s(&["status", "extra-arg"]),
            &[command],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .err()
        .expect("the actual shared binder must refuse undeclared positionals");
        assert!(error.to_string().contains("positional"));
    }

    #[test]
    fn live_commands_do_not_erase_malformed_project_controls_before_policy() {
        let project = tempfile::tempdir().unwrap();
        let mut command = command(&["inspect"], Vec::new(), CommandProjectResolution::Optional);
        let policy = command.project.as_mut().unwrap();
        policy.bind_parameter = Some("project_path".into());
        policy.request_project_path = true;
        policy.no_project_flag = true;
        command.parameter_binding = Some(ryeos_runtime::CommandParameterBinding {
            mode: CommandParameterBindingMode::SchemaObject,
            input_flag: None,
            single_json_object_arg: true,
            flag_key_normalization: Default::default(),
        });
        for (input, expected) in [
            (
                serde_json::json!({"project":null}),
                "--project must be a path string",
            ),
            (
                serde_json::json!({"project":[]}),
                "--project must be a path string",
            ),
            (
                serde_json::json!({"project":true}),
                "--project must be a path string",
            ),
            (
                serde_json::json!({"no_project":null}),
                "--no-project must be a boolean",
            ),
            (
                serde_json::json!({"no_project":"true"}),
                "--no-project must be a boolean",
            ),
            (
                serde_json::json!({"no_project":[]}),
                "--no-project must be a boolean",
            ),
            (
                serde_json::json!({"project":"/unselected","no_project":true}),
                "cannot pass both --no-project and --project",
            ),
        ] {
            // Neither typed descriptor defaults nor declared structured caller
            // input may disappear in a pre-policy argv normalization pass.
            for structured_input in [false, true] {
                let mut command = command.clone();
                let mut argv = s(&["inspect"]);
                if structured_input {
                    argv.push(input.to_string());
                } else {
                    command.defaults = serde_json::from_value(input.clone()).unwrap();
                }
                let error = resolve_command_for_daemon_with_commands(
                    &argv,
                    &[command],
                    &ryeos_runtime::CommandRegistrationPolicy::default(),
                    Some(project.path()),
                )
                .err()
                .expect("invalid selector must not resolve to the default project");
                assert!(error.to_string().contains(expected), "{input}: {error}");
            }
        }
    }

    #[test]
    fn stream_descriptor_path_extracts_followable_sse_get() {
        // Service envelope: descriptor nested under `result`. No `follow` field
        // → defaults to the single-thread completion policy (braid = false).
        let resp = serde_json::json!({
            "thread": { "thread_id": "audit-1" },
            "result": { "stream": {
                "transport": "sse",
                "method": "GET",
                "path": "/threads/abc/events/stream"
            }}
        });
        assert_eq!(
            stream_descriptor_path(&resp).unwrap(),
            Some(("/threads/abc/events/stream".to_string(), false))
        );
    }

    #[test]
    fn stream_descriptor_path_honors_follow_mode() {
        // follow=chain → braid follow (true); follow=thread → single (false).
        let chain = serde_json::json!({
            "result": { "stream": {
                "transport": "sse",
                "method": "GET",
                "path": "/chains/root/events/stream",
                "follow": "chain"
            }}
        });
        assert_eq!(
            stream_descriptor_path(&chain).unwrap(),
            Some(("/chains/root/events/stream".to_string(), true))
        );
        let thread = serde_json::json!({
            "result": { "stream": {
                "transport": "sse",
                "method": "GET",
                "path": "/threads/abc/events/stream",
                "follow": "thread"
            }}
        });
        assert_eq!(
            stream_descriptor_path(&thread).unwrap(),
            Some(("/threads/abc/events/stream".to_string(), false))
        );
        // Unknown follow mode errors loudly.
        let bad = serde_json::json!({
            "result": { "stream": {
                "transport": "sse",
                "method": "GET",
                "path": "/x/stream",
                "follow": "everything"
            }}
        });
        assert!(stream_descriptor_path(&bad).is_err());
    }

    #[test]
    fn stream_descriptor_path_none_for_ordinary_result() {
        // A normal buffered result has no descriptor → Ok(None), prints as JSON.
        let normal = serde_json::json!({ "result": { "outcome_code": "success" } });
        assert!(stream_descriptor_path(&normal).unwrap().is_none());
        // A descriptor is only read from `result.stream`, never top-level.
        let top = serde_json::json!({
            "stream": { "transport": "sse", "method": "GET", "path": "/x/stream" }
        });
        assert!(stream_descriptor_path(&top).unwrap().is_none());
    }

    #[test]
    fn stream_descriptor_path_errors_on_malformed_or_unsafe() {
        // Present but unsupported transport → loud error (not silent exit-0).
        let ws = serde_json::json!({
            "result": { "stream": { "transport": "ws", "method": "GET", "path": "/x" } }
        });
        assert!(stream_descriptor_path(&ws).is_err());

        // Unsupported method.
        let post = serde_json::json!({
            "result": { "stream": { "transport": "sse", "method": "POST", "path": "/x" } }
        });
        assert!(stream_descriptor_path(&post).is_err());

        // Missing fields — including method, which must not default to GET.
        let no_path = serde_json::json!({
            "result": { "stream": { "transport": "sse", "method": "GET" } }
        });
        assert!(stream_descriptor_path(&no_path).is_err());
        let no_transport = serde_json::json!({
            "result": { "stream": { "method": "GET", "path": "/x" } }
        });
        assert!(stream_descriptor_path(&no_transport).is_err());
        let no_method = serde_json::json!({
            "result": { "stream": { "transport": "sse", "path": "/x/stream" } }
        });
        assert!(stream_descriptor_path(&no_method).is_err());

        // Unsafe paths: full URL, authority, fragment, non-rooted, whitespace.
        for bad in [
            "https://evil.example.com/x/stream",
            "//evil.example.com/x",
            "/x/stream#frag",
            "x/stream",
            "/x /stream",
        ] {
            let resp = serde_json::json!({
                "result": { "stream": { "transport": "sse", "method": "GET", "path": bad } }
            });
            assert!(
                stream_descriptor_path(&resp).is_err(),
                "expected error for unsafe path {bad:?}"
            );
        }
    }

    #[test]
    fn thread_tail_resolves_positional_and_flag_to_thread_id() {
        // A `thread tail` command: positional `thread_id` form, plain execute_ref.
        let commands = vec![command(
            &["thread", "tail"],
            vec![vec![("thread_id", CommandArgumentKind::String)]],
            CommandProjectResolution::None,
        )];

        for argv in [
            s(&["thread", "tail", "T-abc"]),
            s(&["thread", "tail", "--thread-id", "T-abc"]),
        ] {
            let resolved = resolve_command_for_daemon_with_commands(
                &argv,
                &commands,
                &ryeos_runtime::CommandRegistrationPolicy::default(),
                None,
            )
            .unwrap();
            assert_eq!(resolved.parameters["thread_id"], serde_json::json!("T-abc"));
        }
    }

    #[test]
    fn command_display_redacts_descriptor_declared_sensitive_values() {
        let mut command = command(
            &["vault", "set"],
            vec![vec![
                ("name", CommandArgumentKind::String),
                ("value", CommandArgumentKind::String),
            ]],
            CommandProjectResolution::None,
        );
        command.sensitive_fields = vec!["value".into()];
        let registry = CommandRegistry::from_records(
            std::slice::from_ref(&command),
            &ryeos_runtime::CommandRegistrationPolicy::default(),
        )
        .unwrap();

        for (argv, expected) in [
            (
                s(&["vault", "set", "DEEPSEEK_API_KEY", "super-secret"]),
                "vault set DEEPSEEK_API_KEY <redacted>",
            ),
            (
                s(&[
                    "vault",
                    "set",
                    "--name",
                    "DEEPSEEK_API_KEY",
                    "--value=super-secret",
                ]),
                "vault set --name DEEPSEEK_API_KEY --value=<redacted>",
            ),
        ] {
            let matched = registry.resolve(&argv).unwrap();
            let display = command_display_label(&argv, &matched);
            assert_eq!(display, expected);
            assert!(!display.contains("super-secret"));
        }
    }

    fn vault_set_command() -> CommandDef {
        let mut command = command(
            &["vault", "set"],
            vec![vec![
                ("name", CommandArgumentKind::String),
                ("value", CommandArgumentKind::String),
            ]],
            CommandProjectResolution::None,
        );
        command.project = None;
        command.sensitive_fields = vec!["value".into()];
        command
    }

    #[test]
    fn positional_slots_bind_with_selector_anywhere() {
        let commands = vec![vault_set_command()];
        for argv in [
            s(&["vault", "set", "NAME", "VALUE"]),
            s(&["vault", "set", "NAME", "VALUE", "--no-project"]),
            s(&["vault", "set", "--no-project", "NAME", "VALUE"]),
            s(&["vault", "set", "NAME", "--no-project", "VALUE"]),
            rest_with_global_no_project(&s(&["vault", "set", "NAME", "VALUE"]), true),
        ] {
            let resolved = resolve_command_for_daemon_with_commands(
                &argv,
                &commands,
                &ryeos_runtime::CommandRegistrationPolicy::default(),
                None,
            )
            .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
            assert_eq!(
                resolved.parameters,
                serde_json::json!({"name": "NAME", "value": "VALUE"}),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn project_backed_form_binds_with_selector_before_positionals() {
        let mut cmd = command(
            &["sign"],
            vec![vec![("item_refs", CommandArgumentKind::String)]],
            CommandProjectResolution::Optional,
        );
        cmd.project.as_mut().unwrap().no_project_flag = true;
        let commands = vec![cmd];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["sign", "--no-project", "tool:a/b"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            resolved.parameters,
            serde_json::json!({"item_refs": "tool:a/b"})
        );
        assert!(resolved.project_path.is_none());

        let dir = std::env::temp_dir();
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["sign", "--project", dir.to_str().unwrap(), "tool:a/b"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            resolved.parameters,
            serde_json::json!({"item_refs": "tool:a/b"})
        );
    }

    #[test]
    fn direct_execute_selectors_and_json_before_item_ref() {
        let commands = vec![direct_execute_command()];
        let dir = std::env::temp_dir();
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&[
                "execute",
                "--project",
                dir.to_str().unwrap(),
                "--json",
                "tool:x/y",
                "--task_id",
                "T",
                "--dry_run",
                "true",
            ]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(resolved.item_ref, "tool:x/y");
        assert_eq!(resolved.stream, Some(false));
        assert_eq!(resolved.parameters["task_id"], serde_json::json!("T"));
        assert_eq!(resolved.parameters["dry_run"], serde_json::json!("true"));
        assert!(resolved.project_path.is_some());
    }

    #[test]
    fn direct_execute_item_ref_after_other_flags() {
        let commands = vec![direct_execute_command()];
        let resolved = resolve_command_for_daemon_with_commands(
            &s(&["execute", "--task_id", "T", "tool:x/y", "--no-project"]),
            &commands,
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(resolved.item_ref, "tool:x/y");
        assert_eq!(resolved.parameters["task_id"], serde_json::json!("T"));
    }

    #[test]
    fn missing_slots_error_names_typed_alias_and_keeps_values_out() {
        let mut cmd = command(
            &["s"],
            vec![vec![("item_refs", CommandArgumentKind::String)]],
            CommandProjectResolution::None,
        );
        cmd.aliases = vec![ryeos_runtime::command::CommandAliasDef {
            tokens: s(&["sign"]),
            description: None,
            deprecated: None,
            replacement_tokens: None,
            removed_in: None,
        }];
        let error = match resolve_command_for_daemon_with_commands(
            &s(&["sign", "--input", "file.json"]),
            &[cmd],
            &ryeos_runtime::CommandRegistrationPolicy::default(),
            None,
        ) {
            Ok(_) => panic!("missing slot must fail"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("command \"sign\" requires <item_refs>"),
            "{error}"
        );
        assert!(!error.contains("[\""), "{error}");
    }
}
