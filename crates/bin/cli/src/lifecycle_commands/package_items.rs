//! The lifecycle verbs as handlers of the installed package's command items.
//!
//! `init`, `start`, `stop` and `node host setup` are command items that
//! resolve from the package (see `package_dispatch`), so they run before any
//! node config loads, and `stop` reaches a node whose config no longer
//! verifies. Each handler reads its item's signed settings, typed, and runs
//! the verb on the CLI's own runtime.

use super::*;
use crate::package_dispatch::{BootstrapHandler, on_current_runtime};
use ryeos_runtime::{CommandDef, CommandDispatch};

/// The lifecycle handlers, by the names their items give.
pub(crate) const PACKAGE_HANDLERS: &[BootstrapHandler] = &[
    BootstrapHandler {
        name: "lifecycle_init",
        run: run_init_item,
        core_item: Some("init.yaml"),
    },
    BootstrapHandler {
        name: "lifecycle_node_host_setup",
        run: run_node_host_setup_item,
        core_item: Some("node-host-setup.yaml"),
    },
    BootstrapHandler {
        name: "lifecycle_start",
        run: run_start_item,
        core_item: Some("start.yaml"),
    },
    BootstrapHandler {
        name: "lifecycle_stop",
        run: run_stop_item,
        core_item: Some("stop.yaml"),
    },
];

/// `stop`'s settings: the wait the item gives when the command names none.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StopSettings {
    pub(super) timeout_secs: u64,
}

/// The handler settings `command` carries, read as `T`. A missing settings
/// map reads as an empty one, so a missing required setting is refused by
/// name.
pub(super) fn item_settings<T: serde::de::DeserializeOwned>(
    command: &CommandDef,
    required: &[&str],
) -> Result<T, CliError> {
    let CommandDispatch::LocalHandler { settings, .. } = &command.dispatch else {
        unreachable!("lifecycle handlers run only for local-handler items");
    };
    let settings = settings
        .clone()
        .unwrap_or_else(|| serde_json::Value::Object(Default::default()));
    if let Some(missing) = required
        .iter()
        .find(|setting| settings.get(**setting).is_none())
    {
        return Err(CliError::CommandItemSettingMissing {
            item: command.name.clone(),
            setting: (*missing).to_owned(),
        });
    }
    serde_json::from_value(settings).map_err(|error| CliError::CommandItemSettingInvalid {
        item: command.name.clone(),
        reason: error.to_string(),
    })
}

/// `init`'s settings: where the bundles a new node installs come from when
/// the command names no `--source`.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InitSettings {
    /// The profile a first initialization takes when the command names none.
    pub(super) profile: String,
    pub(super) bundle_source: BundleSourceRule,
}

/// The rule that finds the bundle tree when no `--source` is given.
#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum BundleSourceRule {
    /// A relative path under the install prefix of the running binary
    /// (`share/ryeos` is `<prefix>/share/ryeos` for `<prefix>/bin/ryeos`).
    BesideBinary(PathBuf),
    /// An absolute path.
    Path(PathBuf),
}

impl BundleSourceRule {
    /// The bundle tree this rule names for the binary at `executable`.
    pub(super) fn resolve(&self, executable: &Path) -> Result<PathBuf, String> {
        match self {
            Self::BesideBinary(relative) => {
                if relative.is_absolute()
                    || relative
                        .components()
                        .any(|part| !matches!(part, std::path::Component::Normal(_)))
                {
                    return Err(format!(
                        "bundle_source.beside_binary `{}` is not a plain relative path",
                        relative.display()
                    ));
                }
                let prefix = executable
                    .parent()
                    .and_then(Path::parent)
                    .ok_or_else(|| "the running binary has no install prefix".to_owned())?;
                Ok(prefix.join(relative))
            }
            Self::Path(path) if path.is_absolute() => Ok(path.clone()),
            Self::Path(path) => Err(format!(
                "bundle_source.path `{}` is not absolute",
                path.display()
            )),
        }
    }
}

/// Whether the command's own arguments name `flag` (before any `--`).
fn names_flag(tail: &[String], flag: &str) -> bool {
    tail.iter()
        .take_while(|token| token.as_str() != "--")
        .any(|token| token == flag || token.starts_with(&format!("{flag}=")))
}

/// No settings at all: a handler that reads none refuses an item that gives
/// some, rather than ignore them.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NoSettings {}

fn run_init_item(
    command: &CommandDef,
    tail: &[String],
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let settings: InitSettings = item_settings(command, &["profile", "bundle_source"])?;
    ryeos_node_runtime::node_policy::generation::validate_init_profile_name(&settings.profile)
        .map_err(|error| CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason: format!("profile: {error:#}"),
        })?;
    let executable = std::env::current_exe()?;
    let source = settings
        .bundle_source
        .resolve(&executable)
        .map_err(|reason| CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason,
        })?;
    crate::client_key::require_operator_key(&default_app_root())?;
    let has_host_service = lillux::host_floor::init_system().has_host_service_adapter();
    let argv = init_argv(tail, &settings, &source, has_host_service, &|app_root| {
        crate::package_dispatch::node_presence(app_root, &crate::package_dispatch::FsReads)
            .map(|presence| presence == crate::package_dispatch::NodePresence::Present)
            .unwrap_or(true)
    })
    .map_err(map_local_err_with(
        "fix the cause it names, then run `ryeos init` again",
    ))?;
    on_current_runtime(run_init_command(&argv, console)).map_err(map_local_err_with(
        "fix the cause it names, then run `ryeos init` again",
    ))?;
    Ok(serde_json::Value::Null)
}

/// `init`'s arguments with what the item supplies added where the command
/// names nothing: the bundle tree its rule finds (when it is there; a tree
/// that is not is left to `init` to report, which it does only when it would
/// install from it), and, for a first initialization only (no node at the
/// app root, which `node_present` answers), the item's profile and the host
/// class that profile names for a machine with a host service or without
/// (`has_host_service`). The class is chosen once, here, and sealed into
/// the node by init; a later change of the machine does not move it.
/// Arguments that do not parse are passed on
/// unchanged, for `init` to refuse or to show its help.
pub(super) fn init_argv(
    tail: &[String],
    settings: &InitSettings,
    source: &Path,
    has_host_service: bool,
    node_present: &dyn Fn(&Path) -> bool,
) -> anyhow::Result<Vec<String>> {
    let Ok(args) = InitArgs::try_parse_from(tail) else {
        return Ok(tail.to_vec());
    };
    let mut added: Vec<String> = Vec::new();
    let source = match &args.source {
        Some(named) => named.clone(),
        None => {
            if source.is_dir() {
                added.extend(["--source".to_owned(), source.display().to_string()]);
            }
            source.to_path_buf()
        }
    };
    let app_root = args.app_root.clone().unwrap_or_else(default_app_root);
    if args.node_profile.is_none() && !node_present(&app_root) {
        added.extend(["--node-profile".to_owned(), settings.profile.clone()]);
        if args.host_class.is_none() {
            let (class, _field) = ryeos_node::init::profile_host_class(
                &source,
                &settings.profile,
                &args.trust_files,
                has_host_service,
            )
            .with_context(|| format!("read the host class of node profile {}", settings.profile))?;
            added.extend(["--host-class".to_owned(), class]);
        }
    }
    added.extend(tail.iter().cloned());
    Ok(added)
}

fn run_start_item(
    command: &CommandDef,
    tail: &[String],
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let NoSettings {} = item_settings(command, &[])?;
    crate::client_key::require_operator_key(&default_app_root())?;
    on_current_runtime(run_start_command(tail, console)).map_err(map_local_err_with(
        "run `ryeos node doctor` for the cause, then `ryeos start`",
    ))?;
    Ok(serde_json::Value::Null)
}

fn run_stop_item(
    command: &CommandDef,
    tail: &[String],
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let settings: StopSettings = item_settings(command, &["timeout_secs"])?;
    if !(1..=600).contains(&settings.timeout_secs) {
        return Err(CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason: format!(
                "timeout_secs is {}, outside 1 to 600",
                settings.timeout_secs
            ),
        });
    }
    crate::client_key::require_operator_key(&default_app_root())?;
    let argv = stop_argv(tail, &settings);
    on_current_runtime(run_stop_command(&argv, console)).map_err(map_local_err_with(
        "run `ryeos node status`; if the node is still running, retry `ryeos stop`",
    ))?;
    Ok(serde_json::Value::Null)
}

/// The command's own arguments, with the item's wait added when they name
/// none.
pub(super) fn stop_argv(tail: &[String], settings: &StopSettings) -> Vec<String> {
    let mut argv = tail.to_vec();
    if !names_flag(tail, "--timeout-secs") {
        argv.splice(
            0..0,
            [
                "--timeout-secs".to_owned(),
                settings.timeout_secs.to_string(),
            ],
        );
    }
    argv
}

fn run_node_host_setup_item(
    command: &CommandDef,
    tail: &[String],
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let NoSettings {} = item_settings(command, &[])?;
    crate::client_key::require_operator_key(&default_app_root())?;
    run_node_host_setup_command(tail, console).map_err(map_local_err_with(
        "fix the cause it names, then run `ryeos node host setup --confirm` again",
    ))?;
    Ok(serde_json::Value::Null)
}

#[cfg(test)]
#[path = "package_items_tests.rs"]
mod tests;
