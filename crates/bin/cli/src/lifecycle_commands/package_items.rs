//! The lifecycle verbs as handlers of the installed package's command items.
//!
//! `init`, `start`, `stop` and `node host setup` are command items that
//! resolve from the package (see `package_dispatch`), so they run before any
//! node config loads, and `stop` reaches a node whose config no longer
//! verifies. Each handler reads its item's signed settings, typed, and runs
//! the verb on the CLI's own runtime.

use super::first_run_plan::{
    FirstRunPlan, Origin, PlanInputs, PlanStep, SignedSource, answered_yes, plan_step,
};
use super::*;
use crate::command_settings::item_settings;
use crate::package_dispatch::{BootstrapHandler, on_current_runtime};
use ryeos_runtime::CommandDef;

/// The lifecycle handlers, by the names their items give.
pub(crate) const PACKAGE_HANDLERS: &[BootstrapHandler] = &[
    BootstrapHandler {
        name: crate::help_screens::HELP_HANDLER,
        run: |command, tail, context, console| {
            crate::help_screens::run_item(command, tail, context, console)
        },
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: crate::help_screens::COMMANDS_HANDLER,
        run: |command, tail, context, console| {
            crate::help_screens::run_item(command, tail, context, console)
        },
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_init",
        run: run_init_item,
        install_publisher_only: true,
        check_settings: |command| init_settings(command).map(drop),
    },
    BootstrapHandler {
        name: "lifecycle_node_host_setup",
        run: run_node_host_setup_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_start",
        run: run_start_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_stop",
        run: run_stop_item,
        install_publisher_only: true,
        check_settings: |command| stop_settings(command).map(drop),
    },
    BootstrapHandler {
        name: "lifecycle_node_status",
        run: super::node_items::run_status_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_doctor",
        run: super::node_items::run_doctor_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_backup_create",
        run: super::node_items::run_backup_create_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_backup_verify",
        run: super::node_items::run_backup_verify_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_backup_recovery_key_create",
        run: super::node_items::run_recovery_key_create_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_policy_apply",
        run: super::node_items::run_policy_apply_item,
        install_publisher_only: true,
        check_settings: |command| super::node_items::policy_apply_settings(command).map(drop),
    },
    BootstrapHandler {
        name: "lifecycle_node_reset_execution_history",
        run: super::maintenance_items::run_node_reset_execution_history_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_reset_execution_history_scratch",
        run: super::maintenance_items::run_node_reset_execution_history_scratch_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_reset_authorization",
        run: super::maintenance_items::run_node_reset_authorization_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_authorization_revoke",
        run: super::maintenance_items::run_node_authorization_revoke_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_authorization_export_revocations",
        run: super::maintenance_items::run_node_authorization_export_revocations_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_reset_accounting_ledger",
        run: super::maintenance_items::run_node_reset_accounting_ledger_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_reset_replay_indexes",
        run: super::maintenance_items::run_node_reset_replay_indexes_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_reset_external_content_bindings",
        run: super::maintenance_items::run_node_reset_external_content_bindings_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_reset_bundle_events",
        run: super::maintenance_items::run_node_reset_bundle_events_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_large_objects_purge_quarantine",
        run: super::maintenance_items::run_node_large_objects_purge_quarantine_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_reset_policy_generation",
        run: super::maintenance_items::run_node_reset_policy_generation_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_capacity_reissue",
        run: super::maintenance_items::run_node_capacity_reissue_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_capacity_repair_account",
        run: super::maintenance_items::run_node_capacity_repair_account_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_capacity_reanchor",
        run: super::maintenance_items::run_node_capacity_reanchor_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_offline_operation_facts",
        run: super::maintenance_items::run_node_offline_operation_facts_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_offline_operation_sign",
        run: super::maintenance_items::run_node_offline_operation_sign_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_offline_operation_submit",
        run: super::maintenance_items::run_node_offline_operation_submit_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_offline_operation_list",
        run: super::maintenance_items::run_node_offline_operation_list_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_allow_restart",
        run: super::maintenance_items::run_node_allow_restart_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_substrate_digest",
        run: super::maintenance_items::run_node_substrate_digest_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_authority_log_check",
        run: super::maintenance_items::run_node_authority_log_check_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_authority_log_examine",
        run: super::maintenance_items::run_node_authority_log_examine_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_sign_edit",
        run: super::maintenance_items::run_node_sign_edit_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_rename",
        run: super::maintenance_items::run_node_rename_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_bundle_state_export",
        run: super::state_items::run_node_bundle_state_export_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_bundle_state_import",
        run: super::state_items::run_node_bundle_state_import_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_bundle_state_remove",
        run: super::state_items::run_node_bundle_state_remove_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_bundle_release_abandon_record",
        run: super::state_items::run_node_bundle_release_abandon_record_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_bundle_staging_apply",
        run: super::state_items::run_node_bundle_staging_apply_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_bundle_staging_apply_plan",
        run: super::state_items::run_node_bundle_staging_apply_plan_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_registry_add",
        run: super::state_items::run_registry_add_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_registry_remove",
        run: super::state_items::run_registry_remove_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_trust_principal_pin",
        run: super::state_items::run_trust_principal_pin_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_trust_principal_unpin",
        run: super::state_items::run_trust_principal_unpin_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_trust_pin",
        run: super::state_items::run_trust_pin_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_trust_scope",
        run: super::state_items::run_trust_scope_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_trust_retire",
        run: super::state_items::run_trust_retire_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_trust_revoke",
        run: super::state_items::run_trust_revoke_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_trust_succeed",
        run: super::state_items::run_trust_succeed_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_trust_succession_statement",
        run: super::state_items::run_trust_succession_statement_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_project_register",
        run: super::state_items::run_project_register_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_project_unregister",
        run: super::state_items::run_project_unregister_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_project_move",
        run: super::state_items::run_project_move_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_host_access_revoke",
        run: super::state_items::run_node_host_access_revoke_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_host_access_list",
        run: super::state_items::run_node_host_access_list_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_bundle_set_update",
        run: super::state_items::run_node_bundle_set_update_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_host_retire",
        run: super::state_items::run_node_host_retire_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_upgrade",
        run: super::state_items::run_node_upgrade_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_host_access_grant",
        run: super::state_items::run_node_host_access_grant_item,
        install_publisher_only: true,
        check_settings: |command| super::state_items::host_access_grant_settings(command).map(drop),
    },
    BootstrapHandler {
        name: "lifecycle_identity",
        run: super::meta_items::run_identity_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    #[cfg(feature = "model-provider-setup")]
    BootstrapHandler {
        name: "lifecycle_setup",
        run: super::meta_items::run_setup_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_operator_rotate",
        run: super::meta_items::run_node_operator_rotate_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_authoring_rotate",
        run: super::meta_items::run_node_authoring_rotate_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_binaries_record",
        run: super::meta_items::run_binaries_record_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_binaries_verify",
        run: super::meta_items::run_binaries_verify_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_bundle_resign",
        run: super::meta_items::run_bundle_resign_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_bundle_seal",
        run: super::meta_items::run_bundle_seal_item,
        install_publisher_only: true,
        check_settings: |command| super::meta_items::bundle_seal_settings(command).map(drop),
    },
    BootstrapHandler {
        name: "lifecycle_node_external_execution_compose",
        run: super::external_items::run_node_external_execution_compose_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_external_execution_qualification_session_compose",
        run: super::external_items::run_node_external_execution_qualification_session_compose_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_external_execution_snapshot_compose",
        run: super::external_items::run_node_external_execution_snapshot_compose_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_external_execution_snapshot_qualification_compose",
        run: super::external_items::run_node_external_execution_snapshot_qualification_compose_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_external_execution_recompose",
        run: super::external_items::run_node_external_execution_recompose_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_external_execution_retire",
        run: super::external_items::run_node_external_execution_retire_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
    BootstrapHandler {
        name: "lifecycle_node_external_execution_provision_credential",
        run: super::external_items::run_node_external_execution_provision_credential_item,
        install_publisher_only: true,
        check_settings: |command| {
            super::external_items::provision_credential_settings(command).map(drop)
        },
    },
    BootstrapHandler {
        name: "lifecycle_external_content_product_publish",
        run: super::client_items::run_external_content_product_publish_item,
        install_publisher_only: true,
        check_settings: |command| super::client_items::product_publish_settings(command).map(drop),
    },
    BootstrapHandler {
        name: "lifecycle_codex_login_device",
        run: super::client_items::run_codex_login_device_item,
        install_publisher_only: true,
        check_settings: check_no_settings,
    },
];

/// `stop`'s settings: the wait the item gives when the command names none.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StopSettings {
    pub(super) timeout_secs: u64,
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
pub(super) fn names_flag(tail: &[String], flag: &str) -> bool {
    tail.iter()
        .take_while(|token| token.as_str() != "--")
        .any(|token| token == flag || token.starts_with(&format!("{flag}=")))
}

/// The value the verb's own parser reads for `id` from `argv`: the check
/// that a default the handler puts in front reaches the verb as given.
#[cfg(test)]
pub(super) fn parsed_value(command: clap::Command, argv: &[String], id: &str) -> String {
    let matches = command
        .try_get_matches_from(argv)
        .unwrap_or_else(|error| panic!("{argv:?}: {error}"));
    let mut values = matches
        .get_raw(id)
        .unwrap_or_else(|| panic!("{argv:?}: no {id}"));
    let value = values.next().unwrap().to_string_lossy().into_owned();
    assert!(values.next().is_none(), "{argv:?}: {id} given twice");
    value
}

/// No settings at all: a handler that reads none refuses an item that gives
/// some, rather than ignore them.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NoSettings {}

/// The settings check of a handler that reads none.
pub(super) fn check_no_settings(command: &CommandDef) -> Result<(), CliError> {
    let NoSettings {} = item_settings(command, &[])?;
    Ok(())
}

/// `init`'s settings, typed, with the profile name checked.
fn init_settings(command: &CommandDef) -> Result<InitSettings, CliError> {
    let settings: InitSettings = item_settings(command, &["profile", "bundle_source"])?;
    ryeos_node_runtime::node_policy::generation::validate_init_profile_name(&settings.profile)
        .map_err(|error| CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason: format!("profile: {error:#}"),
        })?;
    Ok(settings)
}

/// `stop`'s settings, typed, with a positive wait.
fn stop_settings(command: &CommandDef) -> Result<StopSettings, CliError> {
    let settings: StopSettings = item_settings(command, &["timeout_secs"])?;
    if settings.timeout_secs == 0 {
        return Err(CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason: "timeout_secs is 0; a stop needs a positive wait".to_owned(),
        });
    }
    Ok(settings)
}

fn run_init_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let settings = init_settings(command)?;
    let executable = std::env::current_exe()?;
    let source = settings
        .bundle_source
        .resolve(&executable)
        .map_err(|reason| CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason,
        })?;
    let init_system = lillux::host_floor::init_system();
    let node_present = |app_root: &Path| {
        crate::package_dispatch::node_presence(app_root, &crate::package_dispatch::FsReads)
            .map(|presence| presence == crate::package_dispatch::NodePresence::Present)
            .unwrap_or(true)
    };
    let fix = "fix the cause it names, then run `ryeos init` again";
    let argv = init_argv(
        tail,
        &settings,
        &source,
        init_system.has_host_service_adapter(),
        &node_present,
    )
    .map_err(map_local_err_with(fix))?;
    // Arguments that do not parse are init's to refuse; no plan for them.
    let plan = match InitArgs::try_parse_from(&argv) {
        Ok(args) => {
            let app_root = args.app_root.clone().unwrap_or_else(default_app_root);
            let step = plan_step(
                &args,
                !node_present(&app_root),
                console.capabilities().interactive(),
                || build_plan(command, tail, &args, &source, init_system),
            )
            .map_err(map_local_err_with(fix))?;
            match settle_plan(step, args.json, console, &mut std::io::stdin().lock())? {
                Settled::Go(plan) => plan,
                Settled::Declined => return Ok(serde_json::Value::Null),
            }
        }
        Err(_) => None,
    };
    on_current_runtime(run_init_command_planned(&argv, console, plan))
        .map_err(map_local_err_with(fix))?;
    Ok(serde_json::Value::Null)
}

/// The plan for a first initialization run with `args` (the command's own
/// arguments being `tail`), each value with where it came from.
fn build_plan(
    command: &CommandDef,
    tail: &[String],
    args: &InitArgs,
    item_source: &Path,
    init_system: lillux::host_floor::InitSystem,
) -> anyhow::Result<FirstRunPlan> {
    let profile = args
        .node_profile
        .clone()
        .context("a first initialization names a node profile")?;
    let source = args
        .source
        .clone()
        .unwrap_or_else(|| item_source.to_path_buf());
    let facts = ryeos_node::init::profile_plan_facts(
        &source,
        &profile,
        &args.trust_files,
        init_system.has_host_service_adapter(),
    )
    .with_context(|| format!("read node profile {profile} for the plan"))?;
    let host_class = match (&args.host_class, names_flag(tail, "--host-class")) {
        (Some(class), true) => (class.clone(), Origin::Flag("--host-class".to_owned())),
        (Some(class), false) => (
            class.clone(),
            Origin::Profile(
                facts
                    .class
                    .as_ref()
                    .map(|(_, field)| (*field).to_owned())
                    .unwrap_or_else(|| "host_class".to_owned()),
            ),
        ),
        (None, _) => anyhow::bail!("a first initialization names a host class"),
    };
    Ok(FirstRunPlan::build(PlanInputs {
        item: SignedSource::read(&command.source_file)?,
        profile: (
            profile,
            if names_flag(tail, "--node-profile") {
                Origin::Flag("--node-profile".to_owned())
            } else {
                Origin::Item("profile".to_owned())
            },
        ),
        facts,
        host_class,
        init_system,
        source: (
            source,
            if names_flag(tail, "--source") {
                Origin::Flag("--source".to_owned())
            } else {
                Origin::Item("bundle_source".to_owned())
            },
        ),
    }))
}

/// What the plan step leaves init to do.
enum Settled {
    /// Go on, carrying the plan for the `--json` report.
    Go(Option<serde_json::Value>),
    /// The person said no at the prompt; nothing was written.
    Declined,
}

/// `answer` is where the prompt's reply is read from: the terminal's input in
/// `ryeos init`, a planted reply in tests.
fn settle_plan(
    step: PlanStep,
    json: bool,
    console: &crate::tty::Console,
    answer: &mut dyn std::io::BufRead,
) -> Result<Settled, CliError> {
    match step {
        PlanStep::None => Ok(Settled::Go(None)),
        PlanStep::Confirmed(plan) => {
            if !json {
                console.document(&plan.document())?;
            }
            Ok(Settled::Go(Some(plan.json())))
        }
        PlanStep::Ask(plan) => {
            console.document(&plan.document())?;
            console.text("Initialize this node as planned? [y/N]")?;
            let mut reply = String::new();
            answer.read_line(&mut reply)?;
            if answered_yes(&reply) {
                Ok(Settled::Go(Some(plan.json())))
            } else {
                console.text("Nothing was written. Run `ryeos init` again to see the plan.")?;
                Ok(Settled::Declined)
            }
        }
        PlanStep::Refuse(plan) => {
            if !json {
                console.document(&plan.document())?;
            }
            Err(CliError::Refused(
                crate::error::CodedRefusal::new(
                    "init_plan_unconfirmed",
                    "a first initialization shows its plan and waits for a confirmation, and \
                     there is no terminal to ask on",
                    "read the plan, then run the same command with --confirm-plan",
                    Some(serde_json::json!({ "plan": plan.json() })),
                )
                .expect("a fixed snake_case code"),
            ))
        }
    }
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
    if !node_present(&app_root) {
        let profile = match &args.node_profile {
            Some(named) => named.clone(),
            None => {
                added.extend(["--node-profile".to_owned(), settings.profile.clone()]);
                settings.profile.clone()
            }
        };
        if args.host_class.is_none() {
            let (class, _field) = ryeos_node::init::profile_host_class(
                &source,
                &profile,
                &args.trust_files,
                has_host_service,
            )
            .with_context(|| format!("read the host class of node profile {profile}"))?;
            added.extend(["--host-class".to_owned(), class]);
        }
    }
    added.extend(tail.iter().cloned());
    Ok(added)
}

fn run_start_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let NoSettings {} = item_settings(command, &[])?;
    on_current_runtime(run_start_command(tail, console)).map_err(map_local_err_with(
        "run `ryeos node doctor` for the cause, then `ryeos start`",
    ))?;
    Ok(serde_json::Value::Null)
}

fn run_stop_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let settings = stop_settings(command)?;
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
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let NoSettings {} = item_settings(command, &[])?;
    run_node_host_setup_command(tail, console).map_err(map_local_err_with(
        "fix the cause it names, then run `ryeos node host setup --confirm` again",
    ))?;
    Ok(serde_json::Value::Null)
}

#[cfg(test)]
#[path = "package_items_tests.rs"]
mod tests;
