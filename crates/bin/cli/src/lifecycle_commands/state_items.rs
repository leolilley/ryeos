//! The bundle-state, staging, registry, trust, project, host-access, host
//! and upgrade verbs as handlers of the installed package's command items.
//!
//! A handler that reads no settings refuses an item that carries some, then
//! runs the verb on the CLI's own runtime with the command's own arguments.

use super::package_items::NoSettings;
use super::*;
use crate::command_settings::item_settings;
use crate::package_dispatch::on_current_runtime;
use ryeos_runtime::CommandDef;

/// A handler that reads no settings and runs `$call` on the command's own
/// arguments (with the verb word first, for a module that takes one).
macro_rules! item_handler {
    ($name:ident, sync $call:path) => {
        pub(super) fn $name(
            command: &CommandDef,
            tail: &[String],
            console: &crate::tty::Console,
        ) -> Result<serde_json::Value, CliError> {
            let NoSettings {} = item_settings(command, &[])?;
            $call(tail, console).map_err(map_local_err)?;
            Ok(serde_json::Value::Null)
        }
    };
    ($name:ident, async $call:path) => {
        pub(super) fn $name(
            command: &CommandDef,
            tail: &[String],
            console: &crate::tty::Console,
        ) -> Result<serde_json::Value, CliError> {
            let NoSettings {} = item_settings(command, &[])?;
            on_current_runtime($call(tail, console)).map_err(map_local_err)?;
            Ok(serde_json::Value::Null)
        }
    };
    ($name:ident, verb $verb:literal $call:path) => {
        pub(super) fn $name(
            command: &CommandDef,
            tail: &[String],
            console: &crate::tty::Console,
        ) -> Result<serde_json::Value, CliError> {
            let NoSettings {} = item_settings(command, &[])?;
            $call($verb, tail, console).map_err(map_local_err)?;
            Ok(serde_json::Value::Null)
        }
    };
}

item_handler!(run_node_bundle_state_export_item, verb "export" crate::lifecycle_bundle_state::run);
item_handler!(run_node_bundle_state_import_item, verb "import" crate::lifecycle_bundle_state::run);
item_handler!(run_node_bundle_state_remove_item, verb "remove" crate::lifecycle_bundle_state::run);
item_handler!(run_node_bundle_release_abandon_record_item, sync crate::lifecycle_release_records::run_abandon);
item_handler!(run_node_bundle_staging_apply_item, async crate::lifecycle_bundle_staging::run_apply);
item_handler!(run_node_bundle_staging_apply_plan_item, sync crate::lifecycle_bundle_staging::run_apply_plan);
item_handler!(run_registry_add_item, verb "add" crate::lifecycle_registry::run);
item_handler!(run_registry_remove_item, verb "remove" crate::lifecycle_registry::run);
item_handler!(run_trust_principal_pin_item, verb "pin" crate::lifecycle_trust::run_principal);
item_handler!(run_trust_principal_unpin_item, verb "unpin" crate::lifecycle_trust::run_principal);
item_handler!(run_trust_pin_item, verb "pin" crate::lifecycle_trust::run);
item_handler!(run_trust_scope_item, verb "scope" crate::lifecycle_trust::run);
item_handler!(run_trust_retire_item, verb "retire" crate::lifecycle_trust::run);
item_handler!(run_trust_revoke_item, verb "revoke" crate::lifecycle_trust::run);
item_handler!(run_trust_succeed_item, verb "succeed" crate::lifecycle_trust::run);
item_handler!(run_trust_succession_statement_item, verb "succession-statement" crate::lifecycle_trust::run);
item_handler!(run_project_register_item, verb "register" crate::lifecycle_project::run);
item_handler!(run_project_unregister_item, verb "unregister" crate::lifecycle_project::run);
item_handler!(run_project_move_item, verb "move" crate::lifecycle_project::run);
item_handler!(run_node_host_access_revoke_item, sync crate::lifecycle_host_access::run_revoke);
item_handler!(run_node_host_access_list_item, sync crate::lifecycle_host_access::run_list);
item_handler!(run_node_bundle_set_update_item, async crate::bundle_set_update::run);
item_handler!(run_node_host_retire_item, sync run_node_host_retire_command);
item_handler!(run_node_upgrade_item, async crate::node_upgrade::run_node_upgrade_command);

/// `node host-access grant`'s settings: the containment a grant takes when
/// the command names none.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HostAccessGrantSettings {
    pub(super) containment: String,
}

/// `node host-access grant`'s settings, typed, with a containment the grant
/// knows.
pub(super) fn host_access_grant_settings(
    command: &CommandDef,
) -> Result<HostAccessGrantSettings, CliError> {
    let settings: HostAccessGrantSettings = item_settings(command, &["containment"])?;
    crate::lifecycle_host_access::parse_containment(&settings.containment).map_err(|reason| {
        CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason: format!("containment: {reason}"),
        }
    })?;
    Ok(settings)
}

/// The command's own arguments, with the item's containment put in front
/// when they name none.
pub(super) fn host_access_grant_argv(
    tail: &[String],
    settings: &HostAccessGrantSettings,
) -> Vec<String> {
    let mut argv = tail.to_vec();
    if !super::package_items::names_flag(tail, "--containment") {
        argv.splice(
            0..0,
            ["--containment".to_owned(), settings.containment.clone()],
        );
    }
    argv
}

pub(super) fn run_node_host_access_grant_item(
    command: &CommandDef,
    tail: &[String],
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let settings = host_access_grant_settings(command)?;
    crate::lifecycle_host_access::run_grant(&host_access_grant_argv(tail, &settings), console)
        .map_err(map_local_err)?;
    Ok(serde_json::Value::Null)
}

#[cfg(test)]
#[path = "state_items_tests.rs"]
mod tests;
