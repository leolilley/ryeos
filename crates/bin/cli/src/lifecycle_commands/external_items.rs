//! The external-execution verbs as handlers of the installed package's
//! command items.
//!
//! A handler that reads no settings refuses an item that carries some, then
//! runs the verb with the command's own arguments.

use super::item_handler::item_handler;
use super::*;
use crate::command_settings::item_settings;
use ryeos_runtime::CommandDef;

item_handler!(run_node_external_execution_compose_item, sync crate::lifecycle_external_compose::run_external_compose);
item_handler!(run_node_external_execution_qualification_session_compose_item, sync crate::lifecycle_external_qualification_compose::run_qualification_session_compose);
item_handler!(run_node_external_execution_snapshot_compose_item, sync crate::lifecycle_external_snapshot_compose::run_snapshot_compose);
item_handler!(run_node_external_execution_snapshot_qualification_compose_item, sync crate::lifecycle_external_snapshot_compose::run_snapshot_qualification_compose);
item_handler!(run_node_external_execution_recompose_item, sync crate::lifecycle_external_recompose::run_recompose);
item_handler!(run_node_external_execution_retire_item, sync crate::lifecycle_external_retire::run_retire);

/// `node external-execution provision-credential`'s settings: the section a
/// credential's binding is under when the command names none.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProvisionCredentialSettings {
    pub(super) section: String,
}

/// `provision-credential`'s settings, typed, with a section the vault knows.
pub(super) fn provision_credential_settings(
    command: &CommandDef,
) -> Result<ProvisionCredentialSettings, CliError> {
    let settings: ProvisionCredentialSettings = item_settings(command, &["section"])?;
    ryeos_app::node_config::sections::external_execution::provision::ProvisionSection::parse(
        &settings.section,
    )
    .map_err(|reason| CliError::CommandItemSettingInvalid {
        item: command.name.clone(),
        reason: format!("section: {reason}"),
    })?;
    Ok(settings)
}

/// The command's own arguments, with the item's section put in front when
/// they name none.
pub(super) fn provision_credential_argv(
    tail: &[String],
    settings: &ProvisionCredentialSettings,
) -> Vec<String> {
    let mut argv = tail.to_vec();
    if !super::package_items::names_flag(tail, "--section") {
        argv.splice(0..0, ["--section".to_owned(), settings.section.clone()]);
    }
    argv
}

pub(super) fn run_node_external_execution_provision_credential_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let settings = provision_credential_settings(command)?;
    crate::lifecycle_external_credential::run_external_provision_credential(
        &provision_credential_argv(tail, &settings),
        console,
    )
    .map_err(map_local_err)?;
    Ok(serde_json::Value::Null)
}

#[cfg(test)]
#[path = "external_items_tests.rs"]
mod tests;
