//! The identity, setup, key-rotation and bundle signing verbs as handlers of
//! the installed package's command items.
//!
//! A handler that reads no settings refuses an item that carries some, then
//! runs the verb on the CLI's own runtime with the command's own arguments.

use super::item_handler::item_handler;
use super::*;
use crate::command_settings::item_settings;
use ryeos_runtime::CommandDef;

item_handler!(run_identity_item, sync run_identity_command);
#[cfg(feature = "model-provider-setup")]
item_handler!(run_setup_item, async run_setup_command);
item_handler!(run_node_operator_rotate_item, sync crate::lifecycle_key_rotation::run_operator);
item_handler!(run_node_authoring_rotate_item, sync crate::lifecycle_key_rotation::run_authoring);
item_handler!(run_bundle_resign_item, sync crate::lifecycle_bundle_resign::run);
item_handler!(run_binaries_record_item, sync crate::lifecycle_binaries_record::run);
item_handler!(run_binaries_verify_item, sync crate::lifecycle_binaries_verify::run);

/// `bundle seal`'s settings: the owner label a trust document takes when the
/// command names none.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BundleSealSettings {
    pub(super) owner: String,
}

/// `bundle seal`'s settings, typed, with an owner label that is not blank.
pub(super) fn bundle_seal_settings(command: &CommandDef) -> Result<BundleSealSettings, CliError> {
    let settings: BundleSealSettings = item_settings(command, &["owner"])?;
    if settings.owner.trim().is_empty() {
        return Err(CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason: "owner: the owner label is blank".to_owned(),
        });
    }
    Ok(settings)
}

/// The command's own arguments, with the item's owner label put in front
/// when they name none.
pub(super) fn bundle_seal_argv(tail: &[String], settings: &BundleSealSettings) -> Vec<String> {
    let mut argv = tail.to_vec();
    if !super::package_items::names_flag(tail, "--owner") {
        argv.splice(0..0, ["--owner".to_owned(), settings.owner.clone()]);
    }
    argv
}

pub(super) fn run_bundle_seal_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let settings = bundle_seal_settings(command)?;
    crate::lifecycle_bundle_seal::run(&bundle_seal_argv(tail, &settings), console)
        .map_err(map_local_err)?;
    Ok(serde_json::Value::Null)
}

#[cfg(test)]
#[path = "meta_items_tests.rs"]
mod tests;
