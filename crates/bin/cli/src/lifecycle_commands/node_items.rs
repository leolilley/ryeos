//! `node status`, `node doctor`, `node backup` and `node policy-apply` as
//! handlers of the installed package's command items.
//!
//! Each handler checks its item's settings, typed, then runs the verb on the
//! CLI's own runtime with the command's own arguments.

use super::package_items::NoSettings;
use super::*;
use crate::command_settings::item_settings;
use crate::package_dispatch::on_current_runtime;
use ryeos_runtime::CommandDef;

/// The refusal of a policy source larger than the item's bound.
pub(crate) const POLICY_SOURCE_OVER_BOUND: &str = "policy_source_over_bound";

/// `node policy-apply`'s settings: the largest policy source it reads.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyApplySettings {
    pub(super) source_max_bytes: u64,
}

/// `node policy-apply`'s settings, typed, with a positive bound.
pub(super) fn policy_apply_settings(command: &CommandDef) -> Result<PolicyApplySettings, CliError> {
    let settings: PolicyApplySettings = item_settings(command, &["source_max_bytes"])?;
    if settings.source_max_bytes == 0 {
        return Err(CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason: "source_max_bytes is 0; a policy source needs a positive bound".to_owned(),
        });
    }
    Ok(settings)
}

/// Refuse a policy source over `limit` bytes before reading it, naming the
/// item's field. A source that cannot be stat'd is left to the bounded read,
/// which refuses it as unreadable; a source that grows past the bound after
/// this check is refused by that read too.
pub(super) fn refuse_policy_source_over_bound(source: &Path, limit: u64) -> Result<()> {
    let Ok(metadata) = std::fs::symlink_metadata(source) else {
        return Ok(());
    };
    if !metadata.file_type().is_file() || metadata.len() <= limit {
        return Ok(());
    }
    let size = metadata.len();
    Err(anyhow::Error::new(
        crate::error::CodedRefusal::new(
            POLICY_SOURCE_OVER_BOUND,
            format!(
                "the policy source {} is {size} bytes, over the policy-apply item's \
                 source_max_bytes of {limit}",
                source.display()
            ),
            "split or trim the policy source, or raise source_max_bytes in the node \
             policy-apply command item",
            Some(serde_json::json!({
                "field": "source_max_bytes",
                "limit": limit,
                "size": size,
            })),
        )
        .expect("a fixed snake_case code"),
    ))
}

fn no_settings(command: &CommandDef) -> Result<(), CliError> {
    let NoSettings {} = item_settings(command, &[])?;
    Ok(())
}

pub(super) fn run_status_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    no_settings(command)?;
    on_current_runtime(run_status_command(tail, console))
        .map_err(map_local_err_with(APP_ROOT_FIX))?;
    Ok(serde_json::Value::Null)
}

pub(super) fn run_doctor_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    no_settings(command)?;
    on_current_runtime(run_node_doctor_command(tail, console))
        .map_err(map_local_err_with(APP_ROOT_FIX))?;
    Ok(serde_json::Value::Null)
}

pub(super) fn run_backup_create_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    no_settings(command)?;
    crate::lifecycle_credential_backup::run_create(tail, console).map_err(map_local_err)?;
    Ok(serde_json::Value::Null)
}

pub(super) fn run_backup_verify_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    no_settings(command)?;
    crate::lifecycle_credential_backup::run_verify(tail, console).map_err(map_local_err)?;
    Ok(serde_json::Value::Null)
}

pub(super) fn run_recovery_key_create_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    no_settings(command)?;
    crate::lifecycle_credential_backup::run_recovery_key(tail, console).map_err(map_local_err)?;
    Ok(serde_json::Value::Null)
}

pub(super) fn run_policy_apply_item(
    command: &CommandDef,
    tail: &[String],
    _context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let settings = policy_apply_settings(command)?;
    run_node_policy_apply_command(tail, settings.source_max_bytes, console)
        .map_err(map_local_err)?;
    Ok(serde_json::Value::Null)
}

#[cfg(test)]
#[path = "node_items_tests.rs"]
mod tests;
