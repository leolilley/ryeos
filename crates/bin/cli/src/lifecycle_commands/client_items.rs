//! The client composites, `external-content product publish` and `codex
//! login device`, as handlers of the installed package's command items.
//!
//! Each runs against the node: it reads the node's verified config and
//! command-registration policy from the command's context, which loads them
//! once, and the global `--project` from the same context.

use super::*;
use crate::command_settings::item_settings;
use crate::package_dispatch::{CommandContext, on_current_runtime};
use ryeos_runtime::CommandDef;

pub(super) fn run_codex_login_device_item(
    command: &CommandDef,
    tail: &[String],
    context: &CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let super::package_items::NoSettings {} = item_settings(command, &[])?;
    let node = context.node_config()?;
    on_current_runtime(crate::codex_device_login::run(
        tail,
        context.app_root(),
        &node.snapshot,
        &node.registration,
        console,
    ))?;
    Ok(serde_json::Value::Null)
}

/// `external-content product publish`'s settings: how long it waits for the
/// activation or the producer when the command names no `--timeout-secs`.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProductPublishSettings {
    pub(super) timeout_secs: u64,
}

/// `product publish`'s settings, typed, with a wait that is not zero.
pub(super) fn product_publish_settings(
    command: &CommandDef,
) -> Result<ProductPublishSettings, CliError> {
    let settings: ProductPublishSettings = item_settings(command, &["timeout_secs"])?;
    if settings.timeout_secs == 0 {
        return Err(CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason: "timeout_secs: the wait is zero".to_owned(),
        });
    }
    Ok(settings)
}

/// The command's own arguments, with the item's wait put in front when they
/// name none.
pub(super) fn product_publish_argv(
    tail: &[String],
    settings: &ProductPublishSettings,
) -> Vec<String> {
    let mut argv = tail.to_vec();
    if !super::package_items::names_flag(tail, "--timeout-secs") {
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

pub(super) fn run_external_content_product_publish_item(
    command: &CommandDef,
    tail: &[String],
    context: &CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let settings = product_publish_settings(command)?;
    let node = context.node_config()?;
    on_current_runtime(crate::product_publish::run(
        &product_publish_argv(tail, &settings),
        context.app_root(),
        context.project(),
        &node.snapshot,
        &node.registration,
        console,
    ))?;
    Ok(serde_json::Value::Null)
}

#[cfg(test)]
#[path = "client_items_tests.rs"]
mod tests;
