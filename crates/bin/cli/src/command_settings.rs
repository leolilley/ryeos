//! The typed settings a command item's handler reads from the item itself.
//!
//! One reader for every handler, package or client, so an item's settings are
//! reached one way: the `CommandDef` the dispatcher already resolved and
//! verified, never a second read of the item from a path.

use crate::error::CliError;
use ryeos_runtime::{CommandDef, CommandDispatch};

/// The handler settings `command` carries, read as `T`. A missing settings
/// map reads as an empty one, so a missing required setting is refused by
/// name.
pub(crate) fn item_settings<T: serde::de::DeserializeOwned>(
    command: &CommandDef,
    required: &[&str],
) -> Result<T, CliError> {
    let CommandDispatch::LocalHandler { settings, .. } = &command.dispatch else {
        return Err(CliError::CommandItemSettingInvalid {
            item: command.name.clone(),
            reason: "the item is not a local handler, so it carries no handler settings".to_owned(),
        });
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
