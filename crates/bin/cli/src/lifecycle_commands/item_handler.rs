//! The handler shape most package command items share.

/// A handler that reads no settings and runs `$call` on the command's own
/// arguments (with the verb word first, for a module that takes one).
macro_rules! item_handler {
    ($name:ident, sync $call:path) => {
        pub(super) fn $name(
            command: &ryeos_runtime::CommandDef,
            tail: &[String],
            _context: &$crate::package_dispatch::CommandContext<'_>,
            console: &crate::tty::Console,
        ) -> Result<serde_json::Value, $crate::error::CliError> {
            let $crate::lifecycle_commands::package_items::NoSettings {} =
                $crate::command_settings::item_settings(command, &[])?;
            $call(tail, console).map_err($crate::lifecycle_commands::map_local_err)?;
            Ok(serde_json::Value::Null)
        }
    };
    ($name:ident, async $call:path) => {
        pub(super) fn $name(
            command: &ryeos_runtime::CommandDef,
            tail: &[String],
            _context: &$crate::package_dispatch::CommandContext<'_>,
            console: &crate::tty::Console,
        ) -> Result<serde_json::Value, $crate::error::CliError> {
            let $crate::lifecycle_commands::package_items::NoSettings {} =
                $crate::command_settings::item_settings(command, &[])?;
            $crate::package_dispatch::on_current_runtime($call(tail, console))
                .map_err($crate::lifecycle_commands::map_local_err)?;
            Ok(serde_json::Value::Null)
        }
    };
    ($name:ident, verb $verb:literal $call:path) => {
        pub(super) fn $name(
            command: &ryeos_runtime::CommandDef,
            tail: &[String],
            _context: &$crate::package_dispatch::CommandContext<'_>,
            console: &crate::tty::Console,
        ) -> Result<serde_json::Value, $crate::error::CliError> {
            let $crate::lifecycle_commands::package_items::NoSettings {} =
                $crate::command_settings::item_settings(command, &[])?;
            $call($verb, tail, console).map_err($crate::lifecycle_commands::map_local_err)?;
            Ok(serde_json::Value::Null)
        }
    };
}

pub(super) use item_handler;
