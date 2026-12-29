//! The help verbs: `help`, `commands` are command items of
//! the shipped package, and these are the screens their handlers run.
//!
//! Help never resolves the default app root. Its command list comes from the
//! install beside the binary; node-backed features run only when a node is
//! explicitly selected (`--app-root`, or a readable `RYEOS_APP_ROOT`).
//! When the package cannot supply the items (none installed, or its directory
//! cannot be read), the same screens answer to the same words, and the help
//! source's note names the fault and the next step.

use ryeos_runtime::{CommandDef, CommandDispatch};

use crate::error::CliError;
use crate::help_source::HelpCommands;

/// The handler names of the three help items.
pub(crate) const HELP_HANDLER: &str = "help_screen";
pub(crate) const COMMANDS_HANDLER: &str = "commands_screen";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// The command browser, one command's help, or with `--all` the
    /// exhaustive reference.
    Help,
    /// The full verified command list.
    Commands,
}

fn form_of_handler(handler: &str) -> Option<Form> {
    match handler {
        HELP_HANDLER => Some(Form::Help),
        COMMANDS_HANDLER => Some(Form::Commands),
        _ => None,
    }
}

/// The screen `rest` asks for: the longest item of the package that names
/// one of the two help handlers and whose tokens begin `rest`. With no readable
/// package (none installed, or one that cannot be read), the words of the
/// fallback answer.
pub(crate) fn form_for(rest: &[String], help: &HelpCommands) -> Option<Form> {
    let mut found_any = false;
    let mut best: Option<(usize, Form)> = None;
    for command in &help.commands {
        let CommandDispatch::LocalHandler { handler, .. } = &command.dispatch else {
            continue;
        };
        let Some(form) = form_of_handler(handler) else {
            continue;
        };
        found_any = true;
        if rest.starts_with(&command.tokens)
            && best.is_none_or(|(len, _)| command.tokens.len() > len)
        {
            best = Some((command.tokens.len(), form));
        }
    }
    // A package that is installed and readable decides: with no help item in
    // it, help is refused like any verb the package lacks.
    if found_any || matches!(help.source, crate::help_source::HelpSource::Installed(_)) {
        return best.map(|(_, form)| form);
    }
    match rest.first().map(String::as_str) {
        Some("help") => Some(Form::Help),
        Some("commands") if rest.len() == 1 => Some(Form::Commands),
        _ => None,
    }
}

/// Run one screen. `rest` is the command's words without the `--app-root`
/// flag, the verb's own words first.
pub(crate) async fn run(
    form: Form,
    rest: &[String],
    node_app_root: Option<&std::path::Path>,
    project_path: &str,
    help: &HelpCommands,
    console: &crate::tty::Console,
) -> Result<(), CliError> {
    let node = node_app_root.map(|app_root| crate::help::SelectedNode {
        app_root,
        project_path,
    });
    if form == Form::Commands {
        return crate::help::print_help(console, help, node).map_err(CliError::from);
    }
    // `ryeos help` is the bounded interactive command browser. Its plain and
    // redirected forms preserve deterministic one-shot output.
    let force_plain = rest.iter().any(|token| token == "--plain");
    let exhaustive = rest.iter().any(|token| token == "--all");
    let help_tokens = rest
        .iter()
        .skip(1)
        .filter(|token| !matches!(token.as_str(), "--plain" | "--all"))
        .cloned()
        .collect::<Vec<_>>();
    if exhaustive && !help_tokens.is_empty() {
        return Err(CliError::Local {
            detail: "`ryeos help --all` cannot be combined with command tokens".to_string(),
            fix: "run `ryeos help --all` alone, or `ryeos help <command>`".into(),
        });
    }
    if !exhaustive
        && !force_plain
        && console.capabilities().interactive()
        && crate::tty::help_flow::supported_geometry()
    {
        return crate::tty::help_flow::run(
            console,
            help,
            node_app_root,
            project_path,
            (!help_tokens.is_empty()).then_some(help_tokens.as_slice()),
        )
        .await;
    }
    if help_tokens.is_empty() {
        crate::help::print_help(console, help, node).map_err(CliError::from)
    } else {
        crate::help::print_command_help(console, &help_tokens, help, node)
    }
}

/// A help item's handler: the item's own words and the arguments after them,
/// run through the same screens.
pub(crate) fn run_item(
    command: &CommandDef,
    tail: &[String],
    context: &crate::package_dispatch::CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<serde_json::Value, CliError> {
    let CommandDispatch::LocalHandler { handler, .. } = &command.dispatch else {
        return Err(CliError::Local {
            detail: format!("`{}` is not a handler item", command.name),
            fix: crate::error::fix::BUG.into(),
        });
    };
    let form = form_of_handler(handler).ok_or_else(|| CliError::Local {
        detail: format!("`{handler}` is not a help handler"),
        fix: crate::error::fix::BUG.into(),
    })?;
    let mut rest = command.tokens.clone();
    rest.extend(tail.iter().cloned());
    let node = crate::help_source::explicit_app_root(&rest);
    let rest = crate::help_source::without_app_root_flag(&rest);
    let project = context
        .project()
        .and_then(|path| path.to_str())
        .unwrap_or(".")
        .to_owned();
    crate::package_dispatch::on_current_runtime(run(
        form,
        &rest,
        node.as_deref(),
        &project,
        &crate::help_source::load_help_commands(),
        console,
    ))?;
    Ok(serde_json::Value::Null)
}
