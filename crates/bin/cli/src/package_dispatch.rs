//! Command items run from the installed package, before any node config
//! loads.
//!
//! Whether a node exists is decided by one probe and nothing else: a
//! `symlink_metadata` stat of `<app_root>/.ryeos/node`, the directory every
//! node config, policy and registry file lives under.
//!
//! A local-handler item that declares `resolve: package` is resolved here,
//! from the installed package's verified items, with or without a node, and
//! its handler runs with no node snapshot. For its tokens the node's registry
//! is never consulted. Its `no_node_tokens` (a bare `ryeos` among them) name
//! it only when no node exists.
//!
//! When no node exists every command is resolved here first:
//!
//! - an item that did not verify is refused with its reason, never skipped;
//! - an item that resolves from the node needs one and is refused naming it;
//! - no match leaves the command to the CLI's built-in paths.
//!
//! When a node exists, only package-resolved items answer here. An item
//! whose unverified body declares package resolution is refused with its
//! reason, never passed to the node's registry; everything else goes to the
//! node's own verified registry, which refuses a config that does not verify.
//!
//! The authority on this path is the item itself: it verifies against the
//! install's own publisher trust and declares that it runs before any node
//! exists. There is no node, so there is no grant to check.

use std::path::{Path, PathBuf};

use ryeos_runtime::{
    CommandDef, CommandDispatch, CommandRegistrationPolicy, CommandRegistry, CommandResolve,
    NodeAvailability,
};
use serde_json::Value;

use ryeos_app::node_config::NodeConfigSnapshot;

use crate::error::CliError;
use crate::help_source::PackageCommands;

/// The file access the no-node path makes outside the installed package. The
/// CLI uses the file system; tests record every path asked for.
pub trait PackageReads {
    fn symlink_metadata(&self, path: &Path) -> std::io::Result<std::fs::Metadata>;
}

/// [`PackageReads`] on the file system.
pub struct FsReads;

impl PackageReads for FsReads {
    fn symlink_metadata(&self, path: &Path) -> std::io::Result<std::fs::Metadata> {
        std::fs::symlink_metadata(path)
    }
}

/// Whether a node exists under an app root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodePresence {
    Absent,
    Present,
}

/// The directory whose existence means a node exists.
pub fn node_dir(app_root: &Path) -> PathBuf {
    app_root.join(ryeos_engine::AI_DIR).join("node")
}

/// The one existence probe. A stat error other than not-found is refused, as
/// a node config that cannot be read is.
pub fn node_presence(app_root: &Path, reads: &dyn PackageReads) -> Result<NodePresence, CliError> {
    let path = node_dir(app_root);
    match reads.symlink_metadata(&path) {
        Ok(_) => Ok(NodePresence::Present),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(NodePresence::Absent),
        Err(error) => Err(CliError::Local {
            detail: format!(
                "load verified node config: cannot tell whether {} exists: {error}",
                path.display()
            ),
            fix: crate::error::fix::NODE.into(),
        }),
    }
}

/// A local handler that runs from the installed package: the handler name a
/// command item names, and the function that runs it with the item, the
/// command's remaining arguments, the command's context and the console. A handler that awaits runs
/// its future on the CLI's own runtime (see [`on_current_runtime`]).
pub struct BootstrapHandler {
    pub name: &'static str,
    pub run: fn(
        &CommandDef,
        &[String],
        &CommandContext<'_>,
        &crate::tty::Console,
    ) -> Result<Value, CliError>,
    /// Whether the handler runs only for an item signed by the install's
    /// own publisher (the key of `<share>/.ryeos/PUBLISHER_TRUST.toml`): an
    /// item that verifies only under a bundle's own trust file and names the
    /// handler is refused.
    pub install_publisher_only: bool,
    /// Check the item's settings, typed, with every required one present,
    /// before anything of the command runs: an item missing a default its
    /// handler needs is refused naming the item and the setting.
    pub check_settings: fn(&CommandDef) -> Result<(), CliError>,
}

/// What a package handler may read beyond its item and its own arguments:
/// the app root and the global `--project` as the command gave them, and the
/// node's verified config and command-registration policy, loaded once, on
/// first use, through the same path the rest of dispatch uses.
pub struct CommandContext<'a> {
    app_root: &'a Path,
    project: Option<&'a Path>,
    node: std::cell::OnceCell<NodeCommandConfig>,
}

impl<'a> CommandContext<'a> {
    pub fn new(app_root: &'a Path, project: Option<&'a Path>) -> Self {
        Self {
            app_root,
            project,
            node: std::cell::OnceCell::new(),
        }
    }

    pub fn app_root(&self) -> &'a Path {
        self.app_root
    }

    /// The global `--project`, written before the verb.
    pub fn project(&self) -> Option<&'a Path> {
        self.project
    }

    /// The node's verified config and command-registration policy, loaded on
    /// first use and kept for the rest of the command.
    pub fn node_config(&self) -> Result<&NodeCommandConfig, CliError> {
        if let Some(loaded) = self.node.get() {
            return Ok(loaded);
        }
        let loaded = NodeCommandConfig::load(
            self.app_root,
            crate::node_descriptors::load_verified_snapshot(self.app_root),
        )?;
        Ok(self.node.get_or_init(|| loaded))
    }
}

/// The node's verified config snapshot and its command-registration policy:
/// what a command that runs against the node reads before it runs.
pub struct NodeCommandConfig {
    pub snapshot: ryeos_app::node_config::NodeConfigSnapshot,
    pub registration: CommandRegistrationPolicy,
}

impl NodeCommandConfig {
    /// The policy for `snapshot` (already loaded, or its load error), with
    /// the refusals every dispatch path gives.
    pub(crate) fn load(
        app_root: &Path,
        snapshot: anyhow::Result<ryeos_app::node_config::NodeConfigSnapshot>,
    ) -> Result<Self, CliError> {
        let snapshot = snapshot.map_err(|error| {
            CliError::from_local_chain(
                Some("load verified node config"),
                error.as_ref(),
                format!("{error:#}"),
                crate::error::fix::NODE,
            )
        })?;
        let node_policy = crate::node_descriptors::load_verified_policy_snapshot(app_root)
            .map_err(|error| {
                CliError::from_local_chain(
                    Some("load verified node policy"),
                    error.as_ref(),
                    format!("{error:#}"),
                    crate::error::fix::NODE,
                )
            })?;
        let registration = node_policy
            .require::<ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority>()
            .map_err(|error| CliError::Local {
                detail: format!("load command-registration policy: {error:#}"),
                fix: crate::error::fix::NODE.into(),
            })?
            .runtime_policy();
        Ok(Self {
            snapshot,
            registration,
        })
    }
}

/// The handlers that run from the installed package.
pub const BOOTSTRAP_HANDLERS: &[BootstrapHandler] = crate::lifecycle_commands::PACKAGE_HANDLERS;

/// Whether this binary can run `command`: an item that resolves from the
/// package and names a handler this ryeos was built without is refused when
/// run, and help leaves it out.
pub(crate) fn handler_built(command: &CommandDef) -> bool {
    match &command.dispatch {
        CommandDispatch::LocalHandler {
            handler,
            resolve: ryeos_runtime::CommandResolve::Package,
            ..
        } => BOOTSTRAP_HANDLERS
            .iter()
            .any(|known| known.name == handler.as_str()),
        _ => true,
    }
}

/// Run `future` to completion on the runtime the CLI is already inside,
/// without starting a second one: the worker thread is handed to blocking
/// work while the future runs on the current handle.
pub fn on_current_runtime<F: std::future::Future>(future: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(future))
}

/// The refusal for a refused item a command names.
pub(crate) fn refusal(item: &crate::help_source::RefusedCommand) -> CliError {
    if item
        .reason
        .starts_with(crate::help_source::AVAILABILITY_MISSING)
    {
        CliError::CommandItemAvailabilityMissing {
            item: item.name.clone(),
        }
    } else if item.duplicate_of.is_empty() {
        CliError::CommandItemUnverified {
            item: item.name.clone(),
            reason: item.reason.clone(),
        }
    } else {
        CliError::CommandItemNameDuplicate {
            item: item.name.clone(),
            files: item
                .duplicate_of
                .iter()
                .map(|file| file.display().to_string())
                .collect(),
        }
    }
}

/// The refused item `rest` names, when one answers to at least `matched_len`
/// tokens and `counts` holds for it.
fn refused_named<'a>(
    rest: &[String],
    package: &'a PackageCommands,
    matched_len: usize,
    counts: impl Fn(&crate::help_source::RefusedCommand) -> bool,
) -> Option<&'a crate::help_source::RefusedCommand> {
    package
        .refused
        .iter()
        .filter(|item| counts(item))
        .filter_map(|item| {
            let longest = item
                .tokens
                .iter()
                // The empty sequence names an item only for a bare command.
                .filter(|tokens| {
                    (!tokens.is_empty() || rest.is_empty()) && rest.starts_with(tokens.as_slice())
                })
                .map(Vec::len)
                .max()?;
            Some((longest, item))
        })
        .max_by_key(|(longest, _)| *longest)
        .filter(|(longest, _)| *longest >= matched_len)
        .map(|(_, item)| item)
}

fn package_registry(
    package: &PackageCommands,
    presence: NodePresence,
) -> Result<CommandRegistry, CliError> {
    let policy = CommandRegistrationPolicy::default();
    match presence {
        NodePresence::Absent => {
            CommandRegistry::from_records_without_node(&package.verified, &policy)
        }
        NodePresence::Present => CommandRegistry::from_records(&package.verified, &policy),
    }
    .map_err(|error| CliError::Local {
        detail: format!("load the installed package's commands: {error:#}"),
        fix: crate::error::fix::BUNDLE.into(),
    })
}

fn run_handler(
    command: &CommandDef,
    tail: &[String],
    package: &PackageCommands,
    presence: NodePresence,
    handlers: &[BootstrapHandler],
    context: &CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<Value, CliError> {
    let CommandDispatch::LocalHandler {
        handler,
        availability,
        ..
    } = &command.dispatch
    else {
        unreachable!("only local-handler items resolve from the package");
    };
    // A package item needs a node only when its availability says so; the
    // registry refused at load any package item that declares none.
    if *availability == Some(NodeAvailability::Node) && presence == NodePresence::Absent {
        return Err(CliError::CommandNeedsNode {
            item: command.name.clone(),
        });
    }
    let Some(known) = handlers.iter().find(|known| known.name == handler.as_str()) else {
        return Err(CliError::CommandHandlerNotBuilt {
            item: command.name.clone(),
            handler: handler.clone(),
        });
    };
    if known.install_publisher_only {
        let signer = package.signers.get(&command.source_file);
        if package.install_publisher.is_none() || signer != package.install_publisher.as_ref() {
            return Err(CliError::CommandItemUnverified {
                item: command.name.clone(),
                reason: format!(
                    "the handler {} runs only for an item signed by the install's own publisher",
                    known.name
                ),
            });
        }
    }
    (known.check_settings)(command)?;
    // Help for the command is its item's own, never the handler's parser's,
    // and reads no node file.
    if tail
        .iter()
        .take_while(|token| *token != "--")
        .any(|token| token == "--help" || token == "-h")
    {
        console.document(&crate::help::item_help(command))?;
        return Ok(Value::Null);
    }
    (known.run)(command, tail, context, console)
}

pub(crate) fn resolves_from_package(command: &CommandDef) -> bool {
    matches!(
        command.dispatch,
        CommandDispatch::LocalHandler {
            resolve: CommandResolve::Package,
            ..
        }
    )
}

/// Resolve and run `rest` against the installed package with no node.
/// `Ok(None)`: nothing in the package answers to it.
pub fn run_without_node(
    rest: &[String],
    package: &PackageCommands,
    handlers: &[BootstrapHandler],
    context: &CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<Option<Value>, CliError> {
    let registry = package_registry(package, NodePresence::Absent)?;
    let matched = registry.resolve(rest).ok();
    let matched_len = matched.as_ref().map_or(0, |matched| matched.consumed);
    if let Some(item) = refused_named(rest, package, matched_len, |_| true) {
        return Err(refusal(item));
    }
    let Some(matched) = matched else {
        return Ok(None);
    };
    if !resolves_from_package(&matched.command) {
        return Err(CliError::CommandNeedsNode {
            item: matched.command.name.clone(),
        });
    }
    run_handler(
        &matched.command,
        &rest[matched.consumed..],
        package,
        NodePresence::Absent,
        handlers,
        context,
        console,
    )
    .map(Some)
}

/// Resolve `rest` against the installed package's package-resolved items
/// only (with no node, their `no_node_tokens` too). `Ok(None)`: no such item
/// answers to it, and the CLI's built-ins or the node's registry follow. An
/// item whose unverified body declares package resolution and answers to
/// `rest` is refused, never passed on.
pub fn run_package_resolved(
    rest: &[String],
    package: &PackageCommands,
    presence: NodePresence,
    handlers: &[BootstrapHandler],
    context: &CommandContext<'_>,
    console: &crate::tty::Console,
) -> Result<Option<Value>, CliError> {
    let registry = package_registry(package, presence)?;
    let matched = registry
        .resolve(rest)
        .ok()
        .filter(|matched| resolves_from_package(&matched.command));
    let matched_len = matched.as_ref().map_or(0, |matched| matched.consumed);
    if let Some(item) = refused_named(rest, package, matched_len, |item| {
        item.resolves_from_package
    }) {
        return Err(refusal(item));
    }
    let Some(matched) = matched else {
        return Ok(None);
    };
    run_handler(
        &matched.command,
        &rest[matched.consumed..],
        package,
        presence,
        handlers,
        context,
        console,
    )
    .map(Some)
}

/// The first step of dispatch, before the CLI's built-in commands and before
/// any node config loads: run a package-resolved item that answers to
/// `rest`, with or without a node.
pub fn dispatch_package_items(
    app_root: &Path,
    project: Option<&Path>,
    rest: &[String],
    load_package: &dyn Fn() -> PackageCommands,
    reads: &dyn PackageReads,
    handlers: &[BootstrapHandler],
    console: &crate::tty::Console,
) -> Result<Option<Value>, CliError> {
    let presence = node_presence(app_root, reads)?;
    let context = CommandContext::new(app_root, project);
    run_package_resolved(rest, &load_package(), presence, handlers, &context, console)
}

/// The step after the CLI's built-ins, before any node config loads: with no
/// node, resolve `rest` against every installed item as the module says.
/// `Ok(None)`: a node exists, or nothing in the package answers.
pub fn dispatch_before_node(
    app_root: &Path,
    project: Option<&Path>,
    rest: &[String],
    load_package: &dyn Fn() -> PackageCommands,
    reads: &dyn PackageReads,
    handlers: &[BootstrapHandler],
    console: &crate::tty::Console,
) -> Result<Option<Value>, CliError> {
    match node_presence(app_root, reads)? {
        NodePresence::Present => Ok(None),
        NodePresence::Absent => run_without_node(
            rest,
            &load_package(),
            handlers,
            &CommandContext::new(app_root, project),
            console,
        ),
    }
}

/// The refusal of a package verb when no installed package is beside the
/// binary.
pub const PACKAGE_NOT_FOUND: &str = "package_not_found";

/// The line a node's own fault carries when no package is installed either.
pub const NO_PACKAGE_EITHER: &str = "no ryeos package is installed beside this binary either, so \
                                     only help and the node's own commands can run";

/// Whether the node's verified snapshot holds `words`: a command it runs
/// itself (not one that resolves from the installed package) or has set
/// aside, whose tokens begin the words, or a group whose tokens are the words.
pub fn node_holds_verb(snapshot: &NodeConfigSnapshot, words: &[String]) -> bool {
    // A command item the node holds and has not admitted answers too: the
    // node path says it is set aside and what repairs it.
    let set_aside = snapshot.unadmitted_commands.iter().any(|command| {
        words.len() >= command.tokens.len() && command.tokens.iter().zip(words).all(|(a, b)| a == b)
    });
    set_aside
        || crate::node_descriptors::load_command_descriptors_from_snapshot(snapshot)
            .iter()
            .any(|descriptor| {
                let prefix = words.len() >= descriptor.tokens.len()
                    && descriptor.tokens.iter().zip(words).all(|(a, b)| a == b);
                match &descriptor.command.dispatch {
                    ryeos_runtime::CommandDispatch::Group => {
                        prefix && words.len() == descriptor.tokens.len()
                    }
                    ryeos_runtime::CommandDispatch::LocalHandler {
                        resolve: ryeos_runtime::CommandResolve::Package,
                        ..
                    } => false,
                    _ => prefix,
                }
            })
}

/// With no installed package (`package` came from no install), a verb runs
/// only when the binary answers it itself (no words: help reached
/// `run_help` before this) or the node at `app_root` holds it in its
/// verified snapshot. With no node there, or a node that does not hold the
/// verb, it is refused `package_not_found`, naming `share`, the place looked
/// at, and the install step. A node whose config or snapshot cannot be read
/// or does not verify answers with its own fault, and the line that no
/// package is installed either. With a package installed it reads nothing.
pub fn refuse_package_verb_without_install(
    rest: &[String],
    package: &PackageCommands,
    share: Option<&Path>,
    app_root: &Path,
    reads: &dyn PackageReads,
    load_snapshot: &dyn Fn(&Path) -> anyhow::Result<NodeConfigSnapshot>,
) -> Result<(), CliError> {
    if matches!(package.source, crate::help_source::HelpSource::Installed(_)) {
        return Ok(());
    }
    let words: Vec<String> = crate::help_source::without_app_root_flag(rest)
        .into_iter()
        .filter(|word| !word.starts_with('-'))
        .collect();
    if words.is_empty() {
        return Ok(());
    }
    if node_presence(app_root, reads)? == NodePresence::Present {
        let snapshot = load_snapshot(app_root).map_err(|error| {
            CliError::from_local_chain(
                Some("load verified node config"),
                error.as_ref(),
                format!("{error:#}; {NO_PACKAGE_EITHER}"),
                crate::error::fix::NODE,
            )
        })?;
        if node_holds_verb(&snapshot, &words) {
            return Ok(());
        }
    }
    let verb = words.join(" ");
    let looked = share.map_or_else(
        || "the share directory beside this binary (its path could not be read)".to_owned(),
        |share| share.display().to_string(),
    );
    let message = match &package.source {
        crate::help_source::HelpSource::Unreadable { share, fault } => format!(
            "`ryeos {verb}` is not a command of this binary or of the node at {}, so it would \
             come from the installed ryeos package, and the package at {} cannot be read: \
             {fault}",
            app_root.display(),
            share.display()
        ),
        _ => format!(
            "`ryeos {verb}` is not a command of this binary or of the node at {}, so it would \
             come from the installed ryeos package, and there is none at {looked}: this binary \
             was run without the package installed beside it",
            app_root.display()
        ),
    };
    let fix = "install the release so its package sits beside the binary (`<prefix>/share/ryeos` \
               for `<prefix>/bin/ryeos`): the distribution package, or unpack the release's node \
               archive and run `./ryeos install`; then run the installed `ryeos`";
    Err(CliError::Refused(
        crate::error::CodedRefusal::new(PACKAGE_NOT_FOUND, message, fix, None).map_err(|bad| {
            CliError::Local {
                detail: bad,
                fix: crate::error::fix::BUG.into(),
            }
        })?,
    ))
}

#[cfg(test)]
#[path = "package_dispatch_tests.rs"]
mod tests;
