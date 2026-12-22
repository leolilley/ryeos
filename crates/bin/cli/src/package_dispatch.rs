//! Command items run from the installed package on a machine with no node.
//!
//! Whether a node exists is decided by one probe and nothing else: a
//! `symlink_metadata` stat of `<app_root>/.ryeos/node`, the directory every
//! node config, policy and registry file lives under. When it is present the
//! node's own verified registry is the only path, exactly as before, and a
//! node config that does not verify is refused there. When it is absent the
//! CLI resolves the command against the installed package's command items:
//!
//! - an item that did not verify is refused with its reason, never skipped;
//! - a local-handler item that declares `resolve: package` runs its handler
//!   with no node snapshot;
//! - any other item needs a node and is refused naming the item;
//! - no match leaves the command to the CLI's built-in paths.
//!
//! The authority on this path is the item itself: it verifies against the
//! install's own publisher trust and declares that it runs before any node
//! exists. There is no node, so there is no grant to check.

use std::path::{Path, PathBuf};

use ryeos_runtime::{CommandDef, CommandDispatch, CommandRegistrationPolicy, CommandRegistry};
use serde_json::Value;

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

/// A local handler that runs with no node: the handler name a command item
/// names, and the function that runs it with the item and the command's
/// remaining arguments.
pub struct BootstrapHandler {
    pub name: &'static str,
    pub run: fn(&CommandDef, &[String]) -> Result<Value, CliError>,
}

/// The handlers that run with no node. None yet: an item naming any other
/// handler needs a node.
pub const BOOTSTRAP_HANDLERS: &[BootstrapHandler] = &[];

/// Resolve and run `rest` against the installed package with no node.
/// `Ok(None)`: nothing in the package answers to it.
pub fn run_without_node(
    rest: &[String],
    package: &PackageCommands,
    handlers: &[BootstrapHandler],
) -> Result<Option<Value>, CliError> {
    let registry = CommandRegistry::from_records_without_node(
        &package.verified,
        &CommandRegistrationPolicy::default(),
    )
    .map_err(|error| CliError::Local {
        detail: format!("load the installed package's commands: {error:#}"),
        fix: crate::error::fix::BUNDLE.into(),
    })?;
    let matched = registry.resolve(rest).ok();
    let matched_len = matched.as_ref().map_or(0, |matched| matched.consumed);

    // A refused item that answers to as many tokens as the verified match, or
    // more, is the one named: it is refused, never passed over.
    let refused = package
        .refused
        .iter()
        .filter_map(|item| {
            let longest = item
                .tokens
                .iter()
                .filter(|tokens| rest.starts_with(tokens.as_slice()))
                .map(Vec::len)
                .max()?;
            Some((longest, item))
        })
        .max_by_key(|(longest, _)| *longest);
    if let Some((longest, item)) = refused
        && longest >= matched_len
    {
        return Err(CliError::CommandItemUnverified {
            item: item.name.clone(),
            reason: item.reason.clone(),
        });
    }

    let Some(matched) = matched else {
        return Ok(None);
    };
    let command = &matched.command;
    let handler = match &command.dispatch {
        CommandDispatch::LocalHandler {
            handler,
            resolve: ryeos_runtime::CommandResolve::Package,
            ..
        } => handler,
        _ => {
            return Err(CliError::CommandNeedsNode {
                item: command.name.clone(),
            });
        }
    };
    let Some(bootstrap) = handlers.iter().find(|known| known.name == handler.as_str()) else {
        return Err(CliError::CommandNeedsNode {
            item: command.name.clone(),
        });
    };
    (bootstrap.run)(command, &rest[matched.consumed..]).map(Some)
}

/// The step the CLI takes before it loads any node: probe for a node, and
/// with none run `rest` from the installed package. `Ok(None)`: a node exists
/// (its own path follows, and refuses a config that does not verify), or
/// nothing in the package answers to `rest`. The package is read only when
/// no node exists.
pub fn dispatch_before_node(
    app_root: &Path,
    rest: &[String],
    load_package: &dyn Fn() -> PackageCommands,
    reads: &dyn PackageReads,
    handlers: &[BootstrapHandler],
) -> Result<Option<Value>, CliError> {
    match node_presence(app_root, reads)? {
        NodePresence::Present => Ok(None),
        NodePresence::Absent => run_without_node(rest, &load_package(), handlers),
    }
}
