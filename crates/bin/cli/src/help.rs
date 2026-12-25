//! CLI help — static lifecycle section + dynamic command discovery.
//!
//! `ryeos help` prints lifecycle commands (always available) and lists the
//! rest from the signed bundles installed beside the CLI binary. Node
//! features (verified snapshot, effective item metadata, the descriptor
//! cache) run only when a node app root is explicitly selected; help never
//! resolves a default app root.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::error::CliError;
use ryeos_app::node_config::NodeConfigSnapshot;
use ryeos_engine::engine::Engine;
use ryeos_runtime::CommandAvailability;
use serde_json::Value;

use crate::node_descriptors::LoadedCommandDescriptor;

const HELP_CACHE_SCHEMA: &str = "ryeos/help-descriptor-cache/v1";
const HELP_CACHE_MAX_BYTES: u64 = 2 * 1024 * 1024;
const HELP_CACHE_MAX_ROWS: usize = 10_000;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CachedHelpRow {
    pub tokens: String,
    pub description: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub category: String,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HelpDescriptorCache {
    schema: String,
    registration_identity: String,
    rows: Vec<CachedHelpRow>,
}

#[derive(Debug, Clone)]
pub(crate) struct DescriptorHelpRow {
    pub tokens: String,
    pub description: String,
    pub aliases: Vec<String>,
    pub category: String,
    pub dispatch_kind: String,
    pub target_ref: Option<String>,
    pub availability: Option<ryeos_runtime::CommandAvailability>,
    pub descriptor: LoadedCommandDescriptor,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ResolvedCommandHelp {
    pub description: String,
    pub required_caps: Vec<String>,
    pub schema: BTreeMap<String, String>,
    pub availability: Option<String>,
    pub is_offline: bool,
}

/// Build the fast help index directly from verified command descriptors.
///
/// This path intentionally has no app/project arguments: it cannot construct
/// an effective-item engine or resolve an execution target.
pub(crate) fn descriptor_rows(snapshot: &NodeConfigSnapshot) -> Vec<DescriptorHelpRow> {
    descriptor_rows_from_commands(&snapshot.commands)
}

/// [`descriptor_rows`] for a bare command list, such as an install's.
pub(crate) fn descriptor_rows_from_commands(
    commands: &[ryeos_runtime::CommandDef],
) -> Vec<DescriptorHelpRow> {
    let mut rows = commands
        .iter()
        .filter(|command| !(command.tokens.len() == 1 && command.tokens[0].len() <= 1))
        .map(|command| {
            let descriptor = LoadedCommandDescriptor {
                command: command.clone(),
                tokens: command.tokens.clone(),
                description: command.description.clone(),
            };
            let (dispatch_kind, target_ref, availability) = match &command.dispatch {
                ryeos_runtime::CommandDispatch::Group => ("group", None, None),
                ryeos_runtime::CommandDispatch::LocalHandler { handler, .. } => {
                    ("local_handler", Some(handler.clone()), None)
                }
                ryeos_runtime::CommandDispatch::DirectExecuteItemRef { availability, .. } => {
                    ("direct_execute_item_ref", None, Some(*availability))
                }
                ryeos_runtime::CommandDispatch::ExecuteRef {
                    execute,
                    availability,
                } => ("execute_ref", Some(execute.clone()), Some(*availability)),
            };
            DescriptorHelpRow {
                tokens: command.tokens.join(" "),
                description: command.description.clone(),
                aliases: command
                    .aliases
                    .iter()
                    .map(|alias| alias.tokens.join(" "))
                    .collect(),
                category: command
                    .tokens
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "command".to_string()),
                dispatch_kind: dispatch_kind.to_string(),
                target_ref,
                availability,
                descriptor,
            }
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| left.tokens.cmp(&right.tokens));
    rows
}

pub(crate) fn read_cached_descriptor_rows(app_root: &Path) -> Vec<CachedHelpRow> {
    let path = help_cache_path(app_root);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata)
            if metadata.file_type().is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() <= HELP_CACHE_MAX_BYTES =>
        {
            metadata
        }
        _ => return Vec::new(),
    };
    if metadata.len() == 0 {
        return Vec::new();
    }
    let source = match lillux::read_regular_file_bounded_no_follow(&path, HELP_CACHE_MAX_BYTES)
        .and_then(|bytes| String::from_utf8(bytes).map_err(anyhow::Error::from))
    {
        Ok(source) => source,
        Err(_) => return Vec::new(),
    };
    let cache: HelpDescriptorCache = match serde_json::from_str(&source) {
        Ok(cache) => cache,
        Err(_) => return Vec::new(),
    };
    if cache.schema != HELP_CACHE_SCHEMA
        || cache.registration_identity.len() != 64
        || !cache
            .registration_identity
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        || cache.rows.len() > HELP_CACHE_MAX_ROWS
    {
        return Vec::new();
    }
    cache
        .rows
        .into_iter()
        .filter(|row| {
            valid_cache_field(&row.tokens)
                && valid_cache_field(&row.description)
                && valid_cache_field(&row.category)
                && row.aliases.len() <= 64
                && row.aliases.iter().all(|alias| valid_cache_field(alias))
        })
        .collect()
}

pub(crate) fn write_verified_descriptor_cache(
    app_root: &Path,
    snapshot: &NodeConfigSnapshot,
    rows: &[DescriptorHelpRow],
) -> anyhow::Result<()> {
    let cache = HelpDescriptorCache {
        schema: HELP_CACHE_SCHEMA.to_string(),
        registration_identity: verified_registration_identity(snapshot)?,
        rows: rows
            .iter()
            .map(|row| CachedHelpRow {
                tokens: row.tokens.clone(),
                description: row.description.clone(),
                aliases: row.aliases.clone(),
                category: row.category.clone(),
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&cache)?;
    if bytes.len() as u64 > HELP_CACHE_MAX_BYTES {
        anyhow::bail!("verified help descriptor cache exceeds size limit");
    }
    lillux::atomic_write(&help_cache_path(app_root), &bytes)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    Ok(())
}

fn help_cache_path(app_root: &Path) -> std::path::PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join("cache")
        .join("cli")
        .join("help-descriptors-v1.json")
}

fn verified_registration_identity(snapshot: &NodeConfigSnapshot) -> anyhow::Result<String> {
    let mut identity = Vec::new();
    for bundle in &snapshot.bundles {
        identity.extend_from_slice(bundle.name.as_bytes());
        identity.push(0);
        identity.extend_from_slice(&fs::read(&bundle.source_file).map_err(|error| {
            anyhow::anyhow!(
                "read verified registration {}: {error}",
                bundle.source_file.display()
            )
        })?);
        identity.push(0xff);
    }
    identity.extend_from_slice(&serde_json::to_vec(&snapshot.commands)?);
    Ok(lillux::cas::sha256_hex(&identity))
}

fn valid_cache_field(value: &str) -> bool {
    value.len() <= 16 * 1024
        && !value
            .chars()
            .any(|value| value.is_control() && !matches!(value, '\n' | '\t'))
}

/// Resolve effective metadata for one selected descriptor. Callers are
/// expected to run this off the terminal event task.
pub(crate) fn resolve_selected_command_help(
    descriptor: &LoadedCommandDescriptor,
    snapshot: &NodeConfigSnapshot,
    app_root: &Path,
    project_path: &str,
) -> Result<ResolvedCommandHelp, String> {
    let Some(execute_ref) = descriptor.execute_ref() else {
        return Ok(ResolvedCommandHelp::default());
    };
    let bundle_roots = crate::effective_metadata::snapshot_bundle_roots(snapshot);
    let project_root = (project_path != ".").then(|| Path::new(project_path));
    let engine = crate::effective_metadata::build_effective_item_engine(
        app_root,
        project_root,
        &bundle_roots,
    )
    .map_err(|error| format!("{error:#}"))?;
    let value = crate::effective_metadata::resolve_effective_composed_value(
        app_root,
        &engine,
        execute_ref,
        project_root,
    )
    .map_err(|error| format!("{error:#}"))?
    .ok_or_else(|| format!("effective target '{execute_ref}' was not found"))?;
    let metadata = ItemHelpMetadata::from_composed(&value);
    let is_offline = command_is_offline_capable(
        command_availability(descriptor),
        metadata.is_offline_dispatch(),
    );
    Ok(ResolvedCommandHelp {
        description: metadata.description,
        required_caps: metadata.required_caps,
        schema: metadata.schema,
        availability: metadata.availability,
        is_offline,
    })
}

/// Immediate shell-native reference used by `ryeos --help` and `ryeos -h`.
/// It deliberately avoids loading installed node state; the commands that
/// resolve from the installed package come from its verified items.
pub fn print_quick_help(
    console: &crate::tty::Console,
    help: &crate::help_source::HelpCommands,
) -> std::io::Result<()> {
    console.document(&build_quick_help(help))
}

fn build_quick_help(help: &crate::help_source::HelpCommands) -> crate::tty::Document {
    let mut document = crate::tty::Document::titled("RYEOS HELP");
    document.sections.push(
        crate::tty::Section::named("usage")
            .row("ryeos <command> [args...]", "Run a ryeos command")
            .row("ryeos help", "Browse and search verified commands")
            .row("ryeos commands", "Print the exhaustive command reference"),
    );
    let mut lifecycle = crate::tty::Section::named("lifecycle");
    lifecycle.rows = crate::lifecycle_commands::local_command_descriptors()
        .iter()
        .filter(|descriptor| {
            !matches!(
                descriptor.tokens,
                ["help"] | ["help", "--all"] | ["commands"]
            )
        })
        .map(|descriptor| {
            crate::tty::Row::key_value(descriptor.tokens.join(" "), descriptor.summary)
        })
        .collect();
    lifecycle.rows.splice(0..0, package_rows(help));
    document.sections.push(lifecycle);
    if let Some(section) = refused_section(help) {
        document.sections.push(section);
    }
    if help.source == crate::help_source::HelpSource::BuiltinOnly {
        document
            .hints
            .push(crate::tty::Hint::new(crate::help_source::NO_INSTALL_NOTE));
    }
    document.hints.push(crate::tty::Hint::new(
        "Run `ryeos help` for interactive search or `ryeos help --plain` for deterministic text.",
    ));
    document
}

/// The installed package's verified items that resolve from it, in token
/// order: what runs for them is the item, so help shows the item.
pub(crate) fn package_commands(
    help: &crate::help_source::HelpCommands,
) -> Vec<&ryeos_runtime::CommandDef> {
    let mut commands = help
        .commands
        .iter()
        .filter(|command| crate::package_dispatch::resolves_from_package(command))
        .collect::<Vec<_>>();
    commands.sort_by(|left, right| left.tokens.cmp(&right.tokens));
    commands
}

/// Whether help lists the command `tokens` name from the installed package,
/// as a verified item or a refused one, rather than from a node or the
/// install's other commands.
pub(crate) fn names_package_command(
    help: &crate::help_source::HelpCommands,
    tokens: &[String],
) -> bool {
    package_commands(help).iter().any(|command| {
        command.tokens == tokens || command.aliases.iter().any(|alias| alias.tokens == tokens)
    }) || help
        .refused
        .iter()
        .any(|item| item.tokens.iter().any(|spelling| spelling == tokens))
}

fn package_rows(help: &crate::help_source::HelpCommands) -> Vec<crate::tty::Row> {
    package_commands(help)
        .into_iter()
        .map(|command| crate::tty::Row::key_value(command.tokens.join(" "), &command.description))
        .collect()
}

/// One line per refused item: its name and the code running it gives.
pub(crate) fn refused_lines(help: &crate::help_source::HelpCommands) -> Vec<(String, String)> {
    help.refused
        .iter()
        .map(|item| {
            (
                item.name.clone(),
                format!("refused: {}", crate::package_dispatch::refusal(item).code()),
            )
        })
        .collect()
}

fn refused_section(help: &crate::help_source::HelpCommands) -> Option<crate::tty::Section> {
    let lines = refused_lines(help);
    (!lines.is_empty()).then(|| {
        let mut section = crate::tty::Section::named("refused items");
        section.rows = lines
            .into_iter()
            .map(|(name, code)| crate::tty::Row::key_value(name, code))
            .collect();
        section
    })
}

/// Help for one command item, read from the item alone.
pub(crate) fn item_help(command: &ryeos_runtime::CommandDef) -> crate::tty::Document {
    build_installed_command_help(&command.tokens, std::slice::from_ref(command), None)
        .expect("an item answers to its own tokens")
}

/// A node the operator selected explicitly (`--app-root`, or a readable
/// `RYEOS_APP_ROOT`). Node-backed help features run only for one.
#[derive(Debug, Clone, Copy)]
pub struct SelectedNode<'a> {
    pub app_root: &'a Path,
    pub project_path: &'a str,
}

/// Print top-level help. Static lifecycle help always renders. Bundle
/// commands come from the selected node's verified config when one is
/// selected and verifies (a failure is shown as a warning); otherwise from the
/// install's verified command list, with a one-line note when no install
/// exists.
pub fn print_help(
    console: &crate::tty::Console,
    help: &crate::help_source::HelpCommands,
    node: Option<SelectedNode<'_>>,
) -> std::io::Result<()> {
    let (document, warning) = build_top_level_help(help, node);
    if let Some(warning) = warning {
        console.warning(&warning)?;
    }
    console.document(&document)
}

fn build_top_level_help(
    help: &crate::help_source::HelpCommands,
    node: Option<SelectedNode<'_>>,
) -> (crate::tty::Document, Option<crate::tty::Diagnostic>) {
    let mut document = crate::tty::Document::titled("RYEOS HELP");
    let mut usage = crate::tty::Section::named("usage");
    usage.rows.push(crate::tty::Row::text(
        "ryeos [-p PROJECT] [--debug] <command...> [args...]",
    ));
    document.sections.push(usage);
    let mut lifecycle = crate::tty::Section::named("lifecycle");
    lifecycle.rows = package_rows(help);
    lifecycle.rows.extend([
        crate::tty::Row::key_value("node status", "Show local node lifecycle status"),
        crate::tty::Row::key_value(
            "node host retire",
            "Retire a stopped node's host service, or every orphaned one",
        ),
        crate::tty::Row::key_value(
            "node doctor",
            "Offline checklist answering \"why won't it start\"",
        ),
        crate::tty::Row::key_value(
            "node reset execution-history",
            "Retire the local execution-history epoch",
        ),
        crate::tty::Row::key_value(
            "node reset authorization",
            "Reset authorized keys for a schema cutover",
        ),
        crate::tty::Row::key_value(
            "node authorization revoke",
            "Revoke a grant on a stopped node, leaving a tombstone",
        ),
        crate::tty::Row::key_value(
            "node reset policy-generation",
            "Replace an obsolete node-policy generation",
        ),
        crate::tty::Row::key_value(
            "node reset accounting-ledger",
            "Remove an older-format accounting ledger and its anchor under a signed record",
        ),
    ]);
    document.sections.push(lifecycle);
    if let Some(section) = refused_section(help) {
        document.sections.push(section);
    }
    document.sections.push(
        crate::tty::Section::named("universal escape hatch")
            .row(
                "execute [--async] <item_ref>",
                "Execute any canonical item ref directly",
            )
            .row(
                "--input <file>",
                "Pass JSON parameters from file (or - for stdin)",
            ),
    );

    // ── Bundle commands: the selected node when there is one, else the install ──
    let mut warning = None;
    let node_rows = node.and_then(|node| {
        match crate::node_descriptors::load_verified_snapshot(node.app_root) {
            Ok(snapshot) => Some(
                command_rows(&snapshot, node.app_root, ".")
                    .into_iter()
                    .map(|row| ListedCommand {
                        tokens: row.tokens,
                        description: row.description,
                        is_offline: Some(row.is_offline),
                    })
                    .collect::<Vec<_>>(),
            ),
            Err(err) => {
                warning = Some(crate::tty::Diagnostic::warning(
                    format!("installed node config failed verification: {err:#}"),
                    "help lists the installed commands instead; run `ryeos node doctor` to see \
                     what failed",
                ));
                None
            }
        }
    });
    let from_node = node_rows.is_some();
    let discovered = node_rows
        .unwrap_or_else(|| help_rows(&help.commands))
        .into_iter()
        .filter(|row| {
            let tokens = row.tokens.split(' ').map(str::to_owned).collect::<Vec<_>>();
            !names_package_command(help, &tokens)
        })
        .collect::<Vec<_>>();

    if !discovered.is_empty() {
        let mut offline_cmds: Vec<(&str, &str)> = Vec::new();
        let mut daemon_cmds: Vec<(&str, &str)> = Vec::new();
        let mut other_cmds: Vec<(&str, &str)> = Vec::new();

        for row in &discovered {
            match row.is_offline {
                Some(true) => offline_cmds.push((&row.tokens, &row.description)),
                Some(false) => daemon_cmds.push((&row.tokens, &row.description)),
                None => other_cmds.push((&row.tokens, &row.description)),
            }
        }

        if !offline_cmds.is_empty() {
            offline_cmds.sort_by_key(|c| c.0);
            let mut section = crate::tty::Section::named("local / stopped-node");
            for (tokens_str, description) in &offline_cmds {
                section
                    .rows
                    .push(crate::tty::Row::key_value(*tokens_str, *description));
            }
            document.sections.push(section);
        }

        if !daemon_cmds.is_empty() {
            daemon_cmds.sort_by_key(|c| c.0);
            let mut section = crate::tty::Section::named("daemon (requires running daemon)");
            for (tokens_str, description) in &daemon_cmds {
                section
                    .rows
                    .push(crate::tty::Row::key_value(*tokens_str, *description));
            }
            document.sections.push(section);
        }

        if !other_cmds.is_empty() {
            other_cmds.sort_by_key(|c| c.0);
            let mut section = crate::tty::Section::named("installed commands");
            for (tokens_str, description) in &other_cmds {
                section
                    .rows
                    .push(crate::tty::Row::key_value(*tokens_str, *description));
            }
            document.sections.push(section);
        }
    }

    if !from_node && help.source == crate::help_source::HelpSource::BuiltinOnly {
        document
            .hints
            .push(crate::tty::Hint::new(crate::help_source::NO_INSTALL_NOTE));
    }
    document.hints.push(crate::tty::Hint::new(
        "Run `ryeos help <command>` for command-specific help.",
    ));
    document.hints.push(crate::tty::Hint::new(
        "Set `RYEOS_TTY=always` or `RYEOS_TTY=never` to override terminal presentation detection.",
    ));
    (document, warning)
}

/// One listed command. `is_offline` is `None` when the descriptor leaves the
/// dispatch mode to the target item, which help does not resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ListedCommand {
    tokens: String,
    description: String,
    is_offline: Option<bool>,
}

/// Rows for the verified install commands, from the descriptors alone.
fn help_rows(commands: &[ryeos_runtime::CommandDef]) -> Vec<ListedCommand> {
    let mut rows = crate::node_descriptors::command_descriptors(commands)
        .into_iter()
        // Skip short aliases (s, f) — they're abbreviations.
        .filter(|command| !(command.tokens.len() == 1 && command.tokens[0].len() <= 1))
        .map(|command| ListedCommand {
            tokens: command.tokens.join(" "),
            description: command.description.clone(),
            is_offline: match command_availability(&command) {
                Some(CommandAvailability::Daemon) => Some(false),
                Some(
                    CommandAvailability::Local
                    | CommandAvailability::StoppedNode
                    | CommandAvailability::Both,
                ) => Some(true),
                Some(CommandAvailability::Auto) | None => None,
            },
        })
        .collect::<Vec<_>>();
    rows.sort_by(|a, b| a.tokens.cmp(&b.tokens));
    rows
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommandHelpRow {
    pub tokens: String,
    pub description: String,
    pub is_offline: bool,
}

/// Authoritative row model shared by exhaustive and compact help.
pub(crate) fn command_rows(
    snapshot: &NodeConfigSnapshot,
    app_root: &Path,
    project_path: &str,
) -> Vec<CommandHelpRow> {
    let mut results = Vec::new();
    let bundle_roots = crate::effective_metadata::snapshot_bundle_roots(snapshot);
    let project_root = (project_path != ".").then(|| Path::new(project_path));
    let engine = crate::effective_metadata::build_effective_item_engine(
        app_root,
        project_root,
        &bundle_roots,
    )
    .ok();
    let commands = crate::node_descriptors::load_command_descriptors_from_snapshot(snapshot);
    let mut metadata_by_ref = BTreeMap::<String, Option<ItemHelpMetadata>>::new();

    for command in commands {
        // Skip short aliases (s, f) — they're abbreviations.
        if command.tokens.len() == 1 && command.tokens[0].len() <= 1 {
            continue;
        }

        // Aliases share the same dispatch item as their canonical command.
        // Resolve and verify that item once instead of repeating the complete
        // effective-item pipeline for every spelling shown in help.
        let metadata = command.execute_ref().and_then(|execute| {
            metadata_by_ref
                .entry(execute.to_string())
                .or_insert_with(|| {
                    engine.as_ref().and_then(|engine| {
                        resolve_effective_help(app_root, engine, execute, project_path)
                    })
                })
                .as_ref()
        });
        let is_offline = command_is_offline_capable(
            command_availability(&command),
            metadata.is_some_and(ItemHelpMetadata::is_offline_dispatch),
        );
        let description = metadata
            .map(|metadata| metadata.description.as_str())
            .filter(|description| !description.is_empty())
            .unwrap_or(&command.description)
            .to_string();
        results.push(CommandHelpRow {
            tokens: command.tokens.join(" "),
            description,
            is_offline,
        });
    }

    results.sort_by(|a, b| a.tokens.cmp(&b.tokens));
    results
}

/// Print command-specific help from installed descriptors or local bootstrap help.
pub fn print_command_help(
    console: &crate::tty::Console,
    command_tokens: &[String],
    help: &crate::help_source::HelpCommands,
    node: Option<SelectedNode<'_>>,
) -> Result<(), CliError> {
    let document = build_command_help(command_tokens, help, node);
    console.document(&document)?;
    Ok(())
}

/// Help for a command the node set aside because no admission record lists
/// it: what it is, which bundle it belongs to, and the repair.
fn set_aside_command_help(
    command_tokens: &[String],
    snapshot: &NodeConfigSnapshot,
) -> Option<crate::tty::Document> {
    let command =
        ryeos_app::node_config::set_aside_command(&snapshot.unadmitted_commands, command_tokens)?;
    let mut document =
        crate::tty::Document::titled(format!("ryeos {} is set aside", command.tokens.join(" ")));
    let mut why = crate::tty::Section::named("not admitted");
    why.rows
        .push(crate::tty::Row::text(command.set_aside_text()));
    document.sections.push(why);
    document.hints.push(crate::tty::Hint::new(command.fix()));
    Some(document)
}

pub(crate) fn build_command_help(
    command_tokens: &[String],
    help: &crate::help_source::HelpCommands,
    node: Option<SelectedNode<'_>>,
) -> crate::tty::Document {
    // A command that resolves from the installed package runs that item, so
    // its help is that item's, whichever node is selected; a refused one
    // shows only its refusal.
    if let Some(command) = package_commands(help).into_iter().find(|command| {
        command.tokens == command_tokens
            || command
                .aliases
                .iter()
                .any(|alias| alias.tokens == command_tokens)
    }) {
        return build_installed_command_help(command_tokens, std::slice::from_ref(command), None)
            .unwrap_or_else(|| item_help(command));
    }
    if let Some(item) = help.refused.iter().find(|item| {
        item.tokens
            .iter()
            .any(|spelling| spelling == command_tokens)
    }) {
        let mut document =
            crate::tty::Document::titled(format!("ryeos {}", command_tokens.join(" ")));
        document
            .sections
            .push(crate::tty::Section::named("refused").row(
                item.name.clone(),
                crate::package_dispatch::refusal(item).code(),
            ));
        return document;
    }
    let is_lifecycle = crate::lifecycle_commands::local_command_descriptors()
        .iter()
        .any(|descriptor| {
            descriptor.tokens.len() == command_tokens.len()
                && descriptor
                    .tokens
                    .iter()
                    .zip(command_tokens)
                    .all(|(expected, actual)| *expected == actual)
        });
    if is_lifecycle {
        return build_lifecycle_command_help(command_tokens);
    }
    if let Some(node) = node
        && let Ok(snapshot) = crate::node_descriptors::load_verified_snapshot(node.app_root)
    {
        if let Some(document) = build_installed_command_help(
            command_tokens,
            &snapshot.commands,
            Some((node, &snapshot)),
        ) {
            return document;
        }
        if let Some(document) = set_aside_command_help(command_tokens, &snapshot) {
            return document;
        }
    }
    if let Some(document) = build_installed_command_help(command_tokens, &help.commands, None) {
        return document;
    }
    let mut document = build_lifecycle_command_help(command_tokens);
    if help.source == crate::help_source::HelpSource::BuiltinOnly {
        document
            .hints
            .push(crate::tty::Hint::new(crate::help_source::NO_INSTALL_NOTE));
    }
    document
}

#[derive(Debug, serde::Deserialize)]
struct ItemHelpMetadata {
    #[serde(default)]
    description: String,
    #[serde(default)]
    required_caps: Vec<String>,
    #[serde(default)]
    schema: BTreeMap<String, String>,
    #[serde(default)]
    availability: Option<String>,
    #[serde(default)]
    has_launch_binary_ref: bool,
    #[serde(default)]
    has_tool_command: bool,
    #[serde(default)]
    has_local_execute: bool,
}

impl ItemHelpMetadata {
    fn from_composed(value: &Value) -> Self {
        Self {
            description: value
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            required_caps: value
                .get("required_caps")
                .and_then(Value::as_array)
                .map(|caps| {
                    caps.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            schema: value
                .get("schema")
                .and_then(Value::as_object)
                .map(|schema| {
                    schema
                        .iter()
                        .map(|(field, ty)| {
                            (
                                field.clone(),
                                ty.as_str()
                                    .map(ToString::to_string)
                                    .unwrap_or_else(|| ty.to_string()),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default(),
            availability: value
                .get("availability")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            has_launch_binary_ref: value
                .get("launch")
                .and_then(|launch| launch.get("binary_ref"))
                .and_then(Value::as_str)
                .is_some(),
            has_tool_command: value
                .get("config")
                .and_then(|config| config.get("command"))
                .and_then(Value::as_str)
                .is_some(),
            has_local_execute: value.get("local_execute").and_then(Value::as_str).is_some(),
        }
    }

    fn is_offline_dispatch(&self) -> bool {
        matches!(
            self.availability.as_deref(),
            Some("local" | "stopped_node" | "both")
        ) || self.has_launch_binary_ref
            || self.has_tool_command
            || self.has_local_execute
    }
}

fn command_availability(descriptor: &LoadedCommandDescriptor) -> Option<CommandAvailability> {
    match &descriptor.command.dispatch {
        ryeos_runtime::CommandDispatch::DirectExecuteItemRef { availability, .. }
        | ryeos_runtime::CommandDispatch::ExecuteRef { availability, .. } => Some(*availability),
        ryeos_runtime::CommandDispatch::Group
        | ryeos_runtime::CommandDispatch::LocalHandler { .. } => None,
    }
}

fn command_is_offline_capable(
    availability: Option<CommandAvailability>,
    target_is_offline_capable: bool,
) -> bool {
    match availability {
        Some(CommandAvailability::Daemon) => false,
        Some(
            CommandAvailability::Local
            | CommandAvailability::StoppedNode
            | CommandAvailability::Both,
        ) => true,
        Some(CommandAvailability::Auto) | None => target_is_offline_capable,
    }
}

fn command_dispatch_mode(
    availability: Option<CommandAvailability>,
    target_is_offline_capable: Option<bool>,
) -> Option<&'static str> {
    match availability {
        Some(CommandAvailability::Daemon) => Some("daemon (requires running daemon)"),
        Some(CommandAvailability::Local) => Some("local (daemon may remain running)"),
        Some(CommandAvailability::StoppedNode) => Some("stopped node required"),
        Some(CommandAvailability::Both) => Some("daemon or stopped-node standalone"),
        Some(CommandAvailability::Auto) => target_is_offline_capable.map(|is_offline| {
            if is_offline {
                "local descriptor (daemon not required)"
            } else {
                "daemon (requires running daemon)"
            }
        }),
        None => None,
    }
}

fn build_installed_command_help(
    command_tokens: &[String],
    commands: &[ryeos_runtime::CommandDef],
    node: Option<(SelectedNode<'_>, &NodeConfigSnapshot)>,
) -> Option<crate::tty::Document> {
    let command_descriptor = crate::node_descriptors::command_descriptors(commands)
        .into_iter()
        .find(|command| command.tokens == command_tokens)?;
    let execute_ref = command_descriptor.execute_ref();
    let item = node.and_then(|(node, snapshot)| {
        let bundle_roots = crate::effective_metadata::snapshot_bundle_roots(snapshot);
        let project_root = (node.project_path != ".").then(|| Path::new(node.project_path));
        let engine = crate::effective_metadata::build_effective_item_engine(
            node.app_root,
            project_root,
            &bundle_roots,
        )
        .ok()?;
        execute_ref.and_then(|execute| {
            resolve_effective_help(node.app_root, &engine, execute, node.project_path)
        })
    });

    let command = command_descriptor.tokens.join(" ");
    let description = item
        .as_ref()
        .map(|s| s.description.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&command_descriptor.description);
    let mut document = crate::tty::Document::titled(format!("ryeos {command}"));
    let mut overview = crate::tty::Section::named("overview");
    overview
        .rows
        .push(crate::tty::Row::text(description.to_string()));
    document.sections.push(overview);
    if let Some(mode) = command_dispatch_mode(
        command_availability(&command_descriptor),
        item.as_ref().map(ItemHelpMetadata::is_offline_dispatch),
    ) {
        document
            .sections
            .push(crate::tty::Section::named("dispatch").row("mode", mode));
    } else if let Some(execute_ref) = execute_ref {
        document
            .sections
            .push(crate::tty::Section::named("execute").row("item", execute_ref));
    }
    let item_help = command_descriptor.command.help.as_ref();
    let mut usage = crate::tty::Section::named("usage");
    usage.rows.push(crate::tty::Row::text(
        match item_help.and_then(|help| help.usage.as_deref()) {
            Some(usage) => usage.to_string(),
            None => installed_usage_line(&command_descriptor, item.as_ref()),
        },
    ));
    document.sections.push(usage);
    if let Some(help) = item_help
        && !help.options.is_empty()
    {
        let mut section = crate::tty::Section::named("options");
        section.rows = help
            .options
            .iter()
            .map(|option| crate::tty::Row::key_value(&option.flag, &option.summary))
            .collect();
        document.sections.push(section);
    }
    if let Some(help) = item_help
        && !help.examples.is_empty()
    {
        let mut section = crate::tty::Section::named("examples");
        section.rows = help.examples.iter().map(crate::tty::Row::text).collect();
        document.sections.push(section);
    }

    // Control flags, rendered from the command's declared `control_flags`
    // (data-driven — no hardcoded flag list). Value flags (method/args) show a
    // `<value>` hint; aliases are listed alongside the primary spelling.
    if !command_descriptor.command.control_flags.is_empty() {
        let mut section = crate::tty::Section::named("control flags");
        for cf in &command_descriptor.command.control_flags {
            let mut names = vec![format!("--{}", cf.flag)];
            names.extend(cf.aliases.iter().map(|alias| format!("--{alias}")));
            let value_hint = if cf.binding.takes_value() {
                " <value>"
            } else {
                ""
            };
            section.rows.push(crate::tty::Row::key_value(
                format!("{}{}", names.join(", "), value_hint),
                &cf.help,
            ));
        }
        document.sections.push(section);
    }

    // Parameter passing, from the command's declared `parameter_binding`.
    if let Some(binding) = &command_descriptor.command.parameter_binding
        && !matches!(
            binding.mode,
            ryeos_runtime::CommandParameterBindingMode::None
        )
    {
        let mut section = crate::tty::Section::named("parameters");
        if let Some(input_flag) = &binding.input_flag {
            section.rows.push(crate::tty::Row::key_value(
                format!("--{input_flag} <file|json|->"),
                "Read JSON/YAML parameters from a file or stdin, or an inline JSON object/array",
            ));
        }
        section.rows.push(crate::tty::Row::key_value(
            "--<key> <value>",
            "Set parameter <key> (repeatable)",
        ));
        if binding.single_json_object_arg {
            section.rows.push(crate::tty::Row::key_value(
                "'<json>'",
                "A single JSON object of parameters",
            ));
        }
        document.sections.push(section);
    }

    let project_resolution = command_descriptor
        .command
        .project
        .as_ref()
        .map(|project| project.resolution)
        .unwrap_or_default();
    if project_resolution != ryeos_runtime::CommandProjectResolution::None {
        let mut section = crate::tty::Section::named("project");
        section.rows.push(crate::tty::Row::key_value(
            "--project <DIR>",
            "Project root; accepted before or after the command",
        ));
        if project_resolution == ryeos_runtime::CommandProjectResolution::Optional {
            section.rows.push(crate::tty::Row::key_value(
                "--no-project",
                "Resolve against bundles only",
            ));
        }
        document.sections.push(section);
    }

    if let Some(item) = &item {
        if !item.schema.is_empty() {
            let mut section = crate::tty::Section::named("fields");
            for (field, ty) in &item.schema {
                let flag = field.replace('_', "-");
                section
                    .rows
                    .push(crate::tty::Row::key_value(format!("--{flag}"), ty));
            }
            document.sections.push(section);
        }
        if !item.required_caps.is_empty() {
            let mut section = crate::tty::Section::named("required capabilities");
            for cap in &item.required_caps {
                section.rows.push(crate::tty::Row::text(cap));
            }
            document.sections.push(section);
        }
    }

    Some(document)
}

fn usage_tail(command: &LoadedCommandDescriptor, item: Option<&ItemHelpMetadata>) -> String {
    let mut parts = Vec::new();
    let mut form_fields = std::collections::BTreeSet::new();
    if !command.command.forms.is_empty() {
        let mut form_shapes = Vec::new();
        for form in &command.command.forms {
            let shape = form
                .slots
                .iter()
                .map(|slot| {
                    let field = slot.field.replace('_', "-");
                    form_fields.insert(field.clone());
                    if command_form_slot_is_optional(&command.command, &slot.field) {
                        format!("[<{field}>]")
                    } else {
                        format!("<{field}>")
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            if !shape.is_empty() {
                form_shapes.push(shape);
            }
        }
        if form_shapes.len() == 1 {
            parts.extend(form_shapes);
        } else if !form_shapes.is_empty() {
            parts.push(format!("({})", form_shapes.join(" | ")));
        }
    }

    if let Some(item) = item {
        for (field, ty) in &item.schema {
            let required = !ty.ends_with('?');
            if field == "project" || form_fields.contains(&field.replace('_', "-")) {
                continue;
            }
            let flag = format!(
                "--{} <{}>",
                field.replace('_', "-"),
                field.replace('_', "-")
            );
            if required {
                parts.push(flag);
            } else {
                parts.push(format!("[{flag}]"));
            }
        }
    }

    if parts.is_empty() {
        String::new()
    } else {
        format!(" {}", parts.join(" "))
    }
}

pub(crate) fn command_form_slot_is_optional(
    command: &ryeos_runtime::CommandDef,
    slot_field: &str,
) -> bool {
    let normalized = slot_field.replace('_', "-");
    let defaulted =
        command.defaults.contains_key(slot_field) || command.defaults.contains_key(&normalized);
    // A separate form that omits this field is the unambiguous spelling which
    // consumes its default. Within a form that explicitly includes the field,
    // keep the slot required; rendering it optional would describe an argv
    // shape the form matcher does not actually accept.
    let omitted_by_alternative = command.forms.len() > 1
        && command.forms.iter().any(|candidate| {
            candidate
                .slots
                .iter()
                .all(|slot| slot.field.replace('_', "-") != normalized)
        });
    defaulted && !omitted_by_alternative
}

fn installed_usage_line(
    command: &LoadedCommandDescriptor,
    item: Option<&ItemHelpMetadata>,
) -> String {
    let command_tokens = command.tokens.join(" ");
    let control_tail = if matches!(
        command.command.dispatch,
        ryeos_runtime::CommandDispatch::DirectExecuteItemRef { .. }
    ) {
        " [--async]"
    } else {
        ""
    };
    format!(
        "ryeos {command_tokens}{control_tail}{}",
        usage_tail(command, item)
    )
}

fn resolve_effective_help(
    app_root: &Path,
    engine: &Engine,
    execute_ref: &str,
    project_path: &str,
) -> Option<ItemHelpMetadata> {
    let project_root = (project_path != ".").then(|| Path::new(project_path));
    crate::effective_metadata::resolve_effective_composed_value(
        app_root,
        engine,
        execute_ref,
        project_root,
    )
    .ok()
    .flatten()
    .map(|value| ItemHelpMetadata::from_composed(&value))
}

/// Build help for lifecycle commands when installed descriptors are unavailable.
fn build_lifecycle_command_help(command_tokens: &[String]) -> crate::tty::Document {
    let command = command_tokens.join(" ");
    let (title, description, usage) = match command.as_str() {
        #[cfg(feature = "model-provider-setup")]
        "setup" => (
            "ryeos setup",
            "Configure a verified model provider and default model",
            "ryeos setup [--app-root <DIR>]",
        ),
        "node status" => (
            "ryeos node status",
            "Show local node lifecycle status",
            "ryeos node status [--json] [--app-root <DIR>]",
        ),
        "node host retire" => (
            "ryeos node host retire",
            "Retire a stopped node's host service, or every orphaned one",
            "ryeos node host retire --confirm [--app-root <DIR> | --orphaned]",
        ),
        "node doctor" => (
            "ryeos node doctor",
            "Diagnose the local node environment",
            "ryeos node doctor [--json] [--no-bundles] [--app-root <DIR>]",
        ),
        "node reset execution-history" => (
            "ryeos node reset execution-history",
            "Retire the local execution-history epoch",
            "ryeos node reset execution-history [--dry-run | --confirm] [--include-project-heads --confirm-project-heads] [--schema-cut-from <EPOCH> --schema-cut-to <EPOCH>] [--json] [--app-root <DIR>]",
        ),
        "node reset execution-history-scratch" => (
            "ryeos node reset execution-history-scratch",
            "Clear execution-history reset scratch the next reset cannot settle",
            "ryeos node reset execution-history-scratch [--dry-run | --confirm] [--json] [--app-root <DIR>]",
        ),
        "node reset authorization" => (
            "ryeos node reset authorization",
            "Retire all grants and restore only the local operator",
            "ryeos node reset authorization --confirm [--json] [--app-root <DIR>]",
        ),
        "node authorization revoke" => (
            "ryeos node authorization revoke",
            "Revoke a grant on a stopped node, leaving a tombstone",
            "ryeos node authorization revoke --fingerprint <FINGERPRINT> --reason <TEXT> [--keep-delegates] [--json] [--app-root <DIR>]",
        ),
        "node reset accounting-ledger" => (
            "ryeos node reset accounting-ledger",
            "Remove an accounting ledger of an older format, with its financial anchor, under a signed record",
            "ryeos node reset accounting-ledger --confirm [--json] [--app-root <DIR>]",
        ),
        "node reset replay-indexes" => (
            "ryeos node reset replay-indexes",
            "Retire predecessor replay indexes",
            "ryeos node reset replay-indexes --confirm [--json] [--app-root <DIR>]",
        ),
        "node rename" => (
            "ryeos node rename",
            "Give a stopped node a new name",
            "ryeos node rename <NAME> [--json] [--app-root <DIR>]",
        ),
        "node reissue-registrations" => (
            "ryeos node reissue-registrations",
            "Re-point bundle registrations at the .ryeos control directory",
            "ryeos node reissue-registrations [--dry-run | --confirm] [--json] [--app-root <DIR>]",
        ),
        "node reset external-content-bindings" => (
            "ryeos node reset external-content-bindings",
            "Retire predecessor external-content bindings",
            "ryeos node reset external-content-bindings [--dry-run | --confirm] [--json] [--app-root <DIR>]",
        ),
        "node reset bundle-events" => (
            "ryeos node reset bundle-events",
            "Retire bundle-event chains written before they were keyed by owner",
            "ryeos node reset bundle-events [--dry-run | --confirm] [--json] [--app-root <DIR>]",
        ),
        "node large-objects purge-quarantine" => (
            "ryeos node large-objects purge-quarantine",
            "Discard the damaged large objects scrub quarantined",
            "ryeos node large-objects purge-quarantine [--dry-run | --confirm] [--json] [--app-root <DIR>]",
        ),
        "node reset policy-generation" => (
            "ryeos node reset policy-generation",
            "Replace an obsolete node-policy generation",
            "ryeos node reset policy-generation --node-profile <NAME> --host-class <NAME> --confirm [--source <DIR>] [--trust-file <FILE>]... [--json] [--app-root <DIR>]",
        ),
        "node host-access grant" => (
            "ryeos node host-access grant",
            "Grant one exact host-authority tool host-direct execution: it runs on the host with the operator's authority",
            "ryeos node host-access grant <item_ref> --project <DIR> [--id <ID>] [--origin direct|graph_child|schedule]... [--env <NAME>]... [--containment scope_required|group_allowed] [--json] [--app-root <DIR>]",
        ),
        "node host-access revoke" => (
            "ryeos node host-access revoke",
            "Remove one host_access grant",
            "ryeos node host-access revoke <id> [--json] [--app-root <DIR>]",
        ),
        "node host-access list" => (
            "ryeos node host-access list",
            "List host_access grants; with --project, report each as current or stale",
            "ryeos node host-access list [--project <DIR>] [--json] [--app-root <DIR>]",
        ),
        "execute" => (
            "ryeos execute",
            "Universal escape hatch",
            "ryeos execute [--async] <item_ref> [flags...]",
        ),
        "sign" => (
            "ryeos sign",
            "Sign ryeos items by canonical ref, glob, or .ryeos path",
            "ryeos sign <item_ref_or_glob_or_path> [...more] [OPTIONS]",
        ),
        "external-content product publish" => (
            "ryeos external-content product publish",
            "Produce a named product and ship it: activate, execute the producer, wait, capture, admit the witness, and push it when asked",
            "ryeos external-content product publish <producer-ref> <product-name> [--activation <config-ref>] [--from-thread <thread-id>] [--push-to <remote>] [--json]",
        ),
        "codex login device" => (
            "ryeos codex login device",
            "Log a Codex credential profile in with a device code: open the login session, show the code, wait for the account, end the session, and confirm",
            "ryeos codex login device <profile-id> [--create] [--trusted] [--yes] [--json]",
        ),
        "node policy-apply" => (
            "ryeos node policy-apply",
            "Validate and atomically install an operator-authored node policy on a stopped node",
            "ryeos node policy-apply (<section> <source.yaml> | --accept-shipped <section>...) [--json] [--app-root <DIR>]",
        ),
        "identity" => (
            "ryeos identity",
            "Print the local node public identity",
            "ryeos identity [--json] [--app-root <DIR>]",
        ),
        _ => {
            if let Some(descriptor) = crate::lifecycle_commands::local_command_descriptors()
                .iter()
                .find(|descriptor| {
                    descriptor.tokens.len() == command_tokens.len()
                        && descriptor
                            .tokens
                            .iter()
                            .zip(command_tokens)
                            .all(|(expected, actual)| *expected == actual)
                })
            {
                // A registered lifecycle command without a hand-written entry
                // still gets its registered summary and a generic usage line.
                let title = format!("ryeos {command}");
                let mut document = crate::tty::Document::titled(title.clone());
                let mut overview = crate::tty::Section::named("overview");
                overview
                    .rows
                    .push(crate::tty::Row::text(descriptor.summary));
                document.sections.push(overview);
                let mut usage_section = crate::tty::Section::named("usage");
                usage_section
                    .rows
                    .push(crate::tty::Row::text(format!("{title} [OPTIONS]")));
                document.sections.push(usage_section);
                return document;
            }
            let mut document =
                crate::tty::Document::titled(format!("no local help available for '{command}'"));
            document.hints.push(crate::tty::Hint::new(
                "Run `ryeos init` if ryeos has not been initialized.",
            ));
            return document;
        }
    };
    let mut document = crate::tty::Document::titled(title);
    let mut overview = crate::tty::Section::named("overview");
    overview.rows.push(crate::tty::Row::text(description));
    document.sections.push(overview);
    let mut usage_section = crate::tty::Section::named("usage");
    usage_section.rows.push(crate::tty::Row::text(usage));
    document.sections.push(usage_section);

    let rows: &[(&str, &str)] = match command.as_str() {
        #[cfg(feature = "model-provider-setup")]
        "setup" => &[("--app-root <DIR>", "Application root")],
        "external-content product publish" => &[
            (
                "--activation <config-ref>",
                "Activate this external-content recipe online first and wait for it",
            ),
            (
                "--from-thread <thread-id>",
                "Resume from a completed producer thread instead of executing again",
            ),
            (
                "--push-to <remote>",
                "Push the admitted product to this remote under the declared byte bound",
            ),
            (
                "--project-snapshot <hash>",
                "Execute the producer from this published project snapshot",
            ),
            (
                "--current-head",
                "Execute the producer from the current principal project HEAD",
            ),
            (
                "--timeout-secs <n>",
                "Give up waiting after this many seconds",
            ),
            ("--json", "Emit the final result as JSON"),
        ],
        "codex login device" => &[
            (
                "--create",
                "Create the profile first; an existing owned profile is kept",
            ),
            (
                "--trusted",
                "Open the login on an explicitly trusted process-group node",
            ),
            (
                "--yes",
                "Confirm the observed account without asking (needed without a terminal)",
            ),
            ("--json", "Emit the final result as JSON"),
        ],
        "node host retire" => &[
            (
                "--confirm",
                "Confirm removing the administrator-owned host association",
            ),
            (
                "--app-root <DIR>",
                "Application root whose stopped node's service to retire",
            ),
            (
                "--orphaned",
                "Retire every node service whose app root no longer exists",
            ),
        ],
        "execute" => &[
            (
                "--async",
                "Launch in the background; retain a launch ID and return the thread ID",
            ),
            (
                "--input <FILE>",
                "Read JSON parameters from a file, or - for stdin",
            ),
            (
                "--key <value>",
                "Bind a parameter; hyphens normalize to underscores",
            ),
        ],
        "sign" => &[
            (
                "--project <DIR>",
                "Project root (parent of .ryeos/); default: cwd",
            ),
            ("--source <SOURCE>", "Item source; default: project"),
        ],
        _ => &[],
    };
    if !rows.is_empty() {
        let mut options = crate::tty::Section::named("options");
        options.rows.extend(
            rows.iter()
                .map(|(key, value)| crate::tty::Row::key_value(*key, *value)),
        );
        document.sections.push(options);
    }
    if command == "node doctor" {
        let mut checks = crate::tty::Section::named("checks");
        checks.rows.push(crate::tty::Row::text(
            "Initialization, lifecycle and binary skew, writable storage, socket bindability, verified node configuration, and per-bundle static diagnostics.",
        ));
        document.sections.push(checks);
    }
    document
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_setup_help_matches_selection_and_core_help_survives() {
        let setup = build_lifecycle_command_help(&["setup".to_owned()]);
        let expected = if cfg!(feature = "model-provider-setup") {
            "ryeos setup"
        } else {
            "no local help available for 'setup'"
        };
        assert_eq!(setup.title.as_deref(), Some(expected));
    }

    #[test]
    fn every_lifecycle_command_has_local_help() {
        for descriptor in crate::lifecycle_commands::local_command_descriptors() {
            let tokens: Vec<String> = descriptor.tokens.iter().map(|t| (*t).to_owned()).collect();
            let document = build_lifecycle_command_help(&tokens);
            let title = document.title.as_deref().unwrap_or_default();
            assert!(
                !title.starts_with("no local help"),
                "no help for {:?}",
                descriptor.tokens
            );
        }
        let apply = build_lifecycle_command_help(&["node".to_owned(), "policy-apply".to_owned()]);
        assert_eq!(apply.title.as_deref(), Some("ryeos node policy-apply"));
    }

    use ryeos_app::node_config::NodeConfigSnapshot;
    use std::path::PathBuf;

    fn snapshot_with_a_set_aside_command() -> NodeConfigSnapshot {
        NodeConfigSnapshot {
            stale_bindings: Vec::new(),
            unadmitted_commands: vec![ryeos_app::node_config::UnadmittedCommand {
                bundle: "core".into(),
                item: "status".into(),
                tokens: vec!["status".into()],
                required_caps: vec!["ryeos.register.command.status".into()],
                file: "status.yaml".into(),
                digest: "d".into(),
            }],
            external_execution: Vec::new(),
            runtime_snapshot_production: Vec::new(),
            guest_runtime_materialization: Vec::new(),
            runtime_snapshot_qualification: Vec::new(),
            bundles: Vec::new(),
            routes: Vec::new(),
            commands: Vec::new(),
        }
    }

    // A node started before `ryeos init` has admitted nothing: help and
    // dispatch say the command is set aside, which bundle's item it is and
    // what repairs it, rather than that no such command exists. No admit
    // step runs here.
    #[test]
    fn help_names_a_set_aside_command_its_bundle_and_the_repair() {
        let snapshot = snapshot_with_a_set_aside_command();
        let document = set_aside_command_help(&["status".to_owned()], &snapshot)
            .expect("the set-aside command has help");
        let shown = format!("{document:?}");
        assert!(
            shown.contains("is set aside")
                && shown.contains("bundle `core`")
                && shown.contains("bundle_command_not_admitted")
                && shown.contains("ryeos init")
                && shown.contains("ryeos bundle install")
                && shown.contains("ryeos doctor"),
            "{shown}"
        );
        assert!(set_aside_command_help(&["other".to_owned()], &snapshot).is_none());
    }

    #[test]
    fn the_longest_set_aside_command_the_user_typed_is_the_one_named() {
        let mut snapshot = snapshot_with_a_set_aside_command();
        let mut deeper = snapshot.unadmitted_commands[0].clone();
        deeper.item = "thread-list".into();
        deeper.tokens = vec!["thread".into(), "list".into()];
        let mut shallow = deeper.clone();
        shallow.item = "thread".into();
        shallow.tokens = vec!["thread".into()];
        snapshot.unadmitted_commands = vec![shallow, deeper];
        let typed = ["thread".to_owned(), "list".to_owned()];
        let named =
            ryeos_app::node_config::set_aside_command(&snapshot.unadmitted_commands, &typed)
                .expect("one is named");
        assert_eq!(named.item, "thread-list");
        let help = set_aside_command_help(&typed, &snapshot).expect("help names it");
        assert!(format!("{help:?}").contains("thread list"), "{help:?}");
        let only = ["thread".to_owned()];
        assert_eq!(
            ryeos_app::node_config::set_aside_command(&snapshot.unadmitted_commands, &only)
                .unwrap()
                .item,
            "thread"
        );
    }

    #[test]
    fn installed_help_reads_command_and_effective_item_metadata() {
        let snapshot = NodeConfigSnapshot {
            stale_bindings: Vec::new(),
            unadmitted_commands: Vec::new(),
            external_execution: Vec::new(),
            runtime_snapshot_production: Vec::new(),
            guest_runtime_materialization: Vec::new(),
            runtime_snapshot_qualification: Vec::new(),
            bundles: vec![],
            routes: vec![],
            commands: vec![ryeos_runtime::CommandDef {
                name: "remote-doctor".into(),
                tokens: vec!["remote".into(), "doctor".into()],
                description: "Diagnose remote setup".into(),
                aliases: vec![],
                help: None,
                arguments: vec![],
                forms: vec![ryeos_runtime::CommandArgumentForm {
                    slots: vec![ryeos_runtime::CommandArgumentSlot {
                        field: "remote".into(),
                        matcher: ryeos_runtime::CommandArgumentKind::String,
                    }],
                }],
                sensitive_fields: Vec::new(),
                defaults: Default::default(),
                parameter_binding: None,
                control_flags: Vec::new(),
                project: Some(ryeos_runtime::CommandProjectPolicy {
                    resolution: ryeos_runtime::CommandProjectResolution::Optional,
                    default: ryeos_runtime::CommandProjectDefault::None,
                    no_project_flag: false,
                    request_project_path: false,
                    pin_at_admission: false,
                    bind_parameter: None,
                    bind_no_project_parameter: None,
                }),
                dispatch: ryeos_runtime::CommandDispatch::ExecuteRef {
                    execute: "tool:remote/doctor".into(),
                    availability: ryeos_runtime::CommandAvailability::Auto,
                },
                source_file: PathBuf::from("/tmp/remote-doctor.yaml"),
                provenance: ryeos_runtime::CommandProvenance::default(),
            }],
        };
        let tokens = vec!["remote".to_string(), "doctor".to_string()];
        let command = crate::node_descriptors::find_command(&snapshot, &tokens).unwrap();
        assert_eq!(command.command.name, "remote-doctor");
        assert_eq!(
            command.command.project.as_ref().unwrap().resolution,
            ryeos_runtime::CommandProjectResolution::Optional
        );
        assert_eq!(command.execute_ref(), Some("tool:remote/doctor"));

        let item = ItemHelpMetadata::from_composed(&serde_json::json!({
            "required_caps": ["ryeos.execute.tool.remote.doctor"],
            "schema": {
                "remote": "string?",
                "project": "string?"
            },
            "description": "Diagnose remote node authorization and project setup",
            "availability": "local"
        }));
        assert!(item.is_offline_dispatch());
        assert_eq!(item.schema.get("project").unwrap(), "string?");
        assert_eq!(usage_tail(&command, Some(&item)), " <remote>");
    }

    #[test]
    fn installed_direct_execute_help_usage_includes_async_control_flag() {
        let command = LoadedCommandDescriptor {
            command: ryeos_runtime::CommandDef {
                name: "execute".into(),
                tokens: vec!["execute".into()],
                description: "Execute an item".into(),
                aliases: vec![],
                help: None,
                arguments: vec![],
                forms: vec![ryeos_runtime::CommandArgumentForm {
                    slots: vec![ryeos_runtime::CommandArgumentSlot {
                        field: "item_ref".into(),
                        matcher: ryeos_runtime::CommandArgumentKind::CanonicalRef,
                    }],
                }],
                sensitive_fields: Vec::new(),
                defaults: Default::default(),
                parameter_binding: None,
                control_flags: Vec::new(),
                project: None,
                dispatch: ryeos_runtime::CommandDispatch::DirectExecuteItemRef {
                    item_ref_arg: "item_ref".into(),
                    item_kinds: None,
                    validate_only: false,
                    availability: ryeos_runtime::CommandAvailability::Both,
                },
                source_file: PathBuf::from("/tmp/execute.yaml"),
                provenance: ryeos_runtime::CommandProvenance::default(),
            },
            tokens: vec!["execute".into()],
            description: "Execute an item".into(),
        };

        assert_eq!(
            installed_usage_line(&command, None),
            "ryeos execute [--async] <item-ref>"
        );
    }

    #[test]
    fn command_availability_is_authoritative_over_target_local_shape() {
        assert!(!command_is_offline_capable(
            Some(CommandAvailability::Daemon),
            true
        ));
        assert!(command_is_offline_capable(
            Some(CommandAvailability::Local),
            false
        ));
        assert!(command_is_offline_capable(
            Some(CommandAvailability::Both),
            false
        ));
        assert!(command_is_offline_capable(
            Some(CommandAvailability::Auto),
            true
        ));

        assert_eq!(
            command_dispatch_mode(Some(CommandAvailability::Daemon), Some(true)),
            Some("daemon (requires running daemon)")
        );
        assert_eq!(
            command_dispatch_mode(Some(CommandAvailability::Local), Some(false)),
            Some("local (daemon may remain running)")
        );
        assert_eq!(
            command_dispatch_mode(Some(CommandAvailability::Both), Some(false)),
            Some("daemon or stopped-node standalone")
        );
    }

    #[test]
    fn installed_help_renders_defaulted_form_slots_as_optional() {
        let mut defaults = std::collections::BTreeMap::new();
        defaults.insert(
            "surface".to_string(),
            serde_json::Value::String("surface:ryeos/ui/base".to_string()),
        );
        let command = LoadedCommandDescriptor {
            command: ryeos_runtime::CommandDef {
                name: "web".into(),
                tokens: vec!["web".into()],
                description: "Open ryeos UI".into(),
                aliases: vec![],
                help: None,
                arguments: vec![],
                forms: vec![ryeos_runtime::CommandArgumentForm {
                    slots: vec![ryeos_runtime::CommandArgumentSlot {
                        field: "surface".into(),
                        matcher: ryeos_runtime::CommandArgumentKind::String,
                    }],
                }],
                sensitive_fields: Vec::new(),
                defaults,
                parameter_binding: None,
                control_flags: Vec::new(),
                project: None,
                dispatch: ryeos_runtime::CommandDispatch::ExecuteRef {
                    execute: "client:ryeos/web".into(),
                    availability: ryeos_runtime::CommandAvailability::Auto,
                },
                source_file: PathBuf::from("/tmp/web.yaml"),
                provenance: ryeos_runtime::CommandProvenance::default(),
            },
            tokens: vec!["web".into()],
            description: "Open ryeos UI".into(),
        };

        assert_eq!(
            installed_usage_line(&command, None),
            "ryeos web [<surface>]"
        );
    }

    #[test]
    fn installed_help_renders_positional_forms_as_alternatives() {
        let mut command = LoadedCommandDescriptor {
            command: ryeos_runtime::CommandDef {
                name: "remote-worker-run".into(),
                tokens: vec!["remote".into(), "worker".into(), "run".into()],
                description: "Run a remote worker".into(),
                aliases: vec![],
                help: None,
                arguments: vec![],
                forms: vec![
                    ryeos_runtime::CommandArgumentForm {
                        slots: vec![
                            ryeos_runtime::CommandArgumentSlot {
                                field: "remote".into(),
                                matcher: ryeos_runtime::CommandArgumentKind::String,
                            },
                            ryeos_runtime::CommandArgumentSlot {
                                field: "workflow_ref".into(),
                                matcher: ryeos_runtime::CommandArgumentKind::CanonicalRef,
                            },
                        ],
                    },
                    ryeos_runtime::CommandArgumentForm {
                        slots: vec![ryeos_runtime::CommandArgumentSlot {
                            field: "workflow_ref".into(),
                            matcher: ryeos_runtime::CommandArgumentKind::CanonicalRef,
                        }],
                    },
                ],
                sensitive_fields: Vec::new(),
                defaults: Default::default(),
                parameter_binding: None,
                control_flags: Vec::new(),
                project: None,
                dispatch: ryeos_runtime::CommandDispatch::ExecuteRef {
                    execute: "service:remote-worker-workflows/start".into(),
                    availability: ryeos_runtime::CommandAvailability::Daemon,
                },
                source_file: PathBuf::from("/tmp/remote-worker-run.yaml"),
                provenance: ryeos_runtime::CommandProvenance::default(),
            },
            tokens: vec!["remote".into(), "worker".into(), "run".into()],
            description: "Run a remote worker".into(),
        };
        command
            .command
            .defaults
            .insert("remote".into(), serde_json::Value::String("default".into()));

        assert_eq!(
            installed_usage_line(&command, None),
            "ryeos remote worker run (<remote> <workflow-ref> | <workflow-ref>)"
        );
    }
}

#[cfg(test)]
#[path = "help_package_tests.rs"]
mod package_tests;
