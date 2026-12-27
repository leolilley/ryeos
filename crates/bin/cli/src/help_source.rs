//! The command list `ryeos help` shows.
//!
//! Help reads the CLI's own installed share directory (the signed bundles
//! shipped beside the binary) and never an app root, a node identity or a
//! node's trust store. With no install beside the binary, help falls back to
//! the CLI's built-in verbs.
//!
//! Layout read, relative to `<dir of executable>/../share/ryeos`:
//!
//! ```text
//! .ryeos/PUBLISHER_TRUST.toml          install publisher trust (required)
//! <bundle>/.ryeos/PUBLISHER_TRUST.toml bundle publisher trust (optional)
//! <bundle>/.ryeos/node/commands/*.yaml signed command definitions
//! ```
//!
//! A command definition whose signature does not verify against those trust
//! files is skipped, never shown. The same reading, with every refused item
//! kept beside its reason, is what the CLI dispatches from when no node exists
//! ([`load_package_commands`]).

use std::path::{Path, PathBuf};

use ryeos_node_runtime::node_config_source::{
    scan_yaml_files_recursive, verify_and_parse_in_space,
};
use ryeos_runtime::{CommandDef, CommandDispatch};

/// Where a help command list came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelpSource {
    /// Read from the install's share directory at this path.
    Installed(PathBuf),
    /// No install was found; only the CLI's built-in verbs exist.
    BuiltinOnly,
    /// An install directory exists at `share` and cannot be read: help names
    /// the fault and the next step, and lists only the built-in verbs.
    Unreadable { share: PathBuf, fault: String },
}

impl HelpSource {
    /// The line help shows when no installed package supplies commands: why,
    /// and what to do next.
    pub fn note(&self) -> Option<String> {
        match self {
            Self::Installed(_) => None,
            Self::BuiltinOnly => Some(NO_INSTALL_NOTE.to_owned()),
            Self::Unreadable { share, fault } => Some(format!(
                "The installed package at {} cannot be read ({fault}), so only the built-in \
                 commands are listed. Reinstall the release so its package sits beside the \
                 binary, then run `ryeos help` again.",
                share.display()
            )),
        }
    }
}

/// The bundle commands help can list, and where they came from.
#[derive(Debug, Clone)]
pub struct HelpCommands {
    pub commands: Vec<CommandDef>,
    /// The install's items that did not verify, or share a name: help names
    /// each with its refusal and shows none of its text.
    pub refused: Vec<RefusedCommand>,
    pub source: HelpSource,
}

impl HelpCommands {
    /// What help lists from an installed package's items.
    pub(crate) fn from_package(package: &PackageCommands) -> Self {
        Self {
            commands: package.verified.clone(),
            refused: package.refused.clone(),
            source: package.source.clone(),
        }
    }

    pub(crate) fn builtin_only() -> Self {
        Self {
            commands: Vec::new(),
            refused: Vec::new(),
            source: HelpSource::BuiltinOnly,
        }
    }
}

/// A command item in the installed package that did not verify, kept so a
/// command that names it is refused rather than passed over.
#[derive(Debug, Clone)]
pub struct RefusedCommand {
    /// The item's `category/name`, from its path under `node/commands`.
    pub name: String,
    /// The token lists it would answer to (its tokens and each alias's), read
    /// from the unverified body only to recognise a command naming it; empty
    /// when the body cannot be read at all.
    pub tokens: Vec<Vec<String>>,
    /// Why it did not verify.
    pub reason: String,
    /// Whether its unverified body declares `resolve: package`: read only so
    /// a command naming it is refused rather than passed to a node's registry.
    pub resolves_from_package: bool,
    /// When it is refused because another item of the package has its name:
    /// every file that gives the name.
    pub duplicate_of: Vec<PathBuf>,
}

/// Every command item of the installed package, verified or refused.
#[derive(Debug, Clone)]
pub struct PackageCommands {
    pub verified: Vec<CommandDef>,
    pub refused: Vec<RefusedCommand>,
    pub source: HelpSource,
    /// The fingerprint of the install's own publisher: the key of
    /// `<share>/.ryeos/PUBLISHER_TRUST.toml`, not a bundle's own trust file.
    pub install_publisher: Option<String>,
    /// Each verified item's signer fingerprint, by the item's own verified
    /// source file (unique, where an item name is not across bundles).
    pub signers: std::collections::BTreeMap<PathBuf, String>,
}

impl PackageCommands {
    /// An install directory that exists and cannot be read.
    pub(crate) fn unreadable(share: &Path, fault: &str) -> Self {
        Self {
            source: HelpSource::Unreadable {
                share: share.to_path_buf(),
                fault: fault.to_owned(),
            },
            ..Self::builtin_only()
        }
    }

    pub(crate) fn builtin_only() -> Self {
        Self {
            verified: Vec::new(),
            refused: Vec::new(),
            source: HelpSource::BuiltinOnly,
            install_publisher: None,
            signers: Default::default(),
        }
    }
}

/// Line shown when no install supplies bundle commands.
pub const NO_INSTALL_NOTE: &str = "Bundle commands, init, start, stop and node host setup among \
                                   them, come from the installed package and are listed when the \
                                   CLI is installed.";

/// The node help is explicitly pointed at, if any: the value of `--app-root`
/// in `args` before any `--`, else `RYEOS_APP_ROOT` when set and its
/// directory is readable.
/// Help never falls back to the default data directory, so with neither it
/// has no node and node-backed features stay off.
pub fn explicit_app_root(args: &[String]) -> Option<PathBuf> {
    explicit_app_root_from(args, std::env::var_os("RYEOS_APP_ROOT"))
}

/// [`explicit_app_root`] with the environment value passed in.
pub fn explicit_app_root_from(
    args: &[String],
    env_value: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        // Past `--` every word is a value, as the verb's own parser reads it.
        if arg == "--" {
            break;
        }
        if arg == "--app-root" {
            return iter.next().map(PathBuf::from);
        }
        if let Some(value) = arg.strip_prefix("--app-root=") {
            return Some(PathBuf::from(value));
        }
    }
    let path = PathBuf::from(env_value.filter(|value| !value.is_empty())?);
    std::fs::read_dir(&path).ok().map(|_| path)
}

/// `args` without any `--app-root <dir>` / `--app-root=<dir>` selection.
pub fn without_app_root_flag(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--app-root" {
            iter.next();
        } else if !arg.starts_with("--app-root=") {
            out.push(arg.clone());
        }
    }
    out
}

/// The share directory of the install a binary at `executable` belongs to:
/// `<dir of executable>/../share/ryeos`, written without a `..` component
/// because the secure directory walk refuses one.
pub fn share_dir_for_executable(executable: &Path) -> Option<PathBuf> {
    let prefix = executable.parent()?.parent()?;
    Some(prefix.join("share").join("ryeos"))
}

/// Help's command list for the running binary.
pub fn load_help_commands() -> HelpCommands {
    match std::env::current_exe() {
        Ok(executable) => match share_dir_for_executable(&executable) {
            Some(share) => load_help_commands_from_share(&share),
            None => HelpCommands::builtin_only(),
        },
        Err(_) => HelpCommands::builtin_only(),
    }
}

/// Help's command list from an explicit share directory. Production passes
/// the directory beside the executable; tests pass fixtures. Help lists only
/// the items that verify.
pub fn load_help_commands_from_share(share: &Path) -> HelpCommands {
    let package = load_package_commands(share);
    for refused in &package.refused {
        tracing::debug!(
            item = %refused.name,
            error = %refused.reason,
            "help: skipped an installed command that did not verify"
        );
    }
    HelpCommands {
        commands: package.verified,
        refused: package.refused,
        source: package.source,
    }
}

/// The installed package's command items for the running binary.
pub fn load_installed_package_commands() -> PackageCommands {
    match installed_share_dir() {
        Some(share) => load_package_commands(&share),
        None => PackageCommands::builtin_only(),
    }
}

/// Where the running binary's install keeps its package, when the binary's
/// own path can be read.
pub fn installed_share_dir() -> Option<PathBuf> {
    share_dir_for_executable(&std::env::current_exe().ok()?)
}

/// Every command item of the install at `share`, each verified against the
/// install's own publisher trust or refused with its reason; none is dropped.
pub fn load_package_commands(share: &Path) -> PackageCommands {
    // The secure walk below follows no symlink, so resolve the path first.
    let share = &std::fs::canonicalize(share).unwrap_or_else(|_| share.to_path_buf());
    if !share.is_dir() {
        return PackageCommands::builtin_only();
    }
    let Some((trust, install_publisher)) = install_trust(share) else {
        // A directory with nothing in it holds no install.
        if std::fs::read_dir(share).is_ok_and(|mut entries| entries.next().is_none()) {
            return PackageCommands::builtin_only();
        }
        return PackageCommands::unreadable(
            share,
            "no publisher trust file of the install or its bundles can be read",
        );
    };
    let mut signers = std::collections::BTreeMap::new();
    let mut bundles = match std::fs::read_dir(share) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter(|entry| {
                !entry.file_name().to_string_lossy().starts_with('.')
                    && entry.path().join(ryeos_engine::AI_DIR).is_dir()
            })
            .map(|entry| entry.path())
            .collect::<Vec<_>>(),
        Err(error) => {
            return PackageCommands::unreadable(
                share,
                &format!("the directory cannot be listed: {error}"),
            );
        }
    };
    bundles.sort();

    let mut verified = Vec::new();
    let mut refused = Vec::new();
    for bundle in &bundles {
        let section_dir = bundle
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("commands");
        let files = match scan_yaml_files_recursive(&section_dir) {
            Ok(files) => files,
            Err(error) => {
                tracing::debug!(dir = %section_dir.display(), error = %format!("{error:#}"), "help: cannot scan installed commands");
                continue;
            }
        };
        for file in files {
            match verified_command(&file, &section_dir, &trust) {
                Ok((command, signer)) => {
                    signers.insert(command.source_file.clone(), signer);
                    verified.push(command)
                }
                Err(error) => {
                    let (tokens, resolves_from_package) = unverified_tokens(file.path());
                    refused.push(RefusedCommand {
                        name: item_name(file.path(), &section_dir),
                        tokens,
                        reason: format!("{error:#}"),
                        resolves_from_package,
                        duplicate_of: Vec::new(),
                    })
                }
            }
        }
    }
    refuse_duplicate_names(&mut verified, &mut refused);
    PackageCommands {
        verified,
        refused,
        source: HelpSource::Installed(share.to_path_buf()),
        install_publisher,
        signers,
    }
}

/// Two items of the package with one name are both refused, naming every
/// file that gives it: neither stands in for the other, whatever order the
/// bundles load in.
fn refuse_duplicate_names(verified: &mut Vec<CommandDef>, refused: &mut Vec<RefusedCommand>) {
    let mut files: std::collections::BTreeMap<String, Vec<PathBuf>> = Default::default();
    for command in verified.iter() {
        files
            .entry(command.name.clone())
            .or_default()
            .push(command.source_file.clone());
    }
    files.retain(|_, sources| sources.len() > 1);
    if files.is_empty() {
        return;
    }
    let (kept, duplicated): (Vec<_>, Vec<_>) = std::mem::take(verified)
        .into_iter()
        .partition(|command| !files.contains_key(&command.name));
    *verified = kept;
    for command in duplicated {
        let mut sources = files[&command.name].clone();
        sources.sort();
        let mut tokens = vec![command.tokens.clone()];
        tokens.extend(command.aliases.iter().map(|alias| alias.tokens.clone()));
        if let CommandDispatch::LocalHandler { no_node_tokens, .. } = &command.dispatch {
            tokens.extend(no_node_tokens.iter().cloned());
        }
        refused.push(RefusedCommand {
            name: command.name.clone(),
            tokens,
            reason: format!(
                "command_item_name_duplicate: {} items of the installed package are named {}",
                sources.len(),
                command.name
            ),
            resolves_from_package: matches!(
                command.dispatch,
                CommandDispatch::LocalHandler {
                    resolve: ryeos_runtime::CommandResolve::Package,
                    ..
                }
            ),
            duplicate_of: sources,
        });
    }
}

/// `category/name` of a command item file under its `node/commands` dir.
fn item_name(file: &Path, section_dir: &Path) -> String {
    let relative = file.strip_prefix(section_dir).unwrap_or(file);
    relative
        .with_extension("")
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// The token lists an item that did not verify would answer to (its
/// `no_node_tokens` included, the empty one too), and whether it declares
/// `resolve: package`. Nothing else of its body is used, and only to refuse.
fn unverified_tokens(file: &Path) -> (Vec<Vec<String>>, bool) {
    let Ok(text) = std::fs::read_to_string(file) else {
        return (Vec::new(), false);
    };
    let Ok(body) = serde_yaml::from_str::<serde_yaml::Value>(&text) else {
        return (Vec::new(), false);
    };
    let words = |value: Option<&serde_yaml::Value>| -> Option<Vec<String>> {
        value?
            .as_sequence()?
            .iter()
            .map(|word| word.as_str().map(str::to_owned))
            .collect()
    };
    let mut lists: Vec<Vec<String>> = words(body.get("tokens")).into_iter().collect();
    if let Some(aliases) = body.get("aliases").and_then(serde_yaml::Value::as_sequence) {
        lists.extend(
            aliases
                .iter()
                .filter_map(|alias| words(alias.get("tokens"))),
        );
    }
    lists.retain(|list| !list.is_empty());
    let dispatch = body.get("dispatch");
    if let Some(no_node) = dispatch
        .and_then(|dispatch| dispatch.get("no_node_tokens"))
        .and_then(serde_yaml::Value::as_sequence)
    {
        lists.extend(no_node.iter().filter_map(|tokens| words(Some(tokens))));
    }
    let package = dispatch
        .and_then(|dispatch| dispatch.get("resolve"))
        .and_then(serde_yaml::Value::as_str)
        == Some("package");
    (lists, package)
}

/// Trust built only from the install's own publisher trust files. `None`
/// when the install ships none, since nothing could then be verified.
fn install_trust(share: &Path) -> Option<(ryeos_engine::trust::TrustStore, Option<String>)> {
    let mut signers: Vec<ryeos_engine::trust::TrustedSigner> = Vec::new();
    let mut add = |path: &Path| -> Option<String> {
        let text = std::fs::read_to_string(path).ok()?;
        let doc = ryeos_engine::trust::PublisherTrustDoc::parse(&text).ok()?;
        let verifying_key = doc.decode_verifying_key().ok()?;
        let fingerprint = ryeos_engine::trust::compute_fingerprint(&verifying_key);
        signers.push(ryeos_engine::trust::TrustedSigner {
            fingerprint: doc.fingerprint,
            verifying_key,
            label: Some(doc.owner),
        });
        Some(fingerprint)
    };
    let install_publisher = add(&share
        .join(ryeos_engine::AI_DIR)
        .join("PUBLISHER_TRUST.toml"));
    if let Ok(entries) = std::fs::read_dir(share) {
        let mut bundle_trust = entries
            .filter_map(Result::ok)
            .map(|entry| {
                entry
                    .path()
                    .join(ryeos_engine::AI_DIR)
                    .join("PUBLISHER_TRUST.toml")
            })
            .collect::<Vec<_>>();
        bundle_trust.sort();
        for path in bundle_trust {
            add(&path);
        }
    }
    if signers.is_empty() {
        return None;
    }
    Some((
        ryeos_engine::trust::TrustStore::from_signers(signers),
        install_publisher,
    ))
}

/// The reason, and the start of it, of a package item refused for declaring
/// no availability.
pub(crate) const AVAILABILITY_MISSING: &str = "command_item_availability_missing";

fn verified_command(
    file: &lillux::PinnedRegularFile,
    section_dir: &Path,
    trust: &ryeos_engine::trust::TrustStore,
) -> anyhow::Result<(CommandDef, String)> {
    let verified = verify_and_parse_in_space(
        file,
        section_dir,
        "commands",
        trust,
        ryeos_engine::trust::SignerSpace::Bundle,
    )?;
    if verified.body().get("name").is_some() {
        anyhow::bail!("command declares a path-owned `name` field");
    }
    let mut command: CommandDef = serde_json::from_value(verified.body().clone())?;
    if let CommandDispatch::LocalHandler {
        resolve: ryeos_runtime::CommandResolve::Package,
        availability: None,
        ..
    } = &command.dispatch
    {
        anyhow::bail!(
            "{AVAILABILITY_MISSING}: the item resolves from the package and declares no \
             availability (node or any)"
        );
    }
    command.name = verified.context().id.clone();
    command.source_file = verified.path().to_path_buf();
    Ok((command, verified.signer_fingerprint().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    use lillux::crypto::Ed25519SigningKey;

    fn key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[7u8; 32])
    }

    fn trust_text(key: &Ed25519SigningKey) -> String {
        let verifying = key.public_key();
        let doc = ryeos_engine::trust::PublisherTrustDoc {
            public_key: format!(
                "ed25519:{}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    verifying.raw_bytes()
                )
            ),
            fingerprint: ryeos_engine::trust::compute_fingerprint(&verifying),
            owner: "test-publisher".to_string(),
        };
        doc.to_toml()
    }

    const COMMAND_BODY: &str = "tokens:\n- demo\n- run\ndescription: Demo command\ndispatch:\n  kind: execute_ref\n  execute: tool:demo/run\n";

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn fixture(root: &Path, signer: &Ed25519SigningKey, trusted: &Ed25519SigningKey) {
        write(
            &root.join(".ryeos").join("PUBLISHER_TRUST.toml"),
            &trust_text(trusted),
        );
        write(
            &root.join("demo/.ryeos/node/commands/demo-run.yaml"),
            &lillux::signature::sign_content(COMMAND_BODY, signer, "#", None),
        );
    }

    #[test]
    fn share_dir_is_beside_the_executable_prefix() {
        assert_eq!(
            share_dir_for_executable(Path::new("/usr/bin/ryeos")),
            Some(PathBuf::from("/usr/share/ryeos"))
        );
        assert_eq!(
            share_dir_for_executable(Path::new("/opt/p/bin/ryeos")),
            Some(PathBuf::from("/opt/p/share/ryeos"))
        );
    }

    #[test]
    fn app_root_flag_wins_and_env_must_be_readable() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            explicit_app_root_from(&args(&["help", "--app-root", "/x"]), None),
            Some(PathBuf::from("/x"))
        );
        assert_eq!(
            explicit_app_root_from(&args(&["help"]), Some(dir.path().into())),
            Some(dir.path().to_path_buf())
        );
        assert_eq!(
            explicit_app_root_from(&args(&["help"]), Some(dir.path().join("absent").into())),
            None
        );
        assert_eq!(explicit_app_root_from(&args(&["help"]), None), None);
        assert_eq!(
            explicit_app_root_from(&args(&["exec", "--", "--app-root", "/x"]), None),
            None,
            "a word past `--` is a value, not the flag"
        );
        assert_eq!(
            explicit_app_root_from(
                &args(&["x", "--app-root=/y", "--", "--app-root", "/x"]),
                None
            ),
            Some(PathBuf::from("/y"))
        );
        assert_eq!(
            without_app_root_flag(&args(&["help", "--app-root", "/x", "init"])),
            args(&["help", "init"])
        );
    }

    #[test]
    fn missing_install_is_builtin_only() {
        let dir = tempfile::tempdir().unwrap();
        let help = load_help_commands_from_share(&dir.path().join("share/ryeos"));
        assert_eq!(help.source, HelpSource::BuiltinOnly);
        assert!(help.commands.is_empty());
    }

    #[test]
    fn share_without_trust_file_is_unreadable_and_says_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        write(
            &dir.path().join("demo/.ryeos/node/commands/demo-run.yaml"),
            COMMAND_BODY,
        );
        let help = load_help_commands_from_share(dir.path());
        let HelpSource::Unreadable { share, fault } = &help.source else {
            panic!("expected an unreadable install: {:?}", help.source);
        };
        assert_eq!(share, &std::fs::canonicalize(dir.path()).unwrap());
        let note = help.source.note().expect("a note");
        assert!(
            note.contains(fault.as_str()) && note.contains("Reinstall"),
            "{note}"
        );
        assert!(help.commands.is_empty());
    }

    #[test]
    fn verified_commands_are_listed() {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), &key(), &key());
        let help = load_help_commands_from_share(dir.path());
        assert_eq!(
            help.source,
            HelpSource::Installed(std::fs::canonicalize(dir.path()).unwrap())
        );
        assert_eq!(help.commands.len(), 1);
        assert_eq!(help.commands[0].tokens, ["demo", "run"]);
    }

    #[test]
    fn install_shape_beside_a_binary_lists_authorize_key() {
        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("share").join("ryeos");
        write(
            &share.join(".ryeos").join("PUBLISHER_TRUST.toml"),
            &trust_text(&key()),
        );
        write(
            &share.join("core/.ryeos/node/commands/authorize-key.yaml"),
            &lillux::signature::sign_content(
                &COMMAND_BODY.replace("- demo\n- run", "- authorize-key"),
                &key(),
                "#",
                None,
            ),
        );
        let executable = dir.path().join("bin").join("ryeos");
        let found = share_dir_for_executable(&executable).unwrap();
        let help = load_help_commands_from_share(&found);
        assert_eq!(help.commands.len(), 1);
        assert_eq!(help.commands[0].tokens, ["authorize-key"]);
        // A path with a `..` component still loads once it resolves; the
        // directory it climbs out of must exist for that.
        std::fs::create_dir_all(dir.path().join("bin")).unwrap();
        let climbing = dir
            .path()
            .join("bin")
            .join("..")
            .join("share")
            .join("ryeos");
        assert_eq!(load_help_commands_from_share(&climbing).commands.len(), 1);
    }

    #[test]
    fn commands_signed_by_an_untrusted_key_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        fixture(
            dir.path(),
            &Ed25519SigningKey::from_seed(&[9u8; 32]),
            &key(),
        );
        let help = load_help_commands_from_share(dir.path());
        assert!(matches!(help.source, HelpSource::Installed(_)));
        assert!(help.commands.is_empty());
    }
}
