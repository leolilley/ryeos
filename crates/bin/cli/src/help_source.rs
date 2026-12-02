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
//! files is skipped, never shown.

use std::path::{Path, PathBuf};

use ryeos_node_runtime::node_config_source::{
    scan_yaml_files_recursive, verify_and_parse_in_space,
};
use ryeos_runtime::CommandDef;

/// Where a help command list came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelpSource {
    /// Read from the install's share directory at this path.
    Installed(PathBuf),
    /// No usable install was found; only the CLI's built-in verbs exist.
    BuiltinOnly,
}

/// The bundle commands help can list, and where they came from.
#[derive(Debug, Clone)]
pub struct HelpCommands {
    pub commands: Vec<CommandDef>,
    pub source: HelpSource,
}

impl HelpCommands {
    fn builtin_only() -> Self {
        Self {
            commands: Vec::new(),
            source: HelpSource::BuiltinOnly,
        }
    }
}

/// Line shown when no install supplies bundle commands.
pub const NO_INSTALL_NOTE: &str = "Bundle commands are listed when the CLI is installed.";

/// The node help is explicitly pointed at, if any: the value of `--app-root`
/// in `args`, else `RYEOS_APP_ROOT` when set and its directory is readable.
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
/// `<dir of executable>/../share/ryeos`.
pub fn share_dir_for_executable(executable: &Path) -> Option<PathBuf> {
    let bin_dir = executable.parent()?;
    Some(bin_dir.join("..").join("share").join("ryeos"))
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
/// the directory beside the executable; tests pass fixtures.
pub fn load_help_commands_from_share(share: &Path) -> HelpCommands {
    let Some(trust) = install_trust(share) else {
        return HelpCommands::builtin_only();
    };
    let mut bundles = match std::fs::read_dir(share) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter(|entry| {
                !entry.file_name().to_string_lossy().starts_with('.')
                    && entry.path().join(ryeos_engine::AI_DIR).is_dir()
            })
            .map(|entry| entry.path())
            .collect::<Vec<_>>(),
        Err(_) => return HelpCommands::builtin_only(),
    };
    bundles.sort();

    let mut commands = Vec::new();
    for bundle in &bundles {
        let section_dir = bundle
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("commands");
        let Ok(files) = scan_yaml_files_recursive(&section_dir) else {
            continue;
        };
        for file in files {
            if let Some(command) = verified_command(&file, &section_dir, &trust) {
                commands.push(command);
            }
        }
    }
    HelpCommands {
        commands,
        source: HelpSource::Installed(share.to_path_buf()),
    }
}

/// Trust built only from the install's own publisher trust files. `None`
/// when the install ships none, since nothing could then be verified.
fn install_trust(share: &Path) -> Option<ryeos_engine::trust::TrustStore> {
    let mut signers: Vec<ryeos_engine::trust::TrustedSigner> = Vec::new();
    let mut add = |path: &Path| {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(doc) = ryeos_engine::trust::PublisherTrustDoc::parse(&text) else {
            return;
        };
        let Ok(verifying_key) = doc.decode_verifying_key() else {
            return;
        };
        signers.push(ryeos_engine::trust::TrustedSigner {
            fingerprint: doc.fingerprint,
            verifying_key,
            label: Some(doc.owner),
        });
    };
    add(&share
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
    Some(ryeos_engine::trust::TrustStore::from_signers(signers))
}

fn verified_command(
    file: &lillux::PinnedRegularFile,
    section_dir: &Path,
    trust: &ryeos_engine::trust::TrustStore,
) -> Option<CommandDef> {
    let verified = verify_and_parse_in_space(
        file,
        section_dir,
        "commands",
        trust,
        ryeos_engine::trust::SignerSpace::Bundle,
    )
    .ok()?;
    if verified.body().get("name").is_some() {
        return None;
    }
    let mut command: CommandDef = serde_json::from_value(verified.body().clone()).ok()?;
    command.name = verified.context().id.clone();
    command.source_file = verified.path().to_path_buf();
    Some(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    use lillux::crypto::SigningKey;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn trust_text(key: &SigningKey) -> String {
        let verifying = key.verifying_key();
        let doc = ryeos_engine::trust::PublisherTrustDoc {
            public_key: format!(
                "ed25519:{}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    verifying.to_bytes()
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

    fn fixture(root: &Path, signer: &SigningKey, trusted: &SigningKey) {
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
            Some(PathBuf::from("/usr/bin/../share/ryeos"))
        );
        assert_eq!(
            share_dir_for_executable(Path::new("/opt/p/bin/ryeos")),
            Some(PathBuf::from("/opt/p/bin/../share/ryeos"))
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
    fn share_without_trust_file_is_builtin_only() {
        let dir = tempfile::tempdir().unwrap();
        write(
            &dir.path().join("demo/.ryeos/node/commands/demo-run.yaml"),
            COMMAND_BODY,
        );
        let help = load_help_commands_from_share(dir.path());
        assert_eq!(help.source, HelpSource::BuiltinOnly);
    }

    #[test]
    fn verified_commands_are_listed() {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), &key(), &key());
        let help = load_help_commands_from_share(dir.path());
        assert_eq!(help.source, HelpSource::Installed(dir.path().to_path_buf()));
        assert_eq!(help.commands.len(), 1);
        assert_eq!(help.commands[0].tokens, ["demo", "run"]);
    }

    #[test]
    fn commands_signed_by_an_untrusted_key_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), &SigningKey::from_bytes(&[9u8; 32]), &key());
        let help = load_help_commands_from_share(dir.path());
        assert!(matches!(help.source, HelpSource::Installed(_)));
        assert!(help.commands.is_empty());
    }
}
