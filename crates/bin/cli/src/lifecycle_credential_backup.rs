//! `ryeos node backup …` and `ryeos node authorization export-revocations`:
//! a signed backup of a node's credentials, its offline verification, the
//! operator-held recovery key it is sealed to, and the revocation export a
//! later restore applies first.
//!
//! The recovery key is the only key that opens a backup's sealed files. It
//! is written once, outside the node's app root, owner-only, and never
//! printed; only its public half is shown.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use serde_json::json;

use crate::lifecycle_commands::parse_or_render_help;

/// Largest recovery key file read.
const RECOVERY_KEY_MAX_BYTES: u64 = 4096;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node backup recovery-key create",
    about = "Create the operator-held key a credential backup is sealed to",
    long_about = "Writes a new X25519 recovery key to --out, a new file outside the node's app root, readable only by its owner, and prints its public half. Pass that public half to `ryeos node backup create --recipient`. The node never holds this key: keep it off the node. Without it a backup's private keys cannot be restored.",
    no_binary_name = true
)]
struct RecoveryKeyArgs {
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    app_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node backup create",
    about = "Write a signed backup of a stopped node's credentials",
    long_about = "Writes one node-signed backup of the node's grants, revocation tombstones, delegations, grant-use ledger, signer registry, key links, principal records and pins, vault store and keys. Every private key is sealed to --recipient, the public half of a recovery key from `ryeos node backup recovery-key create`; none is written in plaintext. A key the node does not hold is recorded as absent. A platform unlock source (the secret a platform-held node's key files are sealed under) is NOT part of the backup: keep it in the platform's secret store, apart from this backup. If the source is lost, the node's identity cannot be recovered, and a restore onto a host without it refuses at start with `key_file_locked`, naming the missing platform unlock source. The node must be stopped. --out is a new file outside the app root.",
    no_binary_name = true
)]
struct CreateArgs {
    #[arg(long)]
    recipient: String,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    app_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node backup verify",
    about = "Verify a credential backup or revocation export offline",
    long_about = "Proves the manifest is signed by the node key the backup names, every file matches its manifest entry, and every node-signed record verifies under that key. --node pins the node fingerprint the backup must belong to; without it only internal consistency is proved, and the output says so. --recovery-key also opens every sealed file in memory and proves the sealed node key is that node and the sealed vault key opens the vault store. Needs no node. A platform unlock source is not in the backup; a restored node needs its own copy of it to start.",
    no_binary_name = true
)]
struct VerifyArgs {
    file: PathBuf,
    #[arg(long = "node")]
    node: Option<String>,
    #[arg(long)]
    recovery_key: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node authorization export-revocations",
    about = "Write a signed export of every revocation the node holds",
    long_about = "Writes a node-signed export of the signer registry and its event chain, every grant tombstone, delegation revocation, spent grant use, principal unpin tombstone and key-link revocation. It reads only finished files and runs on a live node. A restore applies it before any grant, so a grant revoked after a backup was taken stays revoked.",
    no_binary_name = true
)]
struct ExportArgs {
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    app_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

fn app_root(explicit: Option<PathBuf>) -> Result<PathBuf> {
    Ok(ryeos_node::NodeConfig::load_local(explicit)?.app_root)
}

fn absolute(path: &Path) -> Result<PathBuf> {
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    })
}

/// An empty directory under the system temporary directory, removed when
/// dropped. It holds only a backup's plaintext records while they verify.
struct Staging(PathBuf);

impl Staging {
    fn new() -> Result<Self> {
        let suffix = lillux::sha256_hex(&lillux::crypto::generate_random_bytes::<16>());
        let path = std::env::temp_dir().join(format!("ryeos-backup-verify-{suffix}"));
        std::fs::create_dir(&path)
            .with_context(|| format!("create the staging directory {}", path.display()))?;
        Ok(Self(path))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn run_recovery_key(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<RecoveryKeyArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = app_root(args.app_root)?;
    let recipient = create_recovery_key(&absolute(&args.out)?, &app_root)?;
    if args.json {
        return crate::tty::write_json(&json!({ "status": "created", "recipient": recipient }))
            .map_err(Into::into);
    }
    console.text(&format!(
        "recovery key written; keep it off the node\nrecipient {recipient}\n"
    ))?;
    Ok(())
}

/// Create the recovery key at `out` and return its public half.
fn create_recovery_key(out: &Path, app_root: &Path) -> Result<String> {
    ensure!(
        !ryeos_node::offline_operation::handlers::path_is_inside_app_root(out, app_root)?,
        "credential_recovery_key_inside_app_root: write the recovery key outside the node's app root"
    );
    let key = lillux::vault::VaultSecretKey::generate();
    lillux::vault::create_secret_key_file(out, &key)
        .with_context(|| format!("create {}; it must not already exist", out.display()))?;
    Ok(lillux::vault::encode_public_key(&key.public_key()))
}

pub fn run_create(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<CreateArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = app_root(args.app_root.clone())?;
    let out = absolute(&args.out)?;
    let output = out
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("--out is not UTF-8"))?;
    let arguments = ryeos_node::offline_operation::handlers::CredentialBackupArguments {
        recipient: args.recipient.trim().to_owned(),
        output: output.to_owned(),
    };
    arguments.validate()?;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.credentials.backup",
        serde_json::to_value(arguments)?,
        BTreeMap::new(),
        BTreeMap::new(),
    )?;
    if args.json {
        return crate::tty::write_json(&json!({
            "status": "applied",
            "result": applied.result,
            "receipt": applied.receipt.digest()?,
        }))
        .map_err(Into::into);
    }
    console.text(&format!(
        "credential backup written to {output}\n{}\nreceipt {}\n",
        serde_json::to_string_pretty(&applied.result)?,
        applied.receipt.digest()?
    ))?;
    Ok(())
}

pub fn run_verify(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<VerifyArgs>(argv, console)? else {
        return Ok(());
    };
    let report = verify_file(
        &args.file,
        args.node.as_deref(),
        args.recovery_key.as_deref(),
    )?;
    if args.json {
        return crate::tty::write_json(&json!({ "status": "verified", "report": report }))
            .map_err(Into::into);
    }
    console.text(&format!(
        "{} of {} made {} verifies\n{}\n",
        report.kind,
        report.source_node,
        report.created_at,
        serde_json::to_string_pretty(&report)?
    ))?;
    if !report.node_pinned {
        console.text(
            "no node fingerprint was pinned (--node): this proves the backup is consistent with itself, not that it is the node you mean\n",
        )?;
    }
    Ok(())
}

fn verify_file(
    file: &Path,
    pinned: Option<&str>,
    recovery_key: Option<&Path>,
) -> Result<ryeos_app::credential_backup::VerifyReport> {
    let bytes = lillux::read_regular_file_bounded_no_follow(
        file,
        ryeos_app::credential_backup::MAX_BACKUP_BYTES,
    )
    .with_context(|| format!("read {}", file.display()))?;
    let recovery = match recovery_key {
        None => None,
        Some(path) => {
            let size = std::fs::symlink_metadata(path)
                .with_context(|| format!("read the recovery key {}", path.display()))?
                .len();
            if size > RECOVERY_KEY_MAX_BYTES {
                bail!("the recovery key {} is too large", path.display());
            }
            Some(lillux::vault::read_secret_key(path)?)
        }
    };
    let staging = Staging::new()?;
    ryeos_node::credential_backup::verify(&bytes, pinned, recovery.as_ref(), &staging.0)
}

pub fn run_export_revocations(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<ExportArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = app_root(args.app_root.clone())?;
    let out = absolute(&args.out)?;
    let summary = export_revocations(&app_root, &out)?;
    if args.json {
        return crate::tty::write_json(&json!({ "status": "written", "export": summary }))
            .map_err(Into::into);
    }
    console.text(&format!(
        "revocation export written to {}\n{}\n",
        out.display(),
        serde_json::to_string_pretty(&summary)?
    ))?;
    Ok(())
}

fn export_revocations(
    app_root: &Path,
    out: &Path,
) -> Result<ryeos_app::credential_backup::BackupSummary> {
    let root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf());
    let node = ryeos_node_runtime::identity::NodeIdentity::load(&root.node_signing_key_path())?;
    let staging = Staging::new()?;
    let (export, summary) =
        ryeos_app::credential_backup::create_revocation_export(app_root, &node, &staging.0)?;
    let parent = out.parent().context("--out has no parent directory")?;
    let name = out.file_name().context("--out names no file")?;
    let directory = lillux::PinnedDirectory::open(parent)?
        .with_context(|| format!("the directory {} does not exist", parent.display()))?;
    let mut file = directory
        .open_regular_create(name, true, true, 0o600)
        .with_context(|| format!("create {}; it must not already exist", out.display()))?;
    std::io::Write::write_all(&mut file, &export)?;
    file.sync_all()?;
    directory.sync()?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recovery_key_inside_the_app_root_is_refused() {
        let app = tempfile::tempdir().unwrap();
        let error = create_recovery_key(&app.path().join("recovery.key"), app.path()).unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("credential_recovery_key_inside_app_root"),
            "{text}"
        );
        assert!(!app.path().join("recovery.key").exists());
        std::fs::create_dir_all(app.path().join("nested")).unwrap();
        assert!(create_recovery_key(&app.path().join("nested/recovery.key"), app.path()).is_err());
    }

    #[test]
    fn a_recovery_key_is_created_once_outside_the_app_root() {
        let app = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let path = outside.path().join("recovery.key");
        let recipient = create_recovery_key(&path, app.path()).unwrap();
        let key = lillux::vault::read_secret_key(&path).unwrap();
        assert_eq!(
            lillux::vault::encode_public_key(&key.public_key()),
            recipient
        );
        assert!(!recipient.contains("secret"));
        let again = create_recovery_key(&path, app.path()).unwrap_err();
        assert!(format!("{again:#}").contains("must not already exist"));
    }

    #[test]
    fn the_backup_verbs_parse() {
        assert!(
            CreateArgs::try_parse_from([
                "--recipient",
                "x25519-public:AAAA",
                "--out",
                "/tmp/b.tar"
            ])
            .is_ok()
        );
        assert!(VerifyArgs::try_parse_from(["/tmp/b.tar", "--node", "fp:abc"]).is_ok());
        assert!(ExportArgs::try_parse_from(["--out", "/tmp/r.tar"]).is_ok());
        assert!(RecoveryKeyArgs::try_parse_from(["--out", "/tmp/k"]).is_ok());
    }
}
