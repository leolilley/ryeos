//! `ryeos binaries record`: write the signed record of the `ryeosd` an
//! install carries.
//!
//! The build step that signs the build's bundles runs it once, after
//! `ryeosd` is built (the publisher's key for a release build, the dev key for
//! a source build). The record ships with the build and install paths only
//! copy it. The verb hashes the file it opened at `<prefix>/bin/ryeosd` and
//! signs `<prefix>/share/ryeos/binaries.yaml`; a start later runs `ryeosd` only
//! when the file it opens hashes to that record.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use ryeos_node::ryeosd_record::{DAEMON_BINARY, RECORD_RELATIVE, held_digest, signed_record};
use serde_json::json;

use crate::lifecycle_bundle_resign::load_named_key;
use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos binaries record",
    about = "Write the signed record of the installed ryeosd, so a start can check the file it runs",
    long_about = "Hashes <prefix>/bin/ryeosd (the file as opened, never a path followed through a link) and writes <prefix>/share/ryeos/binaries.yaml, signed with the key at --signing-key. --fingerprint names the key you mean: if the key file's fingerprint is not that one, the command is refused and nothing is written. The key file must be an absolute path, readable by its owner only; it is never taken from the operator key or RYEOS_CLIENT_KEY. The record is replaced atomically. It reads no node.",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct RecordArgs {
    /// The install prefix: `bin/ryeosd` under it is hashed, and the record is
    /// written under its `share/ryeos`.
    #[arg(long)]
    prefix: PathBuf,

    /// The signing key file the install's bundles are signed with.
    #[arg(long)]
    signing_key: PathBuf,

    /// The fingerprint (64 lowercase hex) of that key.
    #[arg(long)]
    fingerprint: String,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

/// The digest written and the record's place.
#[derive(Debug)]
pub(crate) struct Recorded {
    pub(crate) digest: String,
    pub(crate) record: PathBuf,
}

pub(crate) fn record(prefix: &Path, signing_key: &Path, fingerprint: &str) -> Result<Recorded> {
    let key = load_named_key(signing_key, fingerprint)?;
    let program = prefix.join("bin").join(DAEMON_BINARY);
    let file = lillux::open_pinned_regular_file_no_follow(&program)
        .with_context(|| format!("binaries_record_ryeosd_unreadable: {}", program.display()))?;
    let digest = held_digest(&file)?;
    let record = prefix.join(RECORD_RELATIVE);
    let parent = record
        .parent()
        .context("binaries_record_path_invalid: the record has no parent directory")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("binaries_record_write_failed: {}", parent.display()))?;
    lillux::atomic_write(&record, signed_record(&key, &digest).as_bytes())
        .with_context(|| format!("binaries_record_write_failed: {}", record.display()))?;
    Ok(Recorded { digest, record })
}

pub fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<RecordArgs>(argv, console)? else {
        return Ok(());
    };
    let recorded = record(&args.prefix, &args.signing_key, &args.fingerprint)?;
    if args.json {
        console.text(&format!(
            "{}\n",
            json!({
                "ryeosd": recorded.digest,
                "record": recorded.record,
            })
        ))?;
    } else {
        console.text(&format!(
            "recorded ryeosd {} in {}\n",
            recorded.digest,
            recorded.record.display()
        ))?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "lifecycle_binaries_record_tests.rs"]
mod tests;
