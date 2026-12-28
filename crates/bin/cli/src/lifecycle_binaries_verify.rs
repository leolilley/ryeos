//! `ryeos binaries verify`: check that a `ryeosd` and its record are the
//! official release's own.
//!
//! The controller image is built from released bytes and holds no key, so it
//! cannot make a record; it takes the release's and runs this first. The verb
//! applies the resolver a start uses, under the official publisher's key alone:
//! the record at `<prefix>/share/ryeos/binaries.yaml` must carry that key's
//! signature and name the digest of the `<prefix>/bin/ryeosd` it opens.

use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::Parser;
use ryeos_engine::trust::TrustStore;
use ryeos_node::ryeosd_record::{VerifiedRyeosd, official_trust, resolve};
use serde_json::json;

use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos binaries verify",
    about = "Check that a ryeosd and its record are the official release's own",
    long_about = "Opens <prefix>/bin/ryeosd, hashes the file it opened, and checks that <prefix>/share/ryeos/binaries.yaml is signed by the official publisher and names that digest. Nothing is written and no node is read; a refusal names its code (ryeosd_missing, ryeosd_record_missing, ryeosd_record_unverified, ryeosd_digest_mismatch, ryeosd_unreadable).",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct VerifyArgs {
    /// The directory holding `bin/ryeosd` and `share/ryeos/binaries.yaml`.
    #[arg(long)]
    prefix: PathBuf,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

/// The daemon `prefix` holds, when `trust` stands behind its record.
pub(crate) fn verify(prefix: &Path, trust: &TrustStore) -> Result<VerifiedRyeosd> {
    Ok(resolve(&prefix.join("bin"), trust)?)
}

pub fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<VerifyArgs>(argv, console)? else {
        return Ok(());
    };
    let verified = verify(&args.prefix, &official_trust()?)?;
    if args.json {
        console.text(&format!("{}\n", json!({ "ryeosd": verified.digest })))?;
    } else {
        console.text(&format!(
            "ryeosd {} is the official release's own\n",
            verified.digest
        ))?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "lifecycle_binaries_verify_tests.rs"]
mod tests;
