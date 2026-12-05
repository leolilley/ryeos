//! `ryeos key import`: turn a plain private-key file into a key file.
//!
//! A key that lay as plain text (a PEM, or a vault `x25519-secret:` line) is
//! read once, here, and written back as a `ryeos/key-file/v1` file with the
//! chosen unlock slots. The key does not change, so its fingerprint and the
//! principal id derived from it stay byte-equal. This is the only reader of a
//! named plain file; every other reader refuses a plain key. Run it with the
//! node stopped.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Parser;
use lillux::crypto::key_file::{self, SlotSpec};

use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos key import",
    about = "Turn a plain private-key file into a key file, keeping the key",
    long_about = "Reads a plain private key (a PEM, or a vault key line) and writes it as a ryeos key file with the slots named by --slot, in place unless --out is given. The fingerprint and principal id are unchanged. A `password` slot reads the password from RYEOS_KEY_PASSWORD. A `supplied_secret` slot uses RYEOS_KEY_SUPPLIED_SECRET (64 hex digits) when set, otherwise makes a random 256-bit secret and prints it once; keep it where the node can supply it. Run with the node stopped. A copy of the plain key that lay in a backup or a snapshot is not touched: rotate the key where it matters.",
    no_binary_name = true
)]
struct ImportArgs {
    /// The plain key file to import.
    path: PathBuf,

    /// An unlock slot to write: `password` or `supplied_secret`. Repeat for
    /// both.
    #[arg(long = "slot", required = true)]
    slots: Vec<String>,

    /// The opaque role label stored in the header.
    #[arg(long, default_value = "key")]
    role: String,

    /// Write the key file here instead of replacing the plain file.
    #[arg(long)]
    out: Option<PathBuf>,

    /// The node's app root; used to check that the node is stopped.
    #[arg(long)]
    app_root: Option<PathBuf>,
}

pub fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<ImportArgs>(argv, console)? else {
        return Ok(());
    };
    require_node_stopped(args.app_root.clone())?;

    let mut slots = Vec::new();
    let mut generated_secret: Option<zeroize::Zeroizing<String>> = None;
    for kind in &args.slots {
        match kind.as_str() {
            "password" => {
                let Some(password) = std::env::var_os(key_file::PASSWORD_ENV) else {
                    bail!(
                        "the password slot reads the password from {}; set it and run again",
                        key_file::PASSWORD_ENV
                    );
                };
                let password =
                    zeroize::Zeroizing::new(password.to_string_lossy().into_owned().into_bytes());
                if password.is_empty() {
                    bail!("{} is empty", key_file::PASSWORD_ENV);
                }
                slots.push(SlotSpec::password(&password));
            }
            "supplied_secret" => {
                let supplied = key_file::process_unlock();
                let configured = key_file::slots_for_unlock(&supplied)
                    .into_iter()
                    .find(|slot| matches!(slot, SlotSpec::SuppliedSecret(_)));
                match configured {
                    Some(slot) => slots.push(slot),
                    None => {
                        let secret = lillux::crypto::generate_random_bytes::<32>();
                        generated_secret = Some(zeroize::Zeroizing::new(
                            secret.iter().map(|byte| format!("{byte:02x}")).collect(),
                        ));
                        slots.push(SlotSpec::supplied_secret(secret));
                    }
                }
            }
            other => bail!("`{other}` is not a slot kind; use `password` or `supplied_secret`"),
        }
    }

    let imported =
        lillux::crypto::import_plain_key(&args.path, args.out.as_deref(), &args.role, &slots)
            .with_context(|| format!("import {}", args.path.display()))?;
    console.text(&format!(
        "imported {} as a key file\n  public:      {}\n  fingerprint: {}\n",
        args.out.as_deref().unwrap_or(&args.path).display(),
        imported.public,
        imported.fingerprint,
    ))?;
    if let Some(secret) = generated_secret {
        console.text(&format!(
            "supplied secret (shown once; set {} to this value wherever the key is used):\n  {}\n",
            key_file::SUPPLIED_SECRET_ENV,
            secret.as_str()
        ))?;
    }
    console.text(
        "A copy of the plain key may remain in backups and snapshots; rotate the key where that matters.\n",
    )?;
    Ok(())
}

/// Refuse while the node holds its state lock. Without a resolvable node app
/// root (a client machine) there is nothing to check.
fn require_node_stopped(app_root: Option<PathBuf>) -> Result<()> {
    let Ok(config) = ryeos_node::NodeConfig::load_local(app_root) else {
        return Ok(());
    };
    let lock_path = ryeos_node_runtime::state_lock::default_lock_path(&config.app_root);
    match ryeos_node_runtime::state_lock::StateLock::acquire(&lock_path) {
        Ok(_lock) => Ok(()),
        Err(error) => bail!(
            "node_running_key_import: the node at {} holds its state lock; stop it first ({error:#})",
            config.app_root.display()
        ),
    }
}
