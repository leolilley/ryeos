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
use lillux::crypto::key_file::SlotSpec;

use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos key import",
    about = "Turn a plain private-key file into a key file, keeping the key",
    long_about = "Reads a plain private key (a PEM, or a vault key line) and writes it as a ryeos key file with the slots named by --slot, in place unless --out is given. The fingerprint and principal id are unchanged. A `password` slot reads the password from the file named by --password-file (its first line). A `supplied_secret` slot is the platform-held class: --secret-file names the platform unlock source (an absolute path to a regular file you own, mode exactly 0600, holding at least 32 bytes), the same file the node is given with --platform-unlock-file; without it a random secret is made and printed once. Keep the secret in the platform's secret store: it is not part of a credential backup. Run with the node stopped. A copy of the plain key that lay in a backup or a snapshot is not touched: rotate the key where it matters.",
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

    /// A file whose first line is the password for a `password` slot.
    #[arg(long)]
    password_file: Option<PathBuf>,

    /// The platform unlock source file for a `supplied_secret` slot: an
    /// absolute path to a 0600 file you own holding at least 32 bytes.
    #[arg(long)]
    secret_file: Option<PathBuf>,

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
                let Some(path) = &args.password_file else {
                    bail!("the password slot needs --password-file <file>");
                };
                let text = zeroize::Zeroizing::new(
                    std::fs::read_to_string(path)
                        .with_context(|| format!("read {}", path.display()))?,
                );
                let password = text.lines().next().unwrap_or("");
                if password.is_empty() {
                    bail!("the password file {} is empty", path.display());
                }
                slots.push(SlotSpec::password_calibrated(password.as_bytes()));
            }
            "supplied_secret" => match &args.secret_file {
                Some(path) => {
                    // The same source a node's platform unlock reads: an
                    // absolute 0600 file you own holding at least 32 bytes.
                    let absolute = std::path::absolute(path)
                        .with_context(|| format!("resolve {}", path.display()))?;
                    let secret = lillux::crypto::platform_unlock::read_source(
                        &lillux::crypto::platform_unlock::PlatformUnlockSource::File(absolute),
                        &[],
                    )
                    .with_context(|| format!("read the secret file {}", path.display()))?;
                    slots.push(SlotSpec::supplied_secret(*secret.supplied_secret()));
                }
                None => {
                    let random = lillux::crypto::generate_random_bytes::<32>();
                    let text: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(
                        random.iter().map(|byte| format!("{byte:02x}")).collect(),
                    );
                    let secret = lillux::crypto::platform_unlock::PlatformSecret::from_content(
                        zeroize::Zeroizing::new(text.as_bytes().to_vec()),
                    )
                    .with_context(|| "make the supplied secret")?;
                    slots.push(SlotSpec::supplied_secret(*secret.supplied_secret()));
                    generated_secret = Some(text);
                }
            },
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
            "supplied secret (shown once; keep it where the node can supply it):\n  {}\n",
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
