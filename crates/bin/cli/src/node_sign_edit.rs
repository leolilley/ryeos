//! `ryeos node sign-edit <file>`: sign a node-space role file edited by hand
//! on a stopped node, so the node takes the edit at its next start.

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use serde_json::json;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node sign-edit",
    about = "Sign a node-space role file edited by hand on a stopped node",
    long_about = "Puts an edit line on the file, signed with the operator key (or --key) against the head of the node's authority log. At its next start the node takes the edit as one logged act if the signer's grant holds ryeos.offline.node.role-change, and signs the file with its own key; otherwise it refuses to start, naming the file. Any act the node logs before then makes the edit stale: sign it again.",
    no_binary_name = true
)]
struct Args {
    /// The edited role file, under the node's `.ryeos/node/roles/`.
    file: PathBuf,

    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Sign with this key file instead of the operator key.
    #[arg(long)]
    key: Option<PathBuf>,

    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

pub(crate) fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = crate::lifecycle_commands::parse_or_render_help::<Args>(argv, console)? else {
        return Ok(());
    };
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root)?.app_root;
    let key = match &args.key {
        Some(path) => lillux::crypto::load_signing_key(path)?,
        None => crate::client_key::load_operator_signing_key(&app_root)?,
    };
    let signed = ryeos_node::offline_operation::node_space_edit::sign_edit_file(
        &app_root,
        &args.file,
        &key,
        &lillux::time::iso8601_now(),
    )?;
    if args.json {
        crate::tty::write_json(&json!({
            "file": signed.file,
            "head": signed.head,
            "signer": signed.signer,
        }))?;
    } else {
        console.text(&format!(
            "signed the edit of {} as {} against log head {}; the node takes it at its next start",
            signed.file.display(),
            signed.signer,
            signed.head
        ))?;
    }
    Ok(())
}
