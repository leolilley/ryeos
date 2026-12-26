//! `ryeos node rename <name>`: give a stopped node a new name in its signed
//! public identity document.

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;

use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node rename",
    about = "Give the node a new name",
    long_about = "Changes the name in the node's public identity document and signs the document again with the node's own key. The name is public to anyone who can reach the node, and it is only a label: nothing trusts, pins or routes by it, only the node's fingerprint does. 1 to 32 characters: lowercase letters, digits and hyphens, starting with a letter. The node must be stopped; the next start serves the new name.",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct Args {
    /// The new name.
    name: String,

    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

pub(crate) fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<Args>(argv, console)? else {
        return Ok(());
    };
    ryeos_node_runtime::node_name::validate_node_name(&args.name)?;
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let host = crate::offline_apply::CliHost::new();
    let report = host
        .apply(
            &app_root,
            "node.rename",
            serde_json::json!({ "node_name": args.name }),
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
        )?
        .result;
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "status": "renamed",
            "node_name": report["node_name"],
            "previous_node_name": report["previous_node_name"],
        }))?;
    } else {
        console.text(&format!("The node is now named {}.\n", args.name))?;
    }
    Ok(())
}
