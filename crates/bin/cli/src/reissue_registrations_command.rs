//! `ryeos node reissue-registrations`: the command for the offline operation
//! that follows a hand rename of a node's control directory from `.ai` to
//! `.ryeos`. It lives in its own file because it names the old directory.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node reissue-registrations",
    about = "Re-point bundle registrations at the .ryeos control directory",
    long_about = "After you rename a node's app root control directory from .ai to .ryeos by hand, its bundle registrations still name paths under .ai and the node does not boot. This re-signs each registration with the node's own key and changes one thing: the leading .ai/ of its path becomes .ryeos/. Every other field is copied as it was. It admits nothing (the node still judges each bundle when it loads), and it writes nothing else: no object, chain, projection or history changes. A registration whose path is not under .ai, a registration the node did not sign, or a target that is not a directory refuses the whole run before anything is written. The daemon must be stopped. --dry-run only reports.",
    no_binary_name = true
)]
struct Args {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Report what would be re-issued without writing.
    #[arg(long)]
    dry_run: bool,

    /// Required acknowledgement that the registrations are re-signed.
    #[arg(long)]
    confirm: bool,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

pub(crate) fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<Args>(argv, console)? else {
        return Ok(());
    };
    if !args.dry_run && !args.confirm {
        anyhow::bail!("re-issuing the registrations requires --confirm");
    }
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let report = if args.dry_run {
        // A preview changes nothing, so it is not an operation: it needs the
        // existing lock held read-only to prove the daemon is stopped.
        let config =
            ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
                app_root: Some(app_root.clone()),
                ..Default::default()
            })
            .context("load local node configuration for the registration re-issue")?;
        let _state_lock = ryeos_node_runtime::state_lock::StateLock::acquire_existing_read_only(
            &ryeos_node_runtime::state_lock::default_lock_path(&config.app_root),
        )
        .context("the registration re-issue requires the daemon to be stopped")?;
        let node = ryeos_node_runtime::identity::NodeIdentity::load(&config.node_signing_key_path)
            .context("load the node identity")?;
        serde_json::to_value(
            ryeos_node::registrations_reissue::reissue_bundle_registrations(
                &app_root, &node, true,
            )?,
        )?
    } else {
        let host = crate::offline_apply::CliHost::new();
        host.apply(
            &app_root,
            "node.registrations.reissue",
            serde_json::json!({}),
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
        )?
        .result
    };
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "status": if args.dry_run { "inspected" } else { "reissued" },
            "reissued": report["reissued"],
            "already_current": report["already_current"],
        }))?;
    } else {
        let count = |key: &str| report[key].as_array().map_or(0, Vec::len);
        let verb = if args.dry_run {
            "would be re-issued"
        } else {
            "re-issued"
        };
        console.text(&format!(
            "Registrations {verb}: {}; already under .ryeos: {}.\n",
            count("reissued"),
            count("already_current")
        ))?;
    }
    Ok(())
}
