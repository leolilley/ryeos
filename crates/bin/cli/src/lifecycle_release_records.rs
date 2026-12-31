//! `ryeos node bundle-release abandon-record`: move one bundle-release
//! operation record aside on a stopped node, as the signed local-signer-only
//! offline operation `node.bundle-release.abandon-record`.
//!
//! A release run's records root the CAS objects its steps wrote until the run
//! ends. A record that cannot be read stops GC; a run that will never end
//! holds its objects forever. Abandoning the record keeps its bytes in the
//! abandoned directory and stops it rooting anything.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use serde_json::json;

use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node bundle-release abandon-record",
    about = "Move one bundle-release operation record aside so it no longer roots CAS objects",
    long_about = "Names the record by operation id, file name, or path inside the node's bundle-release operations directory. The record is moved to the abandoned directory and kept; it is never deleted. A record that cannot be parsed is moved too and releases nothing it cannot name. The objects the record named are no longer rooted and may be collected by the next GC. The node must be stopped.",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct AbandonArgs {
    /// Operation id, file name, or path of the record.
    record: String,
    #[arg(long)]
    reason: String,
    #[arg(long)]
    app_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

pub(crate) fn run_abandon(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<AbandonArgs>(argv, console)? else {
        return Ok(());
    };
    let arguments = ryeos_node::offline_operation::handlers::AbandonReleaseRecordArguments {
        record: args.record,
        reason: args.reason,
    };
    arguments.validate()?;
    let operation = "node.bundle-release.abandon-record";
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root)?.app_root;
    ryeos_node::trust_registry::refuse_while_running(&app_root).map_err(anyhow::Error::new)?;
    let applied = crate::offline_apply::CliHost::new().apply(
        &app_root,
        operation,
        serde_json::to_value(arguments)?,
        BTreeMap::new(),
        BTreeMap::new(),
    )?;
    if args.json {
        return crate::tty::write_json(
            &json!({ "status": "applied", "operation": operation, "result": applied.result }),
        )
        .map_err(Into::into);
    }
    let statement = applied.result["statement"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| applied.result.to_string());
    console.text(&format!("{operation} applied: {statement}\n"))?;
    Ok(())
}
