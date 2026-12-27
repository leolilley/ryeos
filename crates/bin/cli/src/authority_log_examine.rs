//! `ryeos node authority-log examine`: the stopped node's check of its own
//! authority log. It names the first position where the chain breaks, the
//! entries before it that verify and are kept, and what a repair would drop:
//! the exact bytes (offset, length and digest) and, act by act, each change
//! and the step that records it again. It holds the node's state lock, so
//! the node must be stopped, and it writes nothing.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node authority-log examine",
    about = "On a stopped node, name where the authority log breaks, what before it is kept and what a repair would drop",
    long_about = "Reads the stopped node's authority log under its state lock and writes nothing. A sound log is authority_log_sound. A broken one is authority_log_chain_broken, naming the position a repair truncates at, the last kept entry and its envelope hash, the dropped bytes (offset, length, digest) and each dropped act with the step that records it again; authority_log_chain_broken_no_repair when a dropped act is one no repair can model, each typed.",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct Args {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

pub(crate) fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = crate::lifecycle_commands::parse_or_render_help::<Args>(argv, console)? else {
        return Ok(());
    };
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root)?.app_root;
    let _held = ryeos_node_runtime::state_lock::StateLock::acquire_existing_read_only(
        &ryeos_node_runtime::state_lock::default_lock_path(&app_root),
    )?;
    let (_, node_key) = ryeos_node_runtime::identity::NodeIdentity::load_public_identity(
        &ryeos_engine::trust::node_public_identity_path(&app_root),
    )?
    .verified_key()?;
    let examined = ryeos_node_runtime::authority_log::examine::examine(&app_root, &node_key)?;
    let code = examined.code();
    if args.json {
        crate::tty::write_json(&serde_json::json!({"code": code, "detail": examined}))?;
    } else {
        console.text(&render(code, &examined))?;
    }
    if examined.broken.is_some() {
        bail!("{code}: the authority log does not verify past the break");
    }
    Ok(())
}

fn render(
    code: &str,
    examined: &ryeos_node_runtime::authority_log::examine::Examination,
) -> String {
    let mut out = vec![code.to_owned()];
    match examined.verifies_through {
        Some(seq) => out.push(format!("verifies through seq {seq}")),
        None => out.push("no entry verifies".to_owned()),
    }
    if let Some(head) = &examined.head {
        out.push(format!(
            "head at seq {} ({})",
            head.seq,
            if head.verifies {
                "signed by this node"
            } else {
                "not signed by this node"
            }
        ));
    }
    if let Some(cause) = &examined.head_unreadable {
        out.push(format!("head unreadable: {cause}"));
    }
    if examined.partial_tail > 0 {
        out.push(format!(
            "{} bytes after the last line: an append a crash cut short, dropped at the next open",
            examined.partial_tail
        ));
    }
    if let Some(broken) = &examined.broken {
        out.push(format!(
            "breaks at seq {}: {}",
            broken.truncate_at, broken.reason
        ));
        if let (Some(seq), Some(hash)) = (broken.kept_through, &broken.kept_hash) {
            out.push(format!("kept: seq 1 to {seq}, last envelope {hash}"));
        }
        out.push(format!(
            "a repair drops {} lines: bytes {} to {} ({} bytes), sha256 {}",
            broken.dropped.lines,
            broken.dropped.offset,
            broken.dropped.offset + broken.dropped.length,
            broken.dropped.length,
            broken.dropped.digest
        ));
        for act in &broken.acts {
            let at = act.seq.map_or_else(
                || format!("byte {}", act.offset),
                |seq| format!("seq {seq}"),
            );
            let kind = act.kind.as_deref().unwrap_or("a line that does not parse");
            out.push(format!("  {at}: {kind}"));
            for effect in &act.effects {
                let code = effect
                    .no_repair
                    .map(|code| format!(" [{code}]"))
                    .unwrap_or_default();
                out.push(format!("    {}{code}", effect.step));
            }
        }
        out.extend(broken.notes.iter().cloned());
        if !broken.no_repair.is_empty() {
            out.push(format!("no repair: {}", broken.no_repair.join(", ")));
        }
    }
    out.join("\n")
}
