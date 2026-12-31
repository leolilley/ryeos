//! `ryeos node sign-edit <file>`: sign a node-space role file edited by hand
//! on a stopped node, so the node takes the edit at its next start, or queue
//! an edited policy member as a policy-apply request.

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use serde_json::json;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node sign-edit",
    about = "Sign a node-space role or policy file edited by hand on a stopped node",
    long_about = "For a role file, puts an edit line on the file, signed with the operator key (or --key) against the head of the node's authority log. At its next start the node takes the edit as one logged act if the signer's grant holds ryeos.offline.node.role-change, and signs the file with its own key; otherwise it refuses to start, naming the file. Any act the node logs before then makes the edit stale: sign it again. For a policy member under `.ryeos/node/policies/`, queues a node.policy-apply request for the edited body, signed with the same key, and leaves the file in place: the node applies it at its next start if the signer may use ryeos.offline.node.policy-apply, and otherwise refuses to start, naming the file.",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct Args {
    /// The edited file: a role under `.ryeos/node/roles/`, or a policy member
    /// under `.ryeos/node/policies/`.
    file: PathBuf,

    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Sign with this key file instead of the operator key.
    #[arg(long)]
    key: Option<PathBuf>,

    /// For a role file: ask to seal the node, so the edit is taken though
    /// it leaves no live grant able to change roles. The node takes it only
    /// where its `authority_change` policy states `node_may_be_sealed: true`,
    /// and records what it sealed in the authority log.
    #[arg(long)]
    seal: bool,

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
    if let Some(edit) = ryeos_node::offline_operation::node_space_edit::policy::read_policy_edit(
        &app_root, &args.file,
    )? {
        if args.seal {
            anyhow::bail!(
                "--seal applies to a role file; {} is a policy member",
                args.file.display()
            );
        }
        let queued = ryeos_node::offline_operation::node_space_edit::policy::queue_policy_edit(
            &app_root, &edit, &key,
        )?;
        if args.json {
            crate::tty::write_json(&json!({
                "file": queued.file,
                "section": queued.section,
                "request": queued.request_digest,
                "policy_generation": queued.policy_generation,
                "signer": queued.signer,
                "already_queued": queued.already_queued,
            }))?;
        } else {
            console.text(&format!(
                "queued a policy-apply request {} for `{}` ({}) signed by {}; the node applies it at its next start",
                queued.request_digest,
                queued.section,
                queued.file.display(),
                queued.signer
            ))?;
        }
        return Ok(());
    }
    let signed = ryeos_node::offline_operation::node_space_edit::sign_edit_file(
        &app_root,
        &args.file,
        &key,
        &lillux::time::iso8601_now(),
        args.seal,
    )?;
    if args.json {
        crate::tty::write_json(&json!({
            "file": signed.file,
            "head": signed.head,
            "signer": signed.signer,
            "seal": args.seal,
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
