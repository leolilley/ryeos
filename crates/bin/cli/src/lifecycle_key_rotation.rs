//! `ryeos node operator rotate` and `ryeos node authoring rotate`: request
//! builders for the signed offline key-rotation operations.
//!
//! The command stages a new key inside the key's home, has the key being
//! replaced sign a succession statement naming it, and applies the rotation
//! operation to the stopped local node. A running node refuses with
//! `node_running_trust_change`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use ryeos_node::key_rotation::{RotatedKey, prepare_rotation};
use serde_json::json;

use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node operator rotate",
    about = "Rotate the operator key on a stopped node",
    long_about = "Generates a new operator key, records the succession from the old key to the new in the signer registry (the old key is retired and still verifies what it signed), re-issues the operator's authorized-key grant under the new key, replaces the operator genesis and reseals the init completion. The old private key is destroyed when the new key is installed.",
    no_binary_name = true
)]
struct OperatorArgs {
    #[arg(long)]
    app_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node authoring rotate",
    about = "Rotate the authoring key on a stopped node",
    long_about = "Generates a new authoring key and records the succession from the old key to the new in the signer registry. The new key takes over the old key's scope; the old key is retired and items it signed keep verifying.",
    no_binary_name = true
)]
struct AuthoringArgs {
    #[arg(long)]
    app_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

pub fn run_operator(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<OperatorArgs>(argv, console)? else {
        return Ok(());
    };
    rotate(RotatedKey::Operator, args.app_root, args.json, console)
}

pub fn run_authoring(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<AuthoringArgs>(argv, console)? else {
        return Ok(());
    };
    rotate(RotatedKey::Authoring, args.app_root, args.json, console)
}

fn rotate(
    key: RotatedKey,
    app_root: Option<PathBuf>,
    json: bool,
    console: &crate::tty::Console,
) -> Result<()> {
    let app_root = ryeos_node::NodeConfig::load_local(app_root)?.app_root;
    rotate_at(key, &app_root, json, console)
}

/// What one key rotation did.
pub(crate) struct KeyRotated {
    /// `None` when the rotation was already applied and only the operator's
    /// key install was left.
    pub old_fingerprint: Option<String>,
    pub new_fingerprint: String,
    pub result: Option<serde_json::Value>,
}

/// Rotate `key` on the stopped node at `app_root`. A rotation the node applied
/// before an earlier command could install the new operator key (it stopped in
/// between) is finished here: the node records the new operator, and the
/// private key is installed in this process.
pub(crate) fn rotate_key(key: RotatedKey, app_root: &std::path::Path) -> Result<KeyRotated> {
    ryeos_node::trust_registry::refuse_while_running(app_root).map_err(anyhow::Error::new)?;
    if key == RotatedKey::Operator
        && ryeos_node::key_rotation::staged_key_is_the_applied_operator(app_root)?
    {
        ryeos_node::key_rotation::install_staged_key(app_root, key)?;
        let new_fingerprint = ryeos_node::key_rotation::current_fingerprint(app_root, key)?
            .ok_or_else(|| anyhow::anyhow!("the installed operator key is not readable"))?;
        return Ok(KeyRotated {
            old_fingerprint: None,
            new_fingerprint,
            result: None,
        });
    }
    let prepared = prepare_rotation(app_root, key)?;
    let host = crate::offline_apply::CliHost::new();
    let mut inputs = BTreeMap::from([("succession".to_owned(), prepared.statement)]);
    if let Some(genesis) = prepared.genesis {
        inputs.insert("genesis".to_owned(), genesis);
    }
    let applied = host.apply(
        app_root,
        key.operation(),
        json!({}),
        inputs,
        BTreeMap::new(),
    )?;
    // The node never holds the operator's new private key; installing it, which
    // destroys the old one, is this command's step once the node has applied
    // the rotation.
    if key == RotatedKey::Operator {
        ryeos_node::key_rotation::install_staged_key(app_root, key)?;
    }
    Ok(KeyRotated {
        old_fingerprint: Some(prepared.old_fingerprint),
        new_fingerprint: prepared.new_fingerprint,
        result: Some(applied.result),
    })
}

fn rotate_at(
    key: RotatedKey,
    app_root: &std::path::Path,
    json: bool,
    console: &crate::tty::Console,
) -> Result<()> {
    let rotated = rotate_key(key, app_root)?;
    let Some(old_fingerprint) = rotated.old_fingerprint else {
        console.text("the operator rotation was already applied; the new key is installed\n")?;
        return Ok(());
    };
    let result = rotated.result.unwrap_or_default();
    if json {
        return crate::tty::write_json(
            &json!({ "status": "applied", "key": key.name(), "result": result }),
        )
        .map_err(Into::into);
    }
    console.text(&format!(
        "{} key rotated: {} -> {}\n",
        key.name(),
        old_fingerprint,
        rotated.new_fingerprint
    ))?;
    if let Some(digest) = result["registry_digest"].as_str() {
        console.text(&format!("registry digest {digest}\n"))?;
    }
    if key == RotatedKey::Operator {
        console.text(
            "the old operator key is retired and its private key is gone; start the node with `ryeos start`\n",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn console() -> crate::tty::Console {
        crate::tty::Console::new(crate::tty::TerminalCapabilities::plain(80))
    }

    #[test]
    fn rotation_refuses_while_the_node_is_running() {
        let root = tempfile::tempdir().unwrap();
        let _held = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(root.path()),
        )
        .unwrap();
        for key in [RotatedKey::Operator, RotatedKey::Authoring] {
            let error = rotate_at(key, root.path(), false, &console()).unwrap_err();
            let text = format!("{error:#}");
            assert!(text.contains("node_running_trust_change"), "{text}");
            assert!(text.contains("offline-operation submit --stop"), "{text}");
        }
    }

    #[test]
    fn rotation_without_a_key_names_init() {
        let root = tempfile::tempdir().unwrap();
        let error = rotate_at(RotatedKey::Authoring, root.path(), false, &console()).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("key_rotation_no_current_key"), "{text}");
        assert!(text.contains("ryeos init"), "{text}");
    }
}
