//! `ryeos node credentials rotate`: rotate the vault keypair, the operator key
//! and the authoring key of a stopped node under one resumable journal.
//!
//! The order and the journal are `ryeos_node::credential_rotate`'s; this
//! module supplies the steps: the vault rewrap (`ryeos vault rewrap`'s own
//! journaled rewrap) and the offline key rotations (`ryeos node operator
//! rotate`, `ryeos node authoring rotate`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;
use ryeos_core_tools::actions::vault::{RewrapOptions, RewrapOutcome, run_rewrap};
use ryeos_node::credential_rotate::{RotateStep, RotateSteps};
use ryeos_node::key_rotation::RotatedKey;
use serde_json::json;

use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node credentials rotate",
    about = "Rotate a stopped node's vault keypair, operator key and authoring key, resumably",
    long_about = "Rotates, in order, the vault keypair (re-sealing the secret store under it), the operator key (re-issuing the operator's grant and recording the succession) and the authoring key (recording the succession; the new key keeps the old key's scope). One journal records each finished step, so running the command again after an interruption resumes after the last finished step and never rotates a key twice; the node refuses to start while a rotation is unfinished. A key the node does not hold is skipped and named. The node writes one signed receipt listing every key it rotated. The node key is not rotated.",
    no_binary_name = true
)]
struct RotateArgs {
    #[arg(long)]
    app_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

struct CliSteps<'a> {
    app_root: &'a Path,
    warnings: Vec<String>,
}

fn rotated_key(step: RotateStep) -> Option<RotatedKey> {
    match step {
        RotateStep::Vault => None,
        RotateStep::Operator => Some(RotatedKey::Operator),
        RotateStep::Authoring => Some(RotatedKey::Authoring),
    }
}

impl RotateSteps for CliSteps<'_> {
    fn current(&mut self, step: RotateStep) -> Result<Option<String>> {
        let Some(key) = rotated_key(step) else {
            let path =
                ryeos_core_tools::actions::vault::default_vault_secret_key_path(self.app_root);
            if lillux::read_optional_regular_file_bounded_no_follow(&path, 64 * 1024)
                .with_context(|| format!("inspect the vault key {}", path.display()))?
                .is_none()
            {
                return Ok(None);
            }
            let secret = lillux::vault::read_secret_key(&path)
                .with_context(|| format!("read the vault key {}", path.display()))?;
            return Ok(Some(secret.public_key().fingerprint()));
        };
        ryeos_node::key_rotation::current_fingerprint(self.app_root, key)
    }

    fn finish_applied(&mut self, step: RotateStep) -> Result<()> {
        if step == RotateStep::Operator
            && ryeos_node::key_rotation::staged_key_is_the_applied_operator(self.app_root)?
        {
            ryeos_node::key_rotation::install_staged_key(self.app_root, RotatedKey::Operator)?;
        }
        Ok(())
    }

    fn rotate(&mut self, step: RotateStep) -> Result<String> {
        if let Some(key) = rotated_key(step) {
            return Ok(
                crate::lifecycle_key_rotation::rotate_key(key, self.app_root)?.new_fingerprint,
            );
        }
        match run_rewrap(&RewrapOptions {
            app_root: self.app_root.to_path_buf(),
        })? {
            RewrapOutcome::CommittedDurable { report, warning } => {
                self.warnings.extend(warning);
                Ok(report.new_fingerprint)
            }
            RewrapOutcome::RestoredPrevious { reason, .. } => bail!(
                "rotate_vault_not_committed: the vault rewrap failed before its commit point and \
                 the previous vault keypair is back in place ({reason}); run the command again"
            ),
            RewrapOutcome::CommitDurabilityUncertain { reason, .. } => bail!(
                "rotate_vault_not_committed: the vault rewrap could not prove which keypair \
                 generation is durable ({reason}); run the command again, and the vault's own \
                 journal selects the generation before the rotation continues"
            ),
        }
    }
}

pub fn run_rotate(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<RotateArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root)?.app_root;
    ryeos_node::trust_registry::refuse_while_running(&app_root).map_err(anyhow::Error::new)?;
    ryeos_node::credential_restore::require_no_unfinished_restore(&app_root)?;
    let node_key = ryeos_engine::roots::RuntimeRoot::new(app_root.clone()).node_signing_key_path();
    let node = ryeos_node_runtime::identity::NodeIdentity::load(&node_key)
        .context("rotate_no_node_key: credentials are rotated on an initialized node")?;
    let mut steps = CliSteps {
        app_root: &app_root,
        warnings: Vec::new(),
    };
    let receipt = ryeos_node::credential_rotate::rotate(&app_root, &node, &mut steps)?;
    if args.json {
        return crate::tty::write_json(&json!({
            "status": "rotated",
            "receipt": receipt,
            "warnings": steps.warnings,
        }))
        .map_err(Into::into);
    }
    for record in &receipt.body.steps {
        match (
            &record.old_fingerprint,
            &record.new_fingerprint,
            &record.skipped,
        ) {
            (Some(old), Some(new), _) => {
                console.text(&format!("{}: {old} -> {new}\n", record.step.name()))?
            }
            (_, _, Some(reason)) => {
                console.text(&format!("{}: skipped ({reason})\n", record.step.name()))?
            }
            _ => {}
        }
    }
    for warning in &steps.warnings {
        console.text(&format!("warning: {warning}\n"))?;
    }
    for limit in ryeos_node::credential_rotate::STATED_LIMITS {
        console.text(&format!("limit: {limit}\n"))?;
    }
    console.text(&format!(
        "receipt {}\nstart the node with `ryeos start`\n",
        ryeos_node::credential_rotate::receipt_path(&app_root).display()
    ))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rotate_verb_parses() {
        let args = RotateArgs::try_parse_from(["--app-root", "/tmp/x", "--json"]).unwrap();
        assert_eq!(args.app_root.as_deref(), Some(Path::new("/tmp/x")));
        assert!(args.json);
    }
}
