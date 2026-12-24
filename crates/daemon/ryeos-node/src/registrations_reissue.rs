//! Re-issue a node's bundle registrations at the `.ryeos` root.
//!
//! A node whose control directory was renamed from `.ai` to `.ryeos` by hand
//! still holds node-signed registrations whose `path` points into the old
//! directory, so it does not boot. This re-signs each registration with the
//! node's own key and changes one thing: the leading `<app root>/.ai/` of its
//! `path` becomes `<app root>/.ryeos/`. Every other field is copied as it was,
//! so a field a later row adds survives. It admits nothing: the bundle at the
//! new path is judged at load by the shared admission scan, exactly as before.
//! Nothing outside the registration files is written, so no object, chain,
//! projection or history changes.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ryeos_engine::control_directory::{ControlDirectories, SUPERSEDED_CONTROL_DIR};
use ryeos_engine::trust::TrustStore;
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::node_config_source::{scan_yaml_files, verify_and_parse};
use serde::Serialize;
use serde_json::Value;

/// The `.ai` directory is still the only control directory.
pub const CONTROL_DIRECTORY_NOT_RENAMED: &str = "control_directory_not_renamed";
/// A registration's `path` is not under the node's old control directory.
pub const REGISTRATION_PATH_NOT_UNDER_OLD_ROOT: &str = "registration_path_not_under_old_root";
/// A registration is not signed by the node's own key.
pub const REGISTRATION_NOT_NODE_SIGNED: &str = "registration_not_node_signed";
/// The re-issued path does not name a directory.
pub const REGISTRATION_NEW_PATH_MISSING: &str = "registration_new_path_missing";

/// What a run did (or, for a plan, would do).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RegistrationReissue {
    /// Registrations re-issued, by bundle file name.
    pub reissued: Vec<String>,
    /// Registrations whose path was already under the new root.
    pub already_current: Vec<String>,
}

fn refusal(code: &str, detail: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{code}: {detail}")
}

struct Planned {
    file: PathBuf,
    name: String,
    signed: Option<String>,
}

/// Plan, and unless `dry_run` write, the re-issue. Every registration is
/// checked before any is written, so a refusal changes nothing.
pub fn reissue_bundle_registrations(
    app_root: &Path,
    node: &NodeIdentity,
    dry_run: bool,
) -> Result<RegistrationReissue> {
    let trust = TrustStore::load_node_registry(app_root)
        .context("load the node's trust registry to read its registrations")?;
    reissue_with_trust(app_root, node, &trust, dry_run)
}

fn reissue_with_trust(
    app_root: &Path,
    node: &NodeIdentity,
    trust: &TrustStore,
    dry_run: bool,
) -> Result<RegistrationReissue> {
    let observed = ControlDirectories::observe(app_root);
    if observed.superseded && !observed.current {
        return Err(refusal(
            CONTROL_DIRECTORY_NOT_RENAMED,
            format!(
                "{} holds {SUPERSEDED_CONTROL_DIR}/ and no {}/; rename {SUPERSEDED_CONTROL_DIR}/ to {}/ first",
                app_root.display(),
                ryeos_engine::AI_DIR,
                ryeos_engine::AI_DIR,
            ),
        ));
    }
    let node_dir = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("bundles");
    let root = std::fs::canonicalize(app_root)
        .with_context(|| format!("resolve the app root {}", app_root.display()))?;
    let old_roots = [
        app_root.join(SUPERSEDED_CONTROL_DIR),
        root.join(SUPERSEDED_CONTROL_DIR),
    ];
    let new_root = root.join(ryeos_engine::AI_DIR);
    let files = scan_yaml_files(&node_dir, false)
        .with_context(|| format!("read the registrations under {}", node_dir.display()))?;
    let mut planned = Vec::new();
    for file in files {
        let path = file.path().to_path_buf();
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let verified = verify_and_parse(&file, &node_dir, "bundles", trust)
            .with_context(|| format!("verify the registration {name}"))?;
        ryeos_engine::trust::require_document_signer(
            verified.path(),
            verified.signer_fingerprint(),
            node.fingerprint(),
            "node",
            "re-issue is for the node's own registrations only",
        )
        .map_err(|error| refusal(REGISTRATION_NOT_NODE_SIGNED, format!("{error:#}")))?;
        let mut body: Value = verified.body().clone();
        let current = body
            .get("path")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .ok_or_else(|| {
                refusal(
                    REGISTRATION_PATH_NOT_UNDER_OLD_ROOT,
                    format!("{name} has no path"),
                )
            })?;
        if current.starts_with(&new_root) {
            planned.push(Planned {
                file: path,
                name,
                signed: None,
            });
            continue;
        }
        let relative = old_roots
            .iter()
            .find_map(|old| current.strip_prefix(old).ok())
            .ok_or_else(|| {
                refusal(
                    REGISTRATION_PATH_NOT_UNDER_OLD_ROOT,
                    format!(
                        "{name} names {}, which is not under {}",
                        current.display(),
                        old_roots[0].display()
                    ),
                )
            })?;
        let moved = new_root.join(relative);
        // A shape check only: the bundle is judged at load, not here.
        if !moved.is_dir() {
            return Err(refusal(
                REGISTRATION_NEW_PATH_MISSING,
                format!("{name}: {} is not a directory", moved.display()),
            ));
        }
        let moved_text = moved.to_str().ok_or_else(|| {
            refusal(
                REGISTRATION_NEW_PATH_MISSING,
                format!("{name}: path is not UTF-8"),
            )
        })?;
        body["path"] = Value::String(moved_text.to_owned());
        let yaml = serde_yaml::to_string(&body)?;
        let signed = lillux::signature::sign_content(&yaml, node.signing_key(), "#", None);
        planned.push(Planned {
            file: path,
            name,
            signed: Some(signed),
        });
    }
    let mut report = RegistrationReissue::default();
    for item in &planned {
        match &item.signed {
            Some(signed) => {
                if !dry_run {
                    lillux::atomic_write_private(&item.file, signed.as_bytes())
                        .with_context(|| format!("write the registration {}", item.name))?;
                }
                report.reissued.push(item.name.clone());
            }
            None => report.already_current.push(item.name.clone()),
        }
    }
    Ok(report)
}

#[cfg(test)]
#[path = "registrations_reissue_tests.rs"]
mod tests;
