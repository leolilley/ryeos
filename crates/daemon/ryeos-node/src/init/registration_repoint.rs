//! Registrations of bundles installed after the node was first set up.
//!
//! `ryeos init` installs the bundles of its plan again, and that writes their
//! registrations afresh, so each names the `.ryeos` root. A bundle the owner
//! installed later is not in the plan: its registration still names the
//! superseded control directory the node was set up under, which the owner has renamed by
//! hand. This module finds those registrations, checks every one before any
//! is written, and rewrites only their `path`, signed again by the node's own
//! key.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use serde::Serialize;

/// A registration this init moved from the old directory to the new one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegistrationRepoint {
    pub name: String,
    pub from: PathBuf,
    pub to: PathBuf,
}

const OLD_DIR: &str = ryeos_engine::control_directory::SUPERSEDED_CONTROL_DIR;
const MAX_REGISTRATION_BYTES: u64 = 1024 * 1024;

/// The registrations outside `in_plan` that name the old directory, each
/// checked: signed by the node's key, its target present under `.ryeos`, and,
/// when the node recorded a completion, unchanged since the completion
/// pinned it. The first registration that fails a check refuses the whole
/// run, and nothing has been written.
pub(super) fn plan(
    app_root: &Path,
    node_public: &PublicKey,
    node_fingerprint: &str,
    in_plan: &[String],
    pinned: Option<&BTreeMap<String, String>>,
) -> Result<Vec<RegistrationRepoint>> {
    let directory = app_root.join(ryeos_engine::AI_DIR).join("node/bundles");
    let Some(files) = lillux::collect_regular_files_no_follow(&directory, false)? else {
        return Ok(Vec::new());
    };
    let mut roots = vec![app_root.to_path_buf()];
    if let Ok(canonical) = std::fs::canonicalize(app_root)
        && canonical != app_root
    {
        roots.push(canonical);
    }
    let mut found = Vec::new();
    for file in files {
        if !matches!(
            file.extension().and_then(|extension| extension.to_str()),
            Some("yaml" | "yml")
        ) {
            continue;
        }
        let Some(name) = file.file_stem().and_then(|name| name.to_str()) else {
            continue;
        };
        if in_plan.iter().any(|planned| planned == name) {
            continue;
        }
        let bytes = lillux::read_regular_file_bounded_no_follow(&file, MAX_REGISTRATION_BYTES)
            .with_context(|| format!("read the registration of bundle '{name}'"))?;
        // Init cannot tell whether a registration it cannot read names the old
        // directory, so it refuses it by name.
        let Ok(text) = std::str::from_utf8(&bytes) else {
            bail!(
                "the registration of bundle '{name}' is not valid UTF-8, so init cannot tell whether it names the old directory; remove {} and install the bundle again",
                file.display()
            );
        };
        let body = verified_body(text, node_public, node_fingerprint);
        let Some(path) = body
            .as_ref()
            .ok()
            .and_then(registered_path)
            .or_else(|| unverified_path(text))
        else {
            continue;
        };
        let Some((root, rest)) = roots.iter().find_map(|root| {
            path.strip_prefix(root.join(OLD_DIR))
                .ok()
                .map(|rest| (root, rest.to_path_buf()))
        }) else {
            continue;
        };
        // The registration names the old directory: it must be the node's
        // own, whole, and its target must be where the rename put it.
        if let Err(error) = &body {
            bail!(
                "the registration of bundle '{name}' names {} but is not signed by this node's key, so init will not re-point it: {error:#}; remove {} and install the bundle again",
                path.display(),
                file.display()
            );
        }
        let to = root.join(ryeos_engine::AI_DIR).join(rest);
        match std::fs::symlink_metadata(&to) {
            Ok(metadata) if metadata.is_dir() => {}
            _ => bail!(
                "the registration of bundle '{name}' names {}, and {} is not a directory: init will not re-point it; restore the bundle there or remove {} and install it again",
                path.display(),
                to.display(),
                file.display()
            ),
        }
        if let Some(pinned) = pinned
            && pinned.get(name).map(String::as_str) != Some(lillux::sha256_hex(&bytes).as_str())
        {
            bail!(
                "the registration of bundle '{name}' differs from the one the node's init completion pinned, so init will not re-point it; remove {} and install the bundle again",
                file.display()
            );
        }
        found.push(RegistrationRepoint {
            name: name.to_owned(),
            from: path,
            to,
        });
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(found)
}

/// Rewrite the `path` of each registration and sign it again with the node's
/// key. The caller holds the bundle registry lock and has run [`plan`].
pub(super) fn apply(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    repoints: &[RegistrationRepoint],
) -> Result<()> {
    let directory = app_root.join(ryeos_engine::AI_DIR).join("node/bundles");
    for repoint in repoints {
        let file = directory.join(format!("{}.yaml", repoint.name));
        let bytes = lillux::read_regular_file_bounded_no_follow(&file, MAX_REGISTRATION_BYTES)?;
        let text = std::str::from_utf8(&bytes).context("registration is not UTF-8")?;
        let mut body = body_of(text)?;
        let path = repoint
            .to
            .to_str()
            .context("registration target is not UTF-8")?;
        body.as_mapping_mut()
            .context("registration is not a mapping")?
            .insert("path".into(), path.into());
        let signed =
            lillux::signature::sign_content(&serde_yaml::to_string(&body)?, node_key, "#", None);
        lillux::atomic_write_private(&file, signed.as_bytes())
            .with_context(|| format!("re-point the registration of bundle '{}'", repoint.name))?;
    }
    Ok(())
}

fn body_of(text: &str) -> Result<serde_yaml::Value> {
    let body = lillux::signature::strip_signature_lines_with_envelope(text, "#", None);
    Ok(serde_yaml::from_str(&body)?)
}

fn registered_path(body: &serde_yaml::Value) -> Option<PathBuf> {
    body.get("path")?.as_str().map(PathBuf::from)
}

fn unverified_path(text: &str) -> Option<PathBuf> {
    body_of(text).ok().and_then(|body| registered_path(&body))
}

fn verified_body(
    text: &str,
    node_public: &PublicKey,
    node_fingerprint: &str,
) -> Result<serde_yaml::Value> {
    let first = text.lines().next().unwrap_or_default();
    let header = lillux::signature::parse_signature_line(first, "#", None)
        .context("it has no signature line")?;
    let body = text
        .strip_prefix(first)
        .and_then(|rest| rest.strip_prefix('\n'))
        .unwrap_or_default();
    if !lillux::signature::is_valid_signature_for(
        lillux::signature::envelope::LineDomain::Item,
        &header.timestamp,
        &header.content_hash,
        &header.signature_b64,
        &header.signer_fingerprint,
        body,
        node_public,
        node_fingerprint,
    ) {
        bail!("its signature does not verify under the node's key");
    }
    Ok(serde_yaml::from_str(body)?)
}

#[cfg(test)]
#[path = "registration_repoint_tests.rs"]
mod tests;
