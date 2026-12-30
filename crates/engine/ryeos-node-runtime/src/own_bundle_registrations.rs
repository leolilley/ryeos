//! A person's own bundle registrations.
//!
//! A person's own bundles are registered one record each under
//! `<app_root>/.ryeos/node/own-bundle-registrations/<principal>/<name>.yaml`,
//! beside the files themselves under `.ryeos/node/own-bundles/<principal>/<name>/`.
//! `<principal>` is the person's principal id in its storage form
//! (`pid-v1-<hex>`), so a rotated key keeps its bundles. A record is
//! node-signed, flat, and says only who the bundle is for, where it is and
//! which grant the install was made under; it grants nothing. Whether a
//! person's bundles join a launch is decided at that launch, through the one
//! check on the launch's own grant, never from the record.
//!
//! The node's own boot read of its registrations never sees this directory.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::node_config_source::{scan_yaml_files, verify_and_parse};
use ryeos_engine::trust::TrustStore;

/// The typed code of a launch refused because a person's registrations could
/// not be read. The launch never falls back to the node-wide engine.
pub const OWN_BUNDLE_REGISTRATIONS_UNREADABLE: &str = "own_bundle_registrations_unreadable";

/// The section directory, below `.ryeos/node/`.
pub const OWN_BUNDLE_REGISTRATIONS_DIR: &str = "own-bundle-registrations";

/// The directory of the files themselves, below `.ryeos/node/`.
pub const OWN_BUNDLES_DIR: &str = "own-bundles";

/// One verified registration of a person's own bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnBundleRegistration {
    /// The bundle's name (the record's file stem).
    pub name: String,
    /// The bundle's canonical root, under the person's own directory.
    pub path: PathBuf,
    /// The digest of the grant the install was made under. It records who
    /// installed the bundle; it is not read to decide whether the bundle joins
    /// a launch.
    pub installed_under_grant_digest: String,
    /// The record's file.
    pub source_file: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRegistration {
    owner: String,
    path: PathBuf,
    installed_under_grant_digest: String,
}

fn refuse(message: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{OWN_BUNDLE_REGISTRATIONS_UNREADABLE}: {message}")
}

/// The storage component of a canonical `pid:v1:<hex>` principal id, which
/// names the person's directories.
pub fn principal_directory_name(owner: &str) -> Result<String> {
    let parsed: ryeos_state::principal_id::PrincipalId = owner.parse().map_err(|error| {
        refuse(format!(
            "owner {owner:?} is not a canonical principal id: {error}"
        ))
    })?;
    Ok(parsed.storage_component())
}

/// A person's own bundle registrations, in name order. A person with no
/// registration directory has none. Any record that is not node-signed, does
/// not name this person, does not point at a directory under this person's
/// own bundles, or cannot be read refuses the whole read.
pub fn read_own_bundle_registrations(
    app_root: &Path,
    owner: &str,
    trust_store: &TrustStore,
) -> Result<Vec<OwnBundleRegistration>> {
    let directory_name = principal_directory_name(owner)?;
    let node_dir = app_root.join(ryeos_engine::AI_DIR).join("node");
    let section = node_dir
        .join(OWN_BUNDLE_REGISTRATIONS_DIR)
        .join(&directory_name);
    match std::fs::symlink_metadata(&section) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(refuse(format!("{}: {error}", section.display()))),
        Ok(metadata) if !metadata.file_type().is_dir() => {
            return Err(refuse(format!("{} is not a directory", section.display())));
        }
        Ok(_) => {}
    }
    let own_root = node_dir.join(OWN_BUNDLES_DIR).join(&directory_name);
    let own_root = match own_root.canonicalize() {
        Ok(root) => root,
        Err(error) => return Err(refuse(format!("{}: {error}", own_root.display()))),
    };
    let node_fingerprint = crate::identity::node_identity_fingerprint(app_root)
        .map_err(|error| refuse(format!("{error:#}")))?;
    let files = scan_yaml_files(&section, false).map_err(|error| refuse(format!("{error:#}")))?;
    let mut found = Vec::new();
    for file in files {
        found.push(
            read_one(
                &file,
                &section,
                &own_root,
                owner,
                &node_fingerprint,
                trust_store,
            )
            .map_err(|error| refuse(format!("{error:#}")))?,
        );
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(found)
}

fn read_one(
    file: &lillux::PinnedRegularFile,
    section: &Path,
    own_root: &Path,
    owner: &str,
    node_fingerprint: &str,
    trust_store: &TrustStore,
) -> Result<OwnBundleRegistration> {
    let verified = verify_and_parse(file, section, OWN_BUNDLE_REGISTRATIONS_DIR, trust_store)?;
    ryeos_engine::trust::require_document_signer(
        verified.path(),
        verified.signer_fingerprint(),
        node_fingerprint,
        "node",
        "a person's bundle registrations are written only by the node",
    )?;
    let name = verified.context().id.clone();
    if name.contains('/') {
        bail!(
            "registration {} is not a flat name",
            verified.path().display()
        );
    }
    let raw: RawRegistration = serde_json::from_value(verified.body().clone())
        .with_context(|| format!("parse registration {}", verified.path().display()))?;
    if raw.owner != owner {
        bail!(
            "registration {} names another person",
            verified.path().display()
        );
    }
    if raw.installed_under_grant_digest.len() != 64
        || !raw
            .installed_under_grant_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!(
            "registration {} carries no grant digest",
            verified.path().display()
        );
    }
    let path = raw
        .path
        .canonicalize()
        .with_context(|| format!("bundle path {}", raw.path.display()))?;
    if path != own_root.join(&name) {
        bail!(
            "registration {} points outside this person's own bundle directory",
            verified.path().display()
        );
    }
    if !path.is_dir() {
        bail!("bundle path {} is not a directory", path.display());
    }
    Ok(OwnBundleRegistration {
        name,
        path,
        installed_under_grant_digest: raw.installed_under_grant_digest,
        source_file: verified.path().to_path_buf(),
    })
}

#[cfg(test)]
mod tests;
