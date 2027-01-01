//! The staging half of a person's own-space install.
//!
//! Everything that can refuse an own install before the node records it lives
//! here, in the order the install runs: the name, the limits, the copy into a
//! staging directory beside the person's bundles, the signer standing of what
//! was copied, and the kinds a run resolves from a bundle. A refusal at any
//! step leaves nothing behind. The record of the install (the registration and
//! its log entry) is one act the caller applies after a staged bundle is
//! returned here, and the caller discards the staged directory if that act
//! fails.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use ryeos_engine::kind_registry::KindRegistry;
use ryeos_engine::trust::TrustStore;

use super::guards::refuse_signers_without_standing;
use super::own_space::refuse_items_a_run_does_not_resolve;
use super::request::validate_name;

/// The refusal code when a person already holds as many own bundles as their
/// role lets them.
pub const OWN_BUNDLE_COUNT_LIMIT: &str = "own_bundle_count_limit";
/// The refusal code when a person's own directory would pass the bytes their
/// role lets them hold.
pub const OWN_BUNDLE_BYTES_LIMIT: &str = "own_bundle_bytes_limit";
/// The refusal code when the node's own bundles together would pass the
/// node's total.
pub const OWN_BUNDLES_NODE_TOTAL_LIMIT: &str = "own_bundles_node_total_limit";
/// The refusal code for a bundle name a node bundle or one of the person's own
/// already holds.
pub const OWN_BUNDLE_NAME_TAKEN: &str = "own_bundle_shadowed";
/// The bundle's signed manifest is missing, unverified, or names another bundle
/// than the one being installed: a run would refuse it, so the install does.
pub const OWN_BUNDLE_MANIFEST_REFUSED: &str = "own_bundle_manifest_refused";
/// The refusal code for a source that carries a symbolic link.
pub const OWN_BUNDLE_SOURCE_HAS_LINK: &str = "own_bundle_source_has_link";

/// What the install is allowed, named by the role that holds the capability and
/// by the node's install policy. Zero means zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnInstallLimits {
    /// Own bundles one person may hold.
    pub max_count: u64,
    /// Bytes of one person's own directory.
    pub max_bytes: u64,
    /// Bytes of every person's own directory together.
    pub node_total_bytes: u64,
}

/// One install to stage.
pub struct OwnInstall<'a> {
    pub name: &'a str,
    pub source: &'a Path,
    /// `<node>/own-bundles/<person>`: the person's directory.
    pub person_dir: &'a Path,
    /// `<node>/own-bundles`: every person's directories, for the node total.
    pub all_people_dir: &'a Path,
    /// The names of the bundles the node holds.
    pub node_bundle_names: &'a [String],
    /// The names of the person's registered own bundles. A directory in the
    /// person's own directory that is not one of these was left by an install
    /// that did not finish; it is swept before the new one is staged.
    pub registered_names: &'a [String],
    pub limits: OwnInstallLimits,
    pub node_trust: &'a TrustStore,
    /// The registry the node's boot builders walked and sealed.
    pub kinds: &'a KindRegistry,
}

/// A bundle that passed every check and sits in the person's directory.
#[derive(Debug)]
pub struct StagedOwnBundle {
    pub path: PathBuf,
    pub bytes: u64,
}

fn refusal(code: &str, status: u16, error: String) -> anyhow::Error {
    ryeos_app::handler_error::HandlerError::Structured {
        code: code.to_owned(),
        status,
        body: serde_json::json!({ "code": code, "error": error }),
    }
    .into()
}

/// Bytes under `dir`, counting every file and refusing a symbolic link.
fn tree_bytes(dir: &Path) -> Result<u64> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error).with_context(|| format!("read {}", dir.display())),
    };
    let mut total = 0u64;
    for entry in entries {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            return Err(refusal(
                OWN_BUNDLE_SOURCE_HAS_LINK,
                422,
                format!(
                    "{} is a symbolic link; an own bundle carries none",
                    entry.path().display()
                ),
            ));
        }
        if kind.is_dir() {
            total = total.saturating_add(tree_bytes(&entry.path())?);
        } else {
            total = total.saturating_add(entry.metadata()?.len());
        }
    }
    Ok(total)
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to).with_context(|| format!("create {}", to.display()))?;
    for entry in fs::read_dir(from).with_context(|| format!("read {}", from.display()))? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)
                .with_context(|| format!("copy {}", entry.path().display()))?;
        }
    }
    Ok(())
}

/// Remove what an install that did not finish left in the person's
/// directory: every entry that is not a registered bundle.
fn sweep_unregistered(person_dir: &Path, registered: &[String]) -> Result<()> {
    let entries = match fs::read_dir(person_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("read {}", person_dir.display())),
    };
    for entry in entries {
        let entry = entry?;
        let kept = entry
            .file_name()
            .to_str()
            .is_some_and(|name| registered.iter().any(|held| held == name));
        if !kept {
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_file(&path)
            }
            .with_context(|| format!("sweep {}", path.display()))?;
        }
    }
    Ok(())
}

/// Run every check an own install can fail before it is recorded, and leave
/// the bundle in the person's directory. The caller holds the person's lock for
/// the whole call and for the act that records the install.
pub fn stage_own_bundle(install: &OwnInstall<'_>) -> Result<StagedOwnBundle> {
    validate_name(install.name)?;
    sweep_unregistered(install.person_dir, install.registered_names)?;
    let held = install.registered_names;
    if install
        .node_bundle_names
        .iter()
        .any(|name| name == install.name)
        || held.iter().any(|name| name == install.name)
    {
        return Err(refusal(
            OWN_BUNDLE_NAME_TAKEN,
            409,
            format!("the bundle name `{}` is already held", install.name),
        ));
    }
    if held.len() as u64 >= install.limits.max_count {
        return Err(refusal(
            OWN_BUNDLE_COUNT_LIMIT,
            422,
            format!(
                "you hold {} own bundles; the most your role allows is {}",
                held.len(),
                install.limits.max_count
            ),
        ));
    }
    let incoming = tree_bytes(install.source)?;
    let person_now = tree_bytes(install.person_dir)?;
    if person_now.saturating_add(incoming) > install.limits.max_bytes {
        return Err(refusal(
            OWN_BUNDLE_BYTES_LIMIT,
            422,
            format!(
                "your own bundles hold {person_now} bytes and this one adds {incoming}; the most your role allows is {}",
                install.limits.max_bytes
            ),
        ));
    }
    let node_now = tree_bytes(install.all_people_dir)?;
    if node_now.saturating_add(incoming) > install.limits.node_total_bytes {
        return Err(refusal(
            OWN_BUNDLES_NODE_TOTAL_LIMIT,
            422,
            format!(
                "own bundles on this node hold {node_now} bytes and this one adds {incoming}; the node's total is {}",
                install.limits.node_total_bytes
            ),
        ));
    }
    fs::create_dir_all(install.person_dir)
        .with_context(|| format!("create {}", install.person_dir.display()))?;
    let staging = install
        .person_dir
        .join(format!(".{}.staging", install.name));
    if staging.exists() {
        fs::remove_dir_all(&staging)
            .with_context(|| format!("clear a stale staging {}", staging.display()))?;
    }
    let checked = copy_tree(install.source, &staging)
        .and_then(|()| refuse_signers_without_standing(install.node_trust, &staging))
        .and_then(|()| refuse_manifest_a_run_would_refuse(&staging, install));
    let checked =
        checked.and_then(|()| refuse_items_a_run_does_not_resolve(&staging, install.kinds));
    if let Err(error) = checked {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    let target = install.person_dir.join(install.name);
    if let Err(error) = fs::rename(&staging, &target) {
        let _ = fs::remove_dir_all(&staging);
        return Err(anyhow::Error::new(error).context(format!("place {}", target.display())));
    }
    Ok(StagedOwnBundle {
        path: target,
        bytes: incoming,
    })
}

fn refuse_manifest_a_run_would_refuse(staging: &Path, install: &OwnInstall<'_>) -> Result<()> {
    ryeos_bundle::manifest::load_verified_manifest(
        &staging.join(ryeos_engine::AI_DIR),
        install.name,
        install.node_trust,
    )
    .map(|_| ())
    .map_err(|error| {
        // The node's own stat or read fault is not a refusal of the bundle: it
        // keeps its I/O error and answers as an internal error.
        if error
            .chain()
            .any(|cause| cause.downcast_ref::<std::io::Error>().is_some())
        {
            return error.context("read the bundle manifest");
        }
        refusal(
            OWN_BUNDLE_MANIFEST_REFUSED,
            422,
            format!(
                "the manifest of this bundle does not verify as `{}`: {error:#}",
                install.name
            ),
        )
    })
}

/// Take a staged bundle back out of the person's directory when the act that
/// records it failed.
pub fn discard_staged(staged: &StagedOwnBundle) {
    let _ = fs::remove_dir_all(&staged.path);
}
