//! The content-addressed folders installed bundles live in.
//!
//! An installed bundle's tree sits in `<app>/.ryeos/bundle-store/<digest>/`,
//! where `<digest>` is the tree's own digest ([`tree_digest`]). The node-signed
//! registration names that folder, so a registration can only ever point a
//! bundle name at the tree whose bytes carry that digest. A folder is never
//! written after it is put in place; a replace writes a new folder and a new
//! registration.

use std::path::{Component, Path, PathBuf};

use anyhow::Result;
use sha2::{Digest, Sha256};

/// The folder under `.ryeos/` that holds every installed tree.
pub const STORE_DIR: &str = ryeos_engine::roots::BUNDLE_STORE_DIR;

/// Stable refusal codes of a registration whose path is not a store folder.
pub const PATH_OUTSIDE_STORE: &str = "bundle_registration_path_outside_store";
pub const DIGEST_MISMATCH: &str = "bundle_store_digest_mismatch";

/// A registration path the store refuses, with its stable code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct StoreRefusal {
    pub code: &'static str,
    pub message: String,
}

/// `<app>/.ryeos/bundle-store`.
pub fn store_root(app_root: &Path) -> PathBuf {
    app_root.join(ryeos_engine::AI_DIR).join(STORE_DIR)
}

/// The node-signed registration file of a bundle name.
pub fn registration_file(app_root: &Path, name: &str) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("bundles")
        .join(format!("{name}.yaml"))
}

/// Whether a registration file exists for this name. A presence check only:
/// what the registration says is read through the verified loader.
pub fn is_registered(app_root: &Path, name: &str) -> bool {
    std::fs::symlink_metadata(registration_file(app_root, name))
        .map(|metadata| metadata.is_file())
        .unwrap_or(false)
}

/// The folder a tree with this digest lives in.
pub fn store_folder(app_root: &Path, digest: &str) -> PathBuf {
    store_root(app_root).join(digest)
}

fn is_digest(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The digest a registered path names, when the path is exactly one folder
/// directly under this node's store: no `..`, no other parent, a final
/// component that is a lowercase sha-256 hex digest. Nothing is read from disk.
pub fn digest_named_by(app_root: &Path, path: &Path) -> Result<String, StoreRefusal> {
    let refuse = |why: &str| StoreRefusal {
        code: PATH_OUTSIDE_STORE,
        message: format!(
            "registered path {} is not a folder of {}: {why}",
            path.display(),
            store_root(app_root).display()
        ),
    };
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(refuse("it holds a `.` or `..` component"));
    }
    if path.parent() != Some(store_root(app_root).as_path()) {
        return Err(refuse("its parent is not the store"));
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| refuse("its final component is not text"))?;
    if !is_digest(name) {
        return Err(refuse("its final component is not a tree digest"));
    }
    Ok(name.to_owned())
}

/// The store folder a bundle's registration names, by one rule for every
/// reader: the registration file is read without following a link, its `path`
/// must be exactly one folder of this node's store (see [`digest_named_by`]),
/// and nothing else about the bundle's location is consulted. The folder's
/// digest is re-checked by the loader at each generation build
/// ([`verify_registered_path`]); this resolves the path only.
pub fn installed_bundle_root(app_root: &Path, name: &str) -> Result<PathBuf> {
    let file = registration_file(app_root, name);
    let bytes = lillux::read_regular_file_bounded_no_follow(&file, 64 * 1024)
        .map_err(|error| anyhow::anyhow!("read registration of bundle `{name}`: {error}"))?;
    let value: serde_yaml::Value = serde_yaml::from_slice(&bytes)
        .map_err(|error| anyhow::anyhow!("parse registration of bundle `{name}`: {error}"))?;
    let path = value
        .get("path")
        .and_then(serde_yaml::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("registration of bundle `{name}` names no path"))?;
    let path = PathBuf::from(path);
    digest_named_by(app_root, &path)?;
    Ok(path)
}

/// Check a registered path and re-hash the folder it names: the folder must be
/// a real directory (not a link) whose tree digest equals its own name. Run at
/// every generation build, so a tree changed after install is refused.
pub fn verify_registered_path(app_root: &Path, path: &Path) -> Result<String, StoreRefusal> {
    let digest = digest_named_by(app_root, path)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|error| StoreRefusal {
        code: PATH_OUTSIDE_STORE,
        message: format!("store folder {} cannot be read: {error}", path.display()),
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(StoreRefusal {
            code: PATH_OUTSIDE_STORE,
            message: format!("store folder {} is not a plain directory", path.display()),
        });
    }
    let actual = tree_digest(path).map_err(|error| StoreRefusal {
        code: DIGEST_MISMATCH,
        message: format!(
            "store folder {} cannot be hashed: {error:#}",
            path.display()
        ),
    })?;
    if actual != digest {
        return Err(StoreRefusal {
            code: DIGEST_MISMATCH,
            message: format!(
                "store folder {} is named {digest} but its tree hashes to {actual}",
                path.display()
            ),
        });
    }
    Ok(digest)
}

/// One folder of the store and who holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreEntry {
    pub digest: String,
    /// Bundle names whose registration names this folder.
    pub registered_as: Vec<String>,
}

impl StoreEntry {
    /// No registration holds the folder. Nothing removes it yet: a collector
    /// must also consult the capsules, retained sessions and scheduled
    /// launches that pin an install, and none is built.
    pub fn is_unreferenced(&self) -> bool {
        self.registered_as.is_empty()
    }
}

/// Every digest-named folder of the store, with the registrations that hold
/// it, in digest order. Dot-named entries are install staging and are not
/// listed. A registration whose folder is missing is not an entry here: the
/// loader refuses it.
pub fn inventory(app_root: &Path) -> Result<Vec<StoreEntry>> {
    let mut held: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let registrations = registration_file(app_root, "x");
    if let Some(dir) = registrations.parent() {
        if let Ok(read) = std::fs::read_dir(dir) {
            for entry in read {
                let path = entry?.path();
                let Some(name) = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_suffix(".yaml"))
                else {
                    continue;
                };
                if let Ok(root) = installed_bundle_root(app_root, name)
                    && let Ok(digest) = digest_named_by(app_root, &root)
                {
                    held.entry(digest).or_default().push(name.to_owned());
                }
            }
        }
    }
    let mut digests = std::collections::BTreeSet::new();
    if let Ok(read) = std::fs::read_dir(store_root(app_root)) {
        for entry in read {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && is_digest(name)
                && entry.file_type()?.is_dir()
            {
                digests.insert(name.to_owned());
            }
        }
    }
    Ok(digests
        .into_iter()
        .map(|digest| {
            let mut registered_as = held.remove(&digest).unwrap_or_default();
            registered_as.sort();
            StoreEntry {
                digest,
                registered_as,
            }
        })
        .collect())
}

/// Move an already-built tree into its digest-named store folder and return
/// the folder. For fixtures and tests that assemble a bundle by hand; the
/// install paths place trees through the bundle transaction.
pub fn adopt_tree(app_root: &Path, built: &Path) -> Result<PathBuf> {
    let digest = tree_digest(built)?;
    let folder = store_folder(app_root, &digest);
    std::fs::create_dir_all(store_root(app_root))?;
    if folder.exists() {
        std::fs::remove_dir_all(built)?;
    } else {
        std::fs::rename(built, &folder)?;
    }
    Ok(folder)
}

/// Copy a tree into its digest-named store folder and return the folder,
/// leaving the source in place. For tests that register one built tree under
/// several names or edit it afterwards.
pub fn copy_into_store(app_root: &Path, source: &Path) -> Result<PathBuf> {
    let digest = tree_digest(source)?;
    let folder = store_folder(app_root, &digest);
    if folder.exists() {
        return Ok(folder);
    }
    std::fs::create_dir_all(store_root(app_root))?;
    let staging = store_root(app_root).join(format!(".copy-{digest}"));
    let _ = std::fs::remove_dir_all(&staging);
    copy_tree(source, &staging)?;
    std::fs::rename(&staging, &folder)?;
    Ok(folder)
}

fn copy_tree(source: &Path, target: &Path) -> Result<()> {
    std::fs::create_dir_all(target)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let to = target.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_tree(&entry.path(), &to)?;
        } else if kind.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(entry.path())?, &to)?;
        } else {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    std::fs::set_permissions(target, std::fs::metadata(source)?.permissions())?;
    Ok(())
}

/// The descriptor-safe identity of a bundle tree: every entry's relative path,
/// mode and content (a link by its target), in name order.
pub fn tree_digest(root: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    hash_tree_entry(root, Path::new(""), &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn hash_tree_entry(path: &Path, relative: &Path, hasher: &mut Sha256) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    hasher.update(relative.to_string_lossy().as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        hasher.update(metadata.permissions().mode().to_le_bytes());
    }
    if metadata.is_dir() {
        hasher.update(b"d");
        let mut entries = std::fs::read_dir(path)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            hash_tree_entry(&entry.path(), &relative.join(entry.file_name()), hasher)?;
        }
    } else if metadata.is_file() {
        hasher.update(b"f");
        hasher.update(std::fs::read(path)?);
    } else if metadata.file_type().is_symlink() {
        hasher.update(b"l");
        hasher.update(std::fs::read_link(path)?.to_string_lossy().as_bytes());
    } else {
        anyhow::bail!("unsupported bundle tree entry: {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
