//! The content-addressed folders installed bundles live in.
//!
//! An installed bundle's tree sits in `<app>/.ryeos/bundle-store/<digest>/`,
//! where `<digest>` is the tree's own digest ([`folder_digest`], the stage's
//! name-bound tree digest). A folder is written once: its tree is laid down in
//! an incoming sibling under the store root and renamed into place, and it is
//! never opened for writing again. A folder that is already there is reused
//! only after it is hashed again and found to be its own name; a folder that
//! is not is refused and left exactly as it is, never repaired.
//!
//! The digest binds the bundle name, so a folder also belongs to one bundle:
//! checking a folder against a registration's name and digest checks both.

use crate::bundle_tree::{BUNDLE_TREE_LIMITS, TreeRefusal};
use std::path::{Path, PathBuf};

/// The folder under `.ryeos/` that holds every installed tree.
pub const STORE_DIR: &str = "bundle-store";
/// The name prefix of a tree that is being written. The store never reads an
/// entry with this prefix as a folder; a crash between the write and the
/// rename leaves only such an entry.
pub const INCOMING_PREFIX: &str = ".incoming-";

/// A store folder's content is not the tree its name says.
pub const DIGEST_MISMATCH: &str = "bundle_store_digest_mismatch";
/// No folder exists under the digest a caller named.
pub const FOLDER_MISSING: &str = "bundle_store_folder_missing";
/// A name that is not a lowercase sha-256 hex digest.
pub const NOT_A_DIGEST: &str = "bundle_store_name_not_a_digest";
/// A tree offered to the store is not an acceptable bundle tree.
pub const TREE_INVALID: &str = "bundle_store_tree_invalid";

/// Why the store refused or failed.
#[derive(Debug)]
pub enum StoreError {
    /// A typed refusal: `code` is stable, `message` names the folder.
    Refused { code: &'static str, message: String },
    /// The store could not be read or written; the error names the path.
    Fault(anyhow::Error),
}

impl StoreError {
    /// The stable code of a refusal, or `None` for a fault.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Refused { code, .. } => Some(code),
            Self::Fault(_) => None,
        }
    }

    fn refused(code: &'static str, message: String) -> Self {
        Self::Refused { code, message }
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { code, message } => write!(f, "{code}: {message}"),
            Self::Fault(error) => write!(f, "{error:#}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// `<app>/.ryeos/bundle-store`.
pub fn store_root(app_root: &Path) -> PathBuf {
    app_root.join(crate::AI_DIR).join(STORE_DIR)
}

/// Whether `name` is a lowercase sha-256 hex digest.
pub fn is_digest(name: &str) -> bool {
    name.len() == lillux::HASH_HEX_LEN
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The folder a tree with this digest lives in.
pub fn store_folder(app_root: &Path, digest: &str) -> Result<PathBuf, StoreError> {
    if !is_digest(digest) {
        return Err(StoreError::refused(
            NOT_A_DIGEST,
            format!("`{digest}` is not a lowercase sha-256 hex digest"),
        ));
    }
    Ok(store_root(app_root).join(digest))
}

/// The digest of `bundle_name`'s tree at `folder`: the one function the store
/// names a folder by and checks it with.
pub fn folder_digest(bundle_name: &str, folder: &Path) -> Result<String, TreeRefusal> {
    crate::bundle_tree::tree_digest_from_dir(bundle_name, folder, &BUNDLE_TREE_LIMITS)
        .map(|summary| summary.digest)
}

/// Check that the folder `digest` names holds `bundle_name`'s tree with that
/// digest, hashing it again, and return its path. A missing folder, an entry
/// that is not a real directory, or content that is not its name is refused
/// typed; a read fault is an error naming the path. Nothing is written.
pub fn verify_folder(
    app_root: &Path,
    bundle_name: &str,
    digest: &str,
) -> Result<PathBuf, StoreError> {
    let folder = store_folder(app_root, digest)?;
    let metadata = match std::fs::symlink_metadata(&folder) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::refused(
                FOLDER_MISSING,
                format!(
                    "bundle `{bundle_name}` names store folder {}, which does not exist",
                    folder.display()
                ),
            ));
        }
        Err(error) => {
            return Err(StoreError::Fault(
                anyhow::Error::new(error).context(format!("read {}", folder.display())),
            ));
        }
    };
    if !metadata.is_dir() {
        return Err(StoreError::refused(
            DIGEST_MISMATCH,
            format!(
                "store folder {} for bundle `{bundle_name}` is not a directory",
                folder.display()
            ),
        ));
    }
    match folder_digest(bundle_name, &folder) {
        Ok(found) if found == digest => Ok(folder),
        Ok(found) => Err(StoreError::refused(
            DIGEST_MISMATCH,
            format!(
                "store folder {} holds bundle `{bundle_name}`'s tree with digest {found}, not \
                 its name",
                folder.display()
            ),
        )),
        Err(TreeRefusal::Invalid(reason)) => Err(StoreError::refused(
            DIGEST_MISMATCH,
            format!(
                "store folder {} is not a bundle tree: {reason}",
                folder.display()
            ),
        )),
        Err(TreeRefusal::Fault(reason)) => Err(StoreError::Fault(anyhow::anyhow!(
            "hash store folder {}: {reason}",
            folder.display()
        ))),
    }
}

/// A tree the store holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    pub digest: String,
    pub folder: PathBuf,
    /// The folder was already there and checked; nothing was written to it.
    pub reused: bool,
}

/// Put `bundle_name`'s tree in the store: `write` lays the tree down in a new
/// incoming directory under the store root, the store hashes it, and renames
/// it into the folder its digest names. A folder already there is reused only
/// after [`verify_folder`] passes; if it does not, the refusal is returned,
/// the folder is left as it is, and the incoming tree is removed.
pub fn put_tree(
    app_root: &Path,
    bundle_name: &str,
    write: impl FnOnce(&Path) -> anyhow::Result<()>,
) -> Result<Placed, StoreError> {
    put_tree_with(app_root, bundle_name, write, &|| Ok(()))
}

fn put_tree_with(
    app_root: &Path,
    bundle_name: &str,
    write: impl FnOnce(&Path) -> anyhow::Result<()>,
    before_rename: &dyn Fn() -> anyhow::Result<()>,
) -> Result<Placed, StoreError> {
    let root = store_root(app_root);
    let fault = |error: anyhow::Error| StoreError::Fault(error);
    std::fs::create_dir_all(&root).map_err(|error| {
        fault(anyhow::Error::new(error).context(format!("create {}", root.display())))
    })?;
    let incoming = root.join(incoming_name(bundle_name));
    lillux::create_dir_exact_mode(&incoming, 0o755)
        .map_err(|error| fault(error.context(format!("create {}", incoming.display()))))?;
    let discard = |error: StoreError| match lillux::remove_dir_all_durable(&incoming) {
        Ok(()) => error,
        Err(removal) => fault(removal.context(format!(
            "remove incoming tree {} after: {error}",
            incoming.display()
        ))),
    };
    if let Err(error) = write(&incoming) {
        return Err(discard(fault(
            error.context(format!("write the tree into {}", incoming.display())),
        )));
    }
    let digest = match folder_digest(bundle_name, &incoming) {
        Ok(digest) => digest,
        Err(TreeRefusal::Invalid(reason)) => {
            return Err(discard(StoreError::refused(
                TREE_INVALID,
                format!("bundle `{bundle_name}`'s tree: {reason}"),
            )));
        }
        Err(TreeRefusal::Fault(reason)) => {
            return Err(discard(fault(anyhow::anyhow!(
                "hash incoming tree {}: {reason}",
                incoming.display()
            ))));
        }
    };
    let folder = store_folder(app_root, &digest)?;
    if std::fs::symlink_metadata(&folder).is_ok() {
        let checked = verify_folder(app_root, bundle_name, &digest);
        let removed = lillux::remove_dir_all_durable(&incoming).map_err(|error| {
            fault(error.context(format!("remove incoming tree {}", incoming.display())))
        });
        let folder = checked?;
        removed?;
        return Ok(Placed {
            digest,
            folder,
            reused: true,
        });
    }
    lillux::sync_tree_durable(&incoming)
        .map_err(|error| fault(error.context(format!("sync {}", incoming.display()))))?;
    // A crash here leaves only the incoming tree, which nothing reads.
    before_rename().map_err(fault)?;
    lillux::rename_path_noreplace_durable(&incoming, &folder).map_err(|error| {
        fault(anyhow::Error::new(error).context(format!(
            "rename {} to {}",
            incoming.display(),
            folder.display()
        )))
    })?;
    Ok(Placed {
        digest,
        folder,
        reused: false,
    })
}

fn incoming_name(bundle_name: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    format!(
        "{INCOMING_PREFIX}{bundle_name}-{}-{nanos}",
        std::process::id()
    )
}

/// What the store root holds: the digest-named folders, the incoming trees a
/// crash left, and any other entry, each by name, sorted. A root that does not
/// exist holds nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inventory {
    pub folders: Vec<String>,
    pub incoming: Vec<String>,
    pub other: Vec<String>,
}

pub fn inventory(app_root: &Path) -> anyhow::Result<Inventory> {
    let root = store_root(app_root);
    let mut found = Inventory::default();
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(found),
        Err(error) => {
            return Err(anyhow::Error::new(error).context(format!("list {}", root.display())));
        }
    };
    for entry in entries {
        let entry = entry.map_err(|error| {
            anyhow::Error::new(error).context(format!("list {}", root.display()))
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(INCOMING_PREFIX) {
            found.incoming.push(name);
        } else if is_digest(&name) {
            found.folders.push(name);
        } else {
            found.other.push(name);
        }
    }
    found.folders.sort();
    found.incoming.sort();
    found.other.sort();
    Ok(found)
}

#[cfg(test)]
mod tests;
