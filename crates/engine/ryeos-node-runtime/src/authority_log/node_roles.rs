//! The node-space role files the log's head records.
//!
//! A role in the node's own space counts only under the node's key, but a
//! key signature alone cannot tell the current version of a role from an
//! older one the node also signed. So each head the node signs records the
//! node-space role files as its acts leave them, by name and digest. The map
//! is carried from head to head like the envelope window and changed only by
//! the role files an entry records putting or removing; the disk is read
//! only for a log's first head and for a head signed before the log recorded
//! roles. A start compares the directory with the verified head, and any
//! file that differs, is missing or was added without an act is refused
//! there.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result};
use lillux::crypto::PublicKey;
use ryeos_engine::role_source::NodeRoleRecordError;

/// Where node-space role items live under the app root.
pub const NODE_ROLES_DIR: &str = ".ryeos/node/roles";

/// The role file name of `file`, a path relative to the app root as an act
/// records it, when it lies directly in the node-space role directory.
pub fn recorded_role_file(file: &Path) -> Option<String> {
    (file.parent() == Some(Path::new(NODE_ROLES_DIR)))
        .then(|| file.file_name())
        .flatten()
        .map(|name| name.to_string_lossy().into_owned())
}

/// Role files are small; anything larger is not one.
pub const ROLE_FILE_MAX_BYTES: u64 = 1024 * 1024;

/// The node-space role files the current head records, read for each role
/// read: head.json is read and verified under the node key at every call,
/// and nothing is kept but the highest head position verified, so a head
/// put back from before it is refused instead of read.
#[derive(Debug)]
pub struct LoggedNodeRoles {
    app_root: std::path::PathBuf,
    node_key: PublicKey,
}

impl LoggedNodeRoles {
    pub fn new(app_root: &Path, node_key: PublicKey) -> Self {
        Self {
            app_root: app_root.to_path_buf(),
            node_key,
        }
    }

    /// The node at `app_root`, its key read from its identity.
    pub fn of_node(app_root: &Path) -> Result<Self> {
        let (_, node_key) = crate::identity::node_identity_key(app_root)?;
        Ok(Self::new(app_root, node_key))
    }
}

type Floors = std::collections::HashMap<std::path::PathBuf, u64>;

/// The highest head position verified per app root in this process.
fn floors() -> std::sync::MutexGuard<'static, Floors> {
    static FLOORS: std::sync::OnceLock<std::sync::Mutex<Floors>> = std::sync::OnceLock::new();
    FLOORS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn floor_key(app_root: &Path) -> std::path::PathBuf {
    std::fs::canonicalize(app_root).unwrap_or_else(|_| app_root.to_path_buf())
}

/// Refuse a head behind what this process already verified, then raise the
/// floor to it.
fn head_floor(app_root: &Path, seq: u64) -> Result<(), NodeRoleRecordError> {
    let mut floors = floors();
    let floor = floors.entry(floor_key(app_root)).or_insert(0);
    if seq < *floor {
        return Err(NodeRoleRecordError::Rollback {
            head_seq: seq,
            verified_seq: *floor,
        });
    }
    *floor = seq;
    Ok(())
}

/// A read of the head or the log that failed: an I/O failure of the machine
/// is unavailable, which a retry may clear; anything else is about what the
/// head or log holds.
fn read_failure(error: &anyhow::Error) -> NodeRoleRecordError {
    let cause = format!("{error:#}");
    if ryeos_engine::role_source::is_io_failure(error) {
        NodeRoleRecordError::Unavailable(cause)
    } else {
        NodeRoleRecordError::Unreadable(cause)
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(a), Ok(b)) if a == b
        )
}

impl ryeos_engine::role_source::NodeRoleRecord for LoggedNodeRoles {
    fn recorded(&self, path: &Path) -> Result<Option<String>, NodeRoleRecordError> {
        let Some(name) = role_file_name(&self.app_root, path) else {
            return Ok(None);
        };
        Ok(self.head_roles()?.remove(&name))
    }

    fn records_role(&self, name: &str) -> Result<bool, NodeRoleRecordError> {
        Ok(records_role_in(&self.head_roles()?, name))
    }
}

impl LoggedNodeRoles {
    /// The role map of the current head, its signature verified and its
    /// sequence held against the process's floor. No head records nothing.
    fn head_roles(&self) -> Result<BTreeMap<String, String>, NodeRoleRecordError> {
        let dir = super::authority_log_dir(&self.app_root);
        let Some(head) = super::store::read_head(&dir).map_err(|error| read_failure(&error))?
        else {
            return Ok(BTreeMap::new());
        };
        head.verify(&self.node_key)
            .map_err(|error| NodeRoleRecordError::Untrusted(error.to_string()))?;
        head_floor(&self.app_root, head.body.seq)?;
        Ok(head.body.node_roles.unwrap_or_default())
    }
}

/// Whether `roles` holds a role file whose name, less its extension, is `name`.
fn records_role_in(roles: &BTreeMap<String, String>, name: &str) -> bool {
    roles.keys().any(|file| {
        is_role_file_name(file) && Path::new(file).file_stem().is_some_and(|stem| stem == name)
    })
}

/// The node-space role files a log opened with its whole chain verified
/// records at its head: the stopped node's record, taken from the log it
/// opens rather than from a bare read of the head file.
#[derive(Debug)]
pub struct OpenedLogRoles {
    app_root: std::path::PathBuf,
    /// The head's role map, or why the log did not open, its cause kept.
    roles: std::result::Result<BTreeMap<String, String>, NodeRoleRecordError>,
}

impl OpenedLogRoles {
    /// The record of `log`, the log of the node at `app_root`. A log with no
    /// head records no role.
    pub fn of(app_root: &Path, log: &super::AuthorityLog) -> Self {
        Self {
            app_root: app_root.to_path_buf(),
            roles: Ok(log
                .head()
                .and_then(|head| head.body.node_roles.clone())
                .unwrap_or_default()),
        }
    }

    /// The record of the log of the node at `app_root`, opened with its whole
    /// chain verified; a log that does not open answers every read with its
    /// cause.
    pub fn open(app_root: &Path, node_key: &PublicKey) -> Self {
        match super::AuthorityLog::open_read(app_root, node_key) {
            Ok(log) => Self::of(app_root, &log),
            Err(error) => Self {
                app_root: app_root.to_path_buf(),
                roles: Err(read_failure(&error)),
            },
        }
    }

    fn roles(&self) -> Result<&BTreeMap<String, String>, NodeRoleRecordError> {
        self.roles.as_ref().map_err(Clone::clone)
    }
}

impl ryeos_engine::role_source::NodeRoleRecord for OpenedLogRoles {
    fn recorded(&self, path: &Path) -> Result<Option<String>, NodeRoleRecordError> {
        let roles = self.roles()?;
        Ok(role_file_name(&self.app_root, path).and_then(|name| roles.get(&name).cloned()))
    }

    fn records_role(&self, name: &str) -> Result<bool, NodeRoleRecordError> {
        Ok(records_role_in(self.roles()?, name))
    }
}

/// The name of `path` when it is a file directly in the node-space role
/// directory of `app_root`.
fn role_file_name(app_root: &Path, path: &Path) -> Option<String> {
    let directory = app_root.join(NODE_ROLES_DIR);
    let (parent, name) = (path.parent()?, path.file_name()?);
    same_dir(parent, &directory).then(|| name.to_string_lossy().into_owned())
}

/// Raise the process's floor for `app_root` to `seq`, the head a full open
/// of its log verified: a start's open seeds it, and every act's open moves
/// it on.
pub fn raise_head_floor(app_root: &Path, seq: u64) {
    let mut floors = floors();
    let floor = floors.entry(floor_key(app_root)).or_insert(0);
    *floor = (*floor).max(seq);
}

/// Whether `name` is a role file's name.
pub fn is_role_file_name(name: &str) -> bool {
    name.ends_with(".yaml") || name.ends_with(".yml")
}

/// Whether `text` carries `node_key`'s valid item signature.
pub fn node_signed(text: &str, node_key: &PublicKey) -> bool {
    lillux::signature::verified_leading_body(
        lillux::signature::envelope::LineDomain::Item,
        text,
        "#",
        None,
        node_key,
        &lillux::signature::compute_fingerprint(node_key),
    )
    .is_ok()
}

/// The role files under `app_root` that `node_key` signed, by name and
/// digest, for a log's first head or a head signed before the log recorded
/// roles: the only reads of the disk. A file the node did not sign, or that
/// is not a regular role file, is left out.
pub(super) fn node_roles_at_first_head(
    app_root: &Path,
    node_key: &PublicKey,
) -> Result<BTreeMap<String, String>> {
    let directory = app_root.join(NODE_ROLES_DIR);
    let read = match std::fs::read_dir(&directory) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BTreeMap::new());
        }
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", directory.display()));
        }
    };
    let mut roles = BTreeMap::new();
    for item in read {
        let item = item?;
        let name = item.file_name().to_string_lossy().into_owned();
        if !is_role_file_name(&name) || !item.file_type()?.is_file() {
            continue;
        }
        let Ok(bytes) =
            lillux::read_regular_file_bounded_no_follow(&item.path(), ROLE_FILE_MAX_BYTES)
        else {
            continue;
        };
        let digest = lillux::cas::sha256_hex(&bytes);
        if std::str::from_utf8(&bytes).is_ok_and(|text| node_signed(text, node_key)) {
            roles.insert(name, digest);
        }
    }
    Ok(roles)
}

/// `roles` after the role files `entries` record changing: each entry's
/// `act.files` under the role directory, put at its `after` digest or
/// removed when `after` is null.
pub(super) fn carry<'a>(
    mut roles: BTreeMap<String, String>,
    entries: impl Iterator<Item = &'a super::Entry>,
) -> BTreeMap<String, String> {
    let directory = Path::new(NODE_ROLES_DIR);
    for entry in entries {
        let Some(files) = entry
            .body
            .as_ref()
            .and_then(|body| body.act.get("files"))
            .and_then(|files| files.as_array())
        else {
            continue;
        };
        for file in files {
            let Some(path) = file.get("file").and_then(|path| path.as_str()) else {
                continue;
            };
            let path = Path::new(path);
            if path.parent() != Some(directory) {
                continue;
            }
            let Some(name) = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
            else {
                continue;
            };
            match file.get("after").and_then(|after| after.as_str()) {
                Some(after) => {
                    roles.insert(name, after.to_owned());
                }
                None => {
                    roles.remove(&name);
                }
            }
        }
    }
    roles
}

#[cfg(test)]
#[path = "node_roles_tests.rs"]
mod tests;
