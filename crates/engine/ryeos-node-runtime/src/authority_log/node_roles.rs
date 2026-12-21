//! The node-space role files the log's head records.
//!
//! A role in the node's own space counts only under the node's key, but a
//! key signature alone cannot tell the current version of a role from an
//! older one the node also signed. So each head the node signs records the
//! node-space role files as they stand once the head's acts are published:
//! every regular `.yaml`/`.yml` file the node signed, by name and digest. A
//! start compares the directory with the verified head, and any file that
//! differs, is missing or was added without an act is refused there.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result};
use lillux::crypto::PublicKey;

/// Where node-space role items live under the app root.
pub const NODE_ROLES_DIR: &str = ".ryeos/node/roles";

/// Role files are small; anything larger is not one.
pub const ROLE_FILE_MAX_BYTES: u64 = 1024 * 1024;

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
/// digest. A file the node did not sign, or that is not a regular role
/// file, is left out, so a head never records one as the node's.
pub fn node_roles_on_disk(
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
