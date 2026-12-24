//! The stage record of a `node.bundle-set.update` request.
//!
//! Submit fetches and verifies a bundle set, then writes one node-signed
//! record here, named by the digest of the signed request. The start-time
//! apply reads it back, checks it still names this request, and re-verifies
//! everything else itself: the record is evidence of what submit resolved,
//! never authority. It is its own kind in its own directory, beside
//! `bundle-staging` and outside that store's schema and listing, so the
//! bundle-staging schema checks never see it.
//!
//! One record per request digest. A record is removed when its request is
//! applied or withdrawn.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use serde::{Deserialize, Serialize};

/// Schema tag of the record.
pub const STAGE_SCHEMA: &str = "ryeos.bundle-set-update-stage/v1";

/// Directory under the node's state directory.
pub const STAGE_DIR: &str = "bundle-set-update-stage";

const RECORD_SUFFIX: &str = ".stage";
const MAX_RECORD_BYTES: u64 = 64 * 1024;
const PRIVATE_DIR_MODE: u32 = 0o700;

/// Most records the node holds at once. Every record is made for a request in
/// the offline inbox, so the inbox's own request limit bounds the number in
/// practice; this is the hard bound on top of it.
/// It is a backstop against a runaway, not a number an owner tunes.
pub const MAX_RECORDS: usize = 64;

/// The node-signed body of a stage record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSetUpdateStage {
    pub schema: String,
    /// Digest of the signed request this stage was made for; also the file name.
    pub request_digest: String,
    pub catalog_remote: String,
    pub catalog_namespace: String,
    /// The coordinate submit resolved.
    pub catalog_publication_attestation_hash: String,
    pub catalog_publication_hash: String,
    pub catalog_snapshot_hash: String,
    pub set_attestation_hash: String,
    pub set_hash: String,
    pub catalog_publication_sequence: u64,
    /// The digest of the bundle set the update leaves, as the request signed it.
    pub expected_bundle_set: String,
    /// Whether the request allowed a catalog rollback.
    pub allow_catalog_rollback: bool,
    /// The node's claim of when it staged this. Nothing orders by it.
    pub staged_at: String,
}

impl BundleSetUpdateStage {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == STAGE_SCHEMA,
            "the stage record has an unknown schema"
        );
        for (what, hash) in [
            ("request_digest", &self.request_digest),
            (
                "catalog_publication_attestation_hash",
                &self.catalog_publication_attestation_hash,
            ),
            ("catalog_publication_hash", &self.catalog_publication_hash),
            ("catalog_snapshot_hash", &self.catalog_snapshot_hash),
            ("set_attestation_hash", &self.set_attestation_hash),
            ("set_hash", &self.set_hash),
            ("expected_bundle_set", &self.expected_bundle_set),
        ] {
            ensure!(
                lillux::valid_hash(hash),
                "the stage record's `{what}` is not a SHA-256 digest"
            );
        }
        ensure!(
            !self.catalog_remote.is_empty() && !self.catalog_namespace.is_empty(),
            "the stage record names no remote or namespace"
        );
        Ok(())
    }
}

/// `<state>/bundle-set-update-stage` for the node at `app_root`.
pub fn stage_root_for(app_root: &Path) -> PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
        .state()
        .join(STAGE_DIR)
}

fn record_path(app_root: &Path, request_digest: &str) -> Result<PathBuf> {
    ensure!(
        lillux::valid_hash(request_digest),
        "a request is named by a SHA-256 digest"
    );
    Ok(stage_root_for(app_root).join(format!("{request_digest}{RECORD_SUFFIX}")))
}

/// Write the record for one request, node-signed. A record already there for
/// the same request is replaced, so a rerun of submit converges.
pub fn write(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    stage: &BundleSetUpdateStage,
) -> Result<()> {
    stage.validate()?;
    let path = record_path(app_root, &stage.request_digest)?;
    let root = stage_root_for(app_root);
    if let Some(parent) = root.parent() {
        std::fs::create_dir_all(parent).context("create the state directory")?;
    }
    if std::fs::symlink_metadata(&root).is_err() {
        lillux::create_directory_exact_mode(&root, PRIVATE_DIR_MODE)
            .context("create the stage directory")?;
    }
    if !path.exists() && record_files(&root)?.len() >= MAX_RECORDS {
        bail!(
            "the node already holds the most bundle-set update stages it keeps ({MAX_RECORDS}); \
             withdraw a queued `node.bundle-set.update` request, or let one apply, to free a slot"
        );
    }
    let body = serde_json::to_string(stage)?;
    let signed = lillux::signature::sign_content(&body, node_key, "#", None);
    lillux::atomic_write_private(&path, signed.as_bytes()).context("write the stage record")?;
    Ok(())
}

/// Why a stage record could not be read.
#[derive(Debug)]
pub enum StageReadError {
    /// The disk could not be read (a fault of the environment, retried).
    Io(anyhow::Error),
    /// A record is there and is not signed by this node, has another schema,
    /// does not parse, or names another request.
    Unverified(anyhow::Error),
}

/// A read that failed. A link, a file that is not a regular file and one over
/// the size bound are records that do not verify; any other operating-system
/// error (permission, interruption, a device fault) is a fault of the
/// environment and must be retried, never read as a bad record.
fn sort_read_error(error: anyhow::Error) -> StageReadError {
    let io = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>());
    let Some(io) = io else {
        // The file is not a regular file, or it is over the size bound.
        return StageReadError::Unverified(error);
    };
    #[cfg(unix)]
    let shape = matches!(
        io.raw_os_error(),
        Some(libc::ELOOP | libc::ENOTDIR | libc::EISDIR | libc::EINVAL)
    );
    #[cfg(not(unix))]
    let shape = false;
    if shape || matches!(io.kind(), std::io::ErrorKind::InvalidData) {
        StageReadError::Unverified(error)
    } else {
        StageReadError::Io(error)
    }
}

/// Read the record for a request: `Ok(None)` when there is none.
pub fn read(
    app_root: &Path,
    request_digest: &str,
    node_key: &PublicKey,
) -> Result<Option<BundleSetUpdateStage>, StageReadError> {
    let path = record_path(app_root, request_digest).map_err(StageReadError::Unverified)?;
    let bytes = match lillux::read_optional_regular_file_bounded_no_follow(&path, MAX_RECORD_BYTES)
    {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(error) => return Err(sort_read_error(error)),
    };
    let parsed = (|| -> Result<BundleSetUpdateStage> {
        let body = ryeos_engine::trust::verify_node_signed_text(&path, &bytes, node_key)
            .context("the stage record is not signed by this node")?;
        let stage: BundleSetUpdateStage =
            serde_json::from_str(&body).context("the stage record does not parse")?;
        stage.validate()?;
        if stage.request_digest != request_digest {
            bail!("the stage record names another request");
        }
        Ok(stage)
    })();
    parsed.map(Some).map_err(StageReadError::Unverified)
}

fn record_files(root: &Path) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("list the stage directory"),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry.context("list the stage directory")?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(RECORD_SUFFIX))
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// The request digests that have a record, whether or not it verifies.
pub fn record_digests(app_root: &Path) -> Result<Vec<String>> {
    Ok(record_files(&stage_root_for(app_root))?
        .iter()
        .filter_map(|path| path.file_name()?.to_str()?.strip_suffix(RECORD_SUFFIX))
        .filter(|digest| lillux::valid_hash(digest))
        .map(str::to_owned)
        .collect())
}

/// The object hashes the stage records keep alive: the catalog publication
/// and the curated set the fetched closure hangs from. The garbage collector
/// reads these as roots, so a fetched closure is swept only once its record is
/// removed. A record that does not verify keeps nothing; a read fault is an
/// error, so a sweep never runs on a root list it could not read.
pub fn object_roots(app_root: &Path, node_key: &PublicKey) -> Result<Vec<String>> {
    let mut roots = Vec::new();
    for path in record_files(&stage_root_for(app_root))? {
        let Some(digest) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(RECORD_SUFFIX))
        else {
            continue;
        };
        match read(app_root, digest, node_key) {
            Ok(Some(stage)) => {
                roots.push(stage.catalog_publication_attestation_hash);
                roots.push(stage.set_attestation_hash);
            }
            Ok(None) | Err(StageReadError::Unverified(_)) => {}
            Err(StageReadError::Io(error)) => return Err(error),
        }
    }
    roots.sort();
    roots.dedup();
    Ok(roots)
}

/// Remove the record for a request, applied or withdrawn. Nothing there is
/// not an error.
pub fn remove(app_root: &Path, request_digest: &str) -> Result<()> {
    let path = record_path(app_root, request_digest)?;
    if path.exists() {
        lillux::atomic_fs::remove_file_durable(&path).context("remove the stage record")?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "bundle_set_update_stage_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "bundle_set_update_sweep_tests.rs"]
mod sweep_tests;
