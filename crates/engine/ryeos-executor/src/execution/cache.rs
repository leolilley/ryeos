//! Materialization cache for CAS checkout.
//!
//! Maintains a cache directory where materialized project snapshots
//! are stored. Skips re-materialization if the cache already has the
//! matching project snapshot hash.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};

const COMPLETION_MARKER_KIND: &str = "ryeos_materialization_cache_generation";
const COMPLETION_MARKER_SCHEMA: u32 = 1;
const MAX_COMPLETION_MARKER_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedTreeEntry {
    blob_hash: String,
    size: u64,
    normalized_mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletionMarker {
    kind: String,
    schema: u32,
    snapshot_hash: String,
    tree_hash: String,
    directories: BTreeSet<String>,
    files: BTreeMap<String, CachedTreeEntry>,
}

/// Materialization cache backed by a directory on disk.
///
/// Layout: `{cache_root}/{snapshot_hash}/` contains the materialized files.
pub struct MaterializationCache {
    cache_root: PathBuf,
    kind: MaterializationCacheKind,
}

/// Cache domain bound to a construction token, never supplied by worker JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MaterializationCacheKind {
    Snapshot,
    SourceClosure,
}

/// The already-held construction lock and its exact descriptor-rooted domain.
/// It cannot be cloned, serialized or reconstructed from a generation hash.
pub struct GenerationConstruction {
    root: lillux::PinnedDirectory,
    generation: String,
    kind: MaterializationCacheKind,
    _lock: lillux::locks::ForkClosedLockFile,
}

/// One-shot unlink operation; the caller must invoke it INSIDE its current pin
/// critical section. Dropping it preserves the generation. The construction
/// token and exclusive lease remain live throughout the callback and unlink.
pub(super) struct GenerationRetirement<'a> {
    construction: &'a GenerationConstruction,
    _lease: lillux::PinnedRegularFile,
}

impl GenerationRetirement<'_> {
    pub(super) fn generation(&self) -> &str {
        &self.construction.generation
    }

    pub(super) fn kind(&self) -> MaterializationCacheKind {
        self.construction.kind
    }

    pub(super) fn require_root(&self, expected: &lillux::PinnedDirectory) -> Result<()> {
        expected.ensure_path_binding()?;
        self.construction.root.ensure_path_binding()?;
        if self.construction.root.identity()? != expected.identity()? {
            anyhow::bail!("materialization retirement belongs to a different runtime namespace");
        }
        Ok(())
    }

    pub(super) fn remove(self) -> Result<()> {
        let root = &self.construction.root;
        root.ensure_path_binding()?;
        let name = OsStr::new(&self.construction.generation);
        if let Some(directory) = root.open_child_directory(name)? {
            directory.remove_contents_recursive()?;
            if !root
                .remove_empty_child_if_same(name, &directory)
                .map(|receipt| receipt.is_some())?
            {
                anyhow::bail!("materialization generation changed during retirement");
            }
        }
        if let Some(markers) = root.open_child_directory(OsStr::new(".complete"))?
            && let Some(marker) = markers.open_pinned_regular(name, true)?
        {
            markers.remove_pinned_regular_if_same(&marker)?;
        }
        Ok(())
    }
}

/// Exact outcome of one lease-aware materialization-cache sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MaterializationPruneReport {
    /// Complete generations inspected by the sweep.
    pub inspected_generations: usize,
    /// Inactive generations eligible for removal. In a dry run these are the
    /// generations that would be removed.
    pub reclaimable_generations: usize,
    /// Generations preserved because a builder or workspace holds the exact
    /// construction/lease lock.
    pub active_generations: usize,
    /// Files removed, or files that would be removed during a dry run.
    pub reclaimable_files: usize,
    /// Logical bytes removed, or logical bytes that would be removed during a
    /// dry run. Shared content-cache inodes are counted only when unlinked.
    pub reclaimable_bytes: u64,
}

/// One content-cache inode kept open from verification through publication
/// into a canonical project generation. Linking uses this descriptor, never a
/// second path walk.
pub struct VerifiedContentFile {
    file: fs::File,
    parent: lillux::secure_fs::PinnedDirectory,
    name: std::ffi::OsString,
    path: PathBuf,
    _build_lock: lillux::locks::ForkClosedLockFile,
}

impl VerifiedContentFile {
    pub(crate) fn descriptor(&self) -> &fs::File {
        &self.file
    }

    pub fn link_to(
        &self,
        destination_parent: &lillux::secure_fs::PinnedDirectory,
        destination_name: &OsStr,
    ) -> Result<()> {
        destination_parent
            .link_regular_from(destination_name, &self.parent, &self.name, &self.file)
            .with_context(|| {
                format!(
                    "link verified cache inode {} to {}",
                    self.path.display(),
                    destination_parent.path().join(destination_name).display()
                )
            })
    }

    /// Copy this already-verified cache inode into one ephemeral private
    /// workspace file. The destination is a distinct inode, so target writes
    /// cannot mutate the immutable cache or another execution. No durability
    /// barrier is issued: private workspaces are reconstructible execution
    /// state, and the caller verifies the completed tree against its admitted
    /// snapshot before exposing it.
    pub fn copy_to_private(
        &self,
        destination_parent: &lillux::secure_fs::PinnedDirectory,
        destination_name: &OsStr,
        normalized_mode: u32,
    ) -> Result<u64> {
        if !matches!(normalized_mode, 0o644 | 0o755) {
            anyhow::bail!("unsupported private workspace mode {normalized_mode:#o}");
        }
        let mut destination = destination_parent.open_regular_create(
            destination_name,
            true,
            true,
            normalized_mode,
        )?;
        lillux::secure_fs::set_open_regular_file_mode(&destination, normalized_mode)?;
        let result = (|| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt as _;

                let expected_size = self.file.metadata()?.len();
                let mut copied = 0_u64;
                let mut buffer = vec![0_u8; 1024 * 1024];
                while copied < expected_size {
                    let remaining = expected_size - copied;
                    let limit = usize::try_from(remaining.min(buffer.len() as u64))?;
                    let read = self.file.read_at(&mut buffer[..limit], copied)?;
                    if read == 0 {
                        anyhow::bail!(
                            "verified content cache entry ended after {copied} of {expected_size} bytes"
                        );
                    }
                    destination.write_all(&buffer[..read])?;
                    copied = copied
                        .checked_add(read as u64)
                        .ok_or_else(|| anyhow::anyhow!("private workspace byte count overflow"))?;
                }
                if self.file.metadata()?.len() != expected_size {
                    anyhow::bail!("verified content cache entry changed while being copied");
                }
                Ok(copied)
            }
            #[cfg(not(unix))]
            {
                let _ = &mut destination;
                anyhow::bail!("descriptor-rooted private workspace copies are unavailable")
            }
        })();
        if result.is_err() {
            let _ = destination_parent.remove_if_same_plain_atomic(destination_name, &destination);
        }
        result
    }
}

impl MaterializationCache {
    pub fn new(cache_root: PathBuf) -> Self {
        Self {
            cache_root,
            kind: MaterializationCacheKind::Snapshot,
        }
    }

    pub(super) fn source_closures(cache_root: PathBuf) -> Self {
        Self {
            cache_root,
            kind: MaterializationCacheKind::SourceClosure,
        }
    }

    /// Resolve the materialization cache beneath the runtime cache root. This
    /// keeps ownership of the on-disk layout in the executor layer.
    pub fn from_runtime_cache(runtime_cache_root: &Path) -> Self {
        Self::new(runtime_cache_root.join("snapshots"))
    }

    /// Resolve the materialization cache beneath a runtime-state root.
    pub fn from_runtime_state(runtime_state_root: &Path) -> Self {
        Self::from_runtime_cache(&runtime_state_root.join("cache"))
    }

    /// Check if a project snapshot hash is already cached.
    pub fn _has(&self, snapshot_hash: &str) -> bool {
        self.cache_dir(snapshot_hash).is_dir()
    }

    /// Get the cache directory for a project snapshot hash.
    pub fn cache_dir(&self, snapshot_hash: &str) -> PathBuf {
        self.cache_root.join(snapshot_hash)
    }

    fn content_path(&self, file: &ryeos_state::objects::ProjectFile) -> PathBuf {
        self.cache_root
            .join(".files")
            .join("v1")
            .join(format!("{:04o}", file.normalized_mode))
            .join(&file.blob_hash[..2])
            .join(&file.blob_hash[2..4])
            .join(&file.blob_hash)
    }

    /// Return the one verified immutable cache inode for a blob+mode key.
    pub fn ensure_content_file(
        &self,
        cas: &lillux::cas::CasStore,
        file: &ryeos_state::objects::ProjectFile,
    ) -> Result<VerifiedContentFile> {
        file.validate()?;
        let target = self.content_path(file);
        let parent = target
            .parent()
            .ok_or_else(|| anyhow::anyhow!("content cache path has no parent"))?;
        let parent = lillux::PinnedDirectory::open_or_create(parent)?;
        let target_name = target
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("content cache path has no filename"))?;
        let lease = lillux::try_retain_fork_sensitive_descriptors()?;
        let build_lock = lillux::locks::ForkClosedLockFile::register(
            parent.open_regular_create(OsStr::new(".build.lock"), true, false, 0o600)?,
            &lease,
        );
        drop(lease);
        build_lock.lock_exclusive()?;
        // Reuse is permitted only after hashing the opened regular file and
        // checking its exact size, mode, and content address. No filesystem
        // metadata or process-local observation cache stands in for that
        // content proof.
        if let Some(existing) = parent.open_regular(target_name, false)? {
            let verified = verify_opened_cached_file(existing, &target, file)?;
            return Ok(VerifiedContentFile {
                file: verified,
                parent,
                name: target_name.to_os_string(),
                path: target,
                _build_lock: build_lock,
            });
        }
        let staging_name = std::ffi::OsString::from(format!(
            ".{}.staging.{}.{}",
            file.blob_hash,
            std::process::id(),
            rand::random::<u64>()
        ));
        let size = match cas.materialize_blob_to_new_regular(
            &file.blob_hash,
            &parent,
            &staging_name,
            file.normalized_mode,
        ) {
            Ok(size) => size,
            Err(error) => {
                if let Some(staged) = parent.open_regular(&staging_name, false)? {
                    parent.remove_if_same(&staging_name, &staged)?;
                }
                return Err(error);
            }
        };
        let staging_file = parent
            .open_regular(&staging_name, false)?
            .ok_or_else(|| anyhow::anyhow!("content-cache staging file disappeared"))?;
        if size != file.size {
            parent.remove_if_same(&staging_name, &staging_file)?;
            anyhow::bail!(
                "cached project blob {} has size {}, expected {}",
                file.blob_hash,
                size,
                file.size
            );
        }
        match parent.publish_regular_link_from(target_name, &parent, &staging_name, &staging_file) {
            Ok(true) => {
                let target_file = parent
                    .open_regular(target_name, false)?
                    .ok_or_else(|| anyhow::anyhow!("published content-cache file disappeared"))?;
                verify_same_file(&staging_file, &target_file)?;
                remember_verified_descriptor(&target_file, file)?;
                return Ok(VerifiedContentFile {
                    file: target_file,
                    parent,
                    name: target_name.to_os_string(),
                    path: target,
                    _build_lock: build_lock,
                });
            }
            Ok(false) => {}
            Err(error) => {
                parent.remove_if_same(&staging_name, &staging_file)?;
                return Err(error);
            }
        }
        parent.remove_if_same(&staging_name, &staging_file)?;
        let existing = parent
            .open_regular(target_name, false)?
            .ok_or_else(|| anyhow::anyhow!("winning content-cache file disappeared"))?;
        let verified = verify_opened_cached_file(existing, &target, file)?;
        Ok(VerifiedContentFile {
            file: verified,
            parent,
            name: target_name.to_os_string(),
            path: target,
            _build_lock: build_lock,
        })
    }

    pub fn pinned_root(&self) -> Result<lillux::PinnedDirectory> {
        lillux::PinnedDirectory::open_or_create(&self.cache_root)
    }

    /// The completion marker of a snapshot, read through the pinned cache root and its pinned
    /// `.complete` directory: a link at either, or at the marker, is refused, and a missing root,
    /// directory or marker is one "missing" answer.
    fn read_marker(&self, snapshot_hash: &str) -> Result<CompletionMarker> {
        let missing = || anyhow::anyhow!("materialization completion marker is missing");
        let path = self.cache_root.join(".complete").join(snapshot_hash);
        let root = lillux::PinnedDirectory::open(&self.cache_root)?.ok_or_else(missing)?;
        let markers = root
            .open_child_directory(OsStr::new(".complete"))?
            .ok_or_else(missing)?;
        let file = markers
            .open_regular(OsStr::new(snapshot_hash), false)
            .with_context(|| format!("expected a regular cache file: {}", path.display()))?
            .ok_or_else(missing)?;
        read_completion_marker_file(file, &path, snapshot_hash)
    }

    /// Publish a complete snapshot tree without replacing a winning builder.
    /// The cache parent and staging directory are the exact descriptors used
    /// to construct the generation; publication never reopens either path.
    pub fn publish_tree(
        &self,
        cache_root: &lillux::PinnedDirectory,
        staging_name: &OsStr,
        staging: &lillux::PinnedDirectory,
        snapshot_hash: &str,
    ) -> Result<()> {
        validate_canonical_hash("materialization snapshot hash", snapshot_hash)?;
        let completion = inspect_pinned_tree(staging, snapshot_hash)?;
        staging.sync_tree()?;
        let final_name = OsStr::new(snapshot_hash);
        match cache_root.rename_child_directory_noreplace(staging_name, final_name, staging) {
            Ok(()) => self.write_completion_marker(&completion),
            Err(error) => {
                if !error.namespace_committed() && self.verify_complete(snapshot_hash).is_ok() {
                    staging.remove_contents_recursive()?;
                    if !cache_root
                        .remove_empty_child_if_same(staging_name, staging)
                        .map(|receipt| receipt.is_some())?
                    {
                        anyhow::bail!("materialization staging directory remained non-empty");
                    }
                    Ok(())
                } else {
                    Err(error.into())
                }
            }
        }
    }

    /// Acquire the mandatory shared lease for one exact snapshot generation.
    /// The caller retains the returned descriptor for the workspace lifetime.
    pub fn generation_lease(&self, snapshot_hash: &str) -> Result<fs::File> {
        validate_canonical_hash("materialization snapshot hash", snapshot_hash)?;
        let root = self.pinned_root()?;
        let leases = root.open_or_create_child(OsStr::new(".leases"), 0o700)?;
        let lease =
            leases.open_pinned_regular_create(OsStr::new(snapshot_hash), true, false, 0o600)?;
        lease.lock_shared()?;
        root.ensure_path_binding()?;
        lease.try_clone_descriptor()
    }

    pub fn generation_build_lock(&self, snapshot_hash: &str) -> Result<GenerationConstruction> {
        self.construction_token(snapshot_hash, false)?
            .ok_or_else(|| {
                anyhow::anyhow!("blocking generation construction did not acquire its lock")
            })
    }

    fn try_generation_build_lock(
        &self,
        snapshot_hash: &str,
    ) -> Result<Option<GenerationConstruction>> {
        self.construction_token(snapshot_hash, true)
    }

    fn construction_token(
        &self,
        generation: &str,
        nonblocking: bool,
    ) -> Result<Option<GenerationConstruction>> {
        validate_canonical_hash("materialization snapshot hash", generation)?;
        let root = self.pinned_root()?;
        let locks = root.open_or_create_child(OsStr::new(".locks"), 0o700)?;
        let lease = lillux::try_retain_fork_sensitive_descriptors()?;
        let lock = locks
            .open_pinned_regular_create(OsStr::new(generation), true, false, 0o600)?
            .into_fork_closed_lock(&lease);
        drop(lease);
        if nonblocking {
            if !lock.try_lock_exclusive()? {
                return Ok(None);
            }
        } else {
            lock.lock_exclusive()?;
        }
        root.ensure_path_binding()?;
        Ok(Some(GenerationConstruction {
            root,
            generation: generation.to_owned(),
            kind: self.kind,
            _lock: lock,
        }))
    }

    pub fn remove_incomplete_tree(&self, snapshot_hash: &str) -> Result<()> {
        self.require_snapshot_domain()?;
        let construction = self.generation_build_lock(snapshot_hash)?;
        if self.verify_complete(snapshot_hash).is_err() {
            self.discard_generation(snapshot_hash, &construction)?;
        }
        Ok(())
    }

    /// Record that a snapshot generation has been materialized to a directory.
    ///
    /// Creates an out-of-tree marker so cache metadata can never become part
    /// of a resolved or executed project generation.
    pub fn mark_complete(&self, snapshot_hash: &str) -> Result<()> {
        let dir = self.cache_dir(snapshot_hash);
        validate_canonical_hash("materialization snapshot hash", snapshot_hash)?;
        let directory = lillux::PinnedDirectory::open(&dir)?.ok_or_else(|| {
            anyhow::anyhow!(
                "materialization cache generation is missing or is not a directory: {}",
                dir.display()
            )
        })?;
        let completion = inspect_pinned_tree(&directory, snapshot_hash)?;
        directory.sync_tree()?;
        self.write_completion_marker(&completion)
    }

    fn write_completion_marker(&self, completion: &CompletionMarker) -> Result<()> {
        let markers = self.cache_root.join(".complete");
        let markers = lillux::PinnedDirectory::open_or_create(&markers)?;
        let bytes = canonical_completion_marker(completion)?.into_bytes();
        let name = OsStr::new(&completion.snapshot_hash);
        if markers
            .atomic_create_regular(name, &bytes, 0o600, crate::EXECUTOR_TEMP_PURPOSE)?
            .is_none()
        {
            let existing = markers
                .open_regular(name, false)?
                .ok_or_else(|| anyhow::anyhow!("completion marker winner disappeared"))?;
            let observed = read_completion_marker_file(
                existing,
                &markers.path().join(name),
                &completion.snapshot_hash,
            )?;
            if observed != *completion {
                anyhow::bail!(
                    "existing completion marker contradicts snapshot {}",
                    completion.snapshot_hash
                );
            }
        }
        Ok(())
    }

    /// Check if a cache entry is fully materialized (not partial).
    pub fn is_complete(&self, snapshot_hash: &str) -> bool {
        self.verify_complete(snapshot_hash).is_ok()
    }

    fn verify_complete(&self, snapshot_hash: &str) -> Result<()> {
        validate_canonical_hash("materialization snapshot hash", snapshot_hash)?;
        let expected = self.read_marker(snapshot_hash)?;
        let observed = inspect_tree(&self.cache_dir(snapshot_hash), snapshot_hash)?;
        if observed != expected {
            anyhow::bail!(
                "materialization cache generation {} does not match its completion marker",
                snapshot_hash
            );
        }
        Ok(())
    }

    /// Bind a cached generation to the immutable CAS ProjectTree requested by
    /// the caller. The adjacent marker is only an acceleration/integrity
    /// record; it is never the authority for expected paths or file metadata.
    pub fn verify_complete_for_tree(
        &self,
        cas: &lillux::cas::CasStore,
        tree: &ryeos_state::objects::ProjectTree,
        snapshot_hash: &str,
    ) -> Result<()> {
        let expected = expected_completion_marker(cas, tree, snapshot_hash)?;
        let marker = self.read_marker(snapshot_hash)?;
        if marker != expected {
            anyhow::bail!(
                "materialization marker for {snapshot_hash} contradicts the authoritative CAS tree"
            );
        }
        let observed = inspect_tree(&self.cache_dir(snapshot_hash), snapshot_hash)?;
        if observed != expected {
            anyhow::bail!(
                "materialized generation {snapshot_hash} contradicts the authoritative CAS tree"
            );
        }
        Ok(())
    }

    /// Validate only the signed-CAS-bound publication marker. Callers that
    /// subsequently issue execution authority must still descriptor-walk the
    /// realized tree exactly once. Keeping this check separate avoids doing
    /// that full walk once here and again while minting the opaque pinned
    /// materialization proof.
    pub fn verify_completion_marker_for_tree(
        &self,
        cas: &lillux::cas::CasStore,
        tree: &ryeos_state::objects::ProjectTree,
        snapshot_hash: &str,
    ) -> Result<()> {
        let expected = expected_completion_marker(cas, tree, snapshot_hash)?;
        let marker = self.read_marker(snapshot_hash)?;
        if marker != expected {
            anyhow::bail!(
                "materialization marker for {snapshot_hash} contradicts the authoritative CAS tree"
            );
        }
        Ok(())
    }

    pub fn verify_completion_marker_for_files(
        &self,
        files: &BTreeMap<String, ryeos_state::objects::ProjectFile>,
        snapshot_hash: &str,
    ) -> Result<()> {
        let expected = expected_completion_marker_from_files(files, snapshot_hash)?;
        let marker = self.read_marker(snapshot_hash)?;
        if marker != expected {
            anyhow::bail!(
                "materialization marker for {snapshot_hash} contradicts the authoritative CAS tree"
            );
        }
        Ok(())
    }

    pub fn discard_generation(
        &self,
        generation: &str,
        construction: &GenerationConstruction,
    ) -> Result<()> {
        self.require_snapshot_domain()?;
        self.discard_generation_with(generation, construction, |operation| operation.remove())
    }

    pub(super) fn discard_generation_with(
        &self,
        generation: &str,
        construction: &GenerationConstruction,
        retire: impl FnOnce(GenerationRetirement<'_>) -> Result<()>,
    ) -> Result<()> {
        let retirement = self.retirement(generation, construction)?.ok_or_else(|| {
            anyhow::anyhow!("materialization repair refused a leased generation: {generation}")
        })?;
        retire(retirement)
    }

    fn retirement<'a>(
        &self,
        generation: &str,
        construction: &'a GenerationConstruction,
    ) -> Result<Option<GenerationRetirement<'a>>> {
        validate_canonical_hash("materialization snapshot hash", generation)?;
        construction.root.ensure_path_binding()?;
        if construction.generation != generation
            || construction.kind != self.kind
            || construction.root.identity()? != self.pinned_root()?.identity()?
        {
            anyhow::bail!("construction token does not protect this cache domain and generation");
        }
        let leases = construction
            .root
            .open_or_create_child(OsStr::new(".leases"), 0o700)?;
        let lease =
            leases.open_pinned_regular_create(OsStr::new(generation), true, false, 0o600)?;
        if !lease.try_lock_exclusive()? {
            return Ok(None);
        }
        Ok(Some(GenerationRetirement {
            construction,
            _lease: lease,
        }))
    }

    fn require_snapshot_domain(&self) -> Result<()> {
        if self.kind != MaterializationCacheKind::Snapshot {
            anyhow::bail!("source generation deletion requires its current protected pin callback");
        }
        Ok(())
    }

    /// Evict a cache entry.
    pub fn _evict(&self, snapshot_hash: &str) -> Result<bool> {
        Ok(self.evict_with_footprint(snapshot_hash)?.is_some())
    }

    fn evict_with_footprint(&self, snapshot_hash: &str) -> Result<Option<(usize, u64)>> {
        self.require_snapshot_domain()?;
        validate_canonical_hash("materialization snapshot hash", snapshot_hash)?;
        // Construction lock precedes the exact generation lease everywhere.
        // A checkout retains this lock until it has acquired its shared lease,
        // so eviction cannot remove a tree in the link-to-lower gap.
        let Some(_construction) = self.try_generation_build_lock(snapshot_hash)? else {
            return Ok(None);
        };
        let Some(retirement) = self.retirement(snapshot_hash, &_construction)? else {
            return Ok(None);
        };
        let dir = self.cache_dir(snapshot_hash);
        match fs::symlink_metadata(&dir) {
            Ok(_) => {
                let (files, bytes) = path_footprint(&dir)?;
                let (marker_files, marker_bytes) =
                    path_footprint(&self.cache_root.join(".complete").join(snapshot_hash))?;
                retirement.remove()?;
                Ok(Some((
                    files + marker_files,
                    bytes.saturating_add(marker_bytes),
                )))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Bound immutable generation metadata and unlink content inodes no tree
    /// or workspace references. Active generations are skipped through exact
    /// non-blocking leases; cleanup never creates writable aliases.
    pub fn prune(&self, max_generations: usize) -> Result<()> {
        self.require_snapshot_domain()?;
        self.prune_abandoned_staging()?;
        let mut generations = self._list()?;
        if generations.len() > max_generations {
            generations.sort_by_key(|hash| {
                fs::metadata(self.cache_dir(hash))
                    .and_then(|metadata| metadata.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
            });
            let remove = generations.len().saturating_sub(max_generations);
            for hash in generations.into_iter().take(remove) {
                let _ = self._evict(&hash)?;
            }
        }
        self.prune_unlinked_content()
    }

    /// Reclaim every inactive immutable generation.
    ///
    /// A generation is disposable cache, but only after the executor acquires
    /// its construction lock and exact lease exclusively. Active builders and
    /// workspaces are therefore preserved without relying on process-local
    /// bookkeeping. Dry-run performs no filesystem mutations, including lock
    /// anchor creation.
    pub fn prune_inactive_generations(&self, dry_run: bool) -> Result<MaterializationPruneReport> {
        self.require_snapshot_domain()?;
        if !self.cache_root.is_dir() {
            return Ok(MaterializationPruneReport::default());
        }
        if !dry_run {
            self.prune_abandoned_staging()?;
        }

        let mut report = MaterializationPruneReport::default();
        for hash in self._list()? {
            validate_canonical_hash("materialization snapshot hash", &hash)?;
            report.inspected_generations += 1;
            let active = if dry_run {
                self.generation_has_live_lock(&hash)?
            } else {
                false
            };
            if active {
                report.active_generations += 1;
                continue;
            }

            let reclaimed = if dry_run {
                let (files, bytes) = path_footprint(&self.cache_dir(&hash))?;
                let (marker_files, marker_bytes) =
                    path_footprint(&self.cache_root.join(".complete").join(&hash))?;
                Some((files + marker_files, bytes.saturating_add(marker_bytes)))
            } else {
                self.evict_with_footprint(&hash)?
            };
            if let Some((files, bytes)) = reclaimed {
                report.reclaimable_generations += 1;
                report.reclaimable_files += files;
                report.reclaimable_bytes = report.reclaimable_bytes.saturating_add(bytes);
            } else {
                report.active_generations += 1;
            }
        }

        let (content_files, content_bytes) = self.prune_unlinked_content_inner(dry_run)?;
        report.reclaimable_files += content_files;
        report.reclaimable_bytes = report.reclaimable_bytes.saturating_add(content_bytes);
        Ok(report)
    }

    fn generation_has_live_lock(&self, snapshot_hash: &str) -> Result<bool> {
        validate_canonical_hash("materialization snapshot hash", snapshot_hash)?;
        if matches!(
            try_existing_exclusive_lock(&self.cache_root.join(".locks").join(snapshot_hash))?,
            ExistingLock::Busy
        ) {
            return Ok(true);
        }
        Ok(matches!(
            try_existing_exclusive_lock(&self.cache_root.join(".leases").join(snapshot_hash))?,
            ExistingLock::Busy
        ))
    }

    fn prune_abandoned_staging(&self) -> Result<()> {
        if !self.cache_root.is_dir() {
            return Ok(());
        }
        for entry in fs::read_dir(&self.cache_root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(snapshot_hash) = staging_snapshot_hash(&name, false) else {
                continue;
            };
            // Never wait for or race an active builder during maintenance.
            // All generation staging is created while this lock is held.
            let Some(_construction) = self.try_generation_build_lock(snapshot_hash)? else {
                continue;
            };
            remove_path_no_follow(&entry.path())?;
        }

        let markers = self.cache_root.join(".complete");
        if markers.is_dir() {
            for entry in fs::read_dir(markers)? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Some(snapshot_hash) = staging_snapshot_hash(&name, true) else {
                    continue;
                };
                let Some(_construction) = self.try_generation_build_lock(snapshot_hash)? else {
                    continue;
                };
                remove_file_if_present(&entry.path())?;
            }
        }
        Ok(())
    }

    fn prune_unlinked_content(&self) -> Result<()> {
        self.prune_unlinked_content_inner(false).map(|_| ())
    }

    fn prune_unlinked_content_inner(&self, dry_run: bool) -> Result<(usize, u64)> {
        let content_root = self.cache_root.join(".files").join("v1");
        if !content_root.is_dir() {
            return Ok((0, 0));
        }
        let mut removed_files = 0usize;
        let mut removed_bytes = 0u64;
        for mode in fs::read_dir(&content_root)? {
            let mode = mode?;
            if !mode.file_type()?.is_dir() {
                anyhow::bail!("immutable content cache contains an unexpected mode entry");
            }
            for first in fs::read_dir(mode.path())? {
                let first = first?;
                if !first.file_type()?.is_dir() {
                    anyhow::bail!("immutable content cache contains an unexpected shard entry");
                }
                for second in fs::read_dir(first.path())? {
                    let second = second?;
                    if !second.file_type()?.is_dir() {
                        anyhow::bail!(
                            "immutable content cache contains an unexpected leaf shard entry"
                        );
                    }
                    let lock_path = second.path().join(".build.lock");
                    let _lock = if dry_run {
                        let existing_lock = try_existing_exclusive_lock(&lock_path)?;
                        match existing_lock {
                            ExistingLock::Busy => continue,
                            ExistingLock::Absent => None,
                            ExistingLock::Acquired(file) => Some(file),
                        }
                    } else {
                        let file = fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(false)
                            .open(&lock_path)?;
                        let lease = lillux::try_retain_fork_sensitive_descriptors()?;
                        let file = lillux::locks::ForkClosedLockFile::register(file, &lease);
                        drop(lease);
                        if !file.try_lock_exclusive()? {
                            continue;
                        }
                        Some(file)
                    };
                    for entry in fs::read_dir(second.path())? {
                        let entry = entry?;
                        if entry.file_name() == ".build.lock" {
                            continue;
                        }
                        let metadata = fs::symlink_metadata(entry.path())?;
                        if !metadata.file_type().is_file() {
                            anyhow::bail!(
                                "immutable content cache contains an unsupported entry: {}",
                                entry.path().display()
                            );
                        }
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt as _;
                            if metadata.nlink() == 1 {
                                removed_files += 1;
                                removed_bytes = removed_bytes.saturating_add(metadata.len());
                                if !dry_run {
                                    fs::remove_file(entry.path())?;
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok((removed_files, removed_bytes))
    }

    /// List all cached snapshot hashes.
    pub fn _list(&self) -> Result<Vec<String>> {
        if !self.cache_root.is_dir() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for entry in fs::read_dir(&self.cache_root)? {
            let entry = entry?;
            if entry.path().is_dir()
                && !matches!(
                    entry.file_name().to_str(),
                    Some(".complete" | ".files" | ".leases" | ".locks")
                )
                && let Some(name) = entry.file_name().to_str()
                && !name.contains(".staging.")
            {
                entries.push(name.to_string());
            }
        }
        Ok(entries)
    }
}

enum ExistingLock {
    Absent,
    Acquired(lillux::locks::ForkClosedLockFile),
    Busy,
}

fn try_existing_exclusive_lock(path: &Path) -> Result<ExistingLock> {
    let file = match fs::OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ExistingLock::Absent);
        }
        Err(error) => return Err(error.into()),
    };
    let lease = lillux::try_retain_fork_sensitive_descriptors()?;
    let file = lillux::locks::ForkClosedLockFile::register(file, &lease);
    drop(lease);
    if !file.try_lock_exclusive()? {
        return Ok(ExistingLock::Busy);
    }
    Ok(ExistingLock::Acquired(file))
}

fn path_footprint(path: &Path) -> Result<(usize, u64)> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        anyhow::bail!(
            "materialization cache contains an unsupported symlink: {}",
            path.display()
        );
    }
    if metadata.is_file() {
        return Ok((1, metadata.len()));
    }
    if !metadata.is_dir() {
        anyhow::bail!(
            "materialization cache contains an unsupported entry: {}",
            path.display()
        );
    }
    let mut files = 0usize;
    let mut bytes = 0u64;
    for entry in fs::read_dir(path)? {
        let (entry_files, entry_bytes) = path_footprint(&entry?.path())?;
        files += entry_files;
        bytes = bytes.saturating_add(entry_bytes);
    }
    Ok((files, bytes))
}

fn validate_canonical_hash(label: &str, value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        anyhow::bail!("{label} must be a lowercase SHA-256 hash, got {value:?}");
    }
    Ok(())
}

fn canonical_completion_marker(marker: &CompletionMarker) -> Result<String> {
    let value = serde_json::to_value(marker)?;
    lillux::canonical_json(&value).map_err(Into::into)
}

fn cached_tree_hash(
    directories: &BTreeSet<String>,
    files: &BTreeMap<String, CachedTreeEntry>,
) -> Result<String> {
    let value = serde_json::json!({
        "directories": directories,
        "files": files,
    });
    let canonical = lillux::canonical_json(&value)?;
    Ok(lillux::sha256_hex(canonical.as_bytes()))
}

fn inspect_tree(root: &Path, snapshot_hash: &str) -> Result<CompletionMarker> {
    let directory = lillux::PinnedDirectory::open(root)?.ok_or_else(|| {
        anyhow::anyhow!(
            "materialization cache generation is missing or is not a directory: {}",
            root.display()
        )
    })?;
    inspect_pinned_tree(&directory, snapshot_hash)
}

fn inspect_pinned_tree(
    root: &lillux::PinnedDirectory,
    snapshot_hash: &str,
) -> Result<CompletionMarker> {
    let mut directories = BTreeSet::new();
    let mut files = BTreeMap::new();
    root.visit_regular_files_bounded(
        lillux::DirectoryTraversalBudget::new(
            ryeos_state::project_sync::MAX_PROJECT_TREE_ENTRIES,
            ryeos_state::project_sync::MAX_PROJECT_TREE_DEPTH,
        ),
        |relative, directory| {
            if directory {
                let path = relative.to_str().ok_or_else(|| {
                    anyhow::anyhow!(
                        "materialization cache contains a non-UTF-8 path: {}",
                        relative.display()
                    )
                })?;
                ryeos_state::project_sync::validate_safe_relative_path(path)?;
                if !directories.insert(path.to_owned()) {
                    anyhow::bail!("materialization cache contains duplicate directory {path}");
                }
            }
            Ok(false)
        },
        |relative, mut file| {
            let path = relative.to_str().ok_or_else(|| {
                anyhow::anyhow!(
                    "materialization cache contains a non-UTF-8 path: {}",
                    relative.display()
                )
            })?;
            ryeos_state::project_sync::validate_safe_relative_path(path)?;
            let expected_len = file.metadata()?.len();
            let (blob_hash, metadata) = digest_verified_identity(&mut file, expected_len)?;
            let normalized_mode = lillux::normalized_portable_regular_mode(&metadata)?;
            if !matches!(
                normalized_mode,
                ryeos_state::objects::ProjectFile::REGULAR_MODE
                    | ryeos_state::objects::ProjectFile::EXECUTABLE_MODE
            ) {
                anyhow::bail!(
                    "materialization cache entry has non-canonical mode {normalized_mode:#o}: {}",
                    root.path().join(relative).display()
                );
            }
            let entry = CachedTreeEntry {
                blob_hash,
                size: metadata.len(),
                normalized_mode,
            };
            if files.insert(path.to_owned(), entry).is_some() {
                anyhow::bail!("materialization cache contains duplicate path {path}");
            }
            Ok(())
        },
    )?;
    Ok(CompletionMarker {
        kind: COMPLETION_MARKER_KIND.to_owned(),
        schema: COMPLETION_MARKER_SCHEMA,
        snapshot_hash: snapshot_hash.to_owned(),
        tree_hash: cached_tree_hash(&directories, &files)?,
        directories,
        files,
    })
}

fn expected_completion_marker(
    cas: &lillux::cas::CasStore,
    tree: &ryeos_state::objects::ProjectTree,
    snapshot_hash: &str,
) -> Result<CompletionMarker> {
    let mut files = BTreeMap::new();
    for (relative, object_hash) in &tree.files {
        let file =
            ryeos_state::project_materialization::load_project_file_bounded(cas, object_hash)?
                .ok_or_else(|| anyhow::anyhow!("project file object {object_hash} is absent"))?;
        files.insert(relative.clone(), file);
    }
    expected_completion_marker_from_files(&files, snapshot_hash)
}

fn expected_completion_marker_from_files(
    project_files: &BTreeMap<String, ryeos_state::objects::ProjectFile>,
    snapshot_hash: &str,
) -> Result<CompletionMarker> {
    validate_canonical_hash("materialization snapshot hash", snapshot_hash)?;
    let mut directories = BTreeSet::new();
    let mut files = BTreeMap::new();
    for (relative, file) in project_files {
        ryeos_state::project_sync::validate_safe_relative_path(relative)?;
        let mut parent = Path::new(relative).parent();
        while let Some(path) = parent {
            if path.as_os_str().is_empty() {
                break;
            }
            directories.insert(path.to_string_lossy().into_owned());
            parent = path.parent();
        }
        files.insert(
            relative.clone(),
            CachedTreeEntry {
                blob_hash: file.blob_hash.clone(),
                size: file.size,
                normalized_mode: file.normalized_mode,
            },
        );
    }
    Ok(CompletionMarker {
        kind: COMPLETION_MARKER_KIND.to_owned(),
        schema: COMPLETION_MARKER_SCHEMA,
        snapshot_hash: snapshot_hash.to_owned(),
        tree_hash: cached_tree_hash(&directories, &files)?,
        directories,
        files,
    })
}

fn read_completion_marker_file(
    file: fs::File,
    path: &Path,
    snapshot_hash: &str,
) -> Result<CompletionMarker> {
    let length = file.metadata()?.len();
    if length > MAX_COMPLETION_MARKER_BYTES {
        anyhow::bail!(
            "materialization completion marker exceeds {} bytes: {}",
            MAX_COMPLETION_MARKER_BYTES,
            path.display()
        );
    }
    let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
    file.take(MAX_COMPLETION_MARKER_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_COMPLETION_MARKER_BYTES {
        anyhow::bail!("materialization completion marker grew while being read");
    }
    let marker: CompletionMarker = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse completion marker {}", path.display()))?;
    if marker.kind != COMPLETION_MARKER_KIND || marker.schema != COMPLETION_MARKER_SCHEMA {
        anyhow::bail!(
            "unsupported materialization completion marker at {}",
            path.display()
        );
    }
    validate_canonical_hash("completion snapshot hash", &marker.snapshot_hash)?;
    validate_canonical_hash("completion tree hash", &marker.tree_hash)?;
    if marker.snapshot_hash != snapshot_hash {
        anyhow::bail!(
            "completion marker snapshot {} does not match requested {}",
            marker.snapshot_hash,
            snapshot_hash
        );
    }
    for relative in &marker.directories {
        ryeos_state::project_sync::validate_safe_relative_path(relative)?;
    }
    for (relative, entry) in &marker.files {
        ryeos_state::project_sync::validate_safe_relative_path(relative)?;
        ryeos_state::objects::ProjectFile {
            blob_hash: entry.blob_hash.clone(),
            size: entry.size,
            normalized_mode: entry.normalized_mode,
        }
        .validate()?;
    }
    let expected_tree_hash = cached_tree_hash(&marker.directories, &marker.files)?;
    if marker.tree_hash != expected_tree_hash {
        anyhow::bail!(
            "completion marker tree hashes to {}, claims {}",
            expected_tree_hash,
            marker.tree_hash
        );
    }
    let canonical = canonical_completion_marker(&marker)?;
    if bytes != canonical.as_bytes() {
        anyhow::bail!(
            "completion marker is not canonically encoded: {}",
            path.display()
        );
    }
    Ok(marker)
}

fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn remove_path_no_follow(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn staging_snapshot_hash(name: &str, marker: bool) -> Option<&str> {
    let name = if marker {
        name.strip_prefix('.')?
    } else {
        name
    };
    let (snapshot_hash, suffix) = name.split_once(".staging.")?;
    if validate_canonical_hash("staging snapshot hash", snapshot_hash).is_err() {
        return None;
    }
    let mut components = suffix.split('.');
    let pid = components.next()?;
    let random = components.next();
    if pid.is_empty()
        || !pid.bytes().all(|byte| byte.is_ascii_digit())
        || random.is_some_and(|value| {
            value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit())
        })
        || components.next().is_some()
    {
        return None;
    }
    Some(snapshot_hash)
}

fn digest_verified_identity(
    file: &mut fs::File,
    expected_len: u64,
) -> Result<(String, fs::Metadata)> {
    lillux::secure_fs::digest_open_regular_file_stable_exact(file, expected_len)
}

fn remember_verified_descriptor(
    file: &fs::File,
    expected: &ryeos_state::objects::ProjectFile,
) -> Result<()> {
    let metadata = file.metadata()?;
    verify_cached_file_metadata(
        Path::new("<verified-content-descriptor>"),
        &metadata,
        expected,
    )?;
    let mut descriptor = file.try_clone()?;
    let (actual, _metadata) = digest_verified_identity(&mut descriptor, expected.size)?;
    if actual != expected.blob_hash {
        anyhow::bail!(
            "immutable content cache entry hashes to {}, expected {}: {}",
            actual,
            expected.blob_hash,
            "<verified-content-descriptor>"
        );
    }
    Ok(())
}

fn verify_same_file(first: &fs::File, second: &fs::File) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let first = first.metadata()?;
        let second = second.metadata()?;
        if first.dev() != second.dev() || first.ino() != second.ino() {
            anyhow::bail!("content-cache publication did not retain the verified staging inode");
        }
    }
    #[cfg(not(unix))]
    let _ = (first, second);
    Ok(())
}

fn verify_opened_cached_file(
    mut file: fs::File,
    path: &Path,
    expected: &ryeos_state::objects::ProjectFile,
) -> Result<fs::File> {
    verify_cached_file_metadata(path, &file.metadata()?, expected)?;
    let (actual, metadata) = digest_verified_identity(&mut file, expected.size)?;
    // Recheck the stable identity returned by hashing so a concurrent metadata
    // change cannot pass only the cheap preflight.
    verify_cached_file_metadata(path, &metadata, expected)?;
    if actual != expected.blob_hash {
        anyhow::bail!(
            "immutable content cache entry hashes to {}, expected {}: {}",
            actual,
            expected.blob_hash,
            path.display()
        );
    }
    Ok(file)
}

fn verify_cached_file_metadata(
    path: &Path,
    metadata: &fs::Metadata,
    expected: &ryeos_state::objects::ProjectFile,
) -> Result<()> {
    if !metadata.file_type().is_file() || metadata.len() != expected.size {
        anyhow::bail!(
            "immutable content cache entry has wrong type or size: {}",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o777 != expected.normalized_mode {
            anyhow::bail!(
                "immutable content cache entry has wrong mode: {}",
                path.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The owner dereferences to the Store, closes it when dropped and stays
    /// on the opening thread; `Arc` clones of its Store may cross threads.
    #[cfg(target_os = "linux")]
    pub(in crate::execution) fn open_custody_store(
        root: &Path,
    ) -> ryeos_app::test_support::TestStateStore {
        use std::sync::Arc;
        let key = root.join("test-node-key.pem");
        let identity = if key.exists() {
            ryeos_node_runtime::identity::NodeIdentity::load(&key).unwrap()
        } else {
            ryeos_node_runtime::identity::NodeIdentity::create(&key).unwrap()
        };
        let mut trust = ryeos_state::refs::TrustStore::new();
        trust.insert(
            identity.fingerprint().to_owned(),
            identity.verifying_key().clone(),
        );
        ryeos_app::test_support::TestStateStore::open(
            root,
            Arc::new(ryeos_app::state_store::NodeIdentitySigner::from_identity(
                &identity,
            )),
            Arc::new(trust),
        )
        .unwrap()
    }

    /// Storage-only reservation: no launch, admitted capsule or GPU evidence.
    #[cfg(target_os = "linux")]
    pub(in crate::execution) fn storage_pin(
        root: &Path,
        cache: ryeos_app::runtime_db::process_resource_custody::ProcessMaterializationCache,
        generation: &str,
    ) -> ryeos_app::runtime_db::ProcessResourceReservationRecord {
        use ryeos_app::runtime_db::{
            self, process_resource_custody::*, process_resource_launch::*,
        };
        ryeos_app::runtime_db::ProcessResourceReservationRecord {
            owner_kind: "pooled_session".to_owned(),
            owner_coordinate: "storage-cache-pin".to_owned(),
            daemon_generation_id: runtime_db::daemon_generation_id().to_owned(),
            selections: vec![ryeos_engine::contracts::ExecutionResourceSelection {
                stable_id: "storage-accelerator".to_owned(),
                class: "accelerator".to_owned(),
                matched_facts: BTreeMap::new(),
                observation_contract_digest: "1".repeat(64),
                device_binding_digest: "2".repeat(64),
                access: ryeos_engine::contracts::ExecutionResourceAccess::DeploymentVisible,
                enforcement:
                    ryeos_engine::contracts::ExecutionResourceEnforcement::DeploymentVisible,
                character_devices: Vec::new(),
            }],
            allocation_limit: 1,
            runtime_custody: Some(ProcessResourceRuntimeCustody {
                version: ProcessResourceRuntimeCustody::VERSION,
                session_capsule_hash: "1".repeat(64),
                execution_realization_hash: "2".repeat(64),
                source_binding_hash: Some("3".repeat(64)),
                materializations: vec![ProcessMaterializationCustody {
                    cache,
                    manifest_hash: generation.to_owned(),
                }],
                physical_state: ProcessCustodyPhysicalState::Retained,
                workspace: ProcessWorkspaceCustody::ExistingExecutionWorkspace {
                    workspace_id: "storage-workspace".to_owned(),
                    workspace_identity: lillux::PinnedDirectory::open(root)
                        .unwrap()
                        .unwrap()
                        .identity()
                        .unwrap(),
                },
            }),
            launch_authority: ProcessResourceLaunchAuthority::TrustedProcessGroup {
                cleanup_contract_digest: "7".repeat(64),
                host_lifetime: lillux::ProcessHostLifetime::capture_current().unwrap(),
                phase: TrustedResourceLaunchPhase::Reserved,
            },
        }
    }

    #[cfg(unix)]
    #[test]
    fn generation_repair_refuses_foreign_tokens_and_live_leases() {
        let root = tempfile::tempdir().unwrap();
        let cache = MaterializationCache::new(root.path().join("cache"));
        let foreign = MaterializationCache::new(root.path().join("foreign"));
        let hash = snapshot_hash();
        write_regular(&cache.cache_dir(&hash).join("input"), b"original");
        let construction = cache.generation_build_lock(&hash).unwrap();
        let foreign_construction = foreign.generation_build_lock(&hash).unwrap();
        assert!(
            cache
                .discard_generation(&hash, &foreign_construction)
                .is_err()
        );
        assert!(
            cache
                .discard_generation(&"cd".repeat(32), &construction)
                .is_err()
        );
        let source = MaterializationCache::source_closures(cache.cache_root.clone());
        assert!(
            source
                .discard_generation_with(&hash, &construction, |_| panic!(
                    "foreign domain callback"
                ))
                .is_err()
        );
        let lease = cache.generation_lease(&hash).unwrap();
        assert!(
            cache
                .discard_generation_with(&hash, &construction, |_| panic!("live lease callback"))
                .is_err()
        );
        assert_eq!(
            fs::read(cache.cache_dir(&hash).join("input")).unwrap(),
            b"original"
        );
        drop(lease);
        // A failed authority read or a declined callback must not unlink.
        assert!(
            cache
                .discard_generation_with(&hash, &construction, |_| anyhow::bail!(
                    "pin authority unavailable"
                ))
                .is_err()
        );
        assert!(cache.cache_dir(&hash).exists());
        cache.discard_generation(&hash, &construction).unwrap();
        assert!(!cache.cache_dir(&hash).exists());
    }

    /// A detached child's by-hash input root keeps its generation's cache
    /// lease for exactly as long as its guard lives: a write inside the
    /// private root lands only in the root, the shared generation is
    /// untouched and cannot be discarded under the running child, and the
    /// guard's drop at the child's terminal releases the lease.
    #[cfg(unix)]
    #[test]
    fn an_input_root_guard_holds_its_generation_lease_until_it_drops() {
        let root = tempfile::tempdir().unwrap();
        let cache = MaterializationCache::new(root.path().join("cache"));
        let hash = snapshot_hash();
        write_regular(&cache.cache_dir(&hash).join("input"), b"original");
        let construction = cache.generation_build_lock(&hash).unwrap();
        fs::create_dir_all(root.path().join("scratch")).unwrap();
        let (private_root, guard) = ryeos_app::temp_dir_guard::create_admitted_input_workspace(
            &root.path().join("scratch"),
            "T-00000000-0000-0000-0000-000000000009",
        )
        .unwrap();
        guard.retain_lease(cache.generation_lease(&hash).unwrap());

        fs::write(private_root.join("input"), b"overwritten by the child").unwrap();
        assert_eq!(
            fs::read(cache.cache_dir(&hash).join("input")).unwrap(),
            b"original",
            "a write in the private root never reaches the shared generation"
        );
        assert!(
            cache
                .discard_generation_with(&hash, &construction, |_| panic!("live lease callback"))
                .is_err(),
            "the generation cannot be discarded under a running child"
        );

        drop(guard);
        assert!(!private_root.exists());
        cache.discard_generation(&hash, &construction).unwrap();
        assert!(!cache.cache_dir(&hash).exists());
    }

    #[cfg(unix)]
    #[test]
    fn generation_repair_refuses_a_replaced_root_binding() {
        let root = tempfile::tempdir().unwrap();
        let cache = MaterializationCache::new(root.path().join("cache"));
        let hash = snapshot_hash();
        write_regular(&cache.cache_dir(&hash).join("input"), b"old");
        let construction = cache.generation_build_lock(&hash).unwrap();
        fs::rename(&cache.cache_root, root.path().join("old-cache")).unwrap();
        write_regular(&cache.cache_dir(&hash).join("input"), b"replacement");
        assert!(cache.discard_generation(&hash, &construction).is_err());
        assert_eq!(
            fs::read(cache.cache_dir(&hash).join("input")).unwrap(),
            b"replacement"
        );
        assert_eq!(
            fs::read(root.path().join("old-cache").join(&hash).join("input")).unwrap(),
            b"old"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resource_pin_blocks_source_repair_after_restart() {
        use ryeos_app::runtime_db::process_resource_custody::ProcessMaterializationCache;
        let root = tempfile::tempdir().unwrap();
        let hash = snapshot_hash();
        let cache = MaterializationCache::source_closures(
            root.path().join(".ryeos/state/cache/source-closures"),
        );
        write_regular(&cache.cache_dir(&hash).join("input"), b"retained");
        let store = open_custody_store(root.path());
        store
            .reserve_process_resource_launch(&storage_pin(
                root.path(),
                ProcessMaterializationCache::SourceClosure,
                &hash,
            ))
            .unwrap();
        drop(store);
        let store = open_custody_store(root.path());
        let construction = cache.generation_build_lock(&hash).unwrap();
        // A corrupt marker does not waive durable retention after lease drop.
        assert!(!cache.is_complete(&hash));
        assert!(
            cache
                .discard_generation_with(&hash, &construction, |operation| {
                    super::super::source_closure::retire_source_generation(&store, operation)
                })
                .is_err()
        );
        assert!(cache._evict(&hash).is_err());
        assert!(cache.prune(0).is_err());
        assert_eq!(
            fs::read(cache.cache_dir(&hash).join("input")).unwrap(),
            b"retained"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn source_retirement_refuses_a_different_pin_owner_namespace() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let cache_a = MaterializationCache::source_closures(
            a.path().join(".ryeos/state/cache/source-closures"),
        );
        let cache_b = MaterializationCache::source_closures(
            b.path().join(".ryeos/state/cache/source-closures"),
        );
        let hash = snapshot_hash();
        write_regular(&cache_b.cache_dir(&hash).join("input"), b"B generation");
        let construction = cache_b.generation_build_lock(&hash).unwrap();
        // One Store is live per process, so A's namespace is offered alone
        // and closed before B's opens; the B generation and its build lock
        // stay held across both attempts.
        let store_a = open_custody_store(a.path());
        cache_a.pinned_root().unwrap(); // Empty A pins must not authorize B.
        assert!(
            cache_b
                .discard_generation_with(&hash, &construction, |operation| {
                    super::super::source_closure::retire_source_generation(&store_a, operation)
                })
                .is_err()
        );
        store_a.close().unwrap();
        assert!(cache_b.cache_dir(&hash).exists());
        let store_b = open_custody_store(b.path());
        cache_b
            .discard_generation_with(&hash, &construction, |operation| {
                super::super::source_closure::retire_source_generation(&store_b, operation)
            })
            .unwrap();
        assert!(!cache_b.cache_dir(&hash).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pin_registration_waits_until_protected_unlink_finishes() {
        use ryeos_app::runtime_db::process_resource_custody::ProcessMaterializationCache;
        use std::sync::{Arc, mpsc};
        use std::time::Duration;
        let root = tempfile::tempdir().unwrap();
        let store_owner = open_custody_store(root.path());
        let store = Arc::clone(store_owner.store());
        let cache = MaterializationCache::source_closures(root.path().join("source-cache"));
        let hash = snapshot_hash();
        write_regular(&cache.cache_dir(&hash).join("input"), b"idle generation");
        let construction = cache.generation_build_lock(&hash).unwrap();
        // Register a distinct storage generation: this exercises serialization,
        // not a claim that coordinate-only fixtures prove admission equality.
        let record = storage_pin(
            root.path(),
            ProcessMaterializationCache::SourceClosure,
            &"cd".repeat(32),
        );
        let (begin_tx, begin_rx) = mpsc::channel();
        let (attempt_tx, attempt_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let registering_store = store.clone();
        let registration = std::thread::spawn(move || {
            begin_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            attempt_tx.send(()).unwrap();
            registering_store
                .reserve_process_resource_launch(&record)
                .unwrap();
            done_tx.send(()).unwrap();
        });
        cache
            .discard_generation_with(&hash, &construction, |operation| {
                store.with_process_resource_materialization_pins(|pins| {
                    assert!(pins.is_empty());
                    begin_tx.send(()).unwrap();
                    attempt_rx.recv_timeout(Duration::from_secs(2)).unwrap();
                    assert!(matches!(
                        done_rx.recv_timeout(Duration::from_millis(100)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ));
                    operation.remove()?;
                    assert!(!cache.cache_dir(&hash).exists());
                    Ok(())
                })
            })
            .unwrap();
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        registration.join().unwrap();
        store
            .with_process_resource_materialization_pins(|pins| {
                assert_eq!(pins.len(), 1);
                Ok(())
            })
            .unwrap();
    }

    fn snapshot_hash() -> String {
        "ab".repeat(32)
    }

    fn write_regular(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    #[test]
    fn completion_marker_binds_exact_tree_membership_and_content() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("cache");
        fs::create_dir_all(&cache_root).unwrap();
        let hash = snapshot_hash();
        let staging = cache_root.join(format!("{hash}.staging.1.1"));
        write_regular(&staging.join("data/input.txt"), b"first");

        let cache = MaterializationCache::new(cache_root.clone());
        let pinned_root = cache.pinned_root().unwrap();
        let staging_name = staging.file_name().unwrap();
        let pinned_staging = pinned_root
            .open_child_directory(staging_name)
            .unwrap()
            .unwrap();
        cache
            .publish_tree(&pinned_root, staging_name, &pinned_staging, &hash)
            .unwrap();
        assert!(cache.is_complete(&hash));

        let marker_path = cache_root.join(".complete").join(&hash);
        let marker_bytes = fs::read(&marker_path).unwrap();
        let marker: CompletionMarker = serde_json::from_slice(&marker_bytes).unwrap();
        assert_eq!(marker.snapshot_hash, hash);
        assert_eq!(marker.directories, BTreeSet::from(["data".to_owned()]));
        assert_eq!(marker.files.len(), 1);
        assert_eq!(
            marker_bytes,
            canonical_completion_marker(&marker).unwrap().as_bytes()
        );

        let final_dir = cache.cache_dir(&hash);
        write_regular(&final_dir.join("extra.txt"), b"extra");
        assert!(!cache.is_complete(&hash));
        fs::remove_file(final_dir.join("extra.txt")).unwrap();
        assert!(cache.is_complete(&hash));

        fs::create_dir(final_dir.join("empty")).unwrap();
        assert!(!cache.is_complete(&hash));
        fs::remove_dir(final_dir.join("empty")).unwrap();
        assert!(cache.is_complete(&hash));

        write_regular(&final_dir.join("data/input.txt"), b"other");
        assert!(!cache.is_complete(&hash));
        write_regular(&final_dir.join("data/input.txt"), b"first");
        assert!(cache.is_complete(&hash));

        fs::remove_file(final_dir.join("data/input.txt")).unwrap();
        assert!(!cache.is_complete(&hash));
    }

    #[test]
    fn incomplete_tree_cleanup_removes_tree_and_marker_together() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("cache");
        fs::create_dir_all(&cache_root).unwrap();
        let hash = snapshot_hash();
        let staging = cache_root.join(format!("{hash}.staging.1.2"));
        write_regular(&staging.join("input.txt"), b"first");
        let cache = MaterializationCache::new(cache_root.clone());
        let pinned_root = cache.pinned_root().unwrap();
        let staging_name = staging.file_name().unwrap();
        let pinned_staging = pinned_root
            .open_child_directory(staging_name)
            .unwrap()
            .unwrap();
        cache
            .publish_tree(&pinned_root, staging_name, &pinned_staging, &hash)
            .unwrap();

        write_regular(&cache.cache_dir(&hash).join("extra.txt"), b"extra");
        cache.remove_incomplete_tree(&hash).unwrap();

        assert!(fs::symlink_metadata(cache.cache_dir(&hash)).is_err());
        assert!(fs::symlink_metadata(cache_root.join(".complete").join(hash)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn abandoned_staging_cleanup_skips_a_live_generation_builder() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("cache");
        fs::create_dir_all(cache_root.join(".complete")).unwrap();
        let hash = snapshot_hash();
        let tree_staging = cache_root.join(format!("{hash}.staging.7.11"));
        let marker_staging = cache_root
            .join(".complete")
            .join(format!(".{hash}.staging.7.11"));
        fs::create_dir_all(&tree_staging).unwrap();
        fs::write(&marker_staging, b"partial").unwrap();

        let cache = MaterializationCache::new(cache_root);
        let live_build = cache.generation_build_lock(&hash).unwrap();
        cache.prune_abandoned_staging().unwrap();
        assert!(tree_staging.is_dir());
        assert!(marker_staging.is_file());

        drop(live_build);
        cache.prune_abandoned_staging().unwrap();
        assert!(fs::symlink_metadata(tree_staging).is_err());
        assert!(fs::symlink_metadata(marker_staging).is_err());
    }

    #[cfg(unix)]
    fn marker_cache(root: &Path) -> (MaterializationCache, PathBuf, String) {
        let cache_root = root.join("cache");
        fs::create_dir_all(cache_root.join(".complete")).unwrap();
        (
            MaterializationCache::new(cache_root.clone()),
            cache_root,
            "ab".repeat(32),
        )
    }

    #[cfg(unix)]
    #[test]
    fn a_completion_marker_is_read_through_the_pinned_root() {
        let root = tempfile::tempdir().unwrap();
        let (cache, cache_root, hash) = marker_cache(root.path());
        let marker = expected_completion_marker_from_files(&BTreeMap::new(), &hash).unwrap();
        let bytes = canonical_completion_marker(&marker).unwrap();
        write_regular(&cache_root.join(".complete").join(&hash), bytes.as_bytes());
        assert_eq!(cache.read_marker(&hash).unwrap(), marker);
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_marker_directory_or_root_is_one_missing_answer() {
        let root = tempfile::tempdir().unwrap();
        let (cache, cache_root, hash) = marker_cache(root.path());
        let missing = |error: anyhow::Error| error.to_string();
        assert_eq!(
            missing(cache.read_marker(&hash).unwrap_err()),
            "materialization completion marker is missing"
        );
        fs::remove_dir(cache_root.join(".complete")).unwrap();
        assert_eq!(
            missing(cache.read_marker(&hash).unwrap_err()),
            "materialization completion marker is missing"
        );
        fs::remove_dir(&cache_root).unwrap();
        assert_eq!(
            missing(cache.read_marker(&hash).unwrap_err()),
            "materialization completion marker is missing"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_a_directory_where_the_marker_belongs_is_refused() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let (cache, cache_root, hash) = marker_cache(root.path());
        let marker = expected_completion_marker_from_files(&BTreeMap::new(), &hash).unwrap();
        let bytes = canonical_completion_marker(&marker).unwrap();
        let real = root.path().join("real-marker");
        write_regular(&real, bytes.as_bytes());

        // A link at the marker, even to a valid marker.
        let at = cache_root.join(".complete").join(&hash);
        symlink(&real, &at).unwrap();
        let error = cache.read_marker(&hash).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("expected a regular cache file"),
            "{error:#}"
        );
        fs::remove_file(&at).unwrap();

        // A directory in its place.
        fs::create_dir(&at).unwrap();
        let error = cache.read_marker(&hash).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("expected a regular cache file"),
            "{error:#}"
        );
        fs::remove_dir(&at).unwrap();

        // A link at the `.complete` directory, to a directory that holds a valid marker.
        let elsewhere = root.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        write_regular(&elsewhere.join(&hash), bytes.as_bytes());
        fs::remove_dir(cache_root.join(".complete")).unwrap();
        symlink(&elsewhere, cache_root.join(".complete")).unwrap();
        assert!(cache.read_marker(&hash).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn deep_prune_removes_only_inactive_generations() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("cache");
        fs::create_dir_all(cache_root.join(".complete")).unwrap();
        let inactive_hash = "ab".repeat(32);
        let active_hash = "cd".repeat(32);
        for hash in [&inactive_hash, &active_hash] {
            write_regular(&cache_root.join(hash).join("project.txt"), b"project");
            write_regular(&cache_root.join(".complete").join(hash), b"marker");
        }

        let cache = MaterializationCache::new(cache_root.clone());
        let active_lease = cache.generation_lease(&active_hash).unwrap();
        let report = cache.prune_inactive_generations(false).unwrap();

        assert_eq!(report.inspected_generations, 2);
        assert_eq!(report.reclaimable_generations, 1);
        assert_eq!(report.active_generations, 1);
        assert!(!cache_root.join(&inactive_hash).exists());
        assert!(cache_root.join(&active_hash).is_dir());
        drop(active_lease);

        let report = cache.prune_inactive_generations(false).unwrap();
        assert_eq!(report.reclaimable_generations, 1);
        assert_eq!(report.active_generations, 0);
        assert!(!cache_root.join(&active_hash).exists());
    }

    #[test]
    fn deep_prune_dry_run_is_mutation_free() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("cache");
        let hash = snapshot_hash();
        write_regular(&cache_root.join(&hash).join("project.txt"), b"project");
        write_regular(&cache_root.join(".complete").join(&hash), b"marker");
        let cache = MaterializationCache::new(cache_root.clone());

        let report = cache.prune_inactive_generations(true).unwrap();

        assert_eq!(report.inspected_generations, 1);
        assert_eq!(report.reclaimable_generations, 1);
        assert_eq!(report.active_generations, 0);
        assert!(report.reclaimable_files >= 2);
        assert!(cache_root.join(&hash).is_dir());
        assert!(cache_root.join(".complete").join(&hash).is_file());
        assert!(!cache_root.join(".locks").exists());
        assert!(!cache_root.join(".leases").exists());
    }
}
