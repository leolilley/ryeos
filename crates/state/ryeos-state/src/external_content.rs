//! Verified CAS closure for one realized external-content manifest.

use std::collections::BTreeMap;
use std::ffi::OsStr;

use anyhow::Context as _;

pub mod content_tier;
pub mod payload;
pub mod products;
pub mod qualification_allowance;
pub mod qualification_consumer_record;
pub mod qualification_evidence;
pub mod qualification_execution;
pub mod qualification_publication;
pub mod qualification_purpose;
pub mod qualification_subject;
pub mod realization_verification;
pub mod retained_project;
pub mod retained_workspace_output;
pub mod runtime_member;

use crate::objects::{
    ExternalContentManifestEntryKind, ExternalContentManifestObject,
    MAX_LARGE_CONTENT_MANIFEST_BYTES,
};

/// Manifest plus every verified payload required to materialize it.
///
/// Construction is the authority boundary: callers cannot obtain this value
/// from hash-shaped metadata or blob presence alone. Every object/blob is
/// loaded through its exact content address and checked against the manifest's
/// semantic bounds.
#[derive(Debug, Clone)]
pub struct VerifiedExternalContentClosure {
    manifest_hash: String,
    manifest: ExternalContentManifestObject,
    verified_blob_sizes: BTreeMap<String, u64>,
}

/// What the format allows a capture to hold, not a node's policy: a capture
/// that has a node policy in hand takes its figures from there and clamps
/// them to these ceilings.
pub const MAX_CAPTURE_ENTRIES: usize = crate::objects::MAX_LARGE_CONTENT_MANIFEST_ENTRIES;
pub const MAX_CAPTURE_BYTES: u64 = crate::objects::MAX_LARGE_CONTENT_TOTAL_BYTES;
pub const MAX_CAPTURE_FILE_BYTES: u64 = crate::objects::MAX_LARGE_CONTENT_FILE_BYTES;
pub const MAX_CAPTURE_DEPTH: usize = 64;
pub const MAX_CAPTURE_MANIFEST_BYTES: u64 = crate::objects::MAX_LARGE_CONTENT_MANIFEST_BYTES as u64;

/// Meaning-blind filesystem shape selected by an authored external-content
/// declaration. Kind and named-root authority stay with the caller; state
/// owns the one descriptor-relative observation path used by preview,
/// authoring, and admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalContentCaptureKind {
    Tree,
    File,
}

/// Capture one locator beneath an already-pinned named root.
pub fn capture_external_content_at<S: ExternalContentBlobSink>(
    named_root: &lillux::PinnedDirectory,
    locator_path: &str,
    kind: ExternalContentCaptureKind,
    excludes: &[String],
    policy: &ExternalCapturePolicy<'_>,
    budget: &mut LaunchCaptureBudget,
    sink: &mut S,
) -> anyhow::Result<ExternalContentManifestObject> {
    crate::objects::validate_canonical_project_relative_path(locator_path)?;
    if policy.locator_prefix() != locator_path {
        anyhow::bail!("external content capture policy does not belong to the selected locator");
    }
    let manifest = match kind {
        ExternalContentCaptureKind::Tree => {
            let root = open_directory_relative(named_root, locator_path)?;
            let manifest = capture_tree(&root, excludes, policy, budget, sink)?;
            root.ensure_path_binding()?;
            manifest
        }
        ExternalContentCaptureKind::File => {
            let (parent_path, name) = locator_path.rsplit_once('/').unwrap_or(("", locator_path));
            let parent = if parent_path.is_empty() {
                named_root.try_clone()?
            } else {
                open_directory_relative(named_root, parent_path)?
            };
            let manifest = capture_file_at(&parent, OsStr::new(name), locator_path, budget, sink)?;
            parent.ensure_path_binding()?;
            manifest
        }
    };
    named_root.ensure_path_binding()?;
    Ok(manifest)
}

fn open_directory_relative(
    base: &lillux::PinnedDirectory,
    relative: &str,
) -> anyhow::Result<lillux::PinnedDirectory> {
    let mut current = base.try_clone()?;
    for segment in relative.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            anyhow::bail!("external content directory path is not canonical");
        }
        current = current
            .open_child_directory(OsStr::new(segment))?
            .ok_or_else(|| anyhow::anyhow!("external content directory is unavailable"))?;
    }
    Ok(current)
}

/// Node-admitted capture policy. The caller supplies a canonical path prefix
/// for the selected named root; this module owns only meaning-blind matching.
pub struct ExternalCapturePolicy<'a> {
    locator_prefix: String,
    configured_ignore: &'a crate::ignore::IgnoreMatcher,
}

/// A locator may not jump beneath a directory that ordinary traversal would
/// have excluded. In particular, basename globs do not themselves match every
/// descendant. Establish this invariant before either filesystem capture or
/// retained selection can report an optional member absent.
fn validate_capture_locator(
    path: &str,
    configured_ignore: &crate::ignore::IgnoreMatcher,
) -> anyhow::Result<()> {
    crate::objects::validate_canonical_project_relative_path(path)?;
    for (end, _) in path.match_indices('/') {
        if capture_path_excluded(&path[..end], configured_ignore) {
            anyhow::bail!("external content locator has an excluded ancestor");
        }
    }
    if capture_path_excluded(path, configured_ignore) {
        anyhow::bail!("external content locator is excluded by admitted capture policy");
    }
    Ok(())
}

fn capture_path_excluded(path: &str, configured_ignore: &crate::ignore::IgnoreMatcher) -> bool {
    crate::project_sync::is_durable_content_capture_floor_excluded(path)
        || configured_ignore.is_ignored(path)
}

impl<'a> ExternalCapturePolicy<'a> {
    pub fn new(
        locator_prefix: String,
        configured_ignore: &'a crate::ignore::IgnoreMatcher,
    ) -> anyhow::Result<Self> {
        validate_capture_locator(&locator_prefix, configured_ignore)?;
        Ok(Self {
            locator_prefix,
            configured_ignore,
        })
    }

    pub fn locator_prefix(&self) -> &str {
        &self.locator_prefix
    }

    /// Apply the same traversal exclusions to a normalized mutation path.
    /// A delta may name a descendant without visiting its excluded ancestor.
    pub fn excludes_subtree_path(&self, relative: &str) -> anyhow::Result<bool> {
        crate::objects::validate_canonical_project_relative_path(relative)?;
        let complete = format!("{}/{}", self.locator_prefix, relative);
        Ok(complete
            .match_indices('/')
            .any(|(end, _)| self.excludes_complete_path(&complete[..end]))
            || self.excludes_complete_path(&complete))
    }

    fn excludes(&self, manifest_relative_path: &str) -> bool {
        self.excludes_complete_path(&format!(
            "{}/{}",
            self.locator_prefix, manifest_relative_path
        ))
    }

    fn excludes_complete_path(&self, path: &str) -> bool {
        capture_path_excluded(path, self.configured_ignore)
    }
}

/// Aggregate bounds shared across every declaration in one launch.
#[derive(Debug, Clone)]
pub struct LaunchCaptureBudget {
    max_depth: usize,
    max_file_bytes: u64,
    max_entries: usize,
    max_total_bytes: u64,
    remaining_entries: usize,
    remaining_observed_entries: usize,
    remaining_bytes: u64,
    /// The ordinary tier's manifest figure; the format's ceiling until a
    /// caller with the node's policy sets it with `bounding_manifest`.
    max_manifest_bytes: u64,
    /// The policy field a file or aggregate refusal names, when the node's
    /// policy (not the request) is the bound that applied.
    file_bound_field: Option<&'static str>,
    total_bound_field: Option<&'static str>,
}

impl LaunchCaptureBudget {
    /// Name the policy fields in a refusal that the node's tier caused: a
    /// file over `file_field`, or an aggregate over `total_field`.
    pub fn naming_bound_fields(
        mut self,
        file_field: Option<&'static str>,
        total_field: Option<&'static str>,
    ) -> Self {
        self.file_bound_field = file_field;
        self.total_bound_field = total_field;
        self
    }

    /// Hold the manifest this capture assembles to the node's ordinary-tier
    /// figure, `content_tier.max_manifest_bytes`.
    pub fn bounding_manifest(mut self, max_manifest_bytes: u64) -> Self {
        self.max_manifest_bytes = max_manifest_bytes;
        self
    }

    pub fn max_manifest_bytes(&self) -> u64 {
        self.max_manifest_bytes
    }

    /// A budget at the format's own ceilings, for a caller with no node
    /// policy in reach. A caller that has the policy uses `bounded`.
    pub fn at_format_ceilings() -> Self {
        Self {
            max_depth: MAX_CAPTURE_DEPTH,
            max_file_bytes: MAX_CAPTURE_FILE_BYTES,
            max_entries: MAX_CAPTURE_ENTRIES,
            max_total_bytes: MAX_CAPTURE_BYTES,
            remaining_entries: MAX_CAPTURE_ENTRIES,
            remaining_observed_entries: MAX_CAPTURE_ENTRIES,
            remaining_bytes: MAX_CAPTURE_BYTES,
            max_manifest_bytes: MAX_CAPTURE_MANIFEST_BYTES,
            file_bound_field: None,
            total_bound_field: None,
        }
    }
}

impl LaunchCaptureBudget {
    /// Construct a stricter budget when node policy is narrower than the
    /// external-content manifest's wire bounds.
    pub fn bounded(
        max_depth: usize,
        max_entries: usize,
        max_file_bytes: u64,
        max_total_bytes: u64,
    ) -> anyhow::Result<Self> {
        if max_depth == 0
            || max_depth > MAX_CAPTURE_DEPTH
            || max_entries == 0
            || max_entries > MAX_CAPTURE_ENTRIES
            || max_file_bytes == 0
            || max_file_bytes > MAX_CAPTURE_FILE_BYTES
            || max_total_bytes == 0
            || max_total_bytes > MAX_CAPTURE_BYTES
            || max_file_bytes > max_total_bytes
        {
            anyhow::bail!("external content capture budget is outside the manifest contract");
        }
        Ok(Self {
            max_depth,
            max_file_bytes,
            max_entries,
            max_total_bytes,
            remaining_entries: max_entries,
            remaining_observed_entries: max_entries,
            remaining_bytes: max_total_bytes,
            max_manifest_bytes: MAX_CAPTURE_MANIFEST_BYTES,
            file_bound_field: None,
            total_bound_field: None,
        })
    }

    fn ensure_depth(&self, depth: usize, path: &str) -> anyhow::Result<()> {
        if depth >= self.max_depth {
            return Err(lillux::traversal_limit::DirectoryLimitExceeded::depth(
                self.max_depth,
                Some(path.to_owned()),
            )
            .into());
        }
        Ok(())
    }

    fn ensure_file_bytes(&self, bytes: u64, path: &str) -> anyhow::Result<()> {
        if bytes > self.max_file_bytes {
            if let Some(field) = self.file_bound_field {
                return Err(anyhow::Error::new(content_tier::ContentTierBoundExceeded {
                    field,
                    observed: bytes,
                    bound: self.max_file_bytes,
                })
                .context(format!("external content file {path}")));
            }
            anyhow::bail!(
                "external content file {path} is {bytes} bytes; the admitted bound is {}",
                self.max_file_bytes
            );
        }
        Ok(())
    }

    pub fn charge_entry(&mut self) -> anyhow::Result<()> {
        self.remaining_entries = self.remaining_entries.checked_sub(1).ok_or_else(|| {
            lillux::traversal_limit::DirectoryLimitExceeded::entry_count(self.max_entries)
        })?;
        Ok(())
    }

    fn charge_observed_entries(&mut self, entries: usize) -> anyhow::Result<()> {
        self.remaining_observed_entries = self
            .remaining_observed_entries
            .checked_sub(entries)
            .ok_or_else(|| {
                lillux::traversal_limit::DirectoryLimitExceeded::entry_count(self.max_entries)
            })?;
        Ok(())
    }

    pub fn charge_bytes(&mut self, bytes: u64) -> anyhow::Result<()> {
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(bytes)
            .ok_or_else(|| match self.total_bound_field {
                Some(field) => content_tier::ContentTierBoundExceeded {
                    field,
                    observed: (self.max_total_bytes - self.remaining_bytes).saturating_add(bytes),
                    bound: self.max_total_bytes,
                }
                .into(),
                None => anyhow::anyhow!(
                    "external content exceeds {} aggregate bytes",
                    self.max_total_bytes
                ),
            })?;
        Ok(())
    }
}

/// Verify a stored blob against its address by streaming it, and return its
/// size. Nothing of the blob is held in memory.
pub fn verify_cas_blob_streaming(cas: &lillux::CasStore, hash: &str) -> anyhow::Result<u64> {
    let (file, size) = cas
        .open_blob(hash)?
        .with_context(|| format!("CAS blob {hash} is missing"))?;
    let (digest, _) = lillux::digest_open_regular_file_stable_exact(&file, size)?;
    if digest != hash {
        anyhow::bail!("CAS blob {hash} failed content verification");
    }
    Ok(size)
}

pub trait ExternalContentBlobSink {
    fn store_file(
        &mut self,
        file: std::fs::File,
        path: &str,
        expected_size: u64,
    ) -> anyhow::Result<(String, u64)>;
}

/// Digest-only payload observer for validation and authoring. It deliberately
/// owns no CAS handle and cannot publish blobs or manifest objects.
#[derive(Debug, Default)]
pub struct DigestOnlyExternalContentSink;

impl ExternalContentBlobSink for DigestOnlyExternalContentSink {
    fn store_file(
        &mut self,
        file: std::fs::File,
        path: &str,
        expected_size: u64,
    ) -> anyhow::Result<(String, u64)> {
        if expected_size > MAX_CAPTURE_FILE_BYTES {
            anyhow::bail!("external content file {path} exceeds {MAX_CAPTURE_FILE_BYTES} bytes");
        }
        let (digest, _) = lillux::digest_open_regular_file_stable_exact(&file, expected_size)
            .with_context(|| format!("digest exact external content file {path}"))?;
        Ok((digest, expected_size))
    }
}

pub fn external_content_manifest_digest(
    manifest: &ExternalContentManifestObject,
) -> anyhow::Result<String> {
    let canonical = lillux::canonical_json(&serde_json::to_value(manifest)?)?;
    Ok(lillux::sha256_hex(canonical.as_bytes()))
}

/// Describe one already-verified blob as the ordinary file-shaped external
/// realization. This constructs no blob or source authority: the caller must
/// independently retain the exact bytes in CAS and verify their digest and
/// length before publishing this manifest. Keeping the shape here makes a
/// descriptor-backed source and a named-root capture materialize identically.
pub fn single_file_manifest_from_verified_blob(
    blob_hash: &str,
    size: u64,
    mode: u32,
) -> anyhow::Result<ExternalContentManifestObject> {
    if !lillux::valid_hash(blob_hash) || size > MAX_CAPTURE_FILE_BYTES {
        anyhow::bail!("external content file blob identity exceeds its ordinary tier");
    }
    let manifest = ExternalContentManifestObject {
        schema: crate::objects::EXTERNAL_CONTENT_TREE_SCHEMA.to_owned(),
        kind: crate::objects::EXTERNAL_CONTENT_MANIFEST_KIND.to_owned(),
        entries: vec![crate::objects::ExternalContentManifestEntry {
            path: crate::objects::FILE_REALIZATION_ENTRY_PATH.to_owned(),
            kind: ExternalContentManifestEntryKind::File,
            mode: Some(mode),
            blob_hash: Some(blob_hash.to_owned()),
            size: Some(size),
            target: None,
        }],
        entry_count: 1,
        total_bytes: size,
    };
    manifest.validate()?;
    Ok(manifest)
}

/// Node-admitted bounds for one large-content import. These are supplied by
/// signed daemon policy; state owns enforcement but no defaults or host paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LargeContentCaptureBounds {
    pub max_depth: usize,
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    /// A file at or under this size is captured as one CAS blob; a larger one
    /// is captured as chunked large content. Sealed with the launch, never
    /// read from a constant or from current policy at capture.
    pub max_blob_file_bytes: u64,
    /// The figure an ordinary manifest assembled under these bounds is held
    /// to: `content_tier.max_manifest_bytes` for the ordinary tier, the
    /// format's ceiling where no owner figure applies.
    pub max_manifest_bytes: u64,
}

impl LargeContentCaptureBounds {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.max_depth == 0 || self.max_depth > 256 {
            anyhow::bail!("large-content capture depth bound is invalid");
        }
        if self.max_entries == 0
            || self.max_entries > crate::objects::MAX_LARGE_CONTENT_MANIFEST_ENTRIES
        {
            anyhow::bail!("large-content capture entry bound exceeds the manifest contract");
        }
        if self.max_file_bytes == 0
            || self.max_file_bytes > crate::objects::MAX_LARGE_CONTENT_FILE_BYTES
            || self.max_total_bytes == 0
            || self.max_total_bytes > crate::objects::MAX_LARGE_CONTENT_TOTAL_BYTES
            || self.max_file_bytes > self.max_total_bytes
        {
            anyhow::bail!("large-content capture byte bounds are incoherent");
        }
        if self.max_blob_file_bytes > crate::objects::MAX_LARGE_CONTENT_FILE_BYTES {
            anyhow::bail!("large-content capture blob bound exceeds the manifest contract");
        }
        if self.max_manifest_bytes > MAX_CAPTURE_MANIFEST_BYTES {
            anyhow::bail!("capture manifest bound exceeds the manifest contract");
        }
        Ok(())
    }
}

/// Capture policy over the full named-root-relative path. The non-bypassable
/// floor and the configured node matcher are the same shared policy used by
/// project/external CAS capture; large import does not grow a second ignore
/// vocabulary.
pub struct LargeContentCapturePolicy<'a> {
    locator_prefix: String,
    configured_ignore: &'a crate::ignore::IgnoreMatcher,
    bounds: LargeContentCaptureBounds,
}

impl<'a> LargeContentCapturePolicy<'a> {
    pub fn new(
        locator_prefix: String,
        configured_ignore: &'a crate::ignore::IgnoreMatcher,
        bounds: LargeContentCaptureBounds,
    ) -> anyhow::Result<Self> {
        validate_capture_locator(&locator_prefix, configured_ignore)?;
        bounds.validate()?;
        Ok(Self {
            locator_prefix,
            configured_ignore,
            bounds,
        })
    }

    fn excludes(&self, relative: &str) -> bool {
        self.excludes_complete_path(&format!("{}/{}", self.locator_prefix, relative))
    }

    fn excludes_complete_path(&self, path: &str) -> bool {
        capture_path_excluded(path, self.configured_ignore)
    }
}

/// Storage seam used by the descriptor walker. A large realization is a
/// complete tree, not a bag of large files: bounded files use CAS while files
/// above the content-tier ceiling use [`crate::LargeObjectStore`]. Symlink
/// targets are canonical internal relative text committed inline.
/// Implementations durably root both stores in the caller's upload stage.
pub trait ExternalLargeContentSink {
    fn store_large_file(
        &mut self,
        file: std::fs::File,
        identity: crate::large_object_store::PinnedLargeObjectSourceIdentity,
        relative_path: &str,
        expected_sha256: Option<&str>,
    ) -> anyhow::Result<crate::large_object_store::IngestedLargeObject>;

    fn store_content_file(
        &mut self,
        file: std::fs::File,
        relative_path: &str,
        expected_size: u64,
    ) -> anyhow::Result<(String, u64)>;
}

#[cfg(unix)]
pub fn capture_large_tree(
    root: &lillux::PinnedDirectory,
    policy: &LargeContentCapturePolicy<'_>,
    sink: &mut dyn ExternalLargeContentSink,
) -> anyhow::Result<crate::objects::ExternalLargeContentManifestObject> {
    capture_large_tree_optional(root, policy, sink)?
        .ok_or_else(|| anyhow::anyhow!("large-content tree contains no admitted entries"))
}

/// Capture a present authorized root while preserving the distinction between
/// an invalid/missing root and a canonically empty tree after exclusions.
/// Ordinary large-content imports retain `capture_large_tree`'s nonempty
/// requirement; workspace partition capture records `None` as empty_directory.
#[cfg(unix)]
pub fn capture_large_tree_optional(
    root: &lillux::PinnedDirectory,
    policy: &LargeContentCapturePolicy<'_>,
    sink: &mut dyn ExternalLargeContentSink,
) -> anyhow::Result<Option<crate::objects::ExternalLargeContentManifestObject>> {
    let mut state = LargeCaptureState {
        observed_entries: 0,
        remaining_namespace_entries: policy.bounds.max_entries,
        total_bytes: 0,
        entries: Vec::new(),
    };
    capture_large_directory(root, "", 0, policy, sink, &mut state).map_err(typed_limit_refusal)?;
    if state.entries.is_empty() {
        root.ensure_path_binding()?;
        return Ok(None);
    }
    state
        .entries
        .sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    let manifest = crate::objects::ExternalLargeContentManifestObject {
        schema: crate::objects::EXTERNAL_LARGE_CONTENT_SCHEMA.to_owned(),
        kind: crate::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
        entry_count: state.entries.len(),
        entries: state.entries,
        total_bytes: state.total_bytes,
    };
    manifest.validate()?;
    root.ensure_path_binding()?;
    Ok(Some(manifest))
}

#[cfg(unix)]
pub fn capture_large_file(
    file: std::fs::File,
    identity: crate::large_object_store::PinnedLargeObjectSourceIdentity,
    display_path: &str,
    expected_sha256: Option<&str>,
    policy: &LargeContentCapturePolicy<'_>,
    sink: &mut dyn ExternalLargeContentSink,
) -> anyhow::Result<crate::objects::ExternalLargeContentManifestObject> {
    if identity.size > policy.bounds.max_file_bytes {
        anyhow::bail!("large-content file {display_path} is outside the admitted file bound");
    }
    if identity.size > policy.bounds.max_total_bytes {
        anyhow::bail!("large-content file {display_path} exceeds the admitted aggregate bound");
    }
    let mode = lillux::normalized_portable_regular_mode(&file.metadata()?)?;
    let (entry, stored_size) = if identity.size <= policy.bounds.max_blob_file_bytes {
        let (blob_hash, stored_size) =
            sink.store_content_file(file, display_path, identity.size)?;
        if expected_sha256.is_some_and(|expected| expected != blob_hash) {
            anyhow::bail!("large-content file {display_path} contradicts its expected digest");
        }
        (
            crate::objects::ExternalLargeContentManifestEntry {
                path: crate::objects::FILE_REALIZATION_ENTRY_PATH.to_owned(),
                kind: ExternalContentManifestEntryKind::File,
                mode: Some(mode),
                blob_hash: Some(blob_hash),
                file_sha256: None,
                size: Some(stored_size),
                chunk_size: None,
                chunk_hashes: Vec::new(),
                target: None,
            },
            stored_size,
        )
    } else {
        let ingested = sink.store_large_file(file, identity, display_path, expected_sha256)?;
        let stored_size = ingested.size;
        (
            crate::objects::ExternalLargeContentManifestEntry {
                path: crate::objects::FILE_REALIZATION_ENTRY_PATH.to_owned(),
                kind: ExternalContentManifestEntryKind::File,
                mode: Some(mode),
                blob_hash: None,
                file_sha256: Some(ingested.file_sha256),
                size: Some(ingested.size),
                chunk_size: Some(ingested.chunk_size),
                chunk_hashes: ingested.chunk_hashes,
                target: None,
            },
            stored_size,
        )
    };
    if stored_size != identity.size {
        anyhow::bail!("large-content file {display_path} changed size during ingest");
    }
    let manifest = crate::objects::ExternalLargeContentManifestObject {
        schema: crate::objects::EXTERNAL_LARGE_CONTENT_SCHEMA.to_owned(),
        kind: crate::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
        entries: vec![entry],
        entry_count: 1,
        total_bytes: stored_size,
    };
    manifest.validate()?;
    Ok(manifest)
}

#[cfg(unix)]
struct LargeCaptureState {
    observed_entries: usize,
    remaining_namespace_entries: usize,
    total_bytes: u64,
    entries: Vec<crate::objects::ExternalLargeContentManifestEntry>,
}

#[cfg(unix)]
fn capture_large_directory(
    directory: &lillux::PinnedDirectory,
    prefix: &str,
    depth: usize,
    policy: &LargeContentCapturePolicy<'_>,
    sink: &mut dyn ExternalLargeContentSink,
    state: &mut LargeCaptureState,
) -> anyhow::Result<()> {
    if depth >= policy.bounds.max_depth {
        return Err(lillux::traversal_limit::DirectoryLimitExceeded::depth(
            policy.bounds.max_depth,
            Some(prefix.to_owned()),
        )
        .into());
    }
    let (initial_entries, initial_namespace_entries) = admitted_large_directory_entries(
        directory,
        prefix,
        policy,
        state.remaining_namespace_entries,
    )?;
    state.remaining_namespace_entries = state
        .remaining_namespace_entries
        .checked_sub(initial_namespace_entries)
        .ok_or_else(|| {
            lillux::traversal_limit::DirectoryLimitExceeded::entry_count(policy.bounds.max_entries)
        })?;
    for entry in &initial_entries {
        let name = entry
            .name
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("large-content path under {prefix:?} is not UTF-8"))?
            .to_owned();
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        crate::objects::validate_canonical_project_relative_path(&path)?;
        state.observed_entries = state
            .observed_entries
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("large-content entry count overflow"))?;
        if state.observed_entries > policy.bounds.max_entries {
            return Err(
                lillux::traversal_limit::DirectoryLimitExceeded::entry_count(
                    policy.bounds.max_entries,
                )
                .into(),
            );
        }
        directory
            .ensure_entry_same_mount(entry)
            .with_context(|| format!("large-content entry {path} crosses the admitted mount"))?;
        match entry.entry_type {
            lillux::PinnedEntryType::Directory => {
                state
                    .entries
                    .push(crate::objects::ExternalLargeContentManifestEntry {
                        path: path.clone(),
                        kind: ExternalContentManifestEntryKind::Dir,
                        mode: None,
                        blob_hash: None,
                        file_sha256: None,
                        size: None,
                        chunk_size: None,
                        chunk_hashes: Vec::new(),
                        target: None,
                    });
                let child = directory
                    .open_child_directory(OsStr::new(&name))?
                    .ok_or_else(|| anyhow::anyhow!("large-content directory {path} vanished"))?;
                directory.ensure_open_child_same_mount(&child)?;
                capture_large_directory(&child, &path, depth + 1, policy, sink, state)?;
            }
            lillux::PinnedEntryType::Regular => {
                let file = directory
                    .open_regular(OsStr::new(&name), false)?
                    .ok_or_else(|| anyhow::anyhow!("large-content file {path} vanished"))?;
                directory.ensure_open_regular_same_mount(&file)?;
                let before = lillux::observe_open_regular_file(&file)
                    .with_context(|| format!("inspect large-content file {path}"))?;
                if !before.matches_directory_entry(entry) {
                    anyhow::bail!("large-content file {path} changed identity during traversal");
                }
                let size = before.size();
                if size > policy.bounds.max_file_bytes {
                    anyhow::bail!("large-content file {path} is outside the admitted file bound");
                }
                state.total_bytes = state
                    .total_bytes
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("large-content byte count overflow"))?;
                if state.total_bytes > policy.bounds.max_total_bytes {
                    anyhow::bail!("large-content capture exceeds its aggregate byte bound");
                }
                let mode = before.portable_mode()?;
                let manifest_entry = if size <= policy.bounds.max_blob_file_bytes {
                    let (blob_hash, stored_size) =
                        sink.store_content_file(file.try_clone()?, &path, size)?;
                    if stored_size != size {
                        anyhow::bail!("large-content file {path} changed size during ingest");
                    }
                    crate::objects::ExternalLargeContentManifestEntry {
                        path: path.clone(),
                        kind: ExternalContentManifestEntryKind::File,
                        mode: Some(mode),
                        blob_hash: Some(blob_hash),
                        file_sha256: None,
                        size: Some(size),
                        chunk_size: None,
                        chunk_hashes: Vec::new(),
                        target: None,
                    }
                } else {
                    let ingested = sink.store_large_file(
                        file.try_clone()?,
                        crate::large_object_store::PinnedLargeObjectSourceIdentity {
                            file: lillux::pinned_regular_file_identity(&file)?,
                            size,
                        },
                        &path,
                        None,
                    )?;
                    if ingested.size != size {
                        anyhow::bail!("large-content file {path} changed size during ingest");
                    }
                    crate::objects::ExternalLargeContentManifestEntry {
                        path: path.clone(),
                        kind: ExternalContentManifestEntryKind::File,
                        mode: Some(mode),
                        blob_hash: None,
                        file_sha256: Some(ingested.file_sha256),
                        size: Some(ingested.size),
                        chunk_size: Some(ingested.chunk_size),
                        chunk_hashes: ingested.chunk_hashes,
                        target: None,
                    }
                };
                lillux::ensure_open_regular_file_unchanged(&file, &before)
                    .with_context(|| format!("large-content file {path} changed during capture"))?;
                directory.ensure_entry_observation(entry).with_context(|| {
                    format!("large-content file {path} changed namespace binding during capture")
                })?;
                state.entries.push(manifest_entry);
            }
            lillux::PinnedEntryType::Symlink => {
                let target = directory
                    .read_symlink_target(
                        OsStr::new(&name),
                        crate::objects::MAX_SYMLINK_TARGET_BYTES as usize,
                    )?
                    .ok_or_else(|| anyhow::anyhow!("large-content symlink {path} vanished"))?;
                if target.is_empty() || target.contains(&0) {
                    anyhow::bail!("large-content symlink {path} has an invalid target");
                }
                crate::objects::validate_internal_symlink_target(&path, &target)?;
                let inline = String::from_utf8(target).map_err(|_| {
                    anyhow::anyhow!("large-content symlink {path} has a non-UTF-8 target")
                })?;
                state
                    .entries
                    .push(crate::objects::ExternalLargeContentManifestEntry {
                        path,
                        kind: ExternalContentManifestEntryKind::Symlink,
                        mode: None,
                        blob_hash: None,
                        file_sha256: None,
                        size: None,
                        chunk_size: None,
                        chunk_hashes: Vec::new(),
                        target: Some(inline),
                    });
            }
            other => anyhow::bail!(
                "large-content entry {path} is {other:?}; only files, directories, and symlinks are supported"
            ),
        }
    }
    let final_limit = state
        .remaining_namespace_entries
        .checked_add(initial_namespace_entries)
        .ok_or_else(|| anyhow::anyhow!("large-content entry bound overflow"))?;
    if admitted_large_directory_entries(directory, prefix, policy, final_limit)?.0
        != initial_entries
    {
        anyhow::bail!("large-content directory {prefix:?} changed during capture");
    }
    Ok(())
}

#[cfg(unix)]
fn admitted_large_directory_entries(
    directory: &lillux::PinnedDirectory,
    prefix: &str,
    policy: &LargeContentCapturePolicy<'_>,
    max_observed_entries: usize,
) -> anyhow::Result<(Vec<lillux::PinnedDirectoryEntryMetadata>, usize)> {
    let mut admitted = Vec::new();
    let observed = directory.entries_no_follow_bounded(max_observed_entries)?;
    let observed_count = observed.len();
    for entry in observed {
        let name = entry
            .name
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("large-content path under {prefix:?} is not UTF-8"))?;
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        crate::objects::validate_canonical_project_relative_path(&path)?;
        if !policy.excludes(&path) {
            admitted.push(entry);
        }
    }
    Ok((admitted, observed_count))
}

#[cfg(unix)]
pub fn capture_tree(
    root: &lillux::PinnedDirectory,
    authored_excludes: &[String],
    policy: &ExternalCapturePolicy<'_>,
    budget: &mut LaunchCaptureBudget,
    sink: &mut dyn ExternalContentBlobSink,
) -> anyhow::Result<ExternalContentManifestObject> {
    capture_tree_selected(root, Some((authored_excludes, policy)), budget, sink)
}

/// Capture an already-exact private realization into a caller-owned sink.
/// No authored or policy exclusions apply: every ambient entry affects the
/// result, and the caller supplies an explicit aggregate bound. A durable
/// publisher must protect the resulting CAS closure before using it as source
/// authority; this function alone does not publish testimony.
#[cfg(unix)]
pub fn capture_tree_exact(
    root: &lillux::PinnedDirectory,
    budget: &mut LaunchCaptureBudget,
    sink: &mut dyn ExternalContentBlobSink,
) -> anyhow::Result<ExternalContentManifestObject> {
    capture_tree_selected(root, None, budget, sink)
}

/// Observe every entry beneath an already-pinned exact realization. Unlike
/// source capture, this applies no authored, policy, or publisher exclusions:
/// an ambient entry in a supposedly exact realization must change its identity
/// rather than disappear from verification.
#[cfg(unix)]
pub fn observe_external_content_tree_exact(
    root: &lillux::PinnedDirectory,
) -> anyhow::Result<ExternalContentManifestObject> {
    let mut budget = LaunchCaptureBudget::at_format_ceilings();
    let mut sink = DigestOnlyExternalContentSink;
    capture_tree_exact(root, &mut budget, &mut sink)
}

/// Answer a tree over a declared entry or depth limit with the typed code
/// that names the limit. The limit's value and where the walk stopped go to
/// the node log; the caller gets a fixed text.
pub fn typed_limit_refusal(error: anyhow::Error) -> anyhow::Error {
    use lillux::traversal_limit::{DirectoryLimit, DirectoryLimitExceeded};
    let Some(limit) = DirectoryLimitExceeded::in_chain(&error) else {
        return error;
    };
    tracing::warn!(
        limit = ?limit.limit,
        value = limit.value,
        at = limit.at.as_deref().unwrap_or(""),
        "external content tree is over a declared limit"
    );
    match limit.limit {
        DirectoryLimit::EntryCount => {
            crate::caller_refusal::EXTERNAL_CONTENT_ENTRY_LIMIT_EXCEEDED.into_error()
        }
        DirectoryLimit::Depth => {
            crate::caller_refusal::EXTERNAL_CONTENT_DEPTH_LIMIT_EXCEEDED.into_error()
        }
    }
}

#[cfg(unix)]
fn capture_tree_selected(
    root: &lillux::PinnedDirectory,
    selection: Option<(&[String], &ExternalCapturePolicy<'_>)>,
    budget: &mut LaunchCaptureBudget,
    sink: &mut dyn ExternalContentBlobSink,
) -> anyhow::Result<ExternalContentManifestObject> {
    capture_tree_untyped(root, selection, budget, sink).map_err(typed_limit_refusal)
}

#[cfg(unix)]
fn capture_tree_untyped(
    root: &lillux::PinnedDirectory,
    selection: Option<(&[String], &ExternalCapturePolicy<'_>)>,
    budget: &mut LaunchCaptureBudget,
    sink: &mut dyn ExternalContentBlobSink,
) -> anyhow::Result<ExternalContentManifestObject> {
    let mut entries = Vec::new();
    let mut declaration_entries = 0usize;
    let mut declaration_bytes = 0u64;
    let mut total_bytes = 0u64;
    capture_directory(
        root,
        "",
        0,
        selection,
        budget,
        sink,
        &mut entries,
        &mut declaration_entries,
        &mut declaration_bytes,
        &mut total_bytes,
    )?;
    entries.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    let manifest = ExternalContentManifestObject {
        schema: crate::objects::EXTERNAL_CONTENT_TREE_SCHEMA.to_owned(),
        kind: crate::objects::EXTERNAL_CONTENT_MANIFEST_KIND.to_owned(),
        entry_count: entries.len(),
        entries,
        total_bytes,
    };
    manifest.validate()?;
    content_tier::ensure_manifest_within(&manifest, budget.max_manifest_bytes)?;
    Ok(manifest)
}

#[cfg(unix)]
pub fn capture_file_at(
    parent: &lillux::PinnedDirectory,
    name: &OsStr,
    display_path: &str,
    budget: &mut LaunchCaptureBudget,
    sink: &mut dyn ExternalContentBlobSink,
) -> anyhow::Result<ExternalContentManifestObject> {
    let entry = parent
        .entry_no_follow(name)?
        .ok_or_else(|| anyhow::anyhow!("external content file {display_path} is unavailable"))?;
    if entry.entry_type != lillux::PinnedEntryType::Regular {
        anyhow::bail!("external content file {display_path} is not regular");
    }
    let file = parent
        .open_regular(name, false)?
        .ok_or_else(|| anyhow::anyhow!("external content file {display_path} is unavailable"))?;
    parent.ensure_open_regular_same_mount(&file)?;
    let before = lillux::observe_open_regular_file(&file)
        .with_context(|| format!("inspect external content file {display_path}"))?;
    if !before.matches_directory_entry(&entry) {
        anyhow::bail!("external content file {display_path} changed before capture");
    }
    let size = before.size();
    budget.ensure_file_bytes(size, display_path)?;
    budget.charge_entry()?;
    budget.charge_bytes(size)?;
    let mode = before.portable_mode()?;
    let (blob_hash, stored_size) = sink.store_file(file.try_clone()?, display_path, size)?;
    lillux::ensure_open_regular_file_unchanged(&file, &before)
        .with_context(|| format!("external content file {display_path} changed during capture"))?;
    parent.ensure_entry_observation(&entry).with_context(|| {
        format!("external content file {display_path} changed namespace binding during capture")
    })?;
    if stored_size != size {
        anyhow::bail!("external content file {display_path} changed size during capture");
    }
    let manifest = single_file_manifest_from_verified_blob(&blob_hash, size, mode)?;
    content_tier::ensure_manifest_within(&manifest, budget.max_manifest_bytes)?;
    Ok(manifest)
}

#[cfg(unix)]
fn capture_directory(
    directory: &lillux::PinnedDirectory,
    prefix: &str,
    depth: usize,
    selection: Option<(&[String], &ExternalCapturePolicy<'_>)>,
    budget: &mut LaunchCaptureBudget,
    sink: &mut dyn ExternalContentBlobSink,
    entries: &mut Vec<crate::objects::ExternalContentManifestEntry>,
    declaration_entries: &mut usize,
    declaration_bytes: &mut u64,
    total_bytes: &mut u64,
) -> anyhow::Result<()> {
    budget.ensure_depth(depth, prefix)?;
    let (initial_entries, initial_observed_entries) = admitted_directory_entries(
        directory,
        prefix,
        selection,
        budget.remaining_observed_entries,
    )?;
    budget.charge_observed_entries(initial_observed_entries)?;
    for entry in &initial_entries {
        let name = entry
            .name
            .to_str()
            .ok_or_else(|| {
                anyhow::anyhow!("external content entry under {prefix:?} is not valid UTF-8")
            })?
            .to_owned();
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        crate::objects::validate_canonical_project_relative_path(&path)?;
        directory
            .ensure_entry_same_mount(entry)
            .with_context(|| format!("external content entry {path} crosses the declared mount"))?;
        *declaration_entries = declaration_entries
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("external content entry count overflow"))?;
        if *declaration_entries > MAX_CAPTURE_ENTRIES {
            anyhow::bail!("external content declaration exceeds {MAX_CAPTURE_ENTRIES} entries");
        }
        budget.charge_entry()?;
        match entry.entry_type {
            lillux::PinnedEntryType::Directory => {
                entries.push(crate::objects::ExternalContentManifestEntry {
                    path: path.clone(),
                    kind: ExternalContentManifestEntryKind::Dir,
                    mode: None,
                    blob_hash: None,
                    size: None,
                    target: None,
                });
                let child = directory
                    .open_child_directory(OsStr::new(&name))?
                    .ok_or_else(|| anyhow::anyhow!("external content directory {path} vanished"))?;
                directory.ensure_open_child_same_mount(&child)?;
                if !child.matches_entry_metadata(entry)? {
                    anyhow::bail!("external content directory {path} changed during capture");
                }
                capture_directory(
                    &child,
                    &path,
                    depth + 1,
                    selection,
                    budget,
                    sink,
                    entries,
                    declaration_entries,
                    declaration_bytes,
                    total_bytes,
                )?;
            }
            lillux::PinnedEntryType::Regular => {
                let file = directory
                    .open_regular(OsStr::new(&name), false)?
                    .ok_or_else(|| anyhow::anyhow!("external content file {path} vanished"))?;
                directory.ensure_open_regular_same_mount(&file)?;
                let before = lillux::observe_open_regular_file(&file)
                    .with_context(|| format!("inspect external content file {path}"))?;
                if !before.matches_directory_entry(entry) {
                    anyhow::bail!("external content file {path} changed inode during capture");
                }
                let size = before.size();
                budget.ensure_file_bytes(size, &path)?;
                *declaration_bytes = declaration_bytes
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("external content byte count overflow"))?;
                if *declaration_bytes > MAX_CAPTURE_BYTES {
                    anyhow::bail!("external content declaration exceeds {MAX_CAPTURE_BYTES} bytes");
                }
                budget.charge_bytes(size)?;
                *total_bytes = total_bytes
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("external content total byte count overflow"))?;
                let mode = before.portable_mode()?;
                let (blob_hash, stored_size) = sink.store_file(file.try_clone()?, &path, size)?;
                lillux::ensure_open_regular_file_unchanged(&file, &before).with_context(|| {
                    format!("external content file {path} changed during capture")
                })?;
                if stored_size != size {
                    anyhow::bail!("external content file {path} changed size during capture");
                }
                entries.push(crate::objects::ExternalContentManifestEntry {
                    path,
                    kind: ExternalContentManifestEntryKind::File,
                    mode: Some(mode),
                    blob_hash: Some(blob_hash),
                    size: Some(size),
                    target: None,
                });
            }
            lillux::PinnedEntryType::Symlink => {
                let target = directory
                    .read_symlink_target(
                        OsStr::new(&name),
                        crate::objects::MAX_SYMLINK_TARGET_BYTES as usize,
                    )?
                    .ok_or_else(|| anyhow::anyhow!("external content symlink {path} vanished"))?;
                if target.is_empty() || target.contains(&0) {
                    anyhow::bail!("external content symlink {path} has an invalid target");
                }
                crate::objects::validate_internal_symlink_target(&path, &target)?;
                let inline = String::from_utf8(target).map_err(|_| {
                    anyhow::anyhow!("external content symlink {path} has a non-UTF-8 target")
                })?;
                entries.push(crate::objects::ExternalContentManifestEntry {
                    path,
                    kind: ExternalContentManifestEntryKind::Symlink,
                    mode: None,
                    blob_hash: None,
                    size: None,
                    target: Some(inline),
                });
            }
            other => anyhow::bail!(
                "external content entry {path} is {other:?}; only files, directories, and symlinks are supported"
            ),
        }
    }
    let final_limit = budget
        .remaining_observed_entries
        .checked_add(initial_observed_entries)
        .ok_or_else(|| anyhow::anyhow!("external content observed-entry bound overflow"))?;
    if admitted_directory_entries(directory, prefix, selection, final_limit)?.0 != initial_entries {
        anyhow::bail!("external content directory {prefix:?} changed during capture");
    }
    Ok(())
}

fn admitted_directory_entries(
    directory: &lillux::PinnedDirectory,
    prefix: &str,
    selection: Option<(&[String], &ExternalCapturePolicy<'_>)>,
    max_observed_entries: usize,
) -> anyhow::Result<(Vec<lillux::PinnedDirectoryEntryMetadata>, usize)> {
    let observed = directory.entries_no_follow_bounded(max_observed_entries)?;
    let observed_count = observed.len();
    let admitted = observed
        .into_iter()
        .filter_map(|entry| {
            let name = match entry.name.to_str() {
                Some(name) => name,
                None => {
                    return Some(Err(anyhow::anyhow!(
                        "external content entry under {prefix:?} is not valid UTF-8"
                    )));
                }
            };
            let path = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            if let Some((authored_excludes, policy)) = selection
                && (author_excluded(name, authored_excludes) || policy.excludes(&path))
            {
                return None;
            }
            Some(Ok(entry))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok((admitted, observed_count))
}

fn author_excluded(name: &str, excludes: &[String]) -> bool {
    excludes
        .iter()
        .any(|pattern| match pattern.strip_prefix('*') {
            Some(suffix) => name.ends_with(suffix),
            None => name == pattern,
        })
}

impl VerifiedExternalContentClosure {
    pub fn load(cas: &lillux::CasStore, manifest_hash: &str) -> anyhow::Result<Self> {
        let value = crate::object_closure::load_exact_cas_object_with_cas(
            cas,
            manifest_hash,
            MAX_LARGE_CONTENT_MANIFEST_BYTES as u64,
        )
        .with_context(|| format!("load external content manifest {manifest_hash}"))?;
        let manifest = ExternalContentManifestObject::from_value(&value)?;
        let mut verified_blob_sizes = BTreeMap::new();

        for entry in &manifest.entries {
            let (hash, expected_size) = match entry.kind {
                ExternalContentManifestEntryKind::File => (
                    entry
                        .blob_hash
                        .as_deref()
                        .expect("validated file entry has blob hash"),
                    entry.size,
                ),
                ExternalContentManifestEntryKind::Symlink => continue,
                ExternalContentManifestEntryKind::Dir => continue,
            };
            // Hash the blob through a stream: verification keeps nothing in
            // memory, so a blob the owner's figure allows to be large costs no
            // allocation.
            let size = verify_cas_blob_streaming(cas, hash).with_context(|| {
                format!(
                    "load external content blob {hash} for manifest entry {}",
                    entry.path
                )
            })?;
            if let Some(expected_size) = expected_size
                && size != expected_size
            {
                anyhow::bail!(
                    "external content blob {hash} for {} has size {size}, expected {expected_size}",
                    entry.path
                );
            }
            verified_blob_sizes.insert(hash.to_string(), size);
        }

        Ok(Self {
            manifest_hash: manifest_hash.to_string(),
            manifest,
            verified_blob_sizes,
        })
    }

    pub fn manifest_hash(&self) -> &str {
        &self.manifest_hash
    }

    pub fn manifest(&self) -> &ExternalContentManifestObject {
        &self.manifest
    }

    pub fn verified_blob_sizes(&self) -> &BTreeMap<String, u64> {
        &self.verified_blob_sizes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cas() -> (tempfile::TempDir, lillux::CasStore) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cas");
        std::fs::create_dir_all(&root).unwrap();
        (dir, lillux::CasStore::new(root))
    }

    fn file_entry(
        path: &str,
        blob_hash: &str,
        size: u64,
    ) -> crate::objects::ExternalContentManifestEntry {
        crate::objects::ExternalContentManifestEntry {
            path: path.to_string(),
            kind: ExternalContentManifestEntryKind::File,
            mode: Some(0o644),
            blob_hash: Some(blob_hash.to_string()),
            size: Some(size),
            target: None,
        }
    }

    fn manifest(
        entries: Vec<crate::objects::ExternalContentManifestEntry>,
        total_bytes: u64,
    ) -> ExternalContentManifestObject {
        ExternalContentManifestObject {
            schema: crate::objects::EXTERNAL_CONTENT_TREE_SCHEMA.to_string(),
            kind: crate::objects::EXTERNAL_CONTENT_MANIFEST_KIND.to_string(),
            entry_count: entries.len(),
            entries,
            total_bytes,
        }
    }

    #[cfg(unix)]
    #[test]
    fn optional_large_tree_preserves_present_but_canonically_empty_root() {
        struct EmptySink;
        impl ExternalLargeContentSink for EmptySink {
            fn store_large_file(
                &mut self,
                _: std::fs::File,
                _: crate::large_object_store::PinnedLargeObjectSourceIdentity,
                _: &str,
                _: Option<&str>,
            ) -> anyhow::Result<crate::large_object_store::IngestedLargeObject> {
                unreachable!("empty root cannot store a large file")
            }

            fn store_content_file(
                &mut self,
                _: std::fs::File,
                _: &str,
                _: u64,
            ) -> anyhow::Result<(String, u64)> {
                unreachable!("empty root cannot store a content file")
            }
        }

        let root = tempfile::tempdir().unwrap();
        let pinned = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        let ignore = crate::ignore::IgnoreMatcher::from_config(&crate::ignore::IgnoreConfig {
            patterns: Vec::new(),
        })
        .unwrap();
        let policy = LargeContentCapturePolicy::new(
            "products/runtime".to_owned(),
            &ignore,
            LargeContentCaptureBounds {
                max_entries: 8,
                max_depth: 4,
                max_file_bytes: 1_024,
                max_total_bytes: 4_096,
                max_blob_file_bytes: 32 * 1024 * 1024,
                max_manifest_bytes: crate::MAX_CAPTURE_MANIFEST_BYTES,
            },
        )
        .unwrap();
        assert!(
            capture_large_tree_optional(&pinned, &policy, &mut EmptySink)
                .unwrap()
                .is_none()
        );
        assert!(capture_large_tree(&pinned, &policy, &mut EmptySink).is_err());
    }

    #[test]
    fn a_stored_manifest_closure_round_trips_from_cas() {
        let (_dir, cas) = temp_cas();
        let alpha = cas.store_blob(b"alpha bytes").unwrap();
        let omega = cas.store_blob(b"omega").unwrap();
        let stored = manifest(
            vec![
                file_entry("alpha.txt", &alpha, 11),
                file_entry("omega.txt", &omega, 5),
            ],
            16,
        );
        let hash = cas
            .store_object(&serde_json::to_value(&stored).unwrap())
            .unwrap();

        let closure = VerifiedExternalContentClosure::load(&cas, &hash).unwrap();
        assert_eq!(closure.manifest_hash(), hash);
        assert_eq!(closure.manifest(), &stored);
        assert_eq!(closure.verified_blob_sizes().get(&alpha), Some(&11));
        assert_eq!(closure.verified_blob_sizes().get(&omega), Some(&5));
    }

    #[test]
    fn closure_load_refuses_missing_and_lying_payloads() {
        let (_dir, cas) = temp_cas();

        // A manifest naming a blob CAS does not hold is unavailable, never
        // partially verified.
        let absent = manifest(vec![file_entry("ghost.txt", &"f".repeat(64), 3)], 3);
        let hash = cas
            .store_object(&serde_json::to_value(&absent).unwrap())
            .unwrap();
        let error = VerifiedExternalContentClosure::load(&cas, &hash).unwrap_err();
        assert!(format!("{error:#}").contains("ghost.txt"), "got {error:#}");

        // A manifest asserting a size its blob does not have is a lie about
        // executable identity, not a tolerable drift.
        let blob = cas.store_blob(b"12345").unwrap();
        let lying = manifest(vec![file_entry("short.txt", &blob, 6)], 6);
        let hash = cas
            .store_object(&serde_json::to_value(&lying).unwrap())
            .unwrap();
        let error = VerifiedExternalContentClosure::load(&cas, &hash).unwrap_err();
        assert!(format!("{error:#}").contains("expected 6"), "got {error:#}");
    }

    #[test]
    fn node_narrowed_capture_budget_is_enforced_exactly() {
        let mut budget = LaunchCaptureBudget::bounded(2, 1, 4, 5).unwrap();
        budget.ensure_depth(1, "nested").unwrap();
        let depth_error = budget.ensure_depth(2, "too/deep").unwrap_err();
        assert_eq!(
            lillux::traversal_limit::DirectoryLimitExceeded::in_chain(&depth_error)
                .map(|limit| (limit.limit, limit.value)),
            Some((lillux::traversal_limit::DirectoryLimit::Depth, 2))
        );
        budget.ensure_file_bytes(4, "four.bin").unwrap();
        assert!(budget.ensure_file_bytes(5, "five.bin").is_err());
        budget.charge_entry().unwrap();
        let entry_error = budget.charge_entry().unwrap_err();
        assert_eq!(
            lillux::traversal_limit::DirectoryLimitExceeded::in_chain(&entry_error)
                .map(|limit| (limit.limit, limit.value)),
            Some((lillux::traversal_limit::DirectoryLimit::EntryCount, 1))
        );
        budget.charge_bytes(5).unwrap();
        let byte_error = budget.charge_bytes(1).unwrap_err().to_string();
        assert!(byte_error.contains("5 aggregate bytes"));
    }

    #[test]
    fn a_blob_above_the_old_ordinary_size_verifies_by_streaming() {
        // A raised `content_tier.max_file_bytes` stores blobs past the old
        // 32 MiB on purpose; the closure verifies them without reading the
        // blob into memory, and a corrupted copy is still refused.
        let (_dir, cas) = temp_cas();
        let bytes = vec![5u8; 33 * 1024 * 1024];
        let blob = cas.store_blob(&bytes).unwrap();
        let size = bytes.len() as u64;
        let object = manifest(vec![file_entry("big.bin", &blob, size)], size);
        let hash = cas
            .store_object(&serde_json::to_value(&object).unwrap())
            .unwrap();
        let closure = VerifiedExternalContentClosure::load(&cas, &hash).unwrap();
        assert_eq!(closure.verified_blob_sizes()[&blob], size);
        assert_eq!(verify_cas_blob_streaming(&cas, &blob).unwrap(), size);
        assert!(verify_cas_blob_streaming(&cas, &"0".repeat(64)).is_err());
    }

    #[test]
    fn a_refusal_the_nodes_tier_caused_names_the_policy_field() {
        let mut budget = LaunchCaptureBudget::bounded(2, 1, 4, 5)
            .unwrap()
            .naming_bound_fields(
                Some("content_tier.max_file_bytes"),
                Some("content_tier.max_total_bytes"),
            );
        let file = budget.ensure_file_bytes(5, "five.bin").unwrap_err();
        assert!(format!("{file:#}").contains("(content_tier.max_file_bytes)"));
        budget.charge_bytes(5).unwrap();
        let total = budget.charge_bytes(1).unwrap_err();
        assert!(format!("{total:#}").contains("(content_tier.max_total_bytes)"));
    }

    #[cfg(unix)]
    #[test]
    fn verified_file_blob_shape_matches_descriptor_relative_capture() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("owner");
        std::fs::write(&path, b"exact-owner").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
        let pinned = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        let mut budget = LaunchCaptureBudget::at_format_ceilings();
        let mut sink = DigestOnlyExternalContentSink;
        let captured = capture_file_at(
            &pinned,
            OsStr::new("owner"),
            "owner",
            &mut budget,
            &mut sink,
        )
        .unwrap();
        let synthesized = single_file_manifest_from_verified_blob(
            &lillux::sha256_hex(b"exact-owner"),
            b"exact-owner".len() as u64,
            0o755,
        )
        .unwrap();
        assert_eq!(captured, synthesized);
        assert!(single_file_manifest_from_verified_blob("bad", 11, 0o755).is_err());
        assert!(
            single_file_manifest_from_verified_blob(&lillux::sha256_hex(b""), 0, 0o755).is_ok()
        );
        assert!(single_file_manifest_from_verified_blob(
            &lillux::sha256_hex(b"exact-owner"),
            11,
            0o777,
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn digest_only_observation_matches_the_canonical_cas_object_hash() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("alpha.txt"), b"alpha").unwrap();
        let pinned = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        let ignore = crate::ignore::IgnoreMatcher::from_config(&crate::ignore::IgnoreConfig {
            patterns: Vec::new(),
        })
        .unwrap();
        let policy = ExternalCapturePolicy::new("fixture".to_owned(), &ignore).unwrap();
        let mut budget = LaunchCaptureBudget::at_format_ceilings();
        let mut sink = DigestOnlyExternalContentSink;
        let observed = capture_tree(&pinned, &[], &policy, &mut budget, &mut sink).unwrap();
        let observed_hash = external_content_manifest_digest(&observed).unwrap();

        let (_cas_root, cas) = temp_cas();
        let cas_hash = cas
            .store_object(&serde_json::to_value(&observed).unwrap())
            .unwrap();
        assert_eq!(observed_hash, cas_hash);
    }

    #[cfg(unix)]
    #[test]
    fn ignored_python_cache_does_not_move_the_observed_manifest() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("module.py"), b"VALUE = 1\n").unwrap();
        let ignore = crate::ignore::IgnoreMatcher::from_config(&crate::ignore::IgnoreConfig {
            patterns: vec!["__pycache__/".to_owned(), "*.pyc".to_owned()],
        })
        .unwrap();
        let policy = ExternalCapturePolicy::new("fixture".to_owned(), &ignore).unwrap();
        let observe = || {
            let pinned = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
            let mut budget = LaunchCaptureBudget::at_format_ceilings();
            let mut sink = DigestOnlyExternalContentSink;
            let manifest = capture_tree(&pinned, &[], &policy, &mut budget, &mut sink).unwrap();
            external_content_manifest_digest(&manifest).unwrap()
        };
        let before = observe();
        std::fs::create_dir(root.path().join("__pycache__")).unwrap();
        std::fs::write(root.path().join("__pycache__/module.pyc"), b"ambient").unwrap();
        assert_eq!(observe(), before);
    }

    #[cfg(unix)]
    #[test]
    fn exact_realization_observation_includes_normally_excluded_ambient_entries() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("module.py"), b"VALUE = 1\n").unwrap();
        let pinned = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        let before = observe_external_content_tree_exact(&pinned).unwrap();

        std::fs::create_dir(root.path().join("__pycache__")).unwrap();
        std::fs::write(root.path().join("__pycache__/module.pyc"), b"ambient").unwrap();
        let after = observe_external_content_tree_exact(&pinned).unwrap();

        assert_ne!(
            external_content_manifest_digest(&before).unwrap(),
            external_content_manifest_digest(&after).unwrap()
        );
        assert!(
            after
                .entries
                .iter()
                .any(|entry| entry.path == "__pycache__/module.pyc")
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_exact_capture_matches_observation_and_refuses_ambient_overflow() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("owner"), b"exact").unwrap();
        let pinned = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        let expected = observe_external_content_tree_exact(&pinned).unwrap();
        let mut budget = LaunchCaptureBudget::bounded(3, 2, 16, 16).unwrap();
        let mut sink = DigestOnlyExternalContentSink;
        let captured = capture_tree_exact(&pinned, &mut budget, &mut sink).unwrap();
        assert_eq!(captured, expected);

        std::fs::write(root.path().join("ambient"), b"entry").unwrap();
        std::fs::write(root.path().join("overflow"), b"entry").unwrap();
        let mut budget = LaunchCaptureBudget::bounded(3, 2, 16, 16).unwrap();
        assert!(capture_tree_exact(&pinned, &mut budget, &mut sink).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn ignored_entries_still_consume_the_raw_namespace_budget() {
        let root = tempfile::tempdir().unwrap();
        for name in ["one.tmp", "two.tmp", "three.tmp"] {
            std::fs::write(root.path().join(name), b"ignored").unwrap();
        }
        let pinned = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        let ignore = crate::ignore::IgnoreMatcher::from_config(&crate::ignore::IgnoreConfig {
            patterns: Vec::new(),
        })
        .unwrap();
        let policy = ExternalCapturePolicy::new("fixture".to_owned(), &ignore).unwrap();
        let mut budget = LaunchCaptureBudget::bounded(8, 2, 1024, 2048).unwrap();
        let mut sink = DigestOnlyExternalContentSink;
        let error = capture_tree(
            &pinned,
            &["*.tmp".to_owned()],
            &policy,
            &mut budget,
            &mut sink,
        )
        .unwrap_err();
        assert_eq!(
            crate::caller_refusal::CallerRefusal::in_chain(&error),
            Some(&crate::caller_refusal::EXTERNAL_CONTENT_ENTRY_LIMIT_EXCEEDED),
            "{error:#}"
        );
    }

    #[test]
    fn capture_locators_cannot_skip_excluded_ancestors_in_either_tier() {
        let bounds = LargeContentCaptureBounds {
            max_depth: 8,
            max_entries: 32,
            max_file_bytes: 1024,
            max_total_bytes: 4096,
            max_blob_file_bytes: 32 * 1024 * 1024,
            max_manifest_bytes: crate::MAX_CAPTURE_MANIFEST_BYTES,
        };
        for patterns in [
            vec!["private".to_owned()],
            vec!["priv*".to_owned()],
            vec!["private/".to_owned()],
            vec!["/products/private/".to_owned()],
        ] {
            let configured =
                crate::ignore::IgnoreMatcher::from_config(&crate::ignore::IgnoreConfig {
                    patterns,
                })
                .unwrap();
            for path in ["products/private/bin", "products/private/missing/member"] {
                assert!(ExternalCapturePolicy::new(path.to_owned(), &configured).is_err());
                assert!(
                    LargeContentCapturePolicy::new(path.to_owned(), &configured, bounds).is_err()
                );
            }
            // Do not expand an exclusion into an unrelated sibling namespace.
            let adjacent = "products/public/bin".to_owned();
            assert!(ExternalCapturePolicy::new(adjacent.clone(), &configured).is_ok());
            assert!(LargeContentCapturePolicy::new(adjacent, &configured, bounds).is_ok());
        }
    }

    #[test]
    fn both_capture_tiers_apply_the_complete_non_bypassable_floor() {
        let configured = crate::ignore::IgnoreMatcher::from_config(&crate::ignore::IgnoreConfig {
            patterns: Vec::new(),
        })
        .unwrap();
        let bounds = LargeContentCaptureBounds {
            max_depth: 8,
            max_entries: 32,
            max_file_bytes: 1024,
            max_total_bytes: 4096,
            max_blob_file_bytes: 32 * 1024 * 1024,
            max_manifest_bytes: crate::MAX_CAPTURE_MANIFEST_BYTES,
        };
        for path in [
            ".ryeos/node/vault",
            ".ryeos/config/keys/signing",
            ".ryeos-pull-staging-fixture",
        ] {
            assert!(
                ExternalCapturePolicy::new(path.to_owned(), &configured).is_err(),
                "content capture admitted {path}"
            );
            assert!(
                LargeContentCapturePolicy::new(path.to_owned(), &configured, bounds).is_err(),
                "large-content capture admitted {path}"
            );
        }
        let identity = crate::project_sync::durable_content_capture_floor_rules();
        assert!(
            identity
                .iter()
                .any(|rule| rule.contains(".ryeos/node/vault"))
        );
        assert!(
            identity
                .iter()
                .any(|rule| rule.contains(".ryeos-pull-staging-*"))
        );
    }
}
