//! Controller-side inventory and streaming of one exact guest package.
//!
//! This does not select project paths or contact a provider. The caller owns
//! an unpublished private writer, an operation deadline, and the eventual
//! exact retained upload digest. On any error it must discard the partial
//! writer; a successful stream alone is not an activation receipt.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use ryeos_external_execution_contract::staging_package::{
    GUEST_STAGING_PACKAGE_SCHEMA, GuestStagingEntry, GuestStagingExpected,
    GuestStagingPackageManifest, GuestStagingStreamWriter, MAX_GUEST_STAGING_ENTRIES,
};
use ryeos_external_execution_contract::{GuestMountContentAuthority, GuestMountKind};

use crate::guest_inputs::ExternalGuestInputAuthority;
use crate::{
    guest_content::recheck_staged_guest_content,
    guest_staging::{GUEST_PACKAGE_PREFIX, stage_uploaded_guest_package},
};

/// Private, locally preflighted package. Delivery must still stream the exact
/// pinned inode under `bytes`/`sha256`; neither this value nor a provider
/// acknowledgement is a guest Ready claim.
pub struct PreparedGuestPackage {
    parent: lillux::PinnedDirectory,
    name: OsString,
    root: lillux::PinnedDirectory,
    payload: lillux::PinnedRegularFile,
    manifest: GuestStagingPackageManifest,
    manifest_sha256: String,
    bytes: u64,
    sha256: String,
    discarded: bool,
}

impl PreparedGuestPackage {
    pub fn payload(&self) -> &lillux::PinnedRegularFile {
        &self.payload
    }

    pub fn manifest(&self) -> &GuestStagingPackageManifest {
        &self.manifest
    }

    /// Digest of the canonical inventory that the guest must re-import.
    /// This is distinct from the framed payload digest. The eventual durable
    /// activation must bind both so neither a changed inventory nor changed
    /// file bytes can silently substitute for the prepared package.
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Register the exact prepared inode for adapter delivery. The adapter
    /// must stream it under `bytes` and `sha256` and finish its stable reader;
    /// this does not authorize a pathname reopen. This descriptor can be
    /// requested more than once: durable activation, not this getter, must
    /// prevent a second provider upload after uncertain contact.
    pub fn delivery_descriptor(&self) -> Result<lillux::InheritedDescriptorAuthority> {
        let observation = self.payload.observation()?;
        ensure!(
            observation.size() == self.bytes
                && self.payload.digest_stable_exact(&observation)? == self.sha256,
            "prepared guest package changed before descriptor handoff"
        );
        self.payload.inherited_descriptor_authority()
    }

    /// Remove the exact private package generation after delivery settles.
    pub fn discard(mut self) -> Result<()> {
        remove_private_package(&self.parent, &self.name, &self.root)?;
        self.discarded = true;
        Ok(())
    }
}

impl Drop for PreparedGuestPackage {
    fn drop(&mut self) {
        if !self.discarded {
            // A failed early activation path must not retain a private copy of
            // the bootstrap secret. Explicit discard still reports failures;
            // Drop is only the final best-effort guard for error/unwind paths.
            let _ = remove_private_package(&self.parent, &self.name, &self.root);
        }
    }
}

/// Materialize, pin, re-import, and verify the final package before any
/// provider contact. A drifted product/source tree cannot leak through an
/// upload that would only be rejected later by the guest.
pub fn prepare_private_guest_package(
    parent: &lillux::PinnedDirectory,
    inputs: &ExternalGuestInputAuthority,
    bootstrap: &lillux::InheritedDescriptorAuthority,
    supervisor: &lillux::InheritedDescriptorAuthority,
    launcher: &lillux::InheritedDescriptorAuthority,
    expected: &GuestStagingExpected<'_>,
    deadline: lillux::time::MonotonicDeadline,
) -> Result<PreparedGuestPackage> {
    parent
        .require_owner_private_directory()
        .context("guest package parent")?;
    let owner = parent
        .try_clone()
        .context("retain the guest package parent")?;
    let (name, root) = parent
        .create_unique_child(GUEST_PACKAGE_PREFIX, 0o700)
        .context("create the private guest package directory")?;
    let result = (|| {
        root.require_owner_private_directory()?;
        let output = root
            .open_regular_create(OsStr::new("payload"), true, true, 0o600)
            .context("create the guest package payload")?;
        let (output, manifest) = write_guest_package(
            output, inputs, bootstrap, supervisor, launcher, expected, deadline,
        )?;
        lillux::set_open_regular_file_mode(&output, 0o400)?;
        output
            .sync_all()
            .context("sync the guest package payload")?;
        drop(output);
        root.sync_tree_bounded(lillux::DirectoryTraversalBudget::new(1, 1))
            .context("sync the guest package directory")?;
        let payload = root
            .open_pinned_regular(OsStr::new("payload"), false)?
            .context("private guest package disappeared")?;
        let observation = payload.observation()?;
        let bytes = observation.size();
        ensure!(
            bytes <= manifest.framed_bytes_bound()? && bytes <= expected.maximum_framed_bytes,
            "private guest package length exceeds its bound"
        );
        let sha256 = payload.digest_stable_exact(&observation)?;
        require_time(deadline)?;
        let stage =
            stage_uploaded_guest_package(&payload, bytes, &sha256, parent, expected, deadline)?;
        let check = (|| {
            ensure!(
                stage.manifest() == &manifest,
                "local guest package import changed its inventory"
            );
            recheck_staged_guest_content(&stage, inputs.projection())
        })();
        let cleanup = stage.discard();
        if let Err(error) = cleanup {
            return Err(error.context("local guest package preflight cleanup failed"));
        }
        check?;
        require_time(deadline)?;
        let manifest_sha256 = manifest.identity_digest()?;
        Ok((payload, manifest, manifest_sha256, bytes, sha256))
    })();
    match result {
        Ok((payload, manifest, manifest_sha256, bytes, sha256)) => Ok(PreparedGuestPackage {
            parent: owner,
            name,
            root,
            payload,
            manifest,
            manifest_sha256,
            bytes,
            sha256,
            discarded: false,
        }),
        Err(error) => {
            if let Err(cleanup) = remove_private_package(&owner, &name, &root) {
                return Err(
                    error.context(format!("private guest package cleanup failed: {cleanup:#}"))
                );
            }
            Err(error)
        }
    }
}

fn remove_private_package(
    parent: &lillux::PinnedDirectory,
    name: &OsStr,
    root: &lillux::PinnedDirectory,
) -> Result<()> {
    root.remove_contents_recursive_bounded(lillux::DirectoryTraversalBudget::new(1, 1))?;
    ensure!(
        parent
            .remove_empty_child_if_same(name, root)
            .map(|receipt| receipt.is_some())?,
        "private guest package generation changed before cleanup"
    );
    Ok(())
}

enum RootSource<'a> {
    File(&'a lillux::InheritedDescriptorAuthority),
    Directory(lillux::PinnedDirectory),
}

struct DeadlineReader<'a, R> {
    inner: &'a mut R,
    deadline: lillux::time::MonotonicDeadline,
}

impl<R: Read> Read for DeadlineReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.deadline.has_elapsed() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "guest package production deadline expired",
            ));
        }
        self.inner.read(buffer)
    }
}

/// Derive and write the complete uncompressed package from exact retained
/// authorities. No file is reopened through a diagnostic or live-project
/// pathname. The writer must be private and unpublished until the caller
/// durably pins its final length and full digest.
pub(crate) fn write_guest_package<W: Write>(
    output: W,
    inputs: &ExternalGuestInputAuthority,
    bootstrap: &lillux::InheritedDescriptorAuthority,
    supervisor: &lillux::InheritedDescriptorAuthority,
    launcher: &lillux::InheritedDescriptorAuthority,
    expected: &GuestStagingExpected<'_>,
    deadline: lillux::time::MonotonicDeadline,
) -> Result<(W, GuestStagingPackageManifest)> {
    require_time(deadline)?;
    ensure!(
        inputs.projection() == expected.inputs,
        "guest package authority differs from retained activation projection"
    );
    let mut roots = BTreeMap::<String, RootSource<'_>>::new();
    let mut entries = Vec::new();
    let mut total_regular_bytes = 0_u64;

    let base = inputs
        .base_snapshot()
        .try_clone_pinned_directory(PathBuf::from("<guest-package-base>"))
        .context("retain the guest base snapshot descriptor")?;
    inventory_tree(
        &base,
        "base",
        0o700,
        false,
        InventoryMode::Exact,
        &mut entries,
        &mut total_regular_bytes,
        expected.maximum_regular_bytes,
        deadline,
    )
    .context("inventory the guest base snapshot")?;
    require_time(deadline)?;
    let measurement = ryeos_project_capture::inspect_project_snapshot_transfer(
        &base,
        &expected.inputs.base_snapshot.snapshot_hash,
    )
    .context("measure the guest base snapshot")?;
    require_time(deadline)?;
    let retained_base = &expected.inputs.base_snapshot;
    ensure!(
        measurement.closure_digest == retained_base.closure_digest
            && measurement.object_count == retained_base.object_count
            && measurement.blob_count == retained_base.blob_count
            && measurement.total_bytes == retained_base.total_bytes,
        "guest package base CAS differs from retained snapshot measurement"
    );
    roots.insert("base".into(), RootSource::Directory(base));

    for (name, authority) in [
        ("bootstrap", bootstrap),
        ("launcher", launcher),
        ("supervisor", supervisor),
    ] {
        inventory_root_file(
            authority,
            name,
            InventoryMode::Exact,
            &mut entries,
            &mut total_regular_bytes,
            expected.maximum_regular_bytes,
            deadline,
        )
        .with_context(|| format!("inventory the guest {name}"))?;
        roots.insert(name.into(), RootSource::File(authority));
    }

    if let Some(output_authority) = inputs.workspace_outputs() {
        inventory_root_file(
            output_authority,
            "workspace_outputs",
            InventoryMode::Exact,
            &mut entries,
            &mut total_regular_bytes,
            expected.maximum_regular_bytes,
            deadline,
        )?;
        roots.insert(
            "workspace_outputs".into(),
            RootSource::File(output_authority),
        );
    }

    for (index, input) in expected.inputs.inputs.iter().enumerate() {
        if matches!(
            input.content_authority,
            GuestMountContentAuthority::PrivateScratch { .. }
        ) {
            continue;
        }
        let name = format!("input-{index:02}");
        let authority = inputs
            .input(index)
            .context("retained guest input descriptor disappeared")?;
        let slot = || format!("guest {name} ({}, {:?})", input.authority_id, input.kind);
        match input.kind {
            GuestMountKind::RegularFile => {
                // The expectation is the input's normalized mode, so a file
                // root always enters as portable content.
                inventory_root_file(
                    authority,
                    &name,
                    InventoryMode::Portable,
                    &mut entries,
                    &mut total_regular_bytes,
                    expected.maximum_regular_bytes,
                    deadline,
                )
                .with_context(|| format!("inventory {}", slot()))?;
                roots.insert(name, RootSource::File(authority));
            }
            GuestMountKind::Directory => {
                let root = authority
                    .try_clone_pinned_directory(PathBuf::from(format!(
                        "<guest-package-input-{index}>"
                    )))
                    .with_context(|| format!("retain {} descriptor", slot()))?;
                let product = matches!(
                    input.content_authority,
                    GuestMountContentAuthority::ProductManifest { .. }
                );
                inventory_tree(
                    &root,
                    &name,
                    0o700,
                    product,
                    if product {
                        InventoryMode::Portable
                    } else {
                        InventoryMode::Exact
                    },
                    &mut entries,
                    &mut total_regular_bytes,
                    expected.maximum_regular_bytes,
                    deadline,
                )
                .with_context(|| format!("inventory {}", slot()))?;
                roots.insert(name, RootSource::Directory(root));
            }
        }
    }

    for (index, _) in expected.inputs.record_descriptors().enumerate() {
        let name = format!("record-{index:02}");
        let authority = inputs
            .content_record(index)
            .context("retained guest content record disappeared")?;
        inventory_root_file(
            authority,
            &name,
            InventoryMode::Exact,
            &mut entries,
            &mut total_regular_bytes,
            expected.maximum_regular_bytes,
            deadline,
        )
        .with_context(|| format!("inventory the guest {name}"))?;
        roots.insert(name, RootSource::File(authority));
    }

    entries.sort_by(|left, right| left.path().cmp(right.path()));
    let manifest = GuestStagingPackageManifest {
        schema: GUEST_STAGING_PACKAGE_SCHEMA,
        activation_request_digest: expected.activation_request_digest.into(),
        guest_input_identity: expected.inputs.identity_digest()?,
        bootstrap_sha256: expected.bootstrap_sha256.into(),
        supervisor_sha256: expected.supervisor_sha256.into(),
        launcher_sha256: expected.launcher_sha256.into(),
        total_regular_bytes,
        entries,
    };
    let framed_bound = manifest.framed_bytes_bound()?;
    ensure!(
        framed_bound <= expected.maximum_framed_bytes,
        "guest package exceeds admitted framed byte bound: framed {framed_bound}, admitted {}, regular {total_regular_bytes}, entries {}",
        expected.maximum_framed_bytes,
        manifest.entries.len()
    );
    let mut stream = GuestStagingStreamWriter::new(output, manifest.clone(), expected)?;
    while let Some(entry) = stream.next_file() {
        require_time(deadline)?;
        let GuestStagingEntry::RegularFile {
            path,
            bytes,
            sha256,
            ..
        } = entry
        else {
            unreachable!("stream writer selects only regular files")
        };
        let (root_name, relative) = path
            .split_once('/')
            .map_or((path.as_str(), None), |(root, relative)| {
                (root, Some(relative))
            });
        match roots
            .get(root_name)
            .context("guest package source disappeared")?
        {
            RootSource::File(authority) => {
                ensure!(
                    relative.is_none(),
                    "guest package descends through a file root"
                );
                let label = path.clone();
                let mut reader = authority
                    .stable_regular_reader_exact(*bytes, sha256, expected.maximum_regular_bytes)
                    .with_context(|| format!("read guest package file {label}"))?;
                stream
                    .copy_next_file(&mut DeadlineReader {
                        inner: &mut reader,
                        deadline,
                    })
                    .with_context(|| format!("copy guest package file {label}"))?;
                reader.finish()?;
            }
            RootSource::Directory(root) => {
                let label = path.clone();
                let relative = relative.context("guest package directory has no file path")?;
                let source = root
                    .open_pinned_regular_descendant(Path::new(relative), false)
                    .with_context(|| format!("open guest package file {label}"))?
                    .context("guest package source file disappeared")?;
                let mut reader = source
                    .stable_reader_exact(*bytes, sha256, expected.maximum_regular_bytes)
                    .with_context(|| format!("read guest package file {label}"))?;
                stream
                    .copy_next_file(&mut DeadlineReader {
                        inner: &mut reader,
                        deadline,
                    })
                    .with_context(|| format!("copy guest package file {label}"))?;
                reader.finish()?;
            }
        }
    }
    require_time(deadline)?;
    Ok((stream.finish()?, manifest))
}

/// How an inventoried regular file's mode enters the package.
///
/// Product content carries the portable mode its manifest declares (0644 or
/// 0755). The node's read-only store inodes (0444, or 0555 for the shared
/// executable inode) are a host storage fact, not the content's mode, so they
/// never reach the wire. Private package roots (bootstrap, supervisor,
/// launcher, records, the base transfer) keep their exact local mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InventoryMode {
    Exact,
    Portable,
}

impl InventoryMode {
    fn of(self, observation: &lillux::secure_fs::OpenRegularFileObservation) -> Result<u32> {
        match self {
            Self::Exact => observation.permission_mode(),
            Self::Portable => observation.portable_mode(),
        }
    }
}

pub(crate) fn inventory_root_file(
    authority: &lillux::InheritedDescriptorAuthority,
    path: &str,
    file_mode: InventoryMode,
    entries: &mut Vec<GuestStagingEntry>,
    total: &mut u64,
    maximum_regular_bytes: u64,
    deadline: lillux::time::MonotonicDeadline,
) -> Result<()> {
    require_time(deadline)?;
    let observation = authority.regular_file_observation()?;
    require_size_budget(*total, observation.size(), maximum_regular_bytes)?;
    let mode = file_mode.of(&observation)?;
    match path {
        "bootstrap" => ensure!(mode == 0o600, "guest bootstrap must remain owner-private"),
        "supervisor" | "launcher" => ensure!(
            matches!(mode, 0o500 | 0o700 | 0o755),
            "guest executable artifact lost its executable mode"
        ),
        _ => {}
    }
    let sha256 = authority.digest_regular_file_stable_exact(&observation)?;
    require_time(deadline)?;
    push_regular(
        entries,
        total,
        path.to_owned(),
        mode,
        observation.size(),
        sha256,
    )
}

pub(crate) fn inventory_tree(
    root: &lillux::PinnedDirectory,
    name: &str,
    root_mode: u32,
    allows_symlinks: bool,
    file_mode: InventoryMode,
    entries: &mut Vec<GuestStagingEntry>,
    total: &mut u64,
    maximum_regular_bytes: u64,
    deadline: lillux::time::MonotonicDeadline,
) -> Result<()> {
    ensure!(
        matches!(root_mode, 0o700 | 0o755),
        "invalid guest inventory root mode"
    );
    push_entry(
        entries,
        GuestStagingEntry::Directory {
            path: name.into(),
            mode: root_mode,
        },
    )?;
    inventory_children(
        root,
        name,
        allows_symlinks,
        file_mode,
        0,
        entries,
        total,
        maximum_regular_bytes,
        deadline,
    )
}

fn inventory_children(
    directory: &lillux::PinnedDirectory,
    parent: &str,
    allows_symlinks: bool,
    file_mode: InventoryMode,
    depth: usize,
    entries: &mut Vec<GuestStagingEntry>,
    total: &mut u64,
    maximum_regular_bytes: u64,
    deadline: lillux::time::MonotonicDeadline,
) -> Result<()> {
    require_time(deadline)?;
    ensure!(depth < 32, "guest package directory depth exceeds bound");
    let remaining = MAX_GUEST_STAGING_ENTRIES
        .checked_sub(entries.len())
        .context("guest package entry count overflow")?;
    let mut children = directory.entries_no_follow_bounded(remaining)?;
    children.sort_by(|left, right| left.name.cmp(&right.name));
    for child in children {
        require_time(deadline)?;
        let component = child
            .name
            .to_str()
            .context("guest package contains a non-UTF-8 entry")?;
        let path = format!("{parent}/{component}");
        match child.entry_type {
            lillux::PinnedEntryType::Directory => {
                push_entry(
                    entries,
                    GuestStagingEntry::Directory {
                        path: path.clone(),
                        mode: child.mode & 0o7777,
                    },
                )?;
                let next = directory
                    .open_child_directory(OsStr::new(component))?
                    .context("guest package directory disappeared")?;
                inventory_children(
                    &next,
                    &path,
                    allows_symlinks,
                    file_mode,
                    depth + 1,
                    entries,
                    total,
                    maximum_regular_bytes,
                    deadline,
                )?;
            }
            lillux::PinnedEntryType::Regular => {
                let file = directory
                    .open_pinned_regular(OsStr::new(component), false)?
                    .context("guest package file disappeared")?;
                let observation = file.observation()?;
                require_size_budget(*total, observation.size(), maximum_regular_bytes)?;
                let sha256 = file.digest_stable_exact(&observation)?;
                require_time(deadline)?;
                push_regular(
                    entries,
                    total,
                    path,
                    file_mode.of(&observation)?,
                    observation.size(),
                    sha256,
                )?;
            }
            lillux::PinnedEntryType::Symlink if allows_symlinks => {
                let target = directory
                    .read_symlink_target(OsStr::new(component), 4096)?
                    .context("guest package product symlink disappeared")?;
                push_entry(
                    entries,
                    GuestStagingEntry::Symlink {
                        path,
                        target: String::from_utf8(target)?,
                    },
                )?;
            }
            _ => bail!("guest package contains an unsupported or unauthorized entry"),
        }
    }
    Ok(())
}

fn push_regular(
    entries: &mut Vec<GuestStagingEntry>,
    total: &mut u64,
    path: String,
    mode: u32,
    bytes: u64,
    sha256: String,
) -> Result<()> {
    *total = total
        .checked_add(bytes)
        .context("guest package regular byte total overflow")?;
    push_entry(
        entries,
        GuestStagingEntry::RegularFile {
            path,
            mode,
            bytes,
            sha256,
        },
    )
}

fn push_entry(entries: &mut Vec<GuestStagingEntry>, entry: GuestStagingEntry) -> Result<()> {
    ensure!(
        entries.len() < MAX_GUEST_STAGING_ENTRIES,
        "guest package entry count exceeds bound"
    );
    entries.push(entry);
    Ok(())
}

fn require_size_budget(current: u64, next: u64, maximum: u64) -> Result<()> {
    ensure!(
        current
            .checked_add(next)
            .is_some_and(|total| total <= maximum),
        "guest package regular byte budget exceeded before hashing"
    );
    Ok(())
}

fn require_time(deadline: lillux::time::MonotonicDeadline) -> Result<()> {
    ensure!(
        !deadline.has_elapsed(),
        "guest package production deadline expired"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    fn deadline() -> lillux::time::MonotonicDeadline {
        lillux::time::MonotonicDeadline::after(lillux::time::Duration::from_secs(30))
    }

    fn entry_mode(entries: &[GuestStagingEntry], wanted: &str) -> u32 {
        entries
            .iter()
            .find_map(|entry| match entry {
                GuestStagingEntry::RegularFile { path, mode, .. } if path == wanted => Some(*mode),
                _ => None,
            })
            .unwrap()
    }

    /// Realizations bind the node store's own read-only inodes: the shared
    /// executable inode (0555, one inode for every generation) and the plain
    /// object (0444). As a file root and inside a product tree, the package
    /// carries the portable 0755/0644 the staging contract expects; only a
    /// private root keeps its exact mode.
    #[test]
    fn store_linked_product_content_enters_the_package_with_its_portable_mode() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = lillux::PinnedDirectory::open_or_create(&dir.path().join("runtime")).unwrap();
        let store = ryeos_state::LargeObjectStore::open_with_chunk_bytes(&runtime, 8).unwrap();
        let ingest = |name: &str, bytes: &[u8]| {
            let source = dir.path().join(name);
            std::fs::write(&source, bytes).unwrap();
            let file = std::fs::File::open(&source).unwrap();
            let identity = ryeos_state::PinnedLargeObjectSourceIdentity {
                file: lillux::pinned_regular_file_identity(&file).unwrap(),
                size: bytes.len() as u64,
            };
            store
                .ingest_open_regular(file, identity, name, None)
                .unwrap()
                .file_sha256
        };
        let tool = ingest("tool-source", &[7u8; 24]);
        let data = ingest("data-source", &[3u8; 24]);
        let executable = store.lease_executable_object(&tool, 24).unwrap();
        let plain = store.lease_object(&data, 24).unwrap();

        let roots = lillux::PinnedDirectory::open_or_create(&dir.path().join("roots")).unwrap();
        store
            .link_executable_object_into(&tool, &roots, OsStr::new("runtime"), executable.file())
            .unwrap();
        let product = lillux::PinnedDirectory::open_or_create(&dir.path().join("product")).unwrap();
        let bin = product
            .open_or_create_child(OsStr::new("bin"), 0o755)
            .unwrap();
        store
            .link_executable_object_into(&tool, &bin, OsStr::new("tool"), executable.file())
            .unwrap();
        store
            .link_object_into(&data, &product, OsStr::new("data"), plain.file())
            .unwrap();
        let root_meta = std::fs::metadata(dir.path().join("roots/runtime")).unwrap();
        assert_eq!(root_meta.permissions().mode() & 0o777, 0o555);
        assert!(root_meta.nlink() >= 3);
        let data_meta = std::fs::metadata(dir.path().join("product/data")).unwrap();
        assert_eq!(data_meta.permissions().mode() & 0o777, 0o444);

        let root = roots
            .open_inherited_regular(OsStr::new("runtime"), false)
            .unwrap()
            .unwrap();
        for (file_mode, expected) in [
            (InventoryMode::Portable, 0o755),
            (InventoryMode::Exact, 0o555),
        ] {
            let mut entries = Vec::new();
            let mut total = 0;
            inventory_root_file(
                &root,
                "input-00",
                file_mode,
                &mut entries,
                &mut total,
                1024,
                deadline(),
            )
            .unwrap();
            assert_eq!(entry_mode(&entries, "input-00"), expected);
            assert_eq!(total, 24);
        }

        let mut entries = Vec::new();
        let mut total = 0;
        inventory_tree(
            &product,
            "input-01",
            0o700,
            true,
            InventoryMode::Portable,
            &mut entries,
            &mut total,
            1024,
            deadline(),
        )
        .unwrap();
        assert_eq!(entry_mode(&entries, "input-01/bin/tool"), 0o755);
        assert_eq!(entry_mode(&entries, "input-01/data"), 0o644);
        assert_eq!(total, 48);
    }
}
