//! The file a privileged host-service launcher records a failed launch in.
//!
//! The launcher drops to the service account inside `exec`, in the same
//! process, so an exec that fails returns as the dropped account: it can no
//! longer create or replace the administrator-owned record, and it must not
//! check for administrator authority. The slot is therefore opened while the
//! launcher is still privileged, and a failure is written through that open
//! descriptor: no path lookup, rename or privilege check after the drop.

use std::ffi::OsStr;
use std::fs::{File, Permissions};
use std::os::unix::fs::{FileExt as _, MetadataExt as _, PermissionsExt as _};

use anyhow::{Context, Result, bail};
use lillux::PinnedDirectory;

use crate::supervision::HostLaunchFailure;

/// Mode of the record: world-readable, writable only by its owner.
const SLOT_MODE: u32 = 0o644;

/// An open, emptied launch-failure file owned by the administrator.
pub(crate) struct FailureSlot {
    file: File,
}

impl FailureSlot {
    /// Open the named record in `directory` (created when absent) and empty
    /// it, so a launch that succeeds leaves no failure behind. Must run while
    /// the launcher is still the administrator: it refuses otherwise, refuses
    /// anything that is not a regular file owned by the administrator, and
    /// the launch must not go on when it fails (a failure would have nowhere
    /// to be recorded). The open does not follow links and the descriptor is
    /// close-on-exec, so the controller never inherits it.
    pub(crate) fn open(directory: &PinnedDirectory, name: &OsStr) -> Result<Self> {
        lillux::require_administrator()?;
        Self::open_owned_by(directory, name, 0)
    }

    /// The open of [`Self::open`] for an owner other than the administrator,
    /// so the descriptor's behaviour can be tested without administrator
    /// authority. A launcher always passes 0 through `open`.
    pub(crate) fn open_owned_by(
        directory: &PinnedDirectory,
        name: &OsStr,
        owner: u32,
    ) -> Result<Self> {
        let file = directory
            .open_regular_create(name, true, false, SLOT_MODE)
            .context("open the launch-failure record")?;
        let metadata = file
            .metadata()
            .context("inspect the launch-failure record")?;
        if !metadata.is_file() || metadata.uid() != owner || metadata.nlink() != 1 {
            bail!(
                "launch-failure record is not an unlinked regular file owned by its expected owner"
            );
        }
        file.set_permissions(Permissions::from_mode(SLOT_MODE))
            .context("set the launch-failure record's mode")?;
        file.set_len(0).context("empty the launch-failure record")?;
        Ok(Self { file })
    }

    /// Write one failure: truncate, write the whole document at offset 0 and
    /// sync. Uses only the open descriptor, so it needs no privilege.
    pub(crate) fn record(&self, failure: &HostLaunchFailure) -> Result<()> {
        self.record_document(&serde_json::to_vec(failure)?)
    }

    /// [`Self::record`] for an already serialized document: only descriptor
    /// calls, nothing that allocates.
    pub(crate) fn record_document(&self, bytes: &[u8]) -> Result<()> {
        self.file.set_len(0)?;
        self.file.write_all_at(bytes, 0)?;
        self.file.sync_all()?;
        Ok(())
    }
}
