//! Start the occurrence owner from the bytes that were measured.
//!
//! A runtime root whose manifest matches what was assigned also names the
//! owner executable by digest. The path to that executable can still be
//! swapped between the measurement and the start, so a launcher does not exec
//! the path: it streams the owner into a sealed, immutable executable
//! descriptor, checks the digest on the way in, and starts that descriptor.

use std::ffi::OsStr;
use std::fmt;

use anyhow::Result;

use crate::guest_import_authorization::ObservedGuestRuntime;
use crate::guest_runtime_product::{MAX_OWNER_EXECUTABLE_BYTES, OWNER_NAME};

/// The closed word a launcher reports when the owner it was about to start is
/// not the owner the runtime manifest measured.
pub const GUEST_OWNER_NOT_MEASURED: &str = "guest_owner_not_measured";

/// A launcher refused to start the owner because the owner executable it
/// found is not the one the assigned runtime manifest measured.
#[derive(Debug)]
pub struct GuestOwnerNotMeasured {
    launcher: &'static str,
    detail: String,
}

impl GuestOwnerNotMeasured {
    pub fn launcher(&self) -> &'static str {
        self.launcher
    }
}

impl fmt::Display for GuestOwnerNotMeasured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{GUEST_OWNER_NOT_MEASURED}: {} refused to start the owner: {}",
            self.launcher, self.detail
        )
    }
}

impl std::error::Error for GuestOwnerNotMeasured {}

/// Seal the owner executable of `observed` into an immutable descriptor.
///
/// The installed root is rechecked first (a changed root or profile is not
/// visible in the owner digest), the manifest must be the assigned one, and
/// the owner bytes must match the digest that manifest measures. Any failure
/// is reported as [`GuestOwnerNotMeasured`] and nothing is started. The
/// returned descriptor is the only authority to start the owner.
pub fn seal_measured_owner(
    launcher: &'static str,
    observed: &ObservedGuestRuntime,
    runtime_root: &lillux::PinnedDirectory,
    assigned_manifest_hash: &str,
) -> Result<lillux::InheritedDescriptorAuthority> {
    seal(observed, runtime_root, assigned_manifest_hash).map_err(|error| {
        anyhow::Error::new(GuestOwnerNotMeasured {
            launcher,
            detail: format!("{error:#}"),
        })
    })
}

fn seal(
    observed: &ObservedGuestRuntime,
    runtime_root: &lillux::PinnedDirectory,
    assigned_manifest_hash: &str,
) -> Result<lillux::InheritedDescriptorAuthority> {
    use anyhow::{Context as _, ensure};

    observed.recheck()?;
    let measured = observed.measure_exact_owner_product()?;
    ensure!(
        measured.manifest_hash == assigned_manifest_hash,
        "the measured runtime is not the assigned runtime"
    );
    let owner = runtime_root
        .open_child_directory(OsStr::new("bin"))?
        .context("the runtime has no bin directory")?
        .open_pinned_regular(OsStr::new(OWNER_NAME), false)?
        .context("the runtime has no owner executable")?;
    let bytes = owner.observation()?.size();
    let mut reader = owner.stable_reader_exact(
        bytes,
        &measured.owner_executable_sha256,
        MAX_OWNER_EXECUTABLE_BYTES,
    )?;
    let sealed = lillux::sealed_executable_memfd_from_reader(
        c"measured-guest-owner",
        &mut reader,
        bytes,
        &measured.owner_executable_sha256,
        MAX_OWNER_EXECUTABLE_BYTES,
    )
    .map_err(anyhow::Error::msg)?;
    reader.finish()?;
    sealed.require_write_sealed_executable()?;
    Ok(sealed)
}
