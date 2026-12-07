//! The root-owned copy of the isolation adapter that an AppArmor userns grant
//! can name.
//!
//! The adapter ships inside a bundle payload below a directory the node
//! account can write, so a profile attached to that path would grant user
//! namespaces to anything the account places there. Host setup instead copies
//! the adapter, checked against the digest the caller read from the signed
//! bundle manifest, to a root-owned path beside the root-owned daemon image,
//! and the profile names only that path.
//!
//! The copy is written through the pinned atomic write below a root-owned
//! hierarchy. It is the exact bytes the digest names or nothing: a digest
//! mismatch writes nothing. A copy already in place with other bytes (a bundle
//! update since setup) is replaced atomically with the verified bytes.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::{PinnedDirectory, PinnedRegularFile, require_administrator};

/// The copy's file name, beside the daemon image.
const COPY_NAME: &str = "ryeos-lillux-isolation-adapter";
const COPY_MODE: u32 = 0o755;
const MAXIMUM_ADAPTER_BYTES: u64 = 64 * 1024 * 1024;
const TEMP_PURPOSE: crate::TempPurpose = crate::TempPurpose::new("host-adapter-copy");

/// The adapter bytes do not match the digest the signed manifest records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationAdapterDigestMismatch {
    pub expected: String,
    pub actual: String,
}

impl IsolationAdapterDigestMismatch {
    pub const CODE: &'static str = "isolation_adapter_digest_mismatch";
}

impl std::fmt::Display for IsolationAdapterDigestMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: the isolation adapter bytes hash to {} but the signed bundle manifest records {}",
            Self::CODE,
            self.actual,
            self.expected
        )
    }
}

impl std::error::Error for IsolationAdapterDigestMismatch {}

/// Check adapter bytes against the manifest digest.
pub fn require_isolation_adapter_digest(
    bytes: &[u8],
    expected_sha256: &str,
) -> std::result::Result<(), IsolationAdapterDigestMismatch> {
    let actual = crate::sha256_hex(bytes);
    if actual == expected_sha256 {
        Ok(())
    } else {
        Err(IsolationAdapterDigestMismatch {
            expected: expected_sha256.to_owned(),
            actual,
        })
    }
}

/// What installing the copy did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationAdapterCopyInstall {
    /// No copy existed; this call created it.
    Created,
    /// A copy with other bytes existed and was atomically replaced.
    Replaced,
    /// The copy already held exactly these bytes.
    Unchanged,
}

/// Whether the copy in place matches the signed adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationAdapterCopyState {
    Current,
    Stale,
    Absent,
}

/// Which adapter an enforced launch runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolationAdapterSelection {
    /// No host copy exists: the signed bundle adapter, as ever.
    SignedCapture,
    /// A host copy exists and holds exactly the signed adapter's bytes.
    HostCopy,
    /// A host copy exists with other bytes than the installed signed adapter.
    /// Never replaced by the bundle adapter: the host must be set up again.
    StaleCopy {
        copy_sha256: String,
        signed_sha256: String,
    },
}

/// Choose the adapter from the host copy's digest (when a copy exists) and the
/// installed signed adapter's digest.
pub fn select_isolation_adapter(
    copy_sha256: Option<&str>,
    signed_sha256: &str,
) -> IsolationAdapterSelection {
    match copy_sha256 {
        None => IsolationAdapterSelection::SignedCapture,
        Some(copy) if copy == signed_sha256 => IsolationAdapterSelection::HostCopy,
        Some(copy) => IsolationAdapterSelection::StaleCopy {
            copy_sha256: copy.to_owned(),
            signed_sha256: signed_sha256.to_owned(),
        },
    }
}

/// A launch is refused because the host adapter copy differs from the
/// installed signed adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleIsolationAdapterCopy {
    pub path: PathBuf,
    pub copy_sha256: String,
    pub signed_sha256: String,
}

impl std::fmt::Display for StaleIsolationAdapterCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&stale_isolation_adapter_copy_reason(&self.path))
    }
}

impl std::error::Error for StaleIsolationAdapterCopy {}

/// The reason text of a launch refused because the host copy is stale.
pub fn stale_isolation_adapter_copy_reason(copy: &Path) -> String {
    format!(
        "the root-owned isolation adapter copy {} differs from the installed signed adapter \
         (a bundle update since host setup); run `ryeos node host setup --confirm`",
        copy.display()
    )
}

/// A host adapter copy found beside an executable: its path, the sha256 of its
/// bytes, and a pinned descriptor to run it from.
pub struct HostIsolationAdapterCopy {
    pub path: PathBuf,
    pub sha256: String,
    pub handle: crate::InheritedDescriptorAuthority,
}

/// The host adapter copy beside `executable`, when the executable's directory
/// is a root-owned hierarchy and a root-owned regular executable of the copy's
/// name is there. A directory the node account can write, or no such file,
/// means the host provides no copy.
pub fn host_isolation_adapter_copy_beside(
    executable: &Path,
) -> Result<Option<HostIsolationAdapterCopy>> {
    let path = isolation_adapter_copy_path(executable)?;
    let Ok(Some((directory, name))) = open_copy_directory(&path) else {
        return Ok(None);
    };
    let Some(file) = directory.open_pinned_regular(name, false)? else {
        return Ok(None);
    };
    file.require_owner(0)?;
    file.require_executable()?;
    let bytes = read_copy(&file)?;
    Ok(Some(HostIsolationAdapterCopy {
        sha256: crate::sha256_hex(&bytes),
        handle: file.inherited_descriptor_authority()?,
        path,
    }))
}

/// The copy's path beside the daemon image.
pub fn isolation_adapter_copy_path(daemon_path: &Path) -> Result<PathBuf> {
    anyhow::ensure!(
        daemon_path.is_absolute(),
        "the daemon image path must be absolute"
    );
    let parent = daemon_path
        .parent()
        .context("the daemon image has no parent directory")?;
    Ok(parent.join(COPY_NAME))
}

/// The copy's pinned root-owned directory and file name; `None` when the
/// directory does not exist.
fn open_copy_directory(destination: &Path) -> Result<Option<(PinnedDirectory, &OsStr)>> {
    let parent = destination
        .parent()
        .context("the isolation adapter copy has no parent directory")?;
    let name = destination
        .file_name()
        .context("the isolation adapter copy has no file name")?;
    anyhow::ensure!(
        name == OsStr::new(COPY_NAME),
        "the isolation adapter copy must be named {COPY_NAME}"
    );
    Ok(PinnedDirectory::open_owned_hierarchy(parent, 0)?.map(|directory| (directory, name)))
}

fn read_copy(file: &PinnedRegularFile) -> Result<Vec<u8>> {
    file.require_owner(0)?;
    file.read_stable_bounded(&file.observation()?, MAXIMUM_ADAPTER_BYTES)
}

/// Copy the adapter at `source` to `destination` with mode 0755, after proving
/// the bytes read equal `expected_sha256`. The same bytes that were hashed are
/// the bytes written. A mismatch is an [`IsolationAdapterDigestMismatch`] in
/// the error chain and nothing is written.
pub fn install_isolation_adapter_copy(
    source: &Path,
    destination: &Path,
    expected_sha256: &str,
) -> Result<IsolationAdapterCopyInstall> {
    require_administrator()?;
    let (directory, name) = open_copy_directory(destination)?
        .context("the isolation adapter copy directory is absent")?;
    let source_file = crate::open_pinned_regular_file_no_follow(source)
        .with_context(|| format!("open the isolation adapter {}", source.display()))?;
    let bytes = source_file
        .read_stable_bounded(&source_file.observation()?, MAXIMUM_ADAPTER_BYTES)
        .with_context(|| format!("read the isolation adapter {}", source.display()))?;
    require_isolation_adapter_digest(&bytes, expected_sha256)?;
    let Some(existing) = directory.open_pinned_regular(name, false)? else {
        directory.atomic_write_pinned_if_same(name, None, &bytes, COPY_MODE, TEMP_PURPOSE)?;
        return Ok(IsolationAdapterCopyInstall::Created);
    };
    if read_copy(&existing)? == bytes {
        return Ok(IsolationAdapterCopyInstall::Unchanged);
    }
    directory.atomic_write_pinned_if_same(
        name,
        Some(&existing),
        &bytes,
        COPY_MODE,
        TEMP_PURPOSE,
    )?;
    Ok(IsolationAdapterCopyInstall::Replaced)
}

/// Whether the copy at `destination` holds exactly the bytes `expected_sha256`
/// names. Read-only, so any account may ask.
pub fn isolation_adapter_copy_state(
    destination: &Path,
    expected_sha256: &str,
) -> Result<IsolationAdapterCopyState> {
    let Some((parent, name)) = open_copy_directory(destination)? else {
        return Ok(IsolationAdapterCopyState::Absent);
    };
    let Some(file) = parent.open_pinned_regular(name, false)? else {
        return Ok(IsolationAdapterCopyState::Absent);
    };
    Ok(
        if require_isolation_adapter_digest(&read_copy(&file)?, expected_sha256).is_ok() {
            IsolationAdapterCopyState::Current
        } else {
            IsolationAdapterCopyState::Stale
        },
    )
}

/// Remove the copy. `Ok(false)` means there was none.
pub fn remove_isolation_adapter_copy(destination: &Path) -> Result<bool> {
    require_administrator()?;
    let Some((directory, name)) = open_copy_directory(destination)? else {
        return Ok(false);
    };
    let Some(existing) = directory.open_pinned_regular(name, false)? else {
        return Ok(false);
    };
    existing.require_owner(0)?;
    directory.remove_pinned_regular_if_same(&existing)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_bytes_pass_and_a_mismatch_is_typed() {
        let bytes = b"adapter bytes";
        let digest = crate::sha256_hex(bytes);
        require_isolation_adapter_digest(bytes, &digest).unwrap();
        let mismatch = require_isolation_adapter_digest(b"tampered bytes", &digest).unwrap_err();
        assert_eq!(mismatch.expected, digest);
        assert_eq!(mismatch.actual, crate::sha256_hex(b"tampered bytes"));
        assert!(
            mismatch
                .to_string()
                .starts_with("isolation_adapter_digest_mismatch:")
        );
    }

    #[test]
    fn a_digest_is_compared_exactly() {
        let bytes = b"adapter bytes";
        let digest = crate::sha256_hex(bytes);
        assert!(require_isolation_adapter_digest(bytes, &digest.to_uppercase()).is_err());
        assert!(require_isolation_adapter_digest(bytes, "").is_err());
        assert!(require_isolation_adapter_digest(bytes, &digest[..32]).is_err());
    }

    #[test]
    fn the_adapter_choice_never_falls_back_past_a_copy() {
        assert_eq!(
            select_isolation_adapter(None, "aa"),
            IsolationAdapterSelection::SignedCapture
        );
        assert_eq!(
            select_isolation_adapter(Some("aa"), "aa"),
            IsolationAdapterSelection::HostCopy
        );
        assert_eq!(
            select_isolation_adapter(Some("bb"), "aa"),
            IsolationAdapterSelection::StaleCopy {
                copy_sha256: "bb".to_owned(),
                signed_sha256: "aa".to_owned()
            }
        );
        let reason = stale_isolation_adapter_copy_reason(Path::new("/usr/bin/x"));
        assert!(reason.contains("ryeos node host setup --confirm"));
        assert!(!reason.contains("sysctl"));
    }

    #[test]
    fn the_copy_sits_beside_the_daemon_image() {
        assert_eq!(
            isolation_adapter_copy_path(Path::new("/usr/bin/ryeosd")).unwrap(),
            PathBuf::from("/usr/bin/ryeos-lillux-isolation-adapter")
        );
        assert!(isolation_adapter_copy_path(Path::new("ryeosd")).is_err());
    }

    #[test]
    fn the_copy_has_one_fixed_name() {
        if require_administrator().is_err() {
            return;
        }
        let source = tempfile::NamedTempFile::new().unwrap();
        let error = install_isolation_adapter_copy(
            source.path(),
            Path::new("/usr/bin/some-other-name"),
            &crate::sha256_hex(b""),
        )
        .unwrap_err();
        assert!(error.to_string().contains(COPY_NAME));
    }

    #[test]
    fn install_remove_and_state_require_the_administrator() {
        if require_administrator().is_ok() {
            return;
        }
        let destination = Path::new("/usr/bin/ryeos-lillux-isolation-adapter");
        assert!(
            install_isolation_adapter_copy(Path::new("/nonexistent"), destination, "00").is_err()
        );
        assert!(remove_isolation_adapter_copy(destination).is_err());
    }
}
