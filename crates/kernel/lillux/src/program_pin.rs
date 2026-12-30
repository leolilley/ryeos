//! The check a tool makes on a program before it starts it: the open file's
//! bytes carry the digest the tool was told to expect.
//!
//! The check reads the exact open handle, so the tool can then start the
//! program from that same handle and a swap of the path between the check and
//! the start changes nothing. This module only judges; it never starts a
//! process.
//!
//! What pins each program a tool starts by a path it was handed:
//!
//! | Program | Where its digest comes from | Refused with | Started from |
//! |---|---|---|---|
//! | The container runtime the OCI hook runs (`--runc`) | `--runc-sha256` in the installed hook's own arguments, written at install | `program_pin_missing`, `program_pin_malformed`, `program_digest_mismatch` | the checked descriptor, by process replacement |
//! | a worker adapter's upstream executable (variable `<NAME>`) | the realization member's digest, recorded in the sealed launch capsule at admission and delivered as `<NAME>_SHA256` | the same codes, in the turn's failed answer | the checked descriptor, through `spawn_in_own_group_held` |
//! | Node for the browser tool (`node_path`) | `node_sha256` in the tool's config | the same codes; no `NODE` variable and no `PATH` search | the checked descriptor |
//! | A workspace file run by `session-exec` | `RYEOS_SESSION_EXEC_TARGET_SHA256` in the worker item's signed environment, which admission checks against the pinned content tree's manifest entry for the file | at admission `session_exec_target_unpinned`, `session_exec_target_digest_mismatch`; from the bridge the same codes as above | the checked descriptor, by process replacement; the rest of the tree is re-verified at each launch |
//!
//! A file path handed to a session by a realization carries its digest
//! beside it as `<NAME>_SHA256`; the capsule refuses any other entry that
//! takes that name. The `RYEOS_` prefix is reserved, so no session
//! environment entry or delivered secret can set the `session-exec` digest.
//! A worker that reaches `session-exec` through a startup contract instead of
//! its own item needs the same variable under the same admission check before
//! it ships.

use std::fmt;

use crate::Sha256Digest;
use crate::secure_fs::PinnedRegularFile;

/// Why a program was refused, with a stable code per cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramPinRefusal {
    /// The caller holds no digest for this program.
    PinMissing,
    /// The digest the caller holds is not `sha256:<64 lowercase hex>`.
    PinMalformed(String),
    /// The file is not a regular file.
    NotARegularFile,
    /// The file's bytes carry another digest than the pinned one.
    DigestMismatch { expected: String, actual: String },
    /// The file could not be read to the end; the cause is kept.
    Unreadable(String),
}

impl ProgramPinRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::PinMissing => "program_pin_missing",
            Self::PinMalformed(_) => "program_pin_malformed",
            Self::NotARegularFile => "program_not_a_regular_file",
            Self::DigestMismatch { .. } => "program_digest_mismatch",
            Self::Unreadable(_) => "program_digest_unreadable",
        }
    }
}

impl fmt::Display for ProgramPinRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PinMissing => write!(f, "{}: no digest is pinned for this program", self.code()),
            Self::PinMalformed(why) => write!(f, "{}: {why}", self.code()),
            Self::NotARegularFile => {
                write!(f, "{}: the program is not a regular file", self.code())
            }
            Self::DigestMismatch { expected, actual } => write!(
                f,
                "{}: the program's bytes are {actual}, the pin is {expected}",
                self.code()
            ),
            Self::Unreadable(cause) => write!(f, "{}: {cause}", self.code()),
        }
    }
}

impl std::error::Error for ProgramPinRefusal {}

/// Hash the open file and compare with `expected` (`sha256:<64 lowercase
/// hex>`). A missing pin is refused, never skipped.
pub fn require_program_digest(
    file: &PinnedRegularFile,
    expected: Option<&str>,
) -> Result<(), ProgramPinRefusal> {
    let text = expected.ok_or(ProgramPinRefusal::PinMissing)?;
    let pin = Sha256Digest::parse(text)
        .map_err(|error| ProgramPinRefusal::PinMalformed(error.to_string()))?;
    let observation = file
        .observation()
        .map_err(|error| ProgramPinRefusal::Unreadable(format!("{error:#}")))?;
    let actual = file
        .digest_stable_exact(&observation)
        .map_err(|error| ProgramPinRefusal::Unreadable(format!("{error:#}")))?;
    let actual = Sha256Digest::from_bare_hex(&actual)
        .map_err(|error| ProgramPinRefusal::Unreadable(error.to_string()))?;
    if actual == pin {
        Ok(())
    } else {
        Err(ProgramPinRefusal::DigestMismatch {
            expected: text.to_owned(),
            actual: actual.to_string(),
        })
    }
}

/// Open the program at `path` without following any link, check its bytes
/// against `expected`, and return the held descriptor to start it from. A
/// missing pin is refused before the file is read.
pub fn open_checked_program(
    path: &std::path::Path,
    expected: Option<&str>,
) -> Result<crate::exec::InheritedDescriptorAuthority, ProgramPinRefusal> {
    if expected.is_none() {
        return Err(ProgramPinRefusal::PinMissing);
    }
    if is_inherited_descriptor_path(path) {
        return open_checked_inherited_descriptor(path, expected);
    }
    let file = crate::open_pinned_regular_file_no_follow(path)
        .map_err(|error| ProgramPinRefusal::Unreadable(format!("{error:#}")))?;
    require_program_digest(&file, expected)?;
    file.into_inherited_descriptor_path()
        .map_err(|error| ProgramPinRefusal::Unreadable(format!("{error:#}")))
}

/// Whether `path` is exactly `/proc/self/fd/<n>`: the spelling of a
/// descriptor this process inherited, which already names one open inode.
fn is_inherited_descriptor_path(path: &std::path::Path) -> bool {
    path.to_str()
        .and_then(|text| text.strip_prefix("/proc/self/fd/"))
        .is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// An inherited descriptor path is not a pathname to resolve without
/// following links: `/proc/self` is a link by design. Reopening it yields the
/// same inode the node handed over, which is hashed from its own descriptor
/// and then held for the start.
fn open_checked_inherited_descriptor(
    path: &std::path::Path,
    expected: Option<&str>,
) -> Result<crate::exec::InheritedDescriptorAuthority, ProgramPinRefusal> {
    use std::io::Read as _;
    let unreadable = |error: String| ProgramPinRefusal::Unreadable(error);
    let text = expected.ok_or(ProgramPinRefusal::PinMissing)?;
    let pin = Sha256Digest::parse(text)
        .map_err(|error| ProgramPinRefusal::PinMalformed(error.to_string()))?;
    let mut file = std::fs::File::open(path).map_err(|error| {
        unreadable(format!(
            "open inherited descriptor {}: {error}",
            path.display()
        ))
    })?;
    let before = file
        .metadata()
        .map_err(|error| unreadable(error.to_string()))?;
    if !before.is_file() {
        return Err(ProgramPinRefusal::NotARegularFile);
    }
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| unreadable(error.to_string()))?;
        if read == 0 {
            break;
        }
        sha2::Digest::update(&mut hasher, &buffer[..read]);
    }
    let after = file
        .metadata()
        .map_err(|error| unreadable(error.to_string()))?;
    if before.len() != after.len() {
        return Err(unreadable(format!(
            "inherited descriptor {} changed while it was being digested",
            path.display()
        )));
    }
    let actual = Sha256Digest::from_bare_hex(&hex_of(&sha2::Digest::finalize(hasher)))
        .map_err(|error| unreadable(error.to_string()))?;
    if actual != pin {
        return Err(ProgramPinRefusal::DigestMismatch {
            expected: text.to_owned(),
            actual: actual.to_string(),
        });
    }
    crate::secure_fs::inherited_readable_duplicate_of_open_regular_file(&file)
        .map_err(|error| unreadable(format!("{error:#}")))
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests;
