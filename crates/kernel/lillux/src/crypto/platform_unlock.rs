//! The platform unlock source: the secret a key file's `supplied_secret` slot
//! is sealed under when a node's keys are held by the platform rather than by
//! a person.
//!
//! A source is named explicitly, by a file path or an inherited descriptor
//! number; the secret is never a command-line literal and never an
//! environment value (a caller may let the environment name a path or a
//! descriptor, but this module reads no environment at all).
//!
//! A file source must be an absolute path to a regular file that is opened
//! without following a final link, is owned by the caller, has mode exactly
//! 0600, has one link, and lies outside every excluded root the caller names
//! (the node's app root, which holds the node state and everything a
//! credential backup copies). A descriptor source is marked close-on-exec,
//! read once and closed. Either way the content is the secret itself, at
//! least [`MIN_SECRET_BYTES`] and at most [`MAX_SECRET_BYTES`] bytes after one
//! trailing newline is removed. The key-encryption input is a fixed
//! HKDF-SHA256 derivation of that content, so any secret of that size works
//! and no raw secret byte reaches a key file.
//!
//! The process unlock is installed from a source only through the named
//! installers here; a guard test pins their callers.

use std::fmt;
use std::io::Read as _;
use std::os::fd::FromRawFd as _;
use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::key_file::{self, KeyFileError, Unlock};

/// The shortest secret a source may hold.
pub const MIN_SECRET_BYTES: usize = 32;
/// The longest secret a source may hold.
pub const MAX_SECRET_BYTES: usize = 4096;
/// The descriptor number a forwarded secret lands on in a spawned process.
pub const FORWARDED_DESCRIPTOR: i32 = 63;
/// The refusal reason for a secret below [`MIN_SECRET_BYTES`].
pub const REASON_TOO_SHORT: &str = "too_short";

const DERIVE_SALT: &[u8] = b"ryeos/platform-unlock/v1";
const DERIVE_INFO: &[u8] = b"supplied_secret";
const RETAINED_DESCRIPTOR_FLOOR: i32 = 1100;

/// Where the platform's secret lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlatformUnlockSource {
    /// An absolute path to a 0600 file the platform's secret store provides.
    File(PathBuf),
    /// An inherited descriptor number (3 or above).
    Fd(i32),
}

/// A source refused. `reason()` is a stable word; the detail never carries
/// the secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformUnlockRefusal {
    reason: &'static str,
    detail: String,
}

impl PlatformUnlockRefusal {
    fn new(reason: &'static str, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }

    /// The stable reason word.
    pub fn reason(&self) -> &'static str {
        self.reason
    }

    /// The human detail.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for PlatformUnlockRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason, self.detail)
    }
}

impl std::error::Error for PlatformUnlockRefusal {}

/// The secret a source held, zeroized on drop.
pub struct PlatformSecret(Zeroizing<Vec<u8>>);

impl fmt::Debug for PlatformSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PlatformSecret([REDACTED])")
    }
}

impl PlatformSecret {
    /// A secret from content already in memory (one trailing newline is
    /// dropped); refused `too_short` under [`MIN_SECRET_BYTES`].
    pub fn from_content(content: Zeroizing<Vec<u8>>) -> Result<Self, PlatformUnlockRefusal> {
        finish(content)
    }

    /// The 32-byte value a `supplied_secret` slot is sealed and opened with:
    /// a fixed HKDF-SHA256 derivation of the content.
    pub fn supplied_secret(&self) -> Zeroizing<[u8; 32]> {
        key_file::hkdf_sha256_32(&self.0, DERIVE_SALT, DERIVE_INFO)
    }

    fn unlock(&self) -> Unlock {
        Unlock::none().with_supplied_secret(*self.supplied_secret())
    }
}

/// Read the secret `source` names. `excluded_roots` are directories a file
/// source must not lie inside.
pub fn read_source(
    source: &PlatformUnlockSource,
    excluded_roots: &[&Path],
) -> Result<PlatformSecret, PlatformUnlockRefusal> {
    let raw = match source {
        PlatformUnlockSource::File(path) => read_file(path, excluded_roots)?,
        PlatformUnlockSource::Fd(descriptor) => read_descriptor(*descriptor)?,
    };
    finish(raw)
}

fn finish(mut raw: Zeroizing<Vec<u8>>) -> Result<PlatformSecret, PlatformUnlockRefusal> {
    if raw.ends_with(b"\r\n") {
        let new_len = raw.len() - 2;
        raw.truncate(new_len);
    } else if raw.ends_with(b"\n") {
        let new_len = raw.len() - 1;
        raw.truncate(new_len);
    }
    if raw.len() < MIN_SECRET_BYTES {
        return Err(PlatformUnlockRefusal::new(
            REASON_TOO_SHORT,
            format!(
                "the platform unlock secret is {} bytes; it must be at least {MIN_SECRET_BYTES}",
                raw.len()
            ),
        ));
    }
    Ok(PlatformSecret(raw))
}

fn read_bounded(
    mut chunk_reader: impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
    what: &str,
) -> Result<Zeroizing<Vec<u8>>, PlatformUnlockRefusal> {
    // One allocation up front: no reallocation leaves an unwiped copy behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SECRET_BYTES + 1));
    let mut chunk = Zeroizing::new([0_u8; 512]);
    let mut offset = 0_u64;
    loop {
        let read = chunk_reader(&mut chunk[..], offset).map_err(|error| {
            PlatformUnlockRefusal::new("unreadable", format!("read {what}: {error}"))
        })?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..read]);
        offset += read as u64;
        if bytes.len() > MAX_SECRET_BYTES {
            return Err(PlatformUnlockRefusal::new(
                "too_large",
                format!("{what} holds more than {MAX_SECRET_BYTES} bytes"),
            ));
        }
    }
    Ok(bytes)
}

fn read_file(
    path: &Path,
    excluded_roots: &[&Path],
) -> Result<Zeroizing<Vec<u8>>, PlatformUnlockRefusal> {
    if !path.is_absolute() {
        return Err(PlatformUnlockRefusal::new(
            "not_absolute",
            format!("{} is not an absolute path", path.display()),
        ));
    }
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(PlatformUnlockRefusal::new(
            "symlink",
            format!("{} is a symbolic link", path.display()),
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            PlatformUnlockRefusal::new("unreadable", format!("open {}: {error}", path.display()))
        })?;
    let metadata = file.metadata().map_err(|error| {
        PlatformUnlockRefusal::new("unreadable", format!("stat {}: {error}", path.display()))
    })?;
    if !metadata.is_file() {
        return Err(PlatformUnlockRefusal::new(
            "not_regular",
            format!("{} is not a regular file", path.display()),
        ));
    }
    if metadata.mode() & 0o7777 != 0o600 {
        return Err(PlatformUnlockRefusal::new(
            "mode_not_0600",
            format!(
                "{} has mode {:o}; it must be exactly 600",
                path.display(),
                metadata.mode() & 0o7777
            ),
        ));
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(PlatformUnlockRefusal::new(
            "not_owned_by_caller",
            format!("{} is not owned by the calling user", path.display()),
        ));
    }
    if metadata.nlink() != 1 {
        return Err(PlatformUnlockRefusal::new(
            "multiple_links",
            format!("{} has more than one link", path.display()),
        ));
    }
    require_outside_roots(path, excluded_roots)?;
    read_bounded(
        |buffer, offset| file.read_at(buffer, offset),
        &path.display().to_string(),
    )
}

/// Read a password from a file under exactly the checks a file source passes
/// (absolute, not a link, a regular file owned by the caller with mode 0600
/// and one link, outside every excluded root, bounded), read once. One
/// trailing newline is dropped. No length floor applies here: the caller
/// judges the password's strength. The content is returned zeroized on drop
/// and is never written anywhere.
pub fn read_password_file(
    path: &Path,
    excluded_roots: &[&Path],
) -> Result<Zeroizing<Vec<u8>>, PlatformUnlockRefusal> {
    let mut raw = read_file(path, excluded_roots)?;
    if raw.ends_with(b"\r\n") {
        let new_len = raw.len() - 2;
        raw.truncate(new_len);
    } else if raw.ends_with(b"\n") {
        let new_len = raw.len() - 1;
        raw.truncate(new_len);
    }
    Ok(raw)
}

/// `path` with its longest existing prefix resolved through every link: the
/// canonical form a file that does not exist yet would have.
fn resolve_for_check(path: &Path) -> PathBuf {
    let mut existing = path.to_path_buf();
    let mut rest = Vec::new();
    loop {
        match std::fs::canonicalize(&existing) {
            Ok(mut resolved) => {
                for part in rest.iter().rev() {
                    resolved.push(part);
                }
                return resolved;
            }
            Err(_) => match existing.file_name().map(std::ffi::OsStr::to_owned) {
                Some(name) => {
                    rest.push(name);
                    existing.pop();
                }
                None => return path.to_path_buf(),
            },
        }
    }
}

/// Refuse a source path that lies inside any of `roots`, judged on the
/// canonical form of both (every link resolved), so a root that itself sits
/// under the source's directory, or is reached through a link, is still found.
pub fn require_outside_roots(path: &Path, roots: &[&Path]) -> Result<(), PlatformUnlockRefusal> {
    let resolved = resolve_for_check(path);
    for root in roots {
        let root_resolved = resolve_for_check(root);
        if resolved.starts_with(&root_resolved) || path.starts_with(root) {
            return Err(PlatformUnlockRefusal::new(
                "inside_excluded_root",
                format!(
                    "{} lies inside {}; keep the platform unlock source in the platform's \
                     secret store, outside the node's app root and its backups",
                    path.display(),
                    root_resolved.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Create a new platform unlock file at `path`: 32 random bytes written as 64
/// hex digits, mode 0600, created exclusively without following a link, after
/// the same outside-the-roots check a source read makes. An existing file is
/// never replaced.
pub fn create_source_file(
    path: &Path,
    excluded_roots: &[&Path],
) -> Result<(), PlatformUnlockRefusal> {
    create_source_file_tracked(path, excluded_roots).map(|_| ())
}

/// Largest file a removal reads to compare with what a creation wrote; the
/// created source is 64 hex characters.
const MAX_CREATED_SOURCE_BYTES: u64 = 4096;

/// A platform unlock file this process created, with the identity (device and
/// inode) and content digest the file had when it was created. It lets the
/// creator remove exactly that file later and never a file that has since
/// taken its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedSourceFile {
    path: PathBuf,
    device: u64,
    inode: u64,
    /// SHA-256 of the bytes written. A freed inode number can be reused by a
    /// later file, so a match also needs the content this creation wrote.
    content_digest: String,
}

impl CreatedSourceFile {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Remove the file when the path still names the file that was created
    /// (checked on a descriptor opened without following a link). Returns
    /// `true` when it was removed, `false` when the path is gone or names
    /// another file, which is left alone.
    pub fn remove_if_unchanged(&self) -> std::io::Result<bool> {
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            // A link or special file at the path is not what was created.
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Ok(false),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file()
            || metadata.dev() != self.device
            || metadata.ino() != self.inode
            || metadata.len() > MAX_CREATED_SOURCE_BYTES
        {
            return Ok(false);
        }
        let mut content = Zeroizing::new(Vec::new());
        std::io::Read::read_to_end(&mut (&file), &mut content)?;
        if crate::sha256_hex(&content) != self.content_digest {
            return Ok(false);
        }
        crate::atomic_fs::remove_file_durable(&self.path)
            .map_err(|error| std::io::Error::other(format!("{error:#}")))?;
        Ok(true)
    }
}

/// [`create_source_file`], returning the identity of the file it created.
pub fn create_source_file_tracked(
    path: &Path,
    excluded_roots: &[&Path],
) -> Result<CreatedSourceFile, PlatformUnlockRefusal> {
    if !path.is_absolute() {
        return Err(PlatformUnlockRefusal::new(
            "not_absolute",
            format!("{} is not an absolute path", path.display()),
        ));
    }
    require_outside_roots(path, excluded_roots)?;
    let random = super::generate_random_bytes::<32>();
    let text: Zeroizing<String> =
        Zeroizing::new(random.iter().map(|byte| format!("{byte:02x}")).collect());
    // The identity comes from the descriptor that created the file, so a file
    // swapped in after creation is never taken for the created one.
    let (device, inode) =
        key_file::write_new_bytes_identified(path, text.as_bytes()).map_err(|error| {
            PlatformUnlockRefusal::new(
                "create_failed",
                format!("create {}: {error:#}", path.display()),
            )
        })?;
    Ok(CreatedSourceFile {
        path: path.to_path_buf(),
        device,
        inode,
        content_digest: crate::sha256_hex(text.as_bytes()),
    })
}

fn read_descriptor(descriptor: i32) -> Result<Zeroizing<Vec<u8>>, PlatformUnlockRefusal> {
    if descriptor < 3 {
        return Err(PlatformUnlockRefusal::new(
            "fd_reserved",
            format!("descriptor {descriptor} is a standard stream; pass 3 or above"),
        ));
    }
    // SAFETY: probing a descriptor number changes nothing.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
    if flags < 0 {
        return Err(PlatformUnlockRefusal::new(
            "fd_invalid",
            format!("descriptor {descriptor} is not open"),
        ));
    }
    // From here this process owns the descriptor and closes it on every path.
    // SAFETY: the descriptor is open; the File closes it when dropped.
    let file = unsafe { std::fs::File::from_raw_fd(descriptor) };
    if flags & libc::FD_CLOEXEC == 0 {
        // SAFETY: setting close-on-exec on an open descriptor.
        let set = unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        if set < 0 {
            return Err(PlatformUnlockRefusal::new(
                "fd_cloexec",
                format!("descriptor {descriptor} could not be marked close-on-exec"),
            ));
        }
    }
    let metadata = file.metadata().map_err(|error| {
        PlatformUnlockRefusal::new(
            "fd_invalid",
            format!("stat descriptor {descriptor}: {error}"),
        )
    })?;
    let kind = metadata.file_type();
    if !(kind.is_file() || kind.is_fifo()) {
        return Err(PlatformUnlockRefusal::new(
            "fd_not_a_file_or_pipe",
            format!("descriptor {descriptor} is neither a regular file nor a pipe"),
        ));
    }
    let what = format!("descriptor {descriptor}");
    if kind.is_file() {
        read_bounded(|buffer, offset| file.read_at(buffer, offset), &what)
    } else {
        let mut reader = &file;
        read_bounded(|buffer, _| reader.read(buffer), &what)
    }
}

/// Install the secret as this process's unlock: the named installer for a
/// platform-held node.
pub fn install_platform_held_unlock(secret: &PlatformSecret) -> Result<(), KeyFileError> {
    key_file::install_process_unlock(secret.unlock())
}

/// Install the password a person typed at the operator's terminal as this
/// process's unlock: the named installer of a locked node's unlock. The node
/// layer checks the password against a key file first and calls this only for
/// a password that opened it.
pub fn install_operator_password_unlock(password: &[u8]) -> Result<(), KeyFileError> {
    key_file::install_process_unlock(Unlock::none().with_password(password))
}

/// Whether `password` opens the key file at `path`, without installing
/// anything. `Ok(true)` opens it, `Ok(false)` is a password no slot accepts,
/// and any other refusal (a missing, malformed or plain file) is returned.
pub fn password_opens_key_file(path: &Path, password: &[u8]) -> anyhow::Result<bool> {
    let unlock = Unlock::none().with_password(password);
    match key_file::open_path(path, &unlock) {
        Ok(_) => Ok(true),
        Err(error) => match key_file::refusal_code(&error) {
            Some("key_file_no_slot_opens") => Ok(false),
            _ => Err(error),
        },
    }
}

/// Whether the key file at `path` is refused for want of unlock material: no
/// material is installed in this process and a slot would need some. A file
/// that is missing or does not parse is `Ok(false)`: nothing waits to unlock
/// it.
pub fn key_file_needs_unlock(path: &Path) -> bool {
    match key_file::open_path(path, &key_file::process_unlock()) {
        Ok(_) => false,
        Err(error) => key_file::refusal_code(&error) == Some("key_file_locked"),
    }
}

/// Arrange for `command`'s child to find the secret in a fresh sealed memory
/// file on [`FORWARDED_DESCRIPTOR`]; the child names that number as its
/// `--platform-unlock-fd`. No environment value carries it.
pub fn forward_to_command(
    command: &mut std::process::Command,
    secret: &PlatformSecret,
) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    let sealed = crate::sealed_secret_descriptor::seal_secret_payload(&secret.0)?;
    let source = sealed.file().as_raw_fd();
    // SAFETY: `source` is a live descriptor owned by `sealed`; F_DUPFD_CLOEXEC
    // makes an independent close-on-exec copy that stays open until this
    // process exits, so the spawn can map it.
    let copy = unsafe { libc::fcntl(source, libc::F_DUPFD_CLOEXEC, RETAINED_DESCRIPTOR_FLOOR) };
    if copy < 0 {
        return Err(format!(
            "retain the platform unlock descriptor: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the closure runs between fork and exec and calls only dup2,
    // which is async-signal-safe; dup2 clears close-on-exec on the new number.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(copy, FORWARDED_DESCRIPTOR) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

/// The protection class a key file's slots give it: `platform_held` (a
/// supplied secret only), `password`, or `password_and_platform_held`.
pub fn protection_class(slot_kinds: &[String]) -> &'static str {
    let password = slot_kinds.iter().any(|kind| kind == "password");
    let supplied = slot_kinds.iter().any(|kind| kind == "supplied_secret");
    match (password, supplied) {
        (true, true) => "password_and_platform_held",
        (true, false) => "password",
        (false, true) => "platform_held",
        (false, false) => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    fn write_source(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = dir.join(name);
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn reason(result: Result<PlatformSecret, PlatformUnlockRefusal>) -> &'static str {
        match result {
            Ok(_) => panic!("expected a refusal"),
            Err(error) => error.reason(),
        }
    }

    #[test]
    fn a_0600_owned_file_outside_the_excluded_roots_is_read_and_a_newline_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_source(dir.path(), "secret", &[b'a'; 40], 0o600);
        let mut content = vec![b'a'; 33];
        content.push(b'\n');
        let with_newline = write_source(dir.path(), "secret-nl", &content, 0o600);
        let first = read_source(&PlatformUnlockSource::File(path), &[]).unwrap();
        assert_eq!(first.0.len(), 40);
        let second = read_source(&PlatformUnlockSource::File(with_newline), &[]).unwrap();
        assert_eq!(second.0.len(), 33);
    }

    #[test]
    fn a_password_file_passes_the_source_checks_without_the_length_floor() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_source(dir.path(), "password", b"twelve chars\n", 0o600);
        assert_eq!(
            read_password_file(&path, &[]).unwrap().as_slice(),
            b"twelve chars"
        );
        let loose = write_source(dir.path(), "loose", b"twelve chars", 0o644);
        assert_eq!(
            read_password_file(&loose, &[]).unwrap_err().reason(),
            "mode_not_0600"
        );
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(
            read_password_file(&link, &[]).unwrap_err().reason(),
            "symlink"
        );
        assert_eq!(
            read_password_file(&path, &[dir.path()])
                .unwrap_err()
                .reason(),
            "inside_excluded_root"
        );
        assert_eq!(
            read_password_file(Path::new("relative"), &[])
                .unwrap_err()
                .reason(),
            "not_absolute"
        );
    }

    #[test]
    fn a_short_secret_is_refused_too_short() {
        let dir = tempfile::tempdir().unwrap();
        let thirty_one = write_source(dir.path(), "short", &[b'a'; 31], 0o600);
        assert_eq!(
            reason(read_source(&PlatformUnlockSource::File(thirty_one), &[])),
            REASON_TOO_SHORT
        );
        let thirty_two = write_source(dir.path(), "ok", &[b'a'; 32], 0o600);
        assert!(read_source(&PlatformUnlockSource::File(thirty_two), &[]).is_ok());
    }

    #[test]
    fn a_group_readable_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_source(dir.path(), "secret", &[b'a'; 40], 0o640);
        assert_eq!(
            reason(read_source(&PlatformUnlockSource::File(path), &[])),
            "mode_not_0600"
        );
    }

    #[test]
    fn a_symlinked_source_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let real = write_source(dir.path(), "real", &[b'a'; 40], 0o600);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            reason(read_source(&PlatformUnlockSource::File(link), &[])),
            "symlink"
        );
    }

    #[test]
    fn a_relative_path_and_a_file_inside_an_excluded_root_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_source(dir.path(), "secret", &[b'a'; 40], 0o600);
        assert_eq!(
            reason(read_source(
                &PlatformUnlockSource::File(PathBuf::from("secret")),
                &[]
            )),
            "not_absolute"
        );
        assert_eq!(
            reason(read_source(
                &PlatformUnlockSource::File(path),
                &[dir.path()]
            )),
            "inside_excluded_root"
        );
    }

    #[test]
    fn a_descriptor_is_read_once_marked_close_on_exec_and_closed() {
        use std::os::fd::IntoRawFd as _;
        let dir = tempfile::tempdir().unwrap();
        let path = write_source(dir.path(), "secret", &[b'b'; 40], 0o600);
        let raw = std::fs::File::open(&path).unwrap().into_raw_fd();
        // SAFETY: duplicating a live descriptor without close-on-exec.
        let inheritable = unsafe { libc::fcntl(raw, libc::F_DUPFD, 200) };
        assert!(inheritable >= 200);
        // SAFETY: closing the descriptor this test owns.
        unsafe { libc::close(raw) };
        let secret = read_source(&PlatformUnlockSource::Fd(inheritable), &[]).unwrap();
        assert_eq!(secret.0.len(), 40);
        // SAFETY: probing.
        assert!(
            unsafe { libc::fcntl(inheritable, libc::F_GETFD) } < 0,
            "closed"
        );
    }

    #[test]
    fn a_standard_stream_and_a_closed_descriptor_are_refused() {
        assert_eq!(
            reason(read_source(&PlatformUnlockSource::Fd(1), &[])),
            "fd_reserved"
        );
        assert_eq!(
            reason(read_source(&PlatformUnlockSource::Fd(4000), &[])),
            "fd_invalid"
        );
    }

    #[test]
    fn a_created_source_is_0600_exclusive_hex_and_reads_back() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config/ryeos/platform-unlock");
        create_source_file(&path, &[]).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(std::fs::read(&path).unwrap().len(), 64);
        assert!(read_source(&PlatformUnlockSource::File(path.clone()), &[]).is_ok());
        assert_eq!(
            create_source_file(&path, &[]).unwrap_err().reason(),
            "create_failed",
            "an existing file is never replaced"
        );
    }

    #[test]
    fn a_source_is_refused_inside_an_app_root_that_sits_under_the_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        let app_root = config.join("ryeos");
        std::fs::create_dir_all(&app_root).unwrap();
        let inside = app_root.join("platform-unlock");
        assert_eq!(
            create_source_file(&inside, &[app_root.as_path()])
                .unwrap_err()
                .reason(),
            "inside_excluded_root"
        );
        assert!(!inside.exists(), "nothing is written when refused");
        // Reached through a link to the config dir, and not yet existing.
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&config, &alias).unwrap();
        let through_link = alias.join("ryeos/platform-unlock");
        assert_eq!(
            create_source_file(&through_link, &[app_root.as_path()])
                .unwrap_err()
                .reason(),
            "inside_excluded_root"
        );
        // An app root named through the link, a source named directly.
        let root_via_link = alias.join("ryeos");
        assert_eq!(
            create_source_file(&inside, &[root_via_link.as_path()])
                .unwrap_err()
                .reason(),
            "inside_excluded_root"
        );
        assert!(!inside.exists());
        // A sibling of the app root under the same config dir is fine.
        let sibling = config.join("platform-unlock");
        create_source_file(&sibling, &[app_root.as_path()]).unwrap();
    }

    #[test]
    fn the_class_follows_the_slot_kinds() {
        let kinds = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            protection_class(&kinds(&["supplied_secret"])),
            "platform_held"
        );
        assert_eq!(protection_class(&kinds(&["password"])), "password");
    }
}
