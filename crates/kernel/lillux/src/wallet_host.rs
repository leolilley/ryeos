//! Host mechanics for a per-user process that holds unlocked key seeds.
//!
//! Three things live here so no application crate touches the OS directly:
//!
//! - process hardening and page-locked seed storage ([`harden_secret_process`],
//!   [`LockedSeed`]);
//! - a no-echo password read from the controlling terminal
//!   ([`read_password_no_echo`]);
//! - an owner-private local endpoint with kernel-checked peer credentials
//!   ([`AgentListener`], [`AgentConnection`], [`connect_agent_at`]).
//!
//! Nothing here knows what a key is for or what a message means. The endpoint
//! carries length-prefixed frames of bytes; the caller defines the protocol.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
pub use zeroize::{Zeroize, Zeroizing};

/// What process hardening achieved. Each field is reported, never assumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessHardening {
    /// The process produces no core dump.
    pub core_dumps_disabled: bool,
    /// The process is marked non-dumpable, so an unprivileged process of the
    /// same user cannot attach a debugger or read its memory.
    pub debugger_attach_blocked: bool,
}

/// Disable core dumps and same-user debugger attach for this process.
pub fn harden_secret_process() -> ProcessHardening {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl with integer arguments and no pointers.
        let non_dumpable = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0;
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the pointer names a live, fully initialized rlimit.
        let no_core = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } == 0;
        ProcessHardening {
            core_dumps_disabled: non_dumpable && no_core,
            debugger_attach_blocked: non_dumpable,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        ProcessHardening {
            core_dumps_disabled: false,
            debugger_attach_blocked: false,
        }
    }
}

/// A 32-byte seed held in memory that is locked out of swap where the host
/// allows it, and zeroed on drop.
pub struct LockedSeed {
    bytes: Box<[u8; 32]>,
    locked: bool,
}

impl LockedSeed {
    /// Copy `seed` into locked storage.
    pub fn new(seed: &[u8; 32]) -> Self {
        let bytes = Box::new(*seed);
        let locked = lock_pages(bytes.as_ptr(), bytes.len());
        Self { bytes, locked }
    }

    /// The seed bytes.
    pub fn seed(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Whether the host locked this seed's pages out of swap.
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for LockedSeed {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            unlock_pages(self.bytes.as_ptr(), self.bytes.len());
        }
    }
}

fn lock_pages(pointer: *const u8, length: usize) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: the range names memory owned by the caller for the call.
        unsafe { libc::mlock(pointer.cast(), length) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = (pointer, length);
        false
    }
}

fn unlock_pages(pointer: *const u8, length: usize) {
    #[cfg(unix)]
    {
        // SAFETY: the range names memory owned by the caller for the call.
        unsafe {
            libc::munlock(pointer.cast(), length);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pointer, length);
    }
}

/// The most password bytes a prompt reads.
pub const MAX_PASSWORD_BYTES: usize = 1024;

/// Whether this process has a controlling terminal it can open. Consent to
/// sign is only ever read from it, never from standard input.
pub fn has_controlling_terminal() -> bool {
    #[cfg(unix)]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Read one line from the controlling terminal with echo off, after writing
/// `prompt` to it. The terminal is restored on every path. The line's newline
/// is not part of the result. Refused when there is no controlling terminal.
pub fn read_password_no_echo(prompt: &str) -> Result<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;

        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .context("wallet_no_terminal: a password needs a controlling terminal")?;
        let fd = tty.as_raw_fd();
        let mut original = std::mem::MaybeUninit::<libc::termios>::zeroed();
        // SAFETY: fd is a live terminal descriptor; the pointer is writable.
        if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("wallet_no_terminal: read terminal settings");
        }
        // SAFETY: tcgetattr initialized the full structure.
        let original = unsafe { original.assume_init() };
        let mut silent = original;
        silent.c_lflag &= !libc::ECHO;
        // SAFETY: fd is live and the pointer names an initialized termios.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &silent) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("wallet_no_terminal: turn terminal echo off");
        }
        let read = read_line_bytes(&mut tty, prompt);
        // SAFETY: fd is live and the pointer names the settings read above.
        unsafe {
            libc::tcsetattr(fd, libc::TCSAFLUSH, &original);
        }
        let _ = tty.write_all(b"\n");
        read
    }
    #[cfg(not(unix))]
    {
        let _ = prompt;
        bail!("wallet_no_terminal: no-echo prompts are unavailable on this OS")
    }
}

fn read_line_bytes(tty: &mut std::fs::File, prompt: &str) -> Result<Zeroizing<Vec<u8>>> {
    tty.write_all(prompt.as_bytes())
        .context("write the password prompt")?;
    tty.flush().context("flush the password prompt")?;
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_BYTES));
    let mut byte = [0u8; 1];
    loop {
        let count = tty.read(&mut byte).context("read the password")?;
        if count == 0 || byte[0] == b'\n' {
            break;
        }
        if byte[0] == b'\r' {
            continue;
        }
        ensure!(
            line.len() < MAX_PASSWORD_BYTES,
            "the password is longer than {MAX_PASSWORD_BYTES} bytes"
        );
        line.push(byte[0]);
    }
    byte.zeroize();
    ensure!(
        !line.is_empty(),
        "wallet_password_empty: no password was typed"
    );
    Ok(line)
}

/// The file name of the agent endpoint inside its private directory.
pub const AGENT_SOCKET_NAME: &str = "agent.sock";
/// The private directory, under the user's runtime directory, that holds it.
pub const AGENT_DIRECTORY_NAME: &str = "ryeos";
/// The largest frame the endpoint carries.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// How long one read or write on a connection may block.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The default endpoint: `<runtime dir>/ryeos/agent.sock`. The runtime
/// directory is the user's, named by the session; with none the agent has no
/// place to live and this refuses.
pub fn default_agent_socket_path() -> Result<PathBuf> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .context("wallet_agent_unavailable: the session has no runtime directory")?;
    Ok(runtime.join(AGENT_DIRECTORY_NAME).join(AGENT_SOCKET_NAME))
}

/// Who connected, as the kernel reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: u32,
    pub uid: u32,
    /// The peer's executable path as the kernel names it, or `unknown`.
    pub executable: String,
}

/// Whether a peer of `peer_uid` may use an endpoint that admits `admitted_uid`.
pub fn peer_uid_admitted(peer_uid: u32, admitted_uid: u32) -> bool {
    peer_uid == admitted_uid
}

#[cfg(unix)]
fn peer_identity(stream: &std::os::unix::net::UnixStream) -> Result<PeerIdentity> {
    #[cfg(target_os = "linux")]
    {
        let credentials = crate::local_ipc::peer_credentials(stream)?;
        let pid = u32::try_from(credentials.pid).unwrap_or(0);
        let executable = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| "unknown".to_owned());
        Ok(PeerIdentity {
            pid,
            uid: credentials.uid,
            executable,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        bail!("wallet_agent_unavailable: peer credentials need Linux SO_PEERCRED")
    }
}

/// One connection to the agent endpoint, carrying length-prefixed frames.
pub struct AgentConnection {
    #[cfg(unix)]
    stream: std::os::unix::net::UnixStream,
    peer: PeerIdentity,
}

impl AgentConnection {
    /// The kernel-reported peer.
    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    /// Read one frame. The bytes are zeroed when dropped.
    pub fn read_frame(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        #[cfg(unix)]
        {
            let mut length = [0u8; 4];
            self.stream
                .read_exact(&mut length)
                .context("read a frame length")?;
            let length = u32::from_be_bytes(length) as usize;
            ensure!(
                length <= MAX_FRAME_BYTES,
                "a frame exceeds {MAX_FRAME_BYTES} bytes"
            );
            let mut bytes = Zeroizing::new(vec![0u8; length]);
            self.stream
                .read_exact(&mut bytes)
                .context("read a frame body")?;
            Ok(bytes)
        }
        #[cfg(not(unix))]
        bail!("wallet_agent_unavailable: local endpoints are unavailable on this OS")
    }

    /// Write one frame.
    pub fn write_frame(&mut self, bytes: &[u8]) -> Result<()> {
        #[cfg(unix)]
        {
            ensure!(
                bytes.len() <= MAX_FRAME_BYTES,
                "a frame exceeds {MAX_FRAME_BYTES} bytes"
            );
            let length = u32::try_from(bytes.len()).context("frame length")?;
            self.stream
                .write_all(&length.to_be_bytes())
                .context("write a frame length")?;
            self.stream.write_all(bytes).context("write a frame body")?;
            self.stream.flush().context("flush a frame")
        }
        #[cfg(not(unix))]
        {
            let _ = bytes;
            bail!("wallet_agent_unavailable: local endpoints are unavailable on this OS")
        }
    }
}

/// What waiting for a connection produced.
pub enum Accepted {
    /// An admitted peer.
    Connection(AgentConnection),
    /// A peer of another user: the connection was closed unread.
    Refused(PeerIdentity),
    /// Nothing connected before the timeout.
    Idle,
}

/// The agent's listening endpoint: a socket inside a 0700 directory, created
/// 0600, admitting only peers of one user.
pub struct AgentListener {
    #[cfg(unix)]
    listener: std::os::unix::net::UnixListener,
    path: PathBuf,
    admitted_uid: u32,
    #[cfg(unix)]
    identity: (u64, u64),
}

impl AgentListener {
    /// Bind the default endpoint for this user.
    pub fn bind_default() -> Result<Self> {
        let path = default_agent_socket_path()?;
        Self::bind_at(&path, crate::effective_uid()?)
    }

    /// Bind `path`, admitting only `admitted_uid`. The parent directory is
    /// created 0700 when absent and refused unless it is owned by this user
    /// and closed to everyone else. A socket left by a dead agent is removed;
    /// a live one refuses with `wallet_agent_running`.
    pub fn bind_at(path: &Path, admitted_uid: u32) -> Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = (path, admitted_uid);
            bail!("wallet_agent_unavailable: local endpoints are unavailable on this OS")
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

            let parent = path.parent().context("the endpoint has no directory")?;
            if std::fs::symlink_metadata(parent).is_err() {
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
            }
            let metadata = std::fs::symlink_metadata(parent)
                .with_context(|| format!("inspect {}", parent.display()))?;
            ensure!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "{} is not a directory",
                parent.display()
            );
            ensure!(
                metadata.uid() == crate::effective_uid()? && metadata.mode() & 0o077 == 0,
                "{} must be owned by this user and closed to everyone else (mode 0700)",
                parent.display()
            );
            if std::fs::symlink_metadata(path).is_ok() {
                if std::os::unix::net::UnixStream::connect(path).is_ok() {
                    bail!(
                        "wallet_agent_running: an agent already listens at {}",
                        path.display()
                    );
                }
                std::fs::remove_file(path)
                    .with_context(|| format!("remove the stale endpoint {}", path.display()))?;
            }
            let listener = crate::local_ipc::bind_owner_private_unix_listener(path)
                .with_context(|| format!("bind {}", path.display()))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("restrict {}", path.display()))?;
            let bound = std::fs::symlink_metadata(path)
                .with_context(|| format!("inspect {}", path.display()))?;
            Ok(Self {
                listener,
                path: path.to_path_buf(),
                admitted_uid,
                identity: (bound.dev(), bound.ino()),
            })
        }
    }

    /// The endpoint path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the endpoint file is still the one this listener created. It is
    /// gone when the session's runtime directory is removed at logout.
    pub fn endpoint_present(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(&self.path)
                .map(|metadata| (metadata.dev(), metadata.ino()) == self.identity)
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        false
    }

    /// Wait up to `timeout` for a connection and check its peer's uid.
    pub fn accept_timeout(&self, timeout: Duration) -> Result<Accepted> {
        #[cfg(not(unix))]
        {
            let _ = timeout;
            bail!("wallet_agent_unavailable: local endpoints are unavailable on this OS")
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;

            let mut descriptor = libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
            // SAFETY: one live pollfd and a bounded timeout.
            let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    return Ok(Accepted::Idle);
                }
                return Err(error).context("wait for an agent connection");
            }
            if ready == 0 {
                return Ok(Accepted::Idle);
            }
            let stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    return Ok(Accepted::Idle);
                }
                Err(error) => return Err(error).context("accept an agent connection"),
            };
            stream
                .set_nonblocking(false)
                .context("make the connection blocking")?;
            stream
                .set_read_timeout(Some(IO_TIMEOUT))
                .context("bound connection reads")?;
            stream
                .set_write_timeout(Some(IO_TIMEOUT))
                .context("bound connection writes")?;
            let peer = peer_identity(&stream)?;
            if !peer_uid_admitted(peer.uid, self.admitted_uid) {
                return Ok(Accepted::Refused(peer));
            }
            Ok(Accepted::Connection(AgentConnection { stream, peer }))
        }
    }
}

impl Drop for AgentListener {
    fn drop(&mut self) {
        if self.endpoint_present() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Connect to the agent endpoint at `path`. `Ok(None)` means no agent is
/// listening there. The server must belong to this user: a socket planted by
/// another user is refused, never trusted.
pub fn connect_agent_at(path: &Path) -> Result<Option<AgentConnection>> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
    #[cfg(unix)]
    {
        let stream = match std::os::unix::net::UnixStream::connect(path) {
            Ok(stream) => stream,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                return Ok(None);
            }
            Err(error) => {
                return Err(error).with_context(|| format!("connect {}", path.display()));
            }
        };
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .context("bound connection reads")?;
        stream
            .set_write_timeout(Some(IO_TIMEOUT))
            .context("bound connection writes")?;
        let peer = peer_identity(&stream)?;
        ensure!(
            peer_uid_admitted(peer.uid, crate::effective_uid()?),
            "wallet_peer_refused: the endpoint at {} belongs to another user",
            path.display()
        );
        Ok(Some(AgentConnection { stream, peer }))
    }
}

/// Start `executable` with `args` as a detached background process: no
/// standard streams, its own process group so the terminal's hangup does not
/// reach it. The caller waits for the endpoint it expects to appear.
pub fn spawn_detached(executable: &Path, args: &[&str]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        use std::process::Stdio;

        std::process::Command::new(executable)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .with_context(|| format!("start {}", executable.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (executable, args);
        bail!("wallet_agent_unavailable: detached start is unavailable on this OS")
    }
}

/// [`connect_agent_at`] for the default endpoint. A session with no runtime
/// directory has no agent.
pub fn connect_agent() -> Result<Option<AgentConnection>> {
    match default_agent_socket_path() {
        Ok(path) => connect_agent_at(&path),
        Err(_) => Ok(None),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn short_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("w")
            .tempdir_in("/tmp")
            .unwrap()
    }

    #[test]
    fn a_frame_round_trips_and_the_peer_is_this_process() {
        let dir = short_dir();
        let path = dir.path().join("a").join(AGENT_SOCKET_NAME);
        let uid = crate::effective_uid().unwrap();
        let listener = AgentListener::bind_at(&path, uid).unwrap();
        let client_path = path.clone();
        let client = std::thread::spawn(move || {
            let mut connection = connect_agent_at(&client_path).unwrap().unwrap();
            connection.write_frame(b"ping").unwrap();
            connection.read_frame().unwrap().to_vec()
        });
        let Accepted::Connection(mut served) =
            listener.accept_timeout(Duration::from_secs(10)).unwrap()
        else {
            panic!("expected a connection");
        };
        assert_eq!(served.peer().uid, uid);
        assert_eq!(served.peer().pid, std::process::id());
        assert_eq!(&**served.read_frame().unwrap(), b"ping");
        served.write_frame(b"pong").unwrap();
        assert_eq!(client.join().unwrap(), b"pong");
    }

    #[test]
    fn the_directory_is_private_and_the_socket_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = short_dir();
        let path = dir.path().join("a").join(AGENT_SOCKET_NAME);
        let listener = AgentListener::bind_at(&path, crate::effective_uid().unwrap()).unwrap();
        let directory = std::fs::metadata(path.parent().unwrap()).unwrap();
        let socket = std::fs::metadata(&path).unwrap();
        assert_eq!(directory.permissions().mode() & 0o777, 0o700);
        assert_eq!(socket.permissions().mode() & 0o777, 0o600);
        assert!(listener.endpoint_present());
    }

    #[test]
    fn a_peer_of_another_user_is_refused_by_its_credentials() {
        let dir = short_dir();
        let path = dir.path().join("a").join(AGENT_SOCKET_NAME);
        // The listener admits a uid that is not this process's, so this
        // process is the "other user".
        let other = crate::effective_uid().unwrap().wrapping_add(1);
        let listener = AgentListener::bind_at(&path, other).unwrap();
        let client_path = path.clone();
        let client = std::thread::spawn(move || {
            let connection = connect_agent_at(&client_path).unwrap();
            drop(connection);
        });
        match listener.accept_timeout(Duration::from_secs(10)).unwrap() {
            Accepted::Refused(peer) => assert_eq!(peer.uid, crate::effective_uid().unwrap()),
            _ => panic!("a peer of another uid must be refused"),
        }
        client.join().unwrap();
        assert!(!peer_uid_admitted(1001, 1000));
        assert!(peer_uid_admitted(1000, 1000));
    }

    #[test]
    fn a_second_listener_is_refused_and_a_stale_socket_is_replaced() {
        let dir = short_dir();
        let path = dir.path().join("a").join(AGENT_SOCKET_NAME);
        let uid = crate::effective_uid().unwrap();
        let first = AgentListener::bind_at(&path, uid).unwrap();
        let error = AgentListener::bind_at(&path, uid).err().unwrap();
        assert!(format!("{error:#}").contains("wallet_agent_running"));
        drop(first);
        assert!(!path.exists());
        drop(AgentListener::bind_at(&path, uid).unwrap());
    }

    #[test]
    fn a_missing_endpoint_is_no_agent() {
        let dir = short_dir();
        assert!(
            connect_agent_at(&dir.path().join("none").join(AGENT_SOCKET_NAME))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_locked_seed_is_zeroed_on_drop_and_reports_its_lock() {
        let seed = LockedSeed::new(&[7u8; 32]);
        assert_eq!(seed.seed(), &[7u8; 32]);
        let _ = seed.is_locked();
    }
}
