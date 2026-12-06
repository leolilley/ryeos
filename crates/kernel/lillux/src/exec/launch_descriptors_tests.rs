//! Every launch path leaves the parent's ambient descriptors behind.
//!
//! The parent here holds three decoys that stand for a wallet's secrets: an
//! open key file, a sealed memory file and a connected socket, each copied to
//! a high descriptor number WITHOUT close-on-exec. A child must find none of
//! them, by number or by scanning its own descriptor table, on every way the
//! daemon starts a program. A control spawn through plain `std::process`
//! shows the probe does see them when nothing scrubs.
//!
//! The probe is a shell script that exits 7 when a decoy number is open, 8
//! when its descriptor table holds a socket, an unlisted memory file or the
//! node key file by path, and 0 otherwise.

use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::Path;
use std::time::Duration;

use super::*;

const KEY_NAME: &str = "node-key.pem";

struct Decoys {
    /// The close-on-exec originals, kept alive for the whole test.
    _originals: (
        std::fs::File,
        InheritedDescriptorAuthority,
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
    ),
    /// The inheritable copies: what a leak would look like.
    copies: Vec<OwnedFd>,
}

impl Decoys {
    fn new(dir: &Path) -> Self {
        let key = dir.join(KEY_NAME);
        std::fs::write(&key, b"sealed key file bytes").unwrap();
        let file = std::fs::File::open(&key).unwrap();
        let memfd = sealed_memfd(c"decoy-wallet-secret", b"secret").unwrap();
        let (left, right) = std::os::unix::net::UnixStream::pair().unwrap();
        let copy = |fd: i32, at: i32| {
            // F_DUPFD, unlike F_DUPFD_CLOEXEC, yields an inheritable copy.
            let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD, at) };
            assert!(duplicate >= at, "{}", std::io::Error::last_os_error());
            unsafe { OwnedFd::from_raw_fd(duplicate) }
        };
        let copies = vec![
            copy(file.as_raw_fd(), 300),
            copy(memfd.file().as_raw_fd(), 320),
            copy(left.as_raw_fd(), 340),
        ];
        Self {
            _originals: (file, memfd, left, right),
            copies,
        }
    }

    fn script(&self, dir: &Path) -> String {
        let numbers: Vec<String> = self
            .copies
            .iter()
            .map(|copy| copy.as_raw_fd().to_string())
            .collect();
        let key = dir.join(KEY_NAME);
        format!(
            "for fd in {numbers}; do if [ -e /proc/$$/fd/$fd ]; then exit 7; fi; done; \
             for f in /proc/$$/fd/*; do t=$(readlink \"$f\") || continue; \
             case \"$t\" in socket:*|*/memfd:*|{key}) exit 8;; esac; done; exit 0",
            numbers = numbers.join(" "),
            key = key.display()
        )
    }
}

fn subprocess(script: String) -> SubprocessRequest {
    SubprocessRequest {
        cmd: "/bin/sh".into(),
        argv0: None,
        args: vec!["-c".into(), script],
        cwd: None,
        envs: Vec::new(),
        stdin_data: None,
        timeout: 30.0,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    }
}

#[test]
fn the_probe_sees_the_decoys_when_nothing_scrubs() {
    let dir = tempfile::tempdir().unwrap();
    let decoys = Decoys::new(dir.path());
    let mut command = std::process::Command::new("/bin/sh");
    command.arg("-c").arg(decoys.script(dir.path()));
    // Nothing closes the copies: this is what a leak looks like.
    let status = command.status().unwrap();
    assert_eq!(status.code(), Some(7), "the control spawn must see a decoy");
}

#[test]
fn an_ordinary_spawn_leaves_every_decoy_behind() {
    let dir = tempfile::tempdir().unwrap();
    let decoys = Decoys::new(dir.path());
    let result = lib_spawn(subprocess(decoys.script(dir.path())))
        .unwrap_or_else(|failure| panic!("{}", failure.stderr))
        .wait();
    assert_eq!(result.exit_code, 0, "{}", result.stderr);
}

#[test]
fn an_exact_spawn_leaves_every_decoy_behind() {
    let dir = tempfile::tempdir().unwrap();
    let decoys = Decoys::new(dir.path());
    let result = lib_spawn_exact_inheritance_until(
        subprocess(decoys.script(dir.path())),
        crate::time::MonotonicDeadline::after(Duration::from_secs(10)),
    )
    .unwrap_or_else(|failure| panic!("{}", failure.stderr))
    .wait();
    assert_eq!(result.exit_code, 0, "{}", result.stderr);
}

#[test]
fn an_attachment_spawn_leaves_every_decoy_behind() {
    let dir = tempfile::tempdir().unwrap();
    let decoys = Decoys::new(dir.path());
    let held = lib_spawn_awaiting_attachment_until(
        subprocess(decoys.script(dir.path())),
        crate::time::MonotonicDeadline::after(Duration::from_secs(10)),
    )
    .unwrap_or_else(|failure| panic!("{}", failure.stderr));
    let running = held
        .release_after_attachment()
        .unwrap_or_else(|error| panic!("{}", error.result.stderr));
    let result = running.wait();
    assert_eq!(result.exit_code, 0, "{}", result.stderr);
}

#[test]
fn a_subordinate_process_leaves_every_decoy_behind() {
    let dir = tempfile::tempdir().unwrap();
    let decoys = Decoys::new(dir.path());
    let mut process = crate::subordinate_process::SubordinateProcess::spawn(
        crate::subordinate_process::SubordinateProcessRequest {
            cmd: "/bin/sh".into(),
            argv0: None,
            args: vec!["-c".into(), decoys.script(dir.path())],
            cwd: dir.path().to_str().unwrap().into(),
            envs: Vec::new(),
            limits: None,
            inherited_fds: Vec::new(),
        },
    )
    .unwrap();
    let exit = process.wait_exact_child().unwrap();
    assert_eq!(exit.code, Some(0));
}

#[test]
fn a_group_child_leaves_every_decoy_behind() {
    let dir = tempfile::tempdir().unwrap();
    let decoys = Decoys::new(dir.path());
    let mut child = crate::child_group::spawn_in_own_group(crate::child_group::GroupChildRequest {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), decoys.script(dir.path()).into()],
        env: Vec::new(),
        cwd: dir.path().to_path_buf(),
        stdin: crate::child_group::GroupChildStdio::Null,
        stdout: crate::child_group::GroupChildStdio::Null,
        stderr: crate::child_group::GroupChildStdio::Null,
    })
    .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
}
