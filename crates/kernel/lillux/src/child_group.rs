//! Child processes that lead their own process group and die with their
//! parent, plus the matching group signalling and parent-termination hooks.
//!
//! These are small helpers for workload binaries that supervise one external
//! program: start it so that nothing it spawns outlives the supervisor, tear
//! the whole group down on request, and shut down cleanly when the supervisor
//! itself is asked to terminate.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

/// A signal sent to every member of a process group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupSignal {
    /// Ask the members to exit (SIGTERM).
    Terminate,
    /// End the members without giving them a chance to react (SIGKILL).
    Kill,
}

/// Where one of the child's standard streams goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupChildStdio {
    /// A pipe to the parent, taken from the returned [`Child`].
    Piped,
    /// `/dev/null`.
    Null,
    /// The parent's own stream.
    Inherit,
}

impl GroupChildStdio {
    fn stdio(self) -> Stdio {
        match self {
            Self::Piped => Stdio::piped(),
            Self::Null => Stdio::null(),
            Self::Inherit => Stdio::inherit(),
        }
    }
}

/// One child to start as the leader of its own process group. The child sees
/// only `env` (the parent's environment is not inherited) and starts in `cwd`.
/// It is a request rather than a caller-built `Command`, so no caller hook can
/// run in the child before the fork barrier's descriptor scrub.
#[derive(Clone, Debug)]
pub struct GroupChildRequest {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    pub cwd: PathBuf,
    pub stdin: GroupChildStdio,
    pub stdout: GroupChildStdio,
    pub stderr: GroupChildStdio,
}

/// How long a spawn waits for the fork barrier before it is refused.
#[cfg(unix)]
const FORK_BARRIER_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Start `request` as the leader of a new process group that dies with this
/// process. `PR_SET_PDEATHSIG` is tied to the thread that forks, so the
/// caller must keep that thread alive for as long as the child runs.
///
/// The child is created through Lillux's fork barrier, like every other
/// Lillux spawn: between fork and exec it holds none of this process's
/// fork-sensitive descriptors (exact operational locks), so another thread of
/// this process can release and re-take such a lock meanwhile. Unlike the
/// other spawns it keeps this process's session, so it is not detached from
/// the controlling terminal.
#[cfg(unix)]
pub fn spawn_in_own_group(request: GroupChildRequest) -> io::Result<Child> {
    spawn_in_own_group_with(request, None, &[])
}

/// [`spawn_in_own_group`] for a program that is a held descriptor: the
/// request's `program` is the held descriptor's path, and the descriptors in
/// `held` stay open across the start, so the file that was checked is the
/// file that runs.
#[cfg(unix)]
pub fn spawn_in_own_group_held(
    request: GroupChildRequest,
    held: &[crate::exec::InheritedDescriptorAuthority],
) -> io::Result<Child> {
    spawn_in_own_group_with(request, None, held)
}

/// [`spawn_in_own_group`] with an optional extra hook run in the child after
/// the barrier's scrub and the parent-death setup, just before exec. Only
/// this module's tests pass one.
#[cfg(unix)]
fn spawn_in_own_group_with(
    request: GroupChildRequest,
    before_exec: Option<Box<dyn FnMut() -> io::Result<()> + Send + Sync>>,
    held: &[crate::exec::InheritedDescriptorAuthority],
) -> io::Result<Child> {
    use std::os::unix::process::CommandExt;

    let mut command = Command::new(&request.program);
    command
        .args(&request.args)
        .env_clear()
        .envs(request.env.iter().map(|(key, value)| (key, value)))
        .current_dir(&request.cwd)
        .stdin(request.stdin.stdio())
        .stdout(request.stdout.stdio())
        .stderr(request.stderr.stdio())
        .process_group(0);
    let preserved = held
        .iter()
        .map(|authority| std::os::fd::AsRawFd::as_raw_fd(authority.file()))
        .collect::<std::collections::BTreeSet<i32>>();
    crate::exec::configure_inherited_descriptor_authorities(&mut command, held)
        .map_err(io::Error::other)?;
    // The scrub is installed first, so it runs before every hook below.
    let custody = crate::exec::prepare_command_fork_custody(
        &mut command,
        &preserved,
        std::time::Instant::now() + FORK_BARRIER_WAIT,
    )
    .map_err(|refusal| io::Error::new(io::ErrorKind::WouldBlock, refusal))?;
    // SAFETY: getpid has no preconditions.
    let parent = unsafe { libc::getpid() };
    // SAFETY: the closure calls only async-signal-safe functions (prctl,
    // getppid, _exit) and touches no allocator or lock.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0,
                0,
                0,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            // The parent may have died between fork and prctl.
            if libc::getppid() != parent {
                libc::_exit(1);
            }
            Ok(())
        });
        if let Some(hook) = before_exec {
            command.pre_exec(hook);
        }
    }
    crate::exec::spawn_command_with_fork_custody(&mut command, Some(custody))
}

/// Signal every member of the process group led by `leader`. A group with no
/// members left is not an error; a leader of 0 or 1, or one that does not fit
/// a pid, is ignored.
#[cfg(unix)]
pub fn signal_group(leader: u32, signal: GroupSignal) {
    let signal = match signal {
        GroupSignal::Terminate => libc::SIGTERM,
        GroupSignal::Kill => libc::SIGKILL,
    };
    let Ok(leader) = libc::pid_t::try_from(leader) else {
        return;
    };
    if leader <= 1 {
        return;
    }
    // SAFETY: kill with a negative pid addresses a process group; both
    // arguments are plain integers.
    unsafe {
        libc::kill(-leader, signal);
    }
}

/// Run `on_terminate` on SIGTERM or SIGINT, then exit with 143. Runs on its
/// own thread, so the callback may block while other work winds down.
#[cfg(unix)]
pub fn exit_on_terminate(on_terminate: impl FnOnce() + Send + 'static) -> io::Result<()> {
    use signal_hook::consts::{SIGINT, SIGTERM};
    let mut signals = signal_hook::iterator::Signals::new([SIGTERM, SIGINT])?;
    std::thread::spawn(move || {
        if signals.forever().next().is_some() {
            on_terminate();
            std::process::exit(143);
        }
    });
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn sleep_request(seconds: &str) -> GroupChildRequest {
        GroupChildRequest {
            program: "sleep".into(),
            args: vec![seconds.into()],
            env: vec![("PATH".into(), std::env::var_os("PATH").unwrap_or_default())],
            cwd: std::env::temp_dir(),
            stdin: GroupChildStdio::Null,
            stdout: GroupChildStdio::Null,
            stderr: GroupChildStdio::Null,
        }
    }

    #[test]
    fn a_held_program_runs_from_the_descriptor_it_was_checked_on() {
        let temp = tempfile::tempdir().unwrap();
        let copy = temp.path().join("true-copy");
        std::fs::copy("/bin/true", &copy).unwrap();
        let directory = crate::PinnedDirectory::open(temp.path()).unwrap().unwrap();
        let file = directory
            .open_pinned_regular(std::ffi::OsStr::new("true-copy"), false)
            .unwrap()
            .unwrap();
        let held = file.into_inherited_descriptor_path().unwrap();
        // The path is replaced after the check; the held file still runs.
        std::fs::remove_file(&copy).unwrap();
        std::fs::write(&copy, b"not a program").unwrap();
        let mut child = spawn_in_own_group_held(
            GroupChildRequest {
                program: held.path().to_path_buf(),
                args: Vec::new(),
                env: Vec::new(),
                cwd: std::env::temp_dir(),
                stdin: GroupChildStdio::Null,
                stdout: GroupChildStdio::Null,
                stderr: GroupChildStdio::Null,
            },
            std::slice::from_ref(&held),
        )
        .unwrap();
        assert!(child.wait().unwrap().success());
    }

    fn pgid_of(pid: u32) -> libc::pid_t {
        // SAFETY: getpgid takes a plain integer.
        unsafe { libc::getpgid(pid as libc::pid_t) }
    }

    #[test]
    fn spawned_child_leads_its_own_group_and_group_signal_ends_it() {
        let mut child = spawn_in_own_group(sleep_request("30")).unwrap();
        let pid = child.id();
        assert_eq!(pgid_of(pid), pid as libc::pid_t);
        assert_ne!(pgid_of(pid), pgid_of(std::process::id()));

        signal_group(pid, GroupSignal::Terminate);
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn kill_signal_ends_the_group_and_repeat_signal_is_harmless() {
        let mut child = spawn_in_own_group(sleep_request("30")).unwrap();
        let pid = child.id();
        signal_group(pid, GroupSignal::Kill);
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        // The group is gone and the pid reaped; this must not panic.
        signal_group(pid, GroupSignal::Kill);
    }

    /// A pipe the child writes one byte to when it reaches the hold, and
    /// blocks reading from until the parent writes one byte to release it.
    struct Hold {
        reached: std::fs::File,
        release: std::fs::File,
        child_reached: libc::c_int,
        child_release: libc::c_int,
    }

    fn hold() -> Hold {
        use std::os::fd::FromRawFd;
        let mut reached = [0; 2];
        let mut release = [0; 2];
        // SAFETY: pipe2 fills two descriptors on success.
        unsafe {
            assert_eq!(libc::pipe2(reached.as_mut_ptr(), libc::O_CLOEXEC), 0);
            assert_eq!(libc::pipe2(release.as_mut_ptr(), libc::O_CLOEXEC), 0);
        }
        Hold {
            // SAFETY: each descriptor was just created and is owned once.
            reached: unsafe { std::fs::File::from_raw_fd(reached[0]) },
            release: unsafe { std::fs::File::from_raw_fd(release[1]) },
            child_reached: reached[1],
            child_release: release[0],
        }
    }

    /// The child-side hook: signal that it is held, then block until
    /// released. Only async-signal-safe calls (write, read).
    fn hold_hook(
        child_reached: libc::c_int,
        child_release: libc::c_int,
    ) -> impl FnMut() -> io::Result<()> + Send + Sync + 'static {
        move || {
            let byte = 1u8;
            let mut buffer = 0u8;
            // SAFETY: both descriptors are open in the child and the buffers
            // are one valid byte each.
            unsafe {
                libc::write(child_reached, (&byte as *const u8).cast(), 1);
                libc::read(child_release, (&mut buffer as *mut u8).cast(), 1);
            }
            Ok(())
        }
    }

    impl Hold {
        fn wait_reached(&mut self) {
            use std::io::Read;
            let mut byte = [0u8; 1];
            self.reached
                .read_exact(&mut byte)
                .expect("the child reached the hold");
        }

        fn release(&mut self) {
            use std::io::Write;
            self.release
                .write_all(&[1])
                .expect("release the held child");
        }
    }

    /// A child created through the barrier and held just before exec holds
    /// none of this process's exact operational locks: another thread of this
    /// process releases and re-takes such a lock (the kind a state lock
    /// wraps), and the re-take succeeds once the held child is let go.
    #[test]
    fn a_held_own_group_child_does_not_keep_a_released_lock() {
        let temp = tempfile::tempdir().expect("tempdir");
        let lock_path = temp.path().join("state.lock");
        let lock = crate::locks::ExactExclusiveFileLock::acquire(&lock_path).expect("exact lock");
        let mut hold = hold();
        let (child_reached, child_release) = (hold.child_reached, hold.child_release);
        let spawner = std::thread::spawn(move || {
            spawn_in_own_group_with(
                GroupChildRequest {
                    program: "true".into(),
                    args: Vec::new(),
                    env: vec![("PATH".into(), std::env::var_os("PATH").unwrap_or_default())],
                    cwd: std::env::temp_dir(),
                    stdin: GroupChildStdio::Null,
                    stdout: GroupChildStdio::Null,
                    stderr: GroupChildStdio::Null,
                },
                Some(Box::new(hold_hook(child_reached, child_release))),
                &[],
            )
        });
        hold.wait_reached();
        let retaker = {
            let lock_path = lock_path.clone();
            std::thread::spawn(move || {
                drop(lock);
                crate::locks::ExactExclusiveFileLock::acquire_existing_read_only(&lock_path)
                    .map(drop)
                    .map_err(|error| format!("{error:#}"))
            })
        };
        hold.release();
        let mut child = spawner
            .join()
            .expect("spawner thread")
            .expect("spawn through the barrier");
        child.wait().expect("reap the child");
        retaker
            .join()
            .expect("re-take thread")
            .expect("a same-process re-take was refused while a barrier child was held");
    }

    const RAW_SPAWN_CHILD: &str = "LILLUX_RAW_SPAWN_TWIN_CHILD";

    /// The exposure the barrier removes: a child forked by a raw `Command`
    /// and held before exec keeps a copy of the lock's description, so the
    /// same re-take in this process is refused until the child goes. It runs
    /// in a fresh copy of this test binary, because the held raw child would
    /// also keep copies of other tests' locks.
    #[test]
    fn a_raw_spawn_held_before_exec_keeps_a_released_lock() {
        if std::env::var_os(RAW_SPAWN_CHILD).is_none() {
            let output = Command::new(std::env::current_exe().expect("test binary"))
                .args([
                    "--exact",
                    "child_group::tests::a_raw_spawn_held_before_exec_keeps_a_released_lock",
                    "--test-threads",
                    "1",
                    "--nocapture",
                ])
                .env(RAW_SPAWN_CHILD, "1")
                .output()
                .expect("run the raw-spawn child");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "the raw-spawn child failed: {stdout}{stderr}"
            );
            assert!(
                stdout.contains("1 passed"),
                "the raw-spawn child ran no test: {stdout}"
            );
            return;
        }
        use std::os::unix::process::CommandExt;
        let temp = tempfile::tempdir().expect("tempdir");
        let lock_path = temp.path().join("state.lock");
        let lock = crate::locks::ExactExclusiveFileLock::acquire(&lock_path).expect("exact lock");
        let mut hold = hold();
        let (child_reached, child_release) = (hold.child_reached, hold.child_release);
        let spawner = std::thread::spawn(move || {
            let mut command = Command::new("true");
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            // SAFETY: the hook calls only async-signal-safe functions.
            unsafe {
                command.pre_exec(hold_hook(child_reached, child_release));
            }
            command.spawn()
        });
        hold.wait_reached();
        drop(lock);
        let retaken = crate::locks::ExactExclusiveFileLock::acquire_existing_read_only(&lock_path);
        hold.release();
        let mut child = spawner.join().expect("spawner thread").expect("raw spawn");
        child.wait().expect("reap the child");
        assert!(
            retaken.is_err(),
            "a raw child held before exec did not keep the lock; this test no longer shows the exposure"
        );
    }

    #[test]
    fn signalling_leader_zero_or_one_or_out_of_range_is_a_no_op() {
        signal_group(0, GroupSignal::Kill);
        signal_group(1, GroupSignal::Kill);
        signal_group(u32::MAX, GroupSignal::Kill);
    }
}
