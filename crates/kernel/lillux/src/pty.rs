//! A pseudo-terminal for tests of terminal programs.
//!
//! `Terminal::open` makes a pseudo-terminal pair at a given size. `spawn`
//! runs a program with the pair's slave as its stdin, stdout and stderr and
//! as its controlling terminal (its own session), and the returned
//! `TerminalChild` writes keystrokes to the master and reads what the
//! program draws. It is for tests that need a real terminal (raw mode, key
//! events, window size); it carries no production authority and does not go
//! through the fork barrier.

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

/// An open pseudo-terminal pair.
pub struct Terminal {
    master: File,
    slave_name: CString,
}

impl Terminal {
    /// Open a pair whose window is `rows` by `columns`.
    pub fn open(rows: u16, columns: u16) -> Result<Self> {
        // SAFETY: plain pseudo-terminal calls on a descriptor owned here.
        let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if master < 0 {
            return Err(std::io::Error::last_os_error()).context("open a pseudo-terminal");
        }
        // SAFETY: `master` is a fresh descriptor this function now owns.
        let master = unsafe { File::from_raw_fd(master) };
        let mut name = [0 as libc::c_char; 128];
        // SAFETY: grantpt, unlockpt and ptsname_r act on the descriptor and
        // write a NUL-terminated name into the buffer.
        unsafe {
            if libc::grantpt(master.as_raw_fd()) != 0 || libc::unlockpt(master.as_raw_fd()) != 0 {
                return Err(std::io::Error::last_os_error()).context("unlock the terminal");
            }
            if libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len()) != 0 {
                return Err(std::io::Error::last_os_error()).context("name the terminal");
            }
        }
        // SAFETY: ptsname_r wrote a NUL-terminated name.
        let slave_name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_owned();
        let size = libc::winsize {
            ws_row: rows,
            ws_col: columns,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: TIOCSWINSZ reads one winsize from the pointer.
        if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) } != 0 {
            return Err(std::io::Error::last_os_error()).context("set the window size");
        }
        Ok(Self { master, slave_name })
    }

    /// Run `program` on the terminal as a session leader with it as the
    /// controlling terminal. The environment is exactly `envs`.
    pub fn spawn(
        self,
        program: &Path,
        args: &[&OsStr],
        envs: &[(&str, &OsStr)],
    ) -> Result<TerminalChild> {
        self.spawn_inner(program, args, envs, false)
    }

    /// [`Terminal::spawn`], handing the child this process's test unlock
    /// through the same descriptor mapping as the other attach helpers.
    #[cfg(any(test, feature = "test-support"))]
    pub fn spawn_with_test_unlock(
        self,
        program: &Path,
        args: &[&OsStr],
        envs: &[(&str, &OsStr)],
    ) -> Result<TerminalChild> {
        self.spawn_inner(program, args, envs, true)
    }

    fn spawn_inner(
        self,
        program: &Path,
        args: &[&OsStr],
        envs: &[(&str, &OsStr)],
        test_unlock: bool,
    ) -> Result<TerminalChild> {
        let slave = self.slave_name.clone();
        let mut command = Command::new(program);
        command
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (key, value) in envs {
            command.env(key, value);
        }
        #[cfg(any(test, feature = "test-support"))]
        if test_unlock {
            crate::crypto::test_unlock::attach_to_command(&mut command)
                .map_err(|error| anyhow::anyhow!("hand the test unlock to the child: {error}"))?;
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = test_unlock;
        // SAFETY: setsid, open, ioctl and dup2 are async-signal-safe; the name
        // was allocated before the fork.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let terminal = libc::open(slave.as_ptr(), libc::O_RDWR);
                if terminal < 0 || libc::ioctl(terminal, libc::TIOCSCTTY, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                for target in 0..=2 {
                    if libc::dup2(terminal, target) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if terminal > 2 {
                    libc::close(terminal);
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .with_context(|| format!("spawn {}", program.display()))?;
        Ok(TerminalChild {
            child,
            master: self.master,
            seen: Vec::new(),
        })
    }
}

/// A program running on a pseudo-terminal.
pub struct TerminalChild {
    child: Child,
    master: File,
    seen: Vec<u8>,
}

impl TerminalChild {
    /// Type `bytes` at the program.
    pub fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.master
            .write_all(bytes)
            .context("write to the terminal")
    }

    /// Everything the program has drawn so far, lossily decoded.
    pub fn screen_text(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    /// Read what the program draws until `wanted` appears in the text read
    /// since the last call that returned, or `within` elapses.
    pub fn read_until(&mut self, wanted: &str, within: Duration) -> Result<bool> {
        let deadline = Instant::now() + within;
        // SAFETY: fcntl on a descriptor this struct owns.
        let flags = unsafe { libc::fcntl(self.master.as_raw_fd(), libc::F_GETFL) };
        // SAFETY: as above.
        if flags < 0
            || unsafe {
                libc::fcntl(
                    self.master.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                )
            } < 0
        {
            bail!("make the terminal non-blocking");
        }
        let mut buffer = [0u8; 4096];
        loop {
            if String::from_utf8_lossy(&self.seen).contains(wanted) {
                return Ok(true);
            }
            match self.master.read(&mut buffer) {
                Ok(0) => return Ok(false),
                Ok(count) => self.seen.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Ok(false);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                // The program closed its side (EIO on a hung-up pty master).
                Err(error) if error.raw_os_error() == Some(libc::EIO) => return Ok(false),
                Err(error) => return Err(error).context("read the terminal"),
            }
        }
    }

    /// Forget the text read so far, so the next `read_until` sees only what is
    /// drawn after this call.
    pub fn forget_screen(&mut self) {
        self.seen.clear();
    }

    /// The program's exit status if it has ended.
    pub fn try_exit(&mut self) -> Result<Option<ExitStatus>> {
        self.child.try_wait().context("poll the program")
    }

    /// Wait up to `within` for the program to end.
    pub fn wait_exit(&mut self, within: Duration) -> Result<Option<ExitStatus>> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.try_exit()? {
                return Ok(Some(status));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// End the program.
    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for TerminalChild {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_reads_typed_input_and_draws_on_the_terminal() {
        let terminal = Terminal::open(24, 80).unwrap();
        let mut child = terminal
            .spawn(
                Path::new("/bin/sh"),
                &[
                    OsStr::new("-c"),
                    OsStr::new("[ -t 0 ] && stty size; read line; echo got:$line"),
                ],
                &[("PATH", OsStr::new("/usr/bin:/bin"))],
            )
            .unwrap();
        assert!(child.read_until("24 80", Duration::from_secs(5)).unwrap());
        child.send(b"hello\n").unwrap();
        assert!(
            child
                .read_until("got:hello", Duration::from_secs(5))
                .unwrap()
        );
        let status = child.wait_exit(Duration::from_secs(5)).unwrap().unwrap();
        assert!(status.success());
    }
}
