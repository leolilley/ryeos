//! A record of the fatal signal that ends the process.
//!
//! [`install`] opens no file and allocates nothing at signal time: the lines
//! it will write (one per signal) are built first, and the handler does only
//! `write(2)` of a prebuilt buffer to a descriptor the caller opened, then
//! puts the handler that was installed before back and returns. A fault
//! signal then fires again and meets that previous action: the standard
//! library's stack-overflow handler still prints its message, and any other
//! previous action, the default included, ends the process as it would have.
//! A signal a process sent itself is ended by the default action instead.

use std::os::fd::RawFd;
use std::sync::OnceLock;

/// The signals a crash is delivered by.
const SIGNALS: [(libc::c_int, &str); 5] = [
    (libc::SIGSEGV, "SIGSEGV"),
    (libc::SIGBUS, "SIGBUS"),
    (libc::SIGABRT, "SIGABRT"),
    (libc::SIGILL, "SIGILL"),
    (libc::SIGFPE, "SIGFPE"),
];

struct Entry {
    signal: libc::c_int,
    line: Vec<u8>,
    previous: libc::sigaction,
}

struct Table {
    fd: RawFd,
    entries: Vec<Entry>,
}

// The previous actions are plain data read only by the handler.
unsafe impl Send for Table {}
unsafe impl Sync for Table {}

static TABLE: OnceLock<Table> = OnceLock::new();

extern "C" fn record_and_hand_back(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    // Only async-signal-safe calls: an atomic load, write(2), sigaction(2).
    let Some(table) = TABLE.get() else {
        // SAFETY: restoring the default action is always sound.
        unsafe { libc::signal(signal, libc::SIG_DFL) };
        return;
    };
    for entry in &table.entries {
        if entry.signal == signal {
            // SAFETY: the buffer and descriptor outlive the process's signal
            // handling; a short or failed write loses only the line.
            unsafe {
                libc::write(table.fd, entry.line.as_ptr().cast(), entry.line.len());
                if !info.is_null() && (*info).si_code <= 0 {
                    // A signal a process sent (raise, abort, kill) does not
                    // fire again on return, and a previous handler that only
                    // looks for a stack guard would let it pass: end it by the
                    // default action.
                    libc::signal(signal, libc::SIG_DFL);
                    libc::raise(signal);
                } else {
                    // A fault fires again on return and meets what was
                    // installed before this recorder.
                    libc::sigaction(signal, &entry.previous, std::ptr::null_mut());
                }
            }
            return;
        }
    }
}

/// Install the recorder once for the process. `fd` is a descriptor the caller
/// keeps open for the life of the process; `prefix` begins each line and the
/// signal's name and number follow it. Refuses a second install.
pub fn install(fd: RawFd, prefix: &str) -> std::io::Result<()> {
    let mut entries = Vec::with_capacity(SIGNALS.len());
    for (signal, name) in SIGNALS {
        let mut line = format!("{prefix}fatal signal {name} ({signal})\n").into_bytes();
        line.truncate(512);
        // SAFETY: a zeroed sigaction is the documented empty value.
        let previous: libc::sigaction = unsafe { std::mem::zeroed() };
        entries.push(Entry {
            signal,
            line,
            previous,
        });
    }
    // Read what each signal does now before anything is installed, so the
    // table is complete when the first handler can run.
    for entry in &mut entries {
        // SAFETY: a null new action only queries the current one.
        if unsafe { libc::sigaction(entry.signal, std::ptr::null(), &mut entry.previous) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    let signals: Vec<libc::c_int> = entries.iter().map(|entry| entry.signal).collect();
    TABLE
        .set(Table { fd, entries })
        .map_err(|_| std::io::Error::other("the fatal-signal recorder is already installed"))?;
    for signal in signals {
        // SAFETY: plain sigaction with an initialised action. The handler
        // runs on the thread's alternate stack when it has one (the standard
        // library gives every thread one) so a stack overflow can be recorded.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = record_and_hand_back as *const () as usize;
            action.sa_flags = libc::SA_ONSTACK | libc::SA_NODEFER | libc::SA_SIGINFO;
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Send `signal` to the process `pid`. For a test that needs a process to end
/// by a signal its handler can record.
pub fn send_signal(pid: u32, signal: i32) -> std::io::Result<()> {
    // SAFETY: a plain kill(2) of a process the caller names.
    let sent = unsafe { libc::kill(pid as libc::pid_t, signal) };
    if sent == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
