//! A process that cleared its dumpable flag cannot be read or attached to by
//! another process of the same account. The child is this test binary run
//! again; it needs no privilege, but a caller with `CAP_SYS_PTRACE` (root)
//! may inspect any process, so the check is skipped for one.

#![cfg(target_os = "linux")]

use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Command, Stdio};

const CHILD_ENV: &str = "LILLUX_NON_DUMPABLE_CHILD";
const READY: &str = "NON-DUMPABLE-READY";

/// Entry of the child run: clear the flag, announce, then wait for stdin EOF.
#[test]
fn non_dumpable_child_entry() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    lillux::process_control::make_current_process_non_dumpable().expect("clear dumpable");
    assert!(!lillux::process_control::current_process_dumpable().expect("read dumpable"));
    println!("{READY}");
    std::io::stdout().flush().expect("flush");
    let mut sink = String::new();
    while std::io::stdin().read_line(&mut sink).unwrap_or(0) > 0 {
        sink.clear();
    }
}

#[test]
fn a_non_dumpable_process_refuses_same_account_memory_read_and_ptrace() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root holds CAP_SYS_PTRACE and may inspect any process");
        return;
    }
    let mut child = Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", "non_dumpable_child_entry", "--nocapture"])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child");
    let mut lines = BufReader::new(child.stdout.take().expect("child stdout")).lines();
    let ready = lines.any(|line| line.map(|line| line == READY).unwrap_or(false));
    assert!(ready, "the child never reported it was non-dumpable");
    let pid = child.id();

    let mem = std::fs::File::open(format!("/proc/{pid}/mem"));
    let mem_error = mem.expect_err("a non-dumpable process's memory must not open");
    assert!(
        matches!(mem_error.raw_os_error(), Some(libc::EACCES | libc::EPERM)),
        "unexpected /proc/<pid>/mem error: {mem_error}"
    );

    let attached = unsafe { libc::ptrace(libc::PTRACE_ATTACH, pid as libc::pid_t, 0, 0) };
    let attach_errno = std::io::Error::last_os_error().raw_os_error();
    if attached == 0 {
        unsafe { libc::ptrace(libc::PTRACE_DETACH, pid as libc::pid_t, 0, 0) };
    }
    assert_eq!(attached, -1, "ptrace attached to a non-dumpable process");
    assert_eq!(attach_errno, Some(libc::EPERM));

    drop(child.stdin.take());
    child.wait().expect("wait for child");
}
