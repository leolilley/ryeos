use super::*;

/// A child process of this test binary installs the recorder in a state
/// directory and stops one way; the parent reads what it left. A recorder
/// replaces process-wide hooks, so it never runs in the test process itself.
const CHILD_STATE_ENV: &str = "RYEOS_STOP_CAUSE_TEST_CHILD_STATE";
const STARTED_AT: &str = "2026-12-01T00:00:00Z";

fn run_child(name: &str, state_dir: &Path) -> (std::process::ExitStatus, String) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD_STATE_ENV, state_dir)
        .output()
        .unwrap();
    (
        output.status,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn child_state() -> Option<PathBuf> {
    std::env::var_os(CHILD_STATE_ENV).map(PathBuf::from)
}

#[test]
fn child_panics() {
    let Some(dir) = child_state() else { return };
    install(&dir, STARTED_AT).unwrap();
    let _ = std::thread::Builder::new()
        .name("planted".into())
        .spawn(|| panic!("planted panic"))
        .unwrap()
        .join();
    std::process::exit(101);
}

#[cfg(unix)]
#[test]
fn child_segfaults() {
    let Some(dir) = child_state() else { return };
    install(&dir, STARTED_AT).unwrap();
    // SAFETY: raising a signal the recorder was installed for.
    unsafe { libc::raise(libc::SIGSEGV) };
}

#[cfg(unix)]
#[test]
fn child_overflows_its_stack() {
    let Some(dir) = child_state() else { return };
    install(&dir, STARTED_AT).unwrap();
    #[allow(unconditional_recursion)]
    fn recurse(depth: u64) -> u64 {
        let pad = [depth as u8; 4096];
        std::hint::black_box(&pad);
        recurse(depth + 1) + u64::from(pad[0])
    }
    std::hint::black_box(recurse(0));
}

#[test]
fn a_panic_leaves_its_line_and_still_runs_the_earlier_hook() {
    let dir = tempfile::tempdir().unwrap();
    let (status, stderr) = run_child("stop_cause::tests::child_panics", dir.path());
    assert_eq!(status.code(), Some(101));
    assert!(stderr.contains("planted panic"), "{stderr}");
    let cause = read_cause(dir.path(), STARTED_AT).expect("a cause line");
    assert!(
        cause.contains("planted panic") && cause.contains("thread planted"),
        "{cause}"
    );
}

#[cfg(unix)]
#[test]
fn a_fatal_signal_leaves_its_line_and_still_ends_the_process_by_that_signal() {
    use std::os::unix::process::ExitStatusExt;
    let dir = tempfile::tempdir().unwrap();
    let (status, _) = run_child("stop_cause::tests::child_segfaults", dir.path());
    assert_eq!(status.signal(), Some(libc::SIGSEGV));
    assert_eq!(
        read_cause(dir.path(), STARTED_AT).as_deref(),
        Some("fatal signal SIGSEGV (11)")
    );
}

#[cfg(unix)]
#[test]
fn a_stack_overflow_is_recorded_and_the_standard_message_is_kept() {
    use std::os::unix::process::ExitStatusExt;
    let dir = tempfile::tempdir().unwrap();
    let (status, stderr) = run_child("stop_cause::tests::child_overflows_its_stack", dir.path());
    assert!(
        matches!(
            status.signal(),
            Some(libc::SIGSEGV | libc::SIGABRT | libc::SIGBUS)
        ),
        "{status:?}"
    );
    assert!(stderr.contains("has overflowed its stack"), "{stderr}");
    let cause = read_cause(dir.path(), STARTED_AT).expect("a cause line");
    assert!(cause.starts_with("fatal signal SIG"), "{cause}");
}

#[test]
fn a_cause_file_of_another_incarnation_names_nothing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        cause_path(dir.path()),
        format!("{STARTED_AT}\npanic in thread main at a.rs:1: x\n"),
    )
    .unwrap();
    assert!(read_cause(dir.path(), "2026-12-02T00:00:00Z").is_none());
    assert!(read_cause(dir.path(), STARTED_AT).is_some());
    // A header with no cause line is no cause.
    std::fs::write(cause_path(dir.path()), format!("{STARTED_AT}\n")).unwrap();
    assert!(read_cause(dir.path(), STARTED_AT).is_none());
    remove(dir.path());
    assert!(!cause_path(dir.path()).exists());
}

#[test]
fn an_unclean_exit_without_a_cause_file_says_none_was_recorded() {
    use crate::lifecycle_marker::{InferredExit, UncleanExit};
    let dir = tempfile::tempdir().unwrap();
    let identity = lillux::process_control::capture_current_process_identity().unwrap();
    let unclean = InferredExit::Unclean(UncleanExit {
        identity,
        started_at: STARTED_AT.into(),
        launch_route: None,
        cause: None,
    });
    let Some(InferredExit::Unclean(filled)) = with_cause(Some(unclean), dir.path()) else {
        panic!("an unclean exit stays unclean");
    };
    assert_eq!(filled.cause.as_deref(), Some(NO_IN_PROCESS_CAUSE));
}
