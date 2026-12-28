//! The launch-failure slot: what a launcher records through it, how the record
//! reads back, and what a launch refuses.

use super::*;
use crate::launch_failure_slot::FailureSlot;
use std::os::unix::fs::PermissionsExt as _;

fn failure_document(error: &str) -> HostLaunchFailure {
    launch_failure_document(&"a".repeat(64), "2026-12-28T00:00:00Z", error)
}

fn open_test_slot(directory: &PinnedDirectory) -> crate::launch_failure_slot::FailureSlot {
    let owner = unsafe { libc::geteuid() };
    FailureSlot::open_owned_by(directory, OsStr::new(LAUNCH_FAILURE), owner).unwrap()
}

#[test]
fn a_failure_recorded_through_the_open_slot_is_read_back() {
    let tmp = tempfile::tempdir().unwrap();
    let directory = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
    let slot = open_test_slot(&directory);
    assert!(
        read_launch_failure_in(&directory, &"a".repeat(64))
            .unwrap()
            .is_none()
    );
    slot.record(&failure_document("exec failed after the drop"))
        .unwrap();
    let read = read_launch_failure_in(&directory, &"a".repeat(64))
        .unwrap()
        .unwrap();
    assert_eq!(read.error, "exec failed after the drop");
    assert_eq!(read.pid, std::process::id());
}

#[test]
fn a_launch_after_a_recorded_failure_reads_as_no_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let directory = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
    open_test_slot(&directory)
        .record(&failure_document("first launch failed"))
        .unwrap();
    assert!(
        read_launch_failure_in(&directory, &"a".repeat(64))
            .unwrap()
            .is_some()
    );
    // The next launch opens the slot again and leaves it empty when it succeeds.
    let _next = open_test_slot(&directory);
    assert!(
        read_launch_failure_in(&directory, &"a".repeat(64))
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_record_that_does_not_parse_is_invalid_never_no_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let directory = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
    std::fs::write(tmp.path().join(LAUNCH_FAILURE), b"{ torn").unwrap();
    assert!(read_launch_failure_in(&directory, &"a".repeat(64)).is_err());
    // Another association's record, and an empty error, are invalid too.
    let slot = open_test_slot(&directory);
    slot.record(&launch_failure_document(
        &"b".repeat(64),
        "2026-12-28T00:00:00Z",
        "other",
    ))
    .unwrap();
    assert!(read_launch_failure_in(&directory, &"a".repeat(64)).is_err());
}

#[test]
fn a_hard_linked_record_is_refused_not_truncated() {
    let tmp = tempfile::tempdir().unwrap();
    let directory = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
    let other = tmp.path().join("other");
    std::fs::write(&other, b"keep").unwrap();
    std::fs::hard_link(&other, tmp.path().join(LAUNCH_FAILURE)).unwrap();
    let owner = unsafe { libc::geteuid() };
    assert!(FailureSlot::open_owned_by(&directory, OsStr::new(LAUNCH_FAILURE), owner).is_err());
    assert_eq!(std::fs::read(&other).unwrap(), b"keep");
}

#[test]
fn a_slot_that_is_not_a_regular_file_of_the_owner_refuses_the_launch() {
    let tmp = tempfile::tempdir().unwrap();
    let directory = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
    std::os::unix::fs::symlink("/etc/passwd", tmp.path().join(LAUNCH_FAILURE)).unwrap();
    let owner = unsafe { libc::geteuid() };
    assert!(FailureSlot::open_owned_by(&directory, OsStr::new(LAUNCH_FAILURE), owner).is_err());
    let wrong_owner = owner.wrapping_add(1);
    let other = tempfile::tempdir().unwrap();
    let other_directory = PinnedDirectory::open(other.path()).unwrap().unwrap();
    assert!(
        FailureSlot::open_owned_by(&other_directory, OsStr::new(LAUNCH_FAILURE), wrong_owner)
            .is_err()
    );
}

/// The launcher's failure arm after the credential drop: a child opened
/// the slot as the administrator, drops to an unprivileged account and
/// records through the descriptor; the record is read back here.
#[test]
#[ignore = "requires administrator authority to drop to an unprivileged account"]
fn a_failure_after_the_credential_drop_is_recorded_by_the_dropped_account() {
    let tmp = tempfile::tempdir().unwrap();
    let directory = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
    let slot = FailureSlot::open(&directory, OsStr::new(LAUNCH_FAILURE)).unwrap();
    let document = serde_json::to_vec(&failure_document("exec failed after the drop")).unwrap();
    // The dropped account cannot reach the slot's directory (0700, owned by the administrator).
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        std::fs::metadata(tmp.path()).unwrap().permissions().mode() & 0o077,
        0
    );
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let code = unsafe {
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(65534) != 0
                || libc::setuid(65534) != 0
                || libc::geteuid() == 0
            {
                2
            } else if lillux::require_administrator().is_ok() {
                3
            } else if slot.record_document(&document).is_err() {
                4
            } else {
                0
            }
        };
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status), "child ended abnormally: {status}");
    assert_eq!(
        libc::WEXITSTATUS(status),
        0,
        "child step failed (2 drop, 3 still administrator, 4 write)"
    );
    let read = read_launch_failure_in(&directory, &"a".repeat(64))
        .unwrap()
        .unwrap();
    assert_eq!(read.error, "exec failed after the drop");
}
