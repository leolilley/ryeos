use super::*;

fn pinned(dir: &std::path::Path, name: &str) -> PinnedRegularFile {
    crate::open_pinned_regular_file_no_follow(&dir.join(name)).unwrap()
}

fn digest_of(bytes: &[u8]) -> String {
    Sha256Digest::of(bytes).to_string()
}

#[test]
fn the_pinned_bytes_pass_and_a_swap_is_refused_with_both_digests() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tool"), b"original").unwrap();
    let pin = digest_of(b"original");
    require_program_digest(&pinned(dir.path(), "tool"), Some(&pin)).unwrap();

    std::fs::write(dir.path().join("tool"), b"swapped").unwrap();
    let refusal = require_program_digest(&pinned(dir.path(), "tool"), Some(&pin)).unwrap_err();
    assert_eq!(refusal.code(), "program_digest_mismatch");
    assert_eq!(
        refusal,
        ProgramPinRefusal::DigestMismatch {
            expected: pin,
            actual: digest_of(b"swapped"),
        }
    );
}

#[test]
fn a_missing_or_malformed_pin_is_refused_not_skipped() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tool"), b"bytes").unwrap();
    let file = pinned(dir.path(), "tool");
    assert_eq!(
        require_program_digest(&file, None).unwrap_err().code(),
        "program_pin_missing"
    );
    for text in ["", "abc", "sha256:ABC", &"a".repeat(64)] {
        assert_eq!(
            require_program_digest(&file, Some(text))
                .unwrap_err()
                .code(),
            "program_pin_malformed",
            "{text}"
        );
    }
}

#[test]
fn an_opened_program_is_held_only_when_its_bytes_carry_the_pin() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, b"original").unwrap();
    let pin = digest_of(b"original");
    assert!(open_checked_program(&path, Some(&pin)).is_ok());
    assert_eq!(
        open_checked_program(&path, None).unwrap_err().code(),
        "program_pin_missing"
    );
    std::fs::write(&path, b"swapped").unwrap();
    assert_eq!(
        open_checked_program(&path, Some(&pin)).unwrap_err().code(),
        "program_digest_mismatch"
    );
}

#[test]
fn an_inherited_descriptor_path_is_hashed_from_its_own_descriptor() {
    use std::os::fd::AsRawFd as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tool"), b"original").unwrap();
    let held = std::fs::File::open(dir.path().join("tool")).unwrap();
    let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
    // The node's file is replaced by name afterwards; the descriptor still
    // names the inode it handed over.
    std::fs::remove_file(dir.path().join("tool")).unwrap();
    std::fs::write(dir.path().join("tool"), b"swapped").unwrap();

    let pin = digest_of(b"original");
    let authority = open_checked_program(&path, Some(&pin)).unwrap();
    assert!(authority.path().starts_with("/proc/self/fd/"));

    let refusal = open_checked_program(&path, Some(&digest_of(b"swapped"))).unwrap_err();
    assert_eq!(refusal.code(), "program_digest_mismatch");
    assert_eq!(
        open_checked_program(&path, None).unwrap_err().code(),
        "program_pin_missing"
    );
}
