//! The client's check on planted logs, one per outcome.

use std::path::Path;

use ryeos_node_runtime::authority_log::pin::{Fetched, Pin};
use ryeos_node_runtime::authority_log::trim::Retention;
use ryeos_node_runtime::authority_log::{AuthorityLog, Body, authority_log_dir};
use ryeos_node_runtime::grant_body::PrincipalId;
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};

use super::{PinFile, judge};

const RETENTION: Retention = Retention {
    body_retention_secs: 1_000,
    envelope_retention_secs: 1_000,
    max_bytes: 1 << 30,
};

fn key() -> lillux::crypto::Ed25519SigningKey {
    lillux::crypto::signing_key_from_seed(&[5; 32])
}

fn node() -> PrincipalId {
    format!("pid:v1:{}", "e".repeat(64)).parse().unwrap()
}

/// Append one act per time to the log under `root`, tagged so two logs
/// planted with different tags differ.
fn plant(root: &Path, tag: &str, times: &[u64]) {
    let lock = StateLock::acquire(&default_lock_path(root)).unwrap();
    let mut log = AuthorityLog::open(root, &lock, &key(), &RETENTION, times[0]).unwrap();
    for time in times {
        let n = log.entries().len();
        log.append(
            &lock,
            &key(),
            &RETENTION,
            *time,
            "grant_issue",
            Body {
                actor: node(),
                subject: None,
                act: serde_json::json!({"tag": tag, "n": n}),
                before: None,
                after: None,
            },
        )
        .unwrap();
    }
}

fn fetched(root: &Path, from: u64) -> Option<Fetched> {
    AuthorityLog::open_read(root, &key().public_key())
        .unwrap()
        .fetch_from(from)
}

/// Pin the log under `root` as a first check does.
fn first_pin(root: &Path) -> PinFile {
    let judgement = judge(None, &key().public_key(), fetched(root, 1).as_ref()).unwrap();
    assert_eq!(judgement.code, "ok");
    judgement.store.expect("a first check pins")
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

#[test]
fn a_first_check_pins_the_node_key_and_head_and_a_later_one_extends_it() {
    let root = tempfile::tempdir().unwrap();
    plant(root.path(), "a", &[100, 101]);
    let pinned = first_pin(root.path());
    assert_eq!(pinned.pin.seq, 2);

    plant(root.path(), "a", &[102]);
    let judgement = judge(
        Some(&pinned),
        &key().public_key(),
        fetched(root.path(), pinned.pin.seq).as_ref(),
    )
    .unwrap();
    assert_eq!(judgement.code, "ok");
    let moved = judgement.store.expect("an extended pin moves");
    assert_eq!(moved.pin.seq, 3);
    assert_eq!(moved.node_key, pinned.node_key);
}

#[test]
fn a_node_restored_from_a_backup_behind_the_pin_is_a_rollback() {
    let root = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    plant(root.path(), "a", &[100, 101]);
    copy_dir(&authority_log_dir(root.path()), backup.path());
    plant(root.path(), "a", &[102]);
    let pinned = first_pin(root.path());
    assert_eq!(pinned.pin.seq, 3);

    // The node's log is restored from the backup taken before the last act.
    std::fs::remove_dir_all(authority_log_dir(root.path())).unwrap();
    copy_dir(backup.path(), &authority_log_dir(root.path()));
    let judgement = judge(
        Some(&pinned),
        &key().public_key(),
        fetched(root.path(), pinned.pin.seq).as_ref(),
    )
    .unwrap();
    assert_eq!(judgement.code, "authority_log_rollback");
    assert_eq!(judgement.detail["pinned"], 3);
    assert_eq!(judgement.detail["head"], 2);
    assert!(judgement.store.is_none(), "a rollback never moves the pin");
}

#[test]
fn another_entry_at_the_pinned_sequence_is_a_fork() {
    let pinned_root = tempfile::tempdir().unwrap();
    plant(pinned_root.path(), "a", &[100, 101]);
    let pinned = first_pin(pinned_root.path());

    let other = tempfile::tempdir().unwrap();
    plant(other.path(), "b", &[100, 101, 102]);
    let judgement = judge(
        Some(&pinned),
        &key().public_key(),
        fetched(other.path(), pinned.pin.seq).as_ref(),
    )
    .unwrap();
    assert_eq!(judgement.code, "authority_log_fork");
    assert!(judgement.store.is_none());
}

/// A log of three acts at 1000..1002, pinned at its first head, then trimmed
/// at 10000 so the first two envelopes are behind a checkpoint.
fn trimmed_with_pin() -> (tempfile::TempDir, PinFile) {
    let root = tempfile::tempdir().unwrap();
    plant(root.path(), "a", &[1_000]);
    let pinned = first_pin(root.path());
    plant(root.path(), "a", &[1_001, 1_002]);
    let lock = StateLock::acquire(&default_lock_path(root.path())).unwrap();
    let mut log = AuthorityLog::open(root.path(), &lock, &key(), &RETENTION, 10_000).unwrap();
    let report = log.trim(&lock, &key(), &node(), RETENTION, 10_000).unwrap();
    assert!(report.checkpoint.is_some(), "the trim wrote a checkpoint");
    (root, pinned)
}

#[test]
fn a_pin_older_than_the_window_that_a_checkpoint_trimmed_is_pin_trimmed_and_moves() {
    let (root, pinned) = trimmed_with_pin();
    let judgement = judge(
        Some(&pinned),
        &key().public_key(),
        fetched(root.path(), pinned.pin.seq).as_ref(),
    )
    .unwrap();
    assert_eq!(judgement.code, "authority_log_pin_trimmed");
    assert!(judgement.store.is_some(), "an honest trim moves the pin");
}

#[test]
fn a_pin_younger_than_the_window_that_a_checkpoint_trimmed_is_pin_trimmed_early() {
    let (root, mut pinned) = trimmed_with_pin();
    // The same pinned head, as if it had been signed inside the window.
    pinned.pin = Pin {
        time: 9_500,
        ..pinned.pin
    };
    let judgement = judge(
        Some(&pinned),
        &key().public_key(),
        fetched(root.path(), pinned.pin.seq).as_ref(),
    )
    .unwrap();
    assert_eq!(judgement.code, "authority_log_pin_trimmed_early");
    assert!(judgement.store.is_none());
}

#[test]
fn a_head_signed_by_another_key_than_the_pinned_one_is_refused_typed() {
    let root = tempfile::tempdir().unwrap();
    plant(root.path(), "a", &[100]);
    let mut pinned = first_pin(root.path());
    let other = lillux::crypto::Ed25519SigningKey::from_seed(&[6; 32]).public_key();
    pinned.node_key = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        other.raw_bytes(),
    );
    let judgement = judge(
        Some(&pinned),
        &key().public_key(),
        fetched(root.path(), pinned.pin.seq).as_ref(),
    )
    .unwrap();
    assert_eq!(judgement.code, "authority_log_node_key_changed");
    assert!(judgement.store.is_none());

    // A first check whose head the node's public key does not verify pins
    // nothing.
    let judgement = judge(None, &other, fetched(root.path(), 1).as_ref()).unwrap();
    assert_eq!(judgement.code, "authority_log_unverifiable");
    assert!(judgement.store.is_none());
}

#[test]
fn a_log_with_no_signed_head_is_reported_unsigned_and_pins_nothing() {
    let root = tempfile::tempdir().unwrap();
    assert!(fetched(root.path(), 1).is_none());
    let judgement = judge(None, &key().public_key(), None).unwrap();
    assert_eq!(judgement.code, "authority_log_unsigned");
    assert!(judgement.store.is_none());
}
