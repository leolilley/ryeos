use std::net::SocketAddr;

use tokio::process::Command;

use super::{BundleState, Shape, Tweak, both_failed, retry_bind};

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

const LOST: &str = "offline-operations: stopped after authority-bearing node.bundle.apply-staged\n\
    2026-12-22T17:53:02.404689Z  INFO ryeosd: State lock acquired\n\
    Error: failed to bind 127.0.0.1:42197\n\nCaused by:\n    Address already in use (os error 98)\n\nStack backtrace:\n";

#[test]
fn the_daemons_own_bind_failure_for_the_asked_address_is_retried_once_on_port_zero() {
    assert_eq!(
        retry_bind(addr("127.0.0.1:42197"), LOST),
        Some(addr("127.0.0.1:0"))
    );
}

#[test]
fn any_other_exit_is_not_retried() {
    let bind = addr("127.0.0.1:42197");
    for stderr in [
        "Error: refused apply: tree_digest_mismatch\n",
        // another address
        "Error: failed to bind 127.0.0.1:42198\n\nCaused by:\n    Address already in use (os error 98)\n",
        // the address, but another cause
        "Error: failed to bind 127.0.0.1:42197\n\nCaused by:\n    Permission denied (os error 13)\n",
        // a peer logging the same words for its own reasons
        "peer: connect 127.0.0.1:42197 refused\nAddress already in use (os error 98)\n",
        // the cause line before the bind line
        "Address already in use (os error 98)\nError: failed to bind 127.0.0.1:42197\n",
        "",
    ] {
        assert_eq!(retry_bind(bind, stderr), None, "{stderr}");
    }
    assert_eq!(
        retry_bind(addr("127.0.0.1:0"), LOST),
        None,
        "a start that asked for :0 is never retried"
    );
}

#[test]
fn a_second_failure_names_both_attempts() {
    let first = anyhow::anyhow!("exited with status 1: {LOST}");
    let second = anyhow::anyhow!("never published daemon.json");
    let error = format!(
        "{:#}",
        both_failed(
            addr("127.0.0.1:42197"),
            &first,
            addr("127.0.0.1:0"),
            &second
        )
    );
    assert!(
        error.contains("first attempt on 127.0.0.1:42197"),
        "{error}"
    );
    assert!(error.contains("Address already in use"), "{error}");
    assert!(error.contains("second attempt on 127.0.0.1:0"), "{error}");
    assert!(error.contains("never published daemon.json"), "{error}");
}

fn base() -> Command {
    let mut command = Command::new("ryeosd");
    command
        .arg("--bind")
        .arg("127.0.0.1:42197")
        .env("HOSTNAME", "testhost");
    command
}

#[test]
fn a_tweaks_added_arguments_and_environment_are_replayed_on_the_new_command() {
    let before = Shape::of(&base());
    let mut tweaked = base();
    tweaked
        .arg("--extra")
        .env("RUST_LOG", "debug")
        .env_remove("HOSTNAME");
    let tweak = Tweak::between(&before, &Shape::of(&tweaked)).expect("replayable");

    // The new command comes from the harness with the new bind; the tweak rides on it.
    let mut fresh = Command::new("ryeosd");
    fresh
        .arg("--bind")
        .arg("127.0.0.1:0")
        .env("HOSTNAME", "testhost");
    tweak.replay(&mut fresh);
    let std = fresh.as_std();
    let args: Vec<_> = std
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(args, ["--bind", "127.0.0.1:0", "--extra"]);
    let env = |key: &str| {
        std.get_envs()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
    };
    assert_eq!(env("RUST_LOG"), Some(Some("debug".to_owned())));
    assert_eq!(
        env("HOSTNAME"),
        Some(None),
        "a removed variable stays removed"
    );
}

#[test]
fn a_tweak_that_changes_the_harnesss_own_arguments_or_directory_is_not_replayed() {
    let before = Shape::of(&base());
    let mut other_arg = Command::new("ryeosd");
    other_arg
        .arg("--bind")
        .arg("0.0.0.0:1")
        .env("HOSTNAME", "testhost");
    assert!(Tweak::between(&before, &Shape::of(&other_arg)).is_none());
    let mut moved = base();
    moved.current_dir("/");
    assert!(Tweak::between(&before, &Shape::of(&moved)).is_none());
}

fn root(dir: &tempfile::TempDir) -> &std::path::Path {
    dir.path()
}

#[test]
fn an_untouched_bundle_state_allows_the_retry() {
    let dir = tempfile::tempdir().unwrap();
    let before = BundleState::of(root(&dir));
    assert!(BundleState::allows_retry(
        &before,
        &BundleState::of(root(&dir))
    ));
}

#[test]
fn a_pending_journal_a_changed_selection_or_a_new_transaction_entry_refuses_the_retry() {
    use ryeos_app::bundle_set_transaction as set;
    // A journal pending before the first start.
    let dir = tempfile::tempdir().unwrap();
    let journal = set::journal_path(root(&dir));
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::fs::write(&journal, b"{}").unwrap();
    let before = BundleState::of(root(&dir));
    assert!(!BundleState::allows_retry(
        &before,
        &BundleState::of(root(&dir))
    ));

    // A selection written by the failed start.
    let dir = tempfile::tempdir().unwrap();
    let before = BundleState::of(root(&dir));
    let selection = BundleState::selection_path(root(&dir));
    std::fs::create_dir_all(selection.parent().unwrap()).unwrap();
    std::fs::write(&selection, b"{}").unwrap();
    assert!(!BundleState::allows_retry(
        &before,
        &BundleState::of(root(&dir))
    ));

    // A transaction entry made, and a journal made and consumed, leave a trace too.
    let dir = tempfile::tempdir().unwrap();
    let before = BundleState::of(root(&dir));
    let entry = root(&dir)
        .join(ryeos_engine::AI_DIR)
        .join("transactions/bundle-set-prepared/x");
    std::fs::create_dir_all(&entry).unwrap();
    assert!(!BundleState::allows_retry(
        &before,
        &BundleState::of(root(&dir))
    ));
}
