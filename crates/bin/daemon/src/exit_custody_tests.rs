//! A Store a worker still holds ends the daemon with status 70 and names the
//! holder (X-29). `exit_unresolved_custody` ends in `process::exit(70)`, so
//! the test runs it in a child process: this test binary run again on this
//! one test, with a root to build the composition in.

use super::*;
use crate::selected_composition_tests::fixture;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::state_store::test_native::TestStateStore;
use std::sync::Arc;

const CHILD_ROOT: &str = "RYEOS_EXIT_CUSTODY_CHILD_ROOT";
const HOLDER: &str = "blocking worker (test)";
const TEST: &str =
    "exit_custody_tests::a_worker_holding_the_store_ends_the_daemon_with_exit_70_naming_it";

/// The child: a composition whose live Store has a named holder and no
/// settlement attempt left, taken to the daemon's own exit for that.
fn child(root: &std::path::Path) -> ! {
    let (mut composition, _attachment) = fixture(root);
    // The composition's fixture holds the operator lock of `root`, so the
    // Store opens under a root of its own.
    let store_root = root.join("store-app");
    std::fs::create_dir_all(&store_root).unwrap();
    let identity =
        ryeos_node_runtime::identity::NodeIdentity::create(&store_root.join("node-key.pem"))
            .unwrap();
    let signer = Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut trust = ryeos_state::refs::TrustStore::new();
    trust.insert(
        identity.fingerprint().to_owned(),
        identity.verifying_key().clone(),
    );
    let opened = TestStateStore::open(&store_root, signer, Arc::new(trust)).unwrap();
    let store = Arc::clone(opened.store());
    // The daemon's exit runs this thread's destructors (libc `exit`), and the
    // test host would refuse to end with a Store open: park it as leaked, the
    // way a failed test does, so the exit stays 70.
    opened.abandon();
    // A blocking worker: a real thread that holds its own clone of the Store
    // and its registered name, and blocks on a channel nothing ever sends on.
    // It is what keeps the Store from being closed, and what the exit names.
    let (_never_sent, parked) = std::sync::mpsc::channel::<()>();
    let worker_store = Arc::clone(&store);
    let worker_name = store.register_service_owner(HOLDER);
    std::thread::spawn(move || {
        let _held = (worker_store, worker_name);
        let _ = parked.recv();
    });
    composition.live_state_store_custody = Some(Arc::clone(&store));
    // The worker's clone, the composition's, and this thread's: the Store has
    // more than one strong holder, the condition a close refuses on.
    assert!(Arc::strong_count(&store) >= 3);
    composition.native_finalizer_attempts.0 =
        ryeos_node::native_capacity::MAX_FINALIZATION_ATTEMPTS;
    assert!(composition.has_unresolved_custody());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let custody = runtime
        .block_on(composition.hold_unresolved_custody())
        .expect_err("a held Store with no attempt left stays unresolved");
    assert!(custody.live_store_retained);
    // Never returns: the daemon's own exit for unresolved custody.
    composition.exit_unresolved_custody(custody)
}

#[test]
fn a_worker_holding_the_store_ends_the_daemon_with_exit_70_naming_it() {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        child(std::path::Path::new(&root));
    }
    let root = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--test-threads=1", "--nocapture"])
        .env(CHILD_ROOT, root.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(70),
        "the child must end with status 70: {:?}\n{stderr}",
        output.status
    );
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(root.path().to_owned()).state();
    match lifecycle_marker::read(&state_dir) {
        Some(lifecycle_marker::LifecycleMarker::Exited { reason, error, .. }) => {
            assert!(!reason.is_empty(), "the exit records why");
            let detail = error.unwrap_or_default();
            assert!(
                detail.contains(HOLDER),
                "the exit names the holder {HOLDER:?}: {detail}"
            );
        }
        other => panic!("the child must leave an Exited marker, found {other:?}\n{stderr}"),
    }
    assert!(
        state_dir.join("restart-inhibited.json").is_file(),
        "a supervisor must not restart over a held Store"
    );
}
