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

/// Whether the daemon's own live-native startup (`prepare_live_native`) runs
/// in a test child over a sealed fast-fixture node. The child prints the
/// result and ends without destructors.
#[cfg(feature = "test-support")]
mod native_startup_probe {
    use super::*;
    use ryeosd::test_support::fast_fixture::{
        FastFixtureProfile, populate_initialized_state_with_profile, register_core_bundle_at_state,
        seal_initialized_state,
    };

    const PROBE_ROOT: &str = "RYEOS_EXIT_CUSTODY_PROBE_ROOT";
    const PROBE: &str =
        "exit_custody_tests::native_startup_probe::the_daemons_native_startup_runs_in_a_test_child";

    fn child(root: &std::path::Path) -> ! {
        // The node is a copy of the core bundle in a root of its own, as the
        // daemon harness makes it; the root the parent names only says this
        // is the child.
        let _ = root;
        let (_tmp, root) = ryeosd::test_support::copy_core_to_temp();
        let root = root.as_path();
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let fast =
            populate_initialized_state_with_profile(root, &home, FastFixtureProfile::Core).unwrap();
        register_core_bundle_at_state(root, &fast).unwrap();
        seal_initialized_state(root).unwrap();
        let config = ryeos_node_runtime::config::Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            db_path: root.join(".ryeos/state/runtime.sqlite3"),
            uds_path: root.join("probe.sock"),
            app_root: root.to_path_buf(),
            node_signing_key_path: root.join(".ryeos/node/identity/private_key.pem"),
            authorized_keys_dir: root.join(".ryeos/node/auth/authorized_keys"),
        };
        let identity =
            ryeos_node_runtime::identity::NodeIdentity::load(&config.node_signing_key_path)
                .unwrap();
        // The daemon's own bootstrap loads the node configuration and records
        // the signed capability report the native start is admitted against.
        // SAFETY: the child runs this test on its only thread, before any
        // other thread exists.
        let provider_environment =
            unsafe { ryeos_node::provider_env::take_at_startup(root) }.unwrap();
        // The daemon binds its callback socket before it loads the node
        // configuration, and the isolation load refuses if it is gone; the
        // child binds the path the same way and keeps the listener.
        let socket_path = config.runtime_uds_path();
        std::fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
        let _callback_socket = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let (_engine, _node_config, policy, _isolation) =
            bootstrap::load_node_config_two_phase(&config, &provider_environment).unwrap();
        let (mut composition, _attachment) = fixture(root);
        // The daemon arms its service stop inside its runtime.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _in_runtime = runtime.enter();
        let outcome = composition.prepare_live_native(&config, &identity, &policy);
        match &outcome {
            Ok(_) => eprintln!("PROBE prepare_live_native: ok"),
            Err(error) => {
                eprintln!("PROBE prepare_live_native refused: {error:#}");
                if let Some(retained) = &composition.native_failure {
                    eprintln!("PROBE retained refusal: {retained:#}");
                }
            }
        }
        std::process::exit(if outcome.is_ok() { 0 } else { 3 })
    }

    #[test]
    fn the_daemons_native_startup_runs_in_a_test_child() {
        if let Some(root) = std::env::var_os(PROBE_ROOT) {
            child(std::path::Path::new(&root));
        }
        let root = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", PROBE, "--test-threads=1", "--nocapture"])
            .env(PROBE_ROOT, root.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{:?}\n{stderr}",
            output.status
        );
    }
}
