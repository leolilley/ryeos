//! A Store a worker holds when the daemon stops for a service-window rollover
//! (X-155): the worker that returns inside the budget lets the daemon end with
//! status 75, and one that is still holding it when the allowance is spent ends
//! it with status 70, naming the holder.
//!
//! Both end in `process::exit`, so each runs in a child process: this test
//! binary run again on this one test. The child starts the way the daemon
//! starts: its own bootstrap records the capability report, the native
//! capacity is captured and reserved through the actual factory, and the live
//! Store opens under it, so the retry authority `hold_unresolved_custody`
//! reads is the one the factory set. The child then ends through the same
//! function the daemon's `main` ends through.

use super::*;
use crate::selected_composition_tests::fixture;
use ryeosd::test_support::fast_fixture::{
    FastFixtureProfile, populate_initialized_state_with_profile, register_core_bundle_at_state,
    seal_initialized_state,
};
use std::sync::Arc;
use std::time::Duration;

const CHILD_MODE: &str = "RYEOS_EXIT_CUSTODY_NATIVE_MODE";
const CHILD_REPORT: &str = "RYEOS_EXIT_CUSTODY_NATIVE_REPORT";
const HOLDER: &str = "blocking worker (native fixture)";
const TEST: &str = "exit_custody_native_tests::a_worker_returning_in_time_exits_75_and_one_holding_the_store_exits_70_naming_it";
/// How long the returning worker holds the Store, well inside the allowance.
const RETURN_AFTER: Duration = Duration::from_millis(300);
/// How many times the pair of outcomes is shown in one run.
const PASSES: usize = 20;

struct Quiet;

impl ryeos_state::ProjectionRecoveryObserver for Quiet {
    fn update(&self, _progress: ryeos_state::ProjectionRecoveryProgress) {}
}

/// The child: a node started through the daemon's own startup steps, a worker
/// holding a clone of the live Store, and a rollover stop taken to the end the
/// daemon's `main` takes.
fn child(mode: &str, report: &std::path::Path) -> ! {
    let (_tmp, root) = ryeosd::test_support::copy_core_to_temp();
    let root = root.as_path();
    std::fs::write(report, root.display().to_string()).unwrap();
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let fast =
        populate_initialized_state_with_profile(root, &home, FastFixtureProfile::Core).unwrap();
    register_core_bundle_at_state(root, &fast).unwrap();
    seal_initialized_state(root).unwrap();
    let config = ryeos_node_runtime::config::Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: root.join(".ryeos/state/runtime.sqlite3"),
        uds_path: root.join("native.sock"),
        app_root: root.to_path_buf(),
        node_signing_key_path: root.join(".ryeos/node/identity/private_key.pem"),
        authorized_keys_dir: root.join(".ryeos/node/auth/authorized_keys"),
    };
    let identity =
        ryeos_node_runtime::identity::NodeIdentity::load(&config.node_signing_key_path).unwrap();
    // SAFETY: the child runs this test on its only thread, before any other
    // thread exists.
    let provider_environment = unsafe { ryeos_node::provider_env::take_at_startup(root) }.unwrap();
    // The daemon binds its callback socket before it loads the node
    // configuration, and the isolation load refuses if it is gone.
    let socket_path = config.runtime_uds_path();
    std::fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
    let _callback_socket = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
    let (engine, _node_config, policy, _isolation) =
        bootstrap::load_node_config_two_phase(&config, &provider_environment).unwrap();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (mut composition, _attachment) = fixture(root);
    let store = {
        let _in_runtime = runtime.enter();
        let (native_factory, native_deadline, native_exclusion) = composition
            .prepare_live_native(&config, &identity, &policy)
            .unwrap();
        let lease_authority: Arc<dyn lillux_sqlite::OriginalNativeProjectionLeaseAuthority> =
            composition.native_factory.as_ref().unwrap().clone();
        let mut head_trust = ryeos_state::refs::TrustStore::new();
        head_trust.insert(
            identity.fingerprint().to_string(),
            identity.verifying_key().clone(),
        );
        // SAFETY: `prepare_live_native` reserved this incarnation and the
        // factory, exclusion and deadline are the ones it returned.
        let store = unsafe {
            ryeos_app::state_store::StateStore::new_live_with_head_trust_and_recovery_observer(
                config.app_root.clone(),
                config.runtime_state_dir(),
                config.db_path.clone(),
                Arc::new(ryeos_app::state_store::NodeIdentitySigner::from_identity(
                    &identity,
                )),
                ryeos_app::write_barrier::WriteBarrier::new(),
                Arc::new(head_trust),
                ryeos_app::state_store::BundleAdmissionTrust::bound(
                    engine.node_trust_store.clone(),
                ),
                Arc::new(Quiet),
                native_exclusion,
                native_factory,
                lease_authority,
                native_deadline,
            )
        }
        .unwrap();
        Arc::new(store)
    };
    composition.install_live_state_store(Arc::clone(&store));

    // A worker: a real thread that holds its own clone of the Store and its
    // registered name until it is told to return.
    let (return_now, parked) = std::sync::mpsc::channel::<()>();
    let worker_store = Arc::clone(&store);
    let worker_name = store.register_service_owner(HOLDER);
    std::thread::spawn(move || {
        let _held = (worker_store, worker_name);
        let _ = parked.recv();
    });
    // The run closes attachment admission before it settles the Store.
    store.close_process_attachment_admission().unwrap();
    drop(store);
    if mode == "return" {
        std::thread::spawn(move || {
            std::thread::sleep(RETURN_AFTER);
            let _ = return_now.send(());
        });
    } else {
        // Nothing ever sends: the worker holds the Store for good. The sender
        // stays open in a thread that never ends, so the worker does not
        // return when the channel closes.
        std::thread::spawn(move || {
            let _open = return_now;
            loop {
                std::thread::park();
            }
        });
    }

    // The stop the service window caused, then the same steps the run and
    // `main` take: native shutdown, then the exit after the run.
    composition.service_stop.outcome = Some(ServiceStopOutcome::ServiceWindowRollover);
    let _ = composition.advance_native_shutdown_on_settlement_stack();
    let _ = finish_run(runtime, composition, Ok(Ok(())));
    std::process::exit(99)
}

fn run_child(mode: &str) -> (std::process::Output, std::path::PathBuf) {
    let scratch = tempfile::tempdir().unwrap();
    let report = scratch.path().join("root");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--test-threads=1", "--nocapture"])
        .env(CHILD_MODE, mode)
        .env(CHILD_REPORT, &report)
        .output()
        .unwrap();
    let root = std::fs::read_to_string(&report).unwrap_or_default();
    (output, std::path::PathBuf::from(root))
}

/// The child's node lives in a temporary directory of its own, which the child
/// never gets to remove because it ends in `process::exit`: the parent
/// removes it once it has read what it needs.
fn discard(root: &std::path::Path) {
    if let Some(directory) = root.parent().filter(|_| root.ends_with("app-root")) {
        let _ = std::fs::remove_dir_all(directory);
    }
}

#[test]
fn a_worker_returning_in_time_exits_75_and_one_holding_the_store_exits_70_naming_it() {
    if let Some(mode) = std::env::var_os(CHILD_MODE) {
        let report = std::env::var_os(CHILD_REPORT).unwrap();
        child(mode.to_str().unwrap(), std::path::Path::new(&report));
    }
    for pass in 1..=PASSES {
        let (output, root) = run_child("return");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let marker =
            lifecycle_marker::read(&ryeos_engine::roots::RuntimeRoot::new(root.clone()).state());
        discard(&root);
        assert_eq!(
            output.status.code(),
            Some(75),
            "pass {pass}: a worker that returned inside the budget must end the daemon with 75: {:?}\n{stderr}\nmarker: {marker:?}",
            output.status
        );

        let (output, root) = run_child("hold");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(70),
            "pass {pass}: a worker still holding the Store must end the daemon with 70: {:?}\n{stderr}",
            output.status
        );
        let state_dir = ryeos_engine::roots::RuntimeRoot::new(root.clone()).state();
        let marker = lifecycle_marker::read(&state_dir);
        discard(&root);
        match marker {
            Some(lifecycle_marker::LifecycleMarker::Exited { error, .. }) => {
                let detail = error.unwrap_or_default();
                assert!(
                    detail.contains(HOLDER),
                    "pass {pass}: the exit names the holder {HOLDER:?}: {detail}"
                );
            }
            other => panic!("pass {pass}: no Exited marker, found {other:?}\n{stderr}"),
        }
    }
}
