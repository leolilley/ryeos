//! The locked start.
//!
//! A node whose identity key needs unlock material the process does not have
//! (a password-sealed key, or a platform secret that was not supplied) does
//! not exit and never starts in the clear. Before any other key is opened it
//! serves the control socket as a locked node: `lifecycle.status` (whose
//! startup message says the node is locked), `lifecycle.identity_proof` (the
//! unsigned `locked` form) and `node.unlock` are answered, every other
//! method is refused `node_locked`, and nothing runs or signs. A correct
//! password sent by `ryeos node unlock` from the node's account or the
//! operator's installs the process unlock; the locked listener then closes
//! and the ordinary start goes on in this same process.
//!
//! Unlock material lives in this process's memory only, so a restart starts
//! locked again.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use ryeosd::config::Config;

/// How the locked wait ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LockedStart {
    /// The identity key opens with what the process already has.
    NotLocked,
    /// The node was locked and has been unlocked.
    Unlocked,
    /// A stop arrived while the node was locked.
    Shutdown,
}

/// If the node identity key needs unlock material, serve locked until it is
/// unlocked or a stop arrives.
pub(crate) async fn wait_until_unlocked(
    config: &Config,
    process_started_at: &str,
) -> Result<LockedStart> {
    if !lillux::crypto::platform_unlock::key_file_needs_unlock(&config.node_signing_key_path) {
        return Ok(LockedStart::NotLocked);
    }
    eprintln!(
        "node-locked: the node key at {} needs unlock material; serving locked on {}",
        config.node_signing_key_path.display(),
        config.uds_path.display()
    );
    crate::ensure_runtime_paths(config)?;
    let gate = Arc::new(ryeos_node::node_unlock::NodeUnlockGate::locked(
        config.node_signing_key_path.clone(),
        ryeos_node::node_unlock::UnlockAccounts::for_app_root(&config.app_root),
    ));
    serve_locked(
        &config.uds_path,
        config.bind.to_string(),
        &config.app_root,
        process_started_at,
        gate,
    )
    .await
}

/// Serve the locked control socket until `gate` is unlocked or a stop
/// arrives. There is no deadline and no failure exit while the node is
/// locked: a supervisor sees a running service that answers its status, so it
/// never restarts it in a loop. The only ways out are an unlock, a stop, or
/// the control socket itself failing.
pub(crate) async fn serve_locked(
    uds_path: &std::path::Path,
    bind: String,
    app_root: &std::path::Path,
    process_started_at: &str,
    gate: Arc<ryeos_node::node_unlock::NodeUnlockGate>,
) -> Result<LockedStart> {
    ryeos_app::process::remove_stale_sockets(&[uds_path])?;
    let listener = crate::bind_owner_private_listener(uds_path)?;
    let build = ryeos_app::build_info::get_for_version(env!("CARGO_PKG_VERSION"));
    let identity = ryeos_node::LifecycleIdentity {
        pid: std::process::id(),
        bind,
        uds_path: uds_path.to_path_buf(),
        app_root: app_root.to_path_buf(),
        started_at: process_started_at.to_owned(),
        version: build.version.to_string(),
        revision: Some(build.revision.to_string()),
        build_date: Some(build.build_date.to_string()),
    };
    let mut startup = ryeos_node::StartupSnapshot::bootstrapping(process_started_at);
    // A node whose identity key has no password slot is told to restart with
    // its platform source; only a key a password can open names
    // `ryeos node unlock`.
    startup.message = Some(
        if gate.person_unlock_available() {
            ryeos_node::node_unlock::LOCKED_MESSAGE_PASSWORD
        } else {
            ryeos_node::node_unlock::LOCKED_MESSAGE_PLATFORM_ONLY
        }
        .to_owned(),
    );
    let state = ryeosd::uds::server::DynamicServerState::bootstrap(
        ryeos_node::LifecycleResponse::starting(identity, startup),
    )?;
    state.install_unlock_gate(Arc::clone(&gate));
    let mut server = tokio::spawn(ryeosd::uds::server::serve_dynamic(listener, state.clone()));
    let shutdown = crate::shutdown_signal();
    tokio::pin!(shutdown);
    let mut reported = 0usize;
    let outcome = loop {
        tokio::select! {
            _ = &mut shutdown => break Ok(LockedStart::Shutdown),
            served = &mut server => {
                break match served {
                    Ok(Ok(())) => Ok(LockedStart::Shutdown),
                    Ok(Err(error)) => Err(error).context("the locked control socket failed"),
                    Err(error) => Err(anyhow::anyhow!("the locked control socket task failed: {error}")),
                };
            }
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                // Every attempt is written to the service's standard error,
                // never with the password.
                let attempts = gate.attempts();
                for attempt in attempts.iter().skip(reported) {
                    eprintln!(
                        "node-unlock-attempt: at={} uid={} pid={} outcome={:?}",
                        attempt.at, attempt.peer_uid, attempt.peer_pid, attempt.outcome
                    );
                }
                reported = attempts.len();
                if !gate.is_locked() {
                    break Ok(LockedStart::Unlocked);
                }
            }
        }
    };
    state.remove_unlock_gate();
    if !server.is_finished() {
        server.abort();
        let _ = (&mut server).await;
    }
    let _ = std::fs::remove_file(uds_path);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::key_file::{self, KeyFileAlgorithm, SlotSpec};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_locked_start_keeps_running_and_answering_status() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("node-key.pem");
        key_file::create_path(
            &key,
            KeyFileAlgorithm::Ed25519,
            &[1u8; 32],
            "node",
            &[SlotSpec::password(b"correct horse")],
        )
        .unwrap();
        let me = lillux::current_process_credentials();
        let gate = Arc::new(ryeos_node::node_unlock::NodeUnlockGate::locked(
            key,
            ryeos_node::node_unlock::UnlockAccounts {
                node_uid: me.uid,
                operator_uid: None,
            },
        ));
        let uds = dir.path().join("ryeosd.sock");
        let serving = serve_locked(
            &uds,
            "127.0.0.1:0".to_owned(),
            dir.path(),
            "2026-12-07T00:00:00Z",
            gate,
        );
        tokio::pin!(serving);
        // The locked loop has no deadline: it is still pending well past the
        // moment a supervisor would start counting, and it answers status
        // the whole time instead of exiting.
        for _ in 0..3 {
            let outcome = tokio::select! {
                result = &mut serving => Some(result.map(|_| ())),
                _ = tokio::time::sleep(std::time::Duration::from_millis(600)) => None,
            };
            assert!(outcome.is_none(), "the locked start exited: {outcome:?}");
            assert!(ryeos_node::node_unlock::daemon_is_locked(&uds).await);
        }
    }
}
