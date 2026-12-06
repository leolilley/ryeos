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

/// The startup message a locked node reports.
pub(crate) const LOCKED_MESSAGE: &str =
    "node_locked: the node key is locked; run `ryeos node unlock` to unlock it";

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
    ryeos_app::process::remove_stale_sockets(&[&config.uds_path])?;
    let listener = crate::bind_owner_private_listener(&config.uds_path)?;
    let build = ryeos_app::build_info::get_for_version(env!("CARGO_PKG_VERSION"));
    let identity = ryeos_node::LifecycleIdentity {
        pid: std::process::id(),
        bind: config.bind.to_string(),
        uds_path: config.uds_path.clone(),
        app_root: config.app_root.clone(),
        started_at: process_started_at.to_owned(),
        version: build.version.to_string(),
        revision: Some(build.revision.to_string()),
        build_date: Some(build.build_date.to_string()),
    };
    let mut startup = ryeos_node::StartupSnapshot::bootstrapping(process_started_at);
    startup.message = Some(LOCKED_MESSAGE.to_owned());
    let state = ryeosd::uds::server::DynamicServerState::bootstrap(
        ryeos_node::LifecycleResponse::starting(identity, startup),
    )?;
    let gate = Arc::new(ryeos_node::node_unlock::NodeUnlockGate::locked(
        config.node_signing_key_path.clone(),
        ryeos_node::node_unlock::UnlockAccounts::for_app_root(&config.app_root),
    ));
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
    let _ = std::fs::remove_file(&config.uds_path);
    outcome
}
