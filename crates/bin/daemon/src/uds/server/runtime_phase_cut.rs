//! Feature-only exact crash-qualification gate for runtime-owned phases.
//!
//! Runtime phase names are opaque to the daemon. A qualifying parent selects
//! one bounded name and supplies one exact inherited Lillux channel. When the
//! authenticated runtime reports that name, the daemon writes one record and
//! parks the callback until the daemon is stopped, so the parent can SIGKILL the
//! process at a proven boundary or stop it in order with the request in flight. No production build serves this RPC.

use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::Deserialize;
use serde_json::Value;

pub(crate) const PHASE_ENV: &str = "RYEOSD_TEST_RUNTIME_PHASE_CUT";
pub(crate) const CHANNEL_FD_ENV: &str = "RYEOSD_TEST_RUNTIME_PHASE_CUT_FD";

static GATE: OnceLock<RuntimePhaseCutGate> = OnceLock::new();

struct RuntimePhaseCutGate {
    selected: String,
    reached: AtomicBool,
    channel: Mutex<lillux::InheritedDuplexChannel>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimePhaseCutParams {
    thread_id: String,
    phase: String,
}

fn valid_phase(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Adopt and immediately close-on-exec-protect the test parent's channel
/// before startup can launch any runtime subprocess.
pub(crate) fn initialize_from_env() -> Result<()> {
    let selected = std::env::var(PHASE_ENV).ok();
    let descriptor = std::env::var(CHANNEL_FD_ENV).ok();
    let (Some(selected), Some(_)) = (selected, descriptor) else {
        if std::env::var_os(PHASE_ENV).is_some() || std::env::var_os(CHANNEL_FD_ENV).is_some() {
            bail!("runtime phase-cut environment must supply phase and channel together");
        }
        return Ok(());
    };
    if !valid_phase(&selected) {
        bail!("runtime phase-cut selection is not bounded lower-snake ASCII");
    }
    if GATE.get().is_some() {
        bail!("runtime phase-cut gate was initialized more than once");
    }
    // SAFETY: the test parent created this exact connected channel through
    // Lillux, retained its peer, and granted the daemon unique ownership by
    // explicitly inheriting the descriptor named in CHANNEL_FD_ENV.
    let channel = unsafe { lillux::take_inherited_duplex_channel_from_env(CHANNEL_FD_ENV) }
        .map_err(anyhow::Error::msg)
        .context("adopt inherited runtime phase-cut channel")?;
    GATE.set(RuntimePhaseCutGate {
        selected,
        reached: AtomicBool::new(false),
        channel: Mutex::new(channel),
    })
    .map_err(|_| anyhow!("runtime phase-cut gate was initialized concurrently"))?;
    Ok(())
}

pub(crate) async fn reach(params: &Value) -> Result<Value> {
    let params: RuntimePhaseCutParams =
        serde_json::from_value(params.clone()).context("decode runtime test phase-cut request")?;
    if params.thread_id.is_empty() {
        bail!("runtime test phase-cut request has no thread_id");
    }
    if !valid_phase(&params.phase) {
        bail!("runtime test phase is not bounded lower-snake ASCII");
    }
    let gate = GATE
        .get()
        .ok_or_else(|| anyhow!("runtime phase-cut gate is not configured"))?;
    if params.phase != gate.selected {
        bail!(
            "runtime reported phase `{}` but qualification selected `{}`",
            params.phase,
            gate.selected
        );
    }
    park_reached(gate, &params.phase, REQUEST_HOLD_SECS).await
}

/// The daemon's own named boundary: the successor launch task has been
/// admitted and has not yet begun its launch. A qualifying parent selects
/// this phase exactly as it selects a runtime one; any other selection (or
/// none) leaves the launch untouched. When selected, the task records the
/// boundary on the parent's channel and parks until the daemon is stopped,
/// then holds, then ends without launching, which drops what it owned.
pub(crate) const SUCCESSOR_LAUNCH_PHASE: &str = "successor_launch_started";

pub(crate) async fn reach_in_daemon(phase: &str) -> Result<()> {
    let Some(gate) = GATE.get() else {
        return Ok(());
    };
    if gate.selected != phase {
        return Ok(());
    }
    park_reached(gate, phase, LAUNCH_HOLD_SECS)
        .await
        .map(|_| ())
}

/// How long a parked callback outlives the stop signal. Half the shutdown
/// grace: long enough to outlive the Store close of a stop that does not join
/// it, and well inside the grace so a loaded runner cannot push the join past
/// its deadline.
const REQUEST_HOLD_SECS: u64 = ryeos_app::process::MAX_GRACEFUL_SHUTDOWN_GRACE_SECS / 2;

/// How long a parked launch task outlives the stop signal. A launch task is
/// not waited on by the drain (the running runtimes are), so the stop reaches
/// the join and the Store close while a short hold has already ended; the hold
/// runs to one second short of the grace the join is bounded by, which is
/// still inside the join's deadline because the join begins after the signal.
const LAUNCH_HOLD_SECS: u64 = ryeos_app::process::MAX_GRACEFUL_SHUTDOWN_GRACE_SECS - 1;

async fn park_reached(gate: &RuntimePhaseCutGate, phase: &str, hold_secs: u64) -> Result<Value> {
    if gate.reached.swap(true, Ordering::AcqRel) {
        bail!("runtime phase-cut gate was reached more than once");
    }
    {
        let mut channel = gate
            .channel
            .lock()
            .map_err(|_| anyhow!("runtime phase-cut channel lock poisoned"))?;
        channel
            .write_all(format!("{phase}\n").as_bytes())
            .context("write runtime phase-cut evidence")?;
        channel
            .flush()
            .context("flush runtime phase-cut evidence")?;
    }
    // Park the callback while the daemon runs. A SIGKILL ends it with the
    // process; an orderly stop ends it, a few seconds after the stop begins,
    // with an error so the request task returns and shutdown can join it
    // before the Store closes.
    let mut shutdown = crate::subscribe_shutdown();
    if !crate::shutdown_requested() {
        match shutdown.as_mut() {
            Some(receiver) => {
                let _ = receiver.recv().await;
            }
            None => std::future::pending::<()>().await,
        }
    }
    // Keep the task alive past the drain, so a stop that does not join it
    // reaches the Store close while it still holds the application state. The
    // hold is shorter than the shutdown grace, so a stop that does join waits
    // it out.
    tokio::time::sleep(std::time::Duration::from_secs(hold_secs)).await;
    bail!("runtime phase-cut callback ended by daemon shutdown")
}
