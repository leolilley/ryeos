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
    ryeos_app::app_state_tasks::phase_hold::install(|phase, tasks| {
        Box::pin(async move {
            if selects(FOLLOW_CHILD_LAUNCH_PARKED_PHASE) {
                park_in_daemon(FOLLOW_CHILD_LAUNCH_PARKED_PHASE).await
            } else {
                reach_in_daemon(phase, &tasks).await
            }
        })
    });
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
    park_reached(gate, &params.phase).await
}

/// The daemon's own named boundary: the successor launch task has been
/// admitted and has not yet begun its launch. A qualifying parent selects
/// this phase exactly as it selects a runtime one; any other selection (or
/// none) leaves the launch untouched. When selected, the task records the
/// boundary on the parent's channel and parks until shutdown's join of the
/// state tasks begins, then holds, then ends without launching, which drops
/// what it owned.
pub(crate) const SUCCESSOR_LAUNCH_PHASE: &str = "successor_launch_started";

/// Whether the qualifying parent selected this daemon-side phase.
pub(crate) fn selects(phase: &str) -> bool {
    GATE.get().is_some_and(|gate| gate.selected == phase)
}

/// The daemon-side boundary. The release is keyed to an event, not to a
/// duration: the task parks until the state-task tracker closes (the join has
/// begun, which is after the running-thread drain), then holds for half the
/// shutdown grace and ends. A stop that joins the tracker waits out the hold,
/// so the task never reaches the Store close; a stop that does not join it
/// reaches the close, right after the join returns, while the task still holds
/// the application state.
pub(crate) async fn reach_in_daemon(
    phase: &str,
    tasks: &ryeos_app::app_state_tasks::AppStateTasks,
) -> Result<()> {
    let Some(gate) = GATE.get() else {
        return Ok(());
    };
    if gate.selected != phase {
        return Ok(());
    }
    // Second record: whether this boundary runs inside a task the state-task
    // tracker admitted, so the parent proves the launch is tracked rather than
    // inferring it from timing.
    let tracked = ryeos_app::app_state_tasks::AppStateTasks::running_in_tracked_task();
    record_reached(gate, phase, Some(format!("tracked={tracked}")))?;
    tasks.closed().await;
    tokio::time::sleep(std::time::Duration::from_secs(REQUEST_HOLD_SECS)).await;
    bail!("daemon phase-cut boundary ended by the state-task join")
}

/// The follow child's launch task, admitted, parked for good: it records the
/// boundary and never ends, so shutdown's join of the state tasks times out
/// and the stop leaves its restart record. A qualifying parent selects this
/// phase in place of the held one to get a real refused stop.
pub(crate) const FOLLOW_CHILD_LAUNCH_PARKED_PHASE: &str = "follow_child_launch_parked";

async fn park_in_daemon(phase: &str) -> Result<()> {
    let Some(gate) = GATE.get() else {
        return Ok(());
    };
    if gate.selected != phase {
        return Ok(());
    }
    let tracked = ryeos_app::app_state_tasks::AppStateTasks::running_in_tracked_task();
    record_reached(gate, phase, Some(format!("tracked={tracked}")))?;
    std::future::pending::<()>().await;
    Ok(())
}

/// How long a parked callback outlives its release. Half the shutdown grace:
/// long enough to outlive the Store close of a stop that does not join it, and
/// well inside the grace so a loaded runner cannot push the join past its
/// deadline.
const REQUEST_HOLD_SECS: u64 = ryeos_app::process::MAX_GRACEFUL_SHUTDOWN_GRACE_SECS / 2;

fn record_reached(gate: &RuntimePhaseCutGate, phase: &str, evidence: Option<String>) -> Result<()> {
    if gate.reached.swap(true, Ordering::AcqRel) {
        bail!("runtime phase-cut gate was reached more than once");
    }
    let mut channel = gate
        .channel
        .lock()
        .map_err(|_| anyhow!("runtime phase-cut channel lock poisoned"))?;
    channel
        .write_all(format!("{phase}\n").as_bytes())
        .context("write runtime phase-cut evidence")?;
    if let Some(evidence) = evidence {
        channel
            .write_all(format!("{evidence}\n").as_bytes())
            .context("write runtime phase-cut extra evidence")?;
    }
    channel.flush().context("flush runtime phase-cut evidence")
}

async fn park_reached(gate: &RuntimePhaseCutGate, phase: &str) -> Result<Value> {
    record_reached(gate, phase, None)?;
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
    tokio::time::sleep(std::time::Duration::from_secs(REQUEST_HOLD_SECS)).await;
    bail!("runtime phase-cut callback ended by daemon shutdown")
}
