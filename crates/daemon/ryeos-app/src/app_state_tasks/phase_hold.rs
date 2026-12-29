//! Feature-only hold slot for a task the tracker admitted. A boundary inside a
//! tracked task in a crate that cannot reach the daemon's test gate calls
//! [`reach`]; the daemon installs its gate here when a qualifying parent
//! selects a phase. No production build compiles this.

use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;

use super::AppStateTasks;

/// The follow child's launch task, admitted and not yet launching.
pub const FOLLOW_CHILD_LAUNCH_PHASE: &str = "follow_child_launch_held";

/// A dedicated-session command, admitted inside its request owner and not yet
/// executing.
pub const DEDICATED_COMMAND_PHASE: &str = "dedicated_command_held";

pub type HoldFuture = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;
pub type Hold = fn(&'static str, AppStateTasks) -> HoldFuture;

static HOLD: OnceLock<Hold> = OnceLock::new();

/// Install the daemon's gate once; a second install is refused.
pub fn install(hold: Hold) -> bool {
    HOLD.set(hold).is_ok()
}

/// Reach `phase` inside a tracked task. With no gate installed, or a gate
/// that did not select this phase, it returns at once.
pub async fn reach(phase: &'static str, tasks: &AppStateTasks) -> anyhow::Result<()> {
    match HOLD.get() {
        Some(hold) => hold(phase, tasks.clone()).await,
        None => Ok(()),
    }
}
