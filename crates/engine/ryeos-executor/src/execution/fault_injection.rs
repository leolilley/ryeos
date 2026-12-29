//! A fault seam for end-to-end tests of what a caller is told when a run
//! fails after its thread exists. It is compiled only under the executor's
//! `test-support` feature, so no release build contains it. The one value it
//! reads is the daemon's own environment variable
//! `ryeos_app::env_contract::CALLER_ERROR_FAULT_TEST_ENV`, set by a test on the
//! child daemon it starts; nothing in config or a request selects it. The
//! value names the site that fails once; an unset or unknown value does
//! nothing.

use std::sync::atomic::{AtomicBool, Ordering};

/// The place in a run where an armed fault fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// Before the runtime process of a directive launch is built: the stored
    /// thread error.
    PreRuntime,
    /// The blocking spawn task of a waited run panics.
    Spawn,
    /// Observing the reaped process fails.
    Observe,
    /// Settling the reaped process fails.
    Settle,
    /// A waited run fails after its thread id is fixed and before its thread
    /// row is published.
    PreThread,
    /// The same point, failing as an unusable process scope does.
    Scope,
    /// A followed child's launch, after its parent's successor exists: the
    /// launch is refused with a typed launch-preparation refusal.
    FollowLaunch,
}

impl Site {
    const fn name(self) -> &'static str {
        match self {
            Site::PreRuntime => "pre_runtime",
            Site::Spawn => "spawn",
            Site::Observe => "observe",
            Site::Settle => "settle",
            Site::PreThread => "pre_thread",
            Site::Scope => "scope",
            Site::FollowLaunch => "follow_launch",
        }
    }

    const fn fired(self) -> &'static AtomicBool {
        static PRE_RUNTIME: AtomicBool = AtomicBool::new(false);
        static SPAWN: AtomicBool = AtomicBool::new(false);
        static OBSERVE: AtomicBool = AtomicBool::new(false);
        static SETTLE: AtomicBool = AtomicBool::new(false);
        static PRE_THREAD: AtomicBool = AtomicBool::new(false);
        static SCOPE: AtomicBool = AtomicBool::new(false);
        static FOLLOW_LAUNCH: AtomicBool = AtomicBool::new(false);
        match self {
            Site::PreRuntime => &PRE_RUNTIME,
            Site::Spawn => &SPAWN,
            Site::Observe => &OBSERVE,
            Site::Settle => &SETTLE,
            Site::PreThread => &PRE_THREAD,
            Site::Scope => &SCOPE,
            Site::FollowLaunch => &FOLLOW_LAUNCH,
        }
    }
}

/// The text a fault carries as its cause. A test looks for it to prove the
/// fault fired and that it did not reach a caller.
pub const PLANTED_CAUSE: &str = "x98-planted-seam-cause /srv/planted/path";

/// The planted cause when the selected site is `site`, once.
pub(crate) fn take(site: Site) -> Option<String> {
    let selected = std::env::var(ryeos_app::env_contract::CALLER_ERROR_FAULT_TEST_ENV).ok()?;
    if selected != site.name() || site.fired().swap(true, Ordering::SeqCst) {
        return None;
    }
    Some(PLANTED_CAUSE.to_owned())
}
