//! Parking live exclusive sessions for an online maintenance pass.
//!
//! Parking takes each exclusive session's request lease, the same lease a turn
//! holds while it is in flight, so a parked session has no turn in flight and
//! none starts. A request that arrives while a session is parked waits for the
//! release; it is neither refused nor lost. Nothing is stored: the parked set
//! lives in memory for the window the guard is held.

use std::sync::atomic::Ordering;

use super::{Arc, Duration, MonotonicDeadline, PersistentSessionPool, SessionProcess};
use anyhow::{Result, bail};

/// How often a parking or waiting thread looks at a lease again.
const LEASE_POLL: Duration = Duration::from_millis(20);

/// Exclusive sessions held parked. Dropping it releases every one, on every
/// exit path, and wakes the requests that waited for it.
#[must_use = "dropping the guard releases the parked sessions"]
pub struct ParkedExclusiveSessions {
    pool: PersistentSessionPool,
    sessions: Vec<(String, Arc<SessionProcess>)>,
}

/// An exclusive session still had a turn in flight after every attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionParkRefusal {
    pub session_id: String,
    pub wait_millis: u64,
    pub attempts: u32,
}

impl std::fmt::Display for SessionParkRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "exclusive persistent session {} still had a turn in flight after {} attempts of {} ms",
            self.session_id, self.attempts, self.wait_millis
        )
    }
}

impl std::error::Error for SessionParkRefusal {}

/// Asks a parking wait to stop. Cloning shares the flag; the wait looks at it
/// at every poll, so it ends within one `LEASE_POLL`.
#[derive(Debug, Clone, Default)]
pub struct ParkCancel(Arc<std::sync::atomic::AtomicBool>);

impl ParkCancel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Why a cancellable parking wait did not park every session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionParkStop {
    /// A session still had a turn in flight after every attempt.
    Refused(SessionParkRefusal),
    /// The wait was cancelled; the sessions parked before it were released.
    Interrupted { released: Vec<String> },
}

impl ParkedExclusiveSessions {
    /// The ids of the sessions that were parked, sorted.
    pub fn session_ids(&self) -> Vec<String> {
        self.sessions.iter().map(|(id, _)| id.clone()).collect()
    }
}

impl Drop for ParkedExclusiveSessions {
    fn drop(&mut self) {
        let mut state = self
            .pool
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (id, process) in &self.sessions {
            process.leased.store(false, Ordering::Release);
            state.parked.remove(id);
        }
        drop(state);
        self.pool.inner.changed.notify_all();
    }
}

impl PersistentSessionPool {
    /// Park every attached exclusive session: wait up to `wait` per attempt,
    /// at most `attempts` attempts per session, for its turn in flight to end.
    /// Blocks the calling thread, so async callers run it on a blocking thread.
    /// Nothing stays held when it refuses.
    pub fn park_exclusive_sessions(
        &self,
        wait: Duration,
        attempts: u32,
    ) -> std::result::Result<ParkedExclusiveSessions, SessionParkRefusal> {
        match self.park_exclusive_sessions_cancellable(wait, attempts, &ParkCancel::new()) {
            Ok(held) => Ok(held),
            Err(SessionParkStop::Refused(refusal)) => Err(refusal),
            Err(SessionParkStop::Interrupted { .. }) => {
                unreachable!("a cancel flag nobody holds is never set")
            }
        }
    }

    /// `park_exclusive_sessions` that also ends when `cancel` is set: whatever
    /// was parked is released and no parked mark stays, and the answer names
    /// the sessions released.
    pub fn park_exclusive_sessions_cancellable(
        &self,
        wait: Duration,
        attempts: u32,
        cancel: &ParkCancel,
    ) -> std::result::Result<ParkedExclusiveSessions, SessionParkStop> {
        let mut candidates: Vec<(String, Arc<SessionProcess>)> = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // Writers outside the request lease: the paths read for this wait
            // are the local-stream callbacks (keyed to an attempt and stream
            // owner, not to an exclusive session) and the qualification
            // attach check (read only); none writes what GC's retention,
            // chain or pending reads can lose. A later writer outside the
            // lease that does must join this wait.
            // A start admitted but not yet bound still owes its durable
            // binding publication, a write outside any request lease, and is
            // not in the exclusive map to be parked. Wait for those starts to
            // settle within the same bound a turn gets, then take the sessions
            // that exist.
            let Some(total) = wait.checked_mul(attempts) else {
                // Policy validation refuses a product that overflows.
                return Err(SessionParkStop::Refused(SessionParkRefusal {
                    session_id: String::new(),
                    wait_millis: u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    attempts,
                }));
            };
            let budget = MonotonicDeadline::after(total);
            while state.exclusive_starts_in_flight != 0 {
                if cancel.is_cancelled() {
                    return Err(SessionParkStop::Interrupted {
                        released: Vec::new(),
                    });
                }
                let remaining = budget.remaining();
                if remaining.is_zero() {
                    let mut starting: Vec<&String> = state.exclusive_start_stages.keys().collect();
                    starting.sort();
                    return Err(SessionParkStop::Refused(SessionParkRefusal {
                        session_id: starting.first().map(|id| (*id).clone()).unwrap_or_default(),
                        wait_millis: u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                        attempts,
                    }));
                }
                state = self
                    .inner
                    .changed
                    .wait_timeout(state, remaining.min(LEASE_POLL))
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .0;
            }
            let candidates: Vec<_> = state
                .exclusive
                .iter()
                .map(|(id, entry)| (id.clone(), Arc::clone(&entry.process)))
                .collect();
            for (id, _) in &candidates {
                state.parked.insert(id.clone());
            }
            candidates
        };
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        let mut guard = ParkedExclusiveSessions {
            pool: self.clone(),
            sessions: Vec::new(),
        };
        for (id, process) in candidates {
            let mut taken = false;
            let mut cancelled = false;
            'attempts: for _ in 0..attempts {
                let deadline = MonotonicDeadline::after(wait);
                loop {
                    if process
                        .leased
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        taken = true;
                        break 'attempts;
                    }
                    if cancel.is_cancelled() {
                        cancelled = true;
                        break 'attempts;
                    }
                    if deadline.has_elapsed() {
                        break;
                    }
                    std::thread::sleep(LEASE_POLL);
                }
            }
            if cancelled {
                let released = guard.session_ids();
                let mut state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.parked.clear();
                drop(state);
                drop(guard);
                return Err(SessionParkStop::Interrupted { released });
            }
            if !taken {
                // The one online GC at a time owns every parked mark, so the
                // marks of sessions not reached go with those taken.
                let mut state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.parked.clear();
                drop(state);
                drop(guard);
                return Err(SessionParkStop::Refused(SessionParkRefusal {
                    session_id: id,
                    wait_millis: u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    attempts,
                }));
            }
            guard.sessions.push((id, process));
        }
        Ok(guard)
    }

    /// Take the exclusive session's request lease. While an online GC parks the
    /// session the request waits for the release, until its own deadline;
    /// otherwise an already leased session is refused as busy with `busy`.
    ///
    /// The wait is a `std::thread::sleep`, which is right only because both
    /// exclusive entry points (`execute_exclusive_attributed_with_deadline`
    /// and `execute_exclusive_control_with_deadline`) are synchronous and run
    /// off the async runtime. Keep every caller that way; an async caller
    /// would stall a runtime thread for the length of a GC.
    pub(super) fn lease_exclusive(
        &self,
        session_id: &str,
        process: &Arc<SessionProcess>,
        deadline: Option<MonotonicDeadline>,
        busy: &'static str,
    ) -> Result<()> {
        loop {
            let parked = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .parked
                .contains(session_id);
            if !parked {
                if process
                    .leased
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Ok(());
                }
                bail!(busy);
            }
            if deadline.is_some_and(|deadline| deadline.has_elapsed()) {
                bail!(
                    "exclusive persistent session stayed parked for maintenance past the request deadline"
                );
            }
            self.ensure_admission_open()?;
            std::thread::sleep(LEASE_POLL);
        }
    }
}
