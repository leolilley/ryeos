//! The blocking side of waiting for capacity.
//!
//! One `CapacityQueue` sits behind a mutex and a condvar. A launch thread
//! that finds the delegation full calls `acquire`: it joins the queue and
//! blocks on the condvar until the machine's effects tell it to retry, that it
//! is admitted, or that its wait ended. Nothing sleeps in a loop. A freed leaf
//! (Lillux tells the gate whenever one is removed) becomes `CapacityFreed`
//! plus a `notify_all`; a timed wait's deadline is the machine's `WakeAt`,
//! and waking at it feeds `TimerDue`; a stop wakes every waiter at once.
//!
//! A waiting launch holds a thread while it waits, and `capacity_waiters_max`
//! bounds how many may.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use super::capacity_queue::{
    CapacityQueue, CapacityRefusal, CapacityWait, CapacityWaiter, Effect, Event,
};

/// What one allocation attempt came to.
pub enum CapacityAttempt<T, E> {
    /// The scope was allocated.
    Got(T),
    /// The delegation holds no more scopes: wait.
    Full,
    /// Refused for another reason; waiting would not help.
    Failed(E),
}

/// Why `acquire` did not hand back a scope.
#[derive(Debug)]
pub enum CapacityGateError<E> {
    Refused(CapacityRefusal),
    Failed(E),
}

enum Mail {
    Retry(u64),
    Refuse(CapacityRefusal),
}

#[derive(Default)]
struct Inner {
    queue: CapacityQueue,
    mail: HashMap<u64, Mail>,
    stopped: bool,
    /// Bumped each time a leaf is freed, so a launch can tell that one was
    /// freed between its attempt and its joining the queue.
    freed_epoch: u64,
}

pub struct CapacityGate {
    inner: Mutex<Inner>,
    wake: Condvar,
    origin: Instant,
    /// Kept so Lillux's subscription lives as long as the gate.
    listener: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl CapacityGate {
    /// A gate that hears every leaf Lillux removes.
    pub fn new() -> Arc<Self> {
        let gate = Arc::new(Self::detached());
        let weak: Weak<Self> = Arc::downgrade(&gate);
        let listener: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(gate) = weak.upgrade() {
                gate.capacity_freed();
            }
        });
        super::leaf_freed::subscribe_leaf_freed(&listener);
        *gate.listener.lock().unwrap_or_else(|e| e.into_inner()) = Some(listener);
        gate
    }

    /// A gate nothing tells about freed leaves: for tests that send the event
    /// themselves.
    pub fn detached() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            wake: Condvar::new(),
            origin: Instant::now(),
            listener: Mutex::new(None),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The launches waiting now, in arrival order.
    pub fn waiters(&self) -> Vec<CapacityWaiter> {
        self.lock().queue.waiters().to_vec()
    }

    /// How many launches wait and for how many seconds the longest has, or
    /// `None` while none waits.
    pub fn waiting(&self) -> Option<(u64, u64)> {
        let now = self.now_ms();
        let inner = self.lock();
        let waiters = inner.queue.waiters();
        let oldest = waiters.iter().map(|waiter| waiter.since_ms).min()?;
        Some((
            u64::try_from(waiters.len()).unwrap_or(u64::MAX),
            now.saturating_sub(oldest) / 1000,
        ))
    }

    /// A leaf was freed: the head of the queue may retry.
    pub fn capacity_freed(&self) {
        let mut inner = self.lock();
        inner.freed_epoch += 1;
        let effects = inner.queue.step(Event::CapacityFreed);
        self.deliver(&mut inner, &effects);
    }

    /// The node is stopping: every waiter is refused at once, and a launch
    /// that arrives later is refused without waiting.
    pub fn stop(&self) {
        let mut inner = self.lock();
        inner.stopped = true;
        let effects = inner.queue.step(Event::Stop);
        self.deliver(&mut inner, &effects);
        // A waiter is woken even with no mail so it sees the stop.
        self.wake.notify_all();
    }

    /// Put each effect addressed to a waiter in its mailbox and wake them.
    /// Effects for the caller itself are read by the caller from `effects`.
    fn deliver(&self, inner: &mut Inner, effects: &[Effect]) {
        let mut any = false;
        for effect in effects {
            match effect {
                Effect::Retry { ticket, attempt } => {
                    inner.mail.insert(*ticket, Mail::Retry(*attempt));
                    any = true;
                }
                Effect::Refuse { ticket, refusal } => {
                    inner.mail.insert(*ticket, Mail::Refuse(*refusal));
                    any = true;
                }
                Effect::Waiting { .. }
                | Effect::WakeAt { .. }
                | Effect::Admit { .. }
                | Effect::Release { .. } => {}
            }
        }
        if any {
            self.wake.notify_all();
        }
    }

    /// Get a scope, waiting for capacity as `wait` allows. `try_allocate`
    /// makes one attempt; `release` retires a scope a retry allocated for a
    /// launch whose wait had ended meanwhile.
    pub fn acquire<T, E>(
        &self,
        wait: CapacityWait,
        max_waiters: u64,
        mut try_allocate: impl FnMut() -> CapacityAttempt<T, E>,
        release: impl FnOnce(T),
    ) -> Result<T, CapacityGateError<E>> {
        let seen_epoch;
        {
            let inner = self.lock();
            seen_epoch = inner.freed_epoch;
            if inner.stopped {
                return Err(CapacityGateError::Refused(CapacityRefusal::Interrupted));
            }
            // A launch never takes a leaf ahead of those already waiting.
            if !inner.queue.has_waiters() {
                drop(inner);
                match try_allocate() {
                    CapacityAttempt::Got(scope) => return Ok(scope),
                    CapacityAttempt::Failed(error) => return Err(CapacityGateError::Failed(error)),
                    CapacityAttempt::Full => {}
                }
            }
        }
        let mut inner = self.lock();
        if inner.stopped {
            return Err(CapacityGateError::Refused(CapacityRefusal::Interrupted));
        }
        let freed_since_attempt = inner.freed_epoch != seen_epoch;
        let effects = inner.queue.step(Event::NoCapacity {
            now_ms: self.now_ms(),
            wait,
            max_waiters,
            freed_since_attempt,
        });
        self.deliver(&mut inner, &effects);
        let mut ticket = None;
        let mut due_ms = None;
        for effect in &effects {
            match effect {
                Effect::Waiting { ticket: t, .. } => ticket = Some(*t),
                Effect::WakeAt { due_ms: d, .. } => due_ms = Some(*d),
                Effect::Refuse {
                    ticket: refused,
                    refusal,
                } => {
                    inner.mail.remove(refused);
                    return Err(CapacityGateError::Refused(*refusal));
                }
                _ => {}
            }
        }
        let ticket = ticket.expect("a launch that joins the queue is told its ticket");
        let mut release = Some(release);
        loop {
            match inner.mail.remove(&ticket) {
                Some(Mail::Refuse(refusal)) => return Err(CapacityGateError::Refused(refusal)),
                Some(Mail::Retry(attempt)) => {
                    drop(inner);
                    let outcome = try_allocate();
                    inner = self.lock();
                    match outcome {
                        CapacityAttempt::Got(scope) => {
                            let effects = inner.queue.step(Event::Attempted {
                                ticket,
                                attempt,
                                allocated: true,
                            });
                            self.deliver(&mut inner, &effects);
                            if effects.contains(&Effect::Admit { ticket }) {
                                return Ok(scope);
                            }
                            // The wait ended while the retry was out.
                            let refusal = match inner.mail.remove(&ticket) {
                                Some(Mail::Refuse(refusal)) => refusal,
                                _ => CapacityRefusal::Interrupted,
                            };
                            drop(inner);
                            if let Some(release) = release.take() {
                                release(scope);
                            }
                            return Err(CapacityGateError::Refused(refusal));
                        }
                        CapacityAttempt::Full => {
                            let effects = inner.queue.step(Event::Attempted {
                                ticket,
                                attempt,
                                allocated: false,
                            });
                            self.deliver(&mut inner, &effects);
                        }
                        CapacityAttempt::Failed(error) => {
                            let effects = inner.queue.step(Event::Abandon { ticket });
                            self.deliver(&mut inner, &effects);
                            return Err(CapacityGateError::Failed(error));
                        }
                    }
                }
                None => {
                    let now = self.now_ms();
                    match due_ms {
                        Some(due) if now >= due => {
                            let effects = inner.queue.step(Event::TimerDue {
                                ticket,
                                now_ms: now,
                            });
                            self.deliver(&mut inner, &effects);
                        }
                        Some(due) => {
                            let timeout = Duration::from_millis(due - now);
                            inner = self
                                .wake
                                .wait_timeout(inner, timeout)
                                .unwrap_or_else(|e| e.into_inner())
                                .0;
                        }
                        None => {
                            inner = self.wake.wait(inner).unwrap_or_else(|e| e.into_inner());
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "capacity_gate_tests.rs"]
mod tests;
