//! Launches waiting for capacity, as an explicit state machine.
//!
//! A launch whose scope allocation reports that the delegation holds no more
//! leaves does not fail at once: it waits, for as long as the node's
//! `process_scopes.capacity_wait_seconds` says. This module holds only the
//! decisions. It performs nothing: `step` takes an event and returns effects
//! (retry this waiter's allocation, wake me at this time, end this wait), and
//! the caller turns them into allocation attempts and timers on its clock.
//!
//! Waiters are served in arrival order: a later launch never takes a freed
//! leaf ahead of an earlier one, and only the head of the queue is asked to
//! retry, one attempt at a time. A retry that succeeds for a launch the queue
//! no longer holds (its wait ended, or the node stopped, while the retry was
//! out) is answered with `Release`: a scope nobody owns is never left to use
//! up the capacity being waited on.

/// How long a launch waits for capacity, from the policy field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityWait {
    /// Refuse at once (`capacity_wait_seconds: 0`).
    Never,
    /// Refuse at once because this launch's site cannot hold a thread while
    /// it waits, whatever the policy says.
    NotHere,
    /// Wait this many milliseconds, then refuse.
    Millis(u64),
    /// Wait without end (`capacity_wait_seconds: null`).
    Forever,
}

impl CapacityWait {
    pub fn from_policy_seconds(seconds: Option<u64>) -> Self {
        match seconds {
            None => Self::Forever,
            Some(0) => Self::Never,
            Some(seconds) => Self::Millis(seconds.saturating_mul(1000)),
        }
    }
}

/// Why a wait ended without the launch being admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityRefusal {
    /// The declared wait ran out (or was zero).
    WaitEnded,
    /// The node stopped while the launch waited.
    Interrupted,
    /// As many launches already wait as `capacity_waiters_max` allows.
    QueueFull,
    /// The launch's site starts without waiting for capacity, whatever the
    /// policy says (it is not shown to run off the async runtime).
    NoWaitHere,
}

impl CapacityRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::WaitEnded | Self::NoWaitHere => "launch_capacity_wait_ended",
            Self::Interrupted => "launch_capacity_wait_interrupted",
            Self::QueueFull => "launch_capacity_queue_full",
        }
    }

    /// The text a refusal carries; an ended wait names the field that set it.
    pub fn message(self) -> String {
        match self {
            Self::WaitEnded => format!(
                "{}: no capacity for the launch within process_scopes.capacity_wait_seconds",
                self.code()
            ),
            Self::NoWaitHere => format!(
                "{}: no capacity for the launch, and this launch starts without waiting for capacity",
                self.code()
            ),
            Self::Interrupted => format!(
                "{}: the node stopped while the launch waited for capacity",
                self.code()
            ),
            Self::QueueFull => format!(
                "{}: as many launches already wait as process_scopes.capacity_waiters_max allows",
                self.code()
            ),
        }
    }
}

/// One waiting launch. `ticket` is its arrival order and its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacityWaiter {
    pub ticket: u64,
    pub since_ms: u64,
    /// When the wait ends; `None` waits without end.
    pub until_ms: Option<u64>,
    /// The retry now out for this waiter, if one is.
    pub attempt: Option<u64>,
    /// A leaf was freed while that retry was out: the allocator may have
    /// tried before it, so a failed answer retries once more at once.
    pub freed_since_attempt: bool,
}

#[derive(Debug, Default)]
pub struct CapacityQueue {
    next_ticket: u64,
    next_attempt: u64,
    /// In arrival order.
    waiters: Vec<CapacityWaiter>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A launch's allocation reported no capacity.
    NoCapacity {
        now_ms: u64,
        wait: CapacityWait,
        /// The most launches that may wait at once.
        max_waiters: u64,
        /// A leaf was freed after the attempt that found no capacity began:
        /// it may be free now, so the launch retries at once.
        freed_since_attempt: bool,
    },
    /// A leaf was freed (a job's scope ended): the head may retry.
    CapacityFreed,
    /// A retry came back: allocated, or still no capacity.
    Attempted {
        ticket: u64,
        attempt: u64,
        allocated: bool,
    },
    /// A timer the caller set for `ticket` is due.
    TimerDue { ticket: u64, now_ms: u64 },
    /// A waiting launch leaves the queue without being admitted or refused
    /// by it (its retry failed for another reason).
    Abandon { ticket: u64 },
    /// The node is stopping.
    Stop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// This launch now waits; its identity for later events.
    Waiting { ticket: u64, since_ms: u64 },
    /// Retry this waiter's allocation, then answer with `Attempted` naming
    /// the same ticket and attempt.
    Retry { ticket: u64, attempt: u64 },
    /// A retry allocated a scope for a launch that is no longer waiting:
    /// retire it.
    Release { ticket: u64 },
    /// Wake the machine with `TimerDue` for `ticket` at this time.
    WakeAt { ticket: u64, due_ms: u64 },
    /// This launch holds a scope now.
    Admit { ticket: u64 },
    /// This launch ends with the refusal.
    Refuse {
        ticket: u64,
        refusal: CapacityRefusal,
    },
}

impl CapacityQueue {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::default()
    }

    /// True while any launch waits: a new launch must join the queue then,
    /// not try the allocator ahead of those already waiting.
    pub fn has_waiters(&self) -> bool {
        !self.waiters.is_empty()
    }

    pub fn waiters(&self) -> &[CapacityWaiter] {
        &self.waiters
    }

    pub fn step(&mut self, event: Event) -> Vec<Effect> {
        match event {
            Event::NoCapacity {
                now_ms,
                wait,
                max_waiters,
                freed_since_attempt,
            } => self.arrive(now_ms, wait, max_waiters, freed_since_attempt),
            Event::CapacityFreed => self.retry_head(),
            Event::Attempted {
                ticket,
                attempt,
                allocated,
            } => {
                let held = self
                    .waiters
                    .iter_mut()
                    .find(|w| w.ticket == ticket && w.attempt == Some(attempt));
                match (held, allocated) {
                    (Some(_), true) => {
                        self.remove(ticket);
                        let mut effects = vec![Effect::Admit { ticket }];
                        effects.extend(self.retry_head());
                        effects
                    }
                    // Still no capacity: the waiter keeps its place. If a leaf
                    // was freed while the retry was out it may be free now,
                    // so it retries once more at once; otherwise it waits
                    // for the next freed leaf.
                    (Some(waiter), false) => {
                        waiter.attempt = None;
                        if std::mem::take(&mut waiter.freed_since_attempt) {
                            self.retry_head()
                        } else {
                            Vec::new()
                        }
                    }
                    // The waiter is gone: whatever the retry allocated has
                    // no owner.
                    (None, true) => vec![Effect::Release { ticket }],
                    (None, false) => Vec::new(),
                }
            }
            Event::TimerDue { ticket, now_ms } => {
                // A timer for a waiter the queue no longer holds, or whose
                // wait has not run out, changes nothing.
                let ended = self
                    .waiters
                    .iter()
                    .any(|w| w.ticket == ticket && w.until_ms.is_some_and(|until| until <= now_ms));
                if !ended {
                    return Vec::new();
                }
                self.remove(ticket);
                let mut effects = vec![Effect::Refuse {
                    ticket,
                    refusal: CapacityRefusal::WaitEnded,
                }];
                // The head may have changed; it deserves its turn.
                effects.extend(self.retry_head());
                effects
            }
            Event::Abandon { ticket } => {
                if self.remove(ticket) {
                    self.retry_head()
                } else {
                    Vec::new()
                }
            }
            Event::Stop => std::mem::take(&mut self.waiters)
                .into_iter()
                .map(|w| Effect::Refuse {
                    ticket: w.ticket,
                    refusal: CapacityRefusal::Interrupted,
                })
                .collect(),
        }
    }

    fn arrive(
        &mut self,
        now_ms: u64,
        wait: CapacityWait,
        max_waiters: u64,
        freed_since_attempt: bool,
    ) -> Vec<Effect> {
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        // A zero wait never queues, so it never counts against the bound.
        if !matches!(wait, CapacityWait::Never | CapacityWait::NotHere)
            && u64::try_from(self.waiters.len()).unwrap_or(u64::MAX) >= max_waiters
        {
            return vec![Effect::Refuse {
                ticket,
                refusal: CapacityRefusal::QueueFull,
            }];
        }
        let until_ms = match wait {
            CapacityWait::Never => {
                return vec![Effect::Refuse {
                    ticket,
                    refusal: CapacityRefusal::WaitEnded,
                }];
            }
            CapacityWait::NotHere => {
                return vec![Effect::Refuse {
                    ticket,
                    refusal: CapacityRefusal::NoWaitHere,
                }];
            }
            CapacityWait::Millis(millis) => Some(now_ms.saturating_add(millis)),
            CapacityWait::Forever => None,
        };
        self.waiters.push(CapacityWaiter {
            ticket,
            since_ms: now_ms,
            until_ms,
            attempt: None,
            freed_since_attempt: false,
        });
        let mut effects = vec![Effect::Waiting {
            ticket,
            since_ms: now_ms,
        }];
        if let Some(due_ms) = until_ms {
            effects.push(Effect::WakeAt { ticket, due_ms });
        }
        if freed_since_attempt {
            effects.extend(self.retry_head());
        }
        effects
    }

    /// Ask the head to retry, unless a retry for it is already out.
    fn retry_head(&mut self) -> Vec<Effect> {
        let Some(head) = self.waiters.first_mut() else {
            return Vec::new();
        };
        if head.attempt.is_some() {
            head.freed_since_attempt = true;
            return Vec::new();
        }
        let attempt = self.next_attempt;
        self.next_attempt += 1;
        head.attempt = Some(attempt);
        vec![Effect::Retry {
            ticket: head.ticket,
            attempt,
        }]
    }

    fn remove(&mut self, ticket: u64) -> bool {
        let before = self.waiters.len();
        self.waiters.retain(|w| w.ticket != ticket);
        self.waiters.len() != before
    }
}

#[cfg(test)]
#[path = "capacity_queue_tests.rs"]
mod tests;
