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
//! retry.

/// How long a launch waits for capacity, from the policy field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityWait {
    /// Refuse at once (`capacity_wait_seconds: 0`).
    Never,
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
}

impl CapacityRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::WaitEnded => "launch_capacity_wait_ended",
            Self::Interrupted => "launch_capacity_wait_interrupted",
        }
    }

    /// The text a refusal carries; an ended wait names the field that set it.
    pub fn message(self) -> String {
        match self {
            Self::WaitEnded => format!(
                "{}: no capacity for the launch within process_scopes.capacity_wait_seconds",
                self.code()
            ),
            Self::Interrupted => format!(
                "{}: the node stopped while the launch waited for capacity",
                self.code()
            ),
        }
    }
}

/// One waiting launch. `ticket` is its arrival order and its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiter {
    pub ticket: u64,
    pub since_ms: u64,
    /// When the wait ends; `None` waits without end.
    pub until_ms: Option<u64>,
}

#[derive(Debug, Default)]
pub struct CapacityQueue {
    next_ticket: u64,
    /// In arrival order.
    waiters: Vec<Waiter>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A launch's allocation reported no capacity.
    NoCapacity { now_ms: u64, wait: CapacityWait },
    /// A leaf was freed (a job's scope ended): the head may retry.
    CapacityFreed,
    /// The head's retry came back: allocated, or still no capacity.
    Attempted { ticket: u64, allocated: bool },
    /// A timer the caller set for `ticket` is due.
    TimerDue { ticket: u64, now_ms: u64 },
    /// The node is stopping.
    Stop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// This launch now waits; its identity for later events.
    Waiting { ticket: u64, since_ms: u64 },
    /// Retry this waiter's allocation, then answer with `Attempted`.
    Retry { ticket: u64 },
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
    pub fn new() -> Self {
        Self::default()
    }

    /// True while any launch waits: a new launch must join the queue then,
    /// not try the allocator ahead of those already waiting.
    pub fn has_waiters(&self) -> bool {
        !self.waiters.is_empty()
    }

    pub fn waiters(&self) -> &[Waiter] {
        &self.waiters
    }

    pub fn step(&mut self, event: Event) -> Vec<Effect> {
        match event {
            Event::NoCapacity { now_ms, wait } => self.arrive(now_ms, wait),
            Event::CapacityFreed => self.retry_head(),
            Event::Attempted {
                ticket,
                allocated: true,
            } => {
                if !self.remove(ticket) {
                    return Vec::new();
                }
                let mut effects = vec![Effect::Admit { ticket }];
                effects.extend(self.retry_head());
                effects
            }
            // Still no capacity: the waiter stays where it is.
            Event::Attempted { .. } => Vec::new(),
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
            Event::Stop => std::mem::take(&mut self.waiters)
                .into_iter()
                .map(|w| Effect::Refuse {
                    ticket: w.ticket,
                    refusal: CapacityRefusal::Interrupted,
                })
                .collect(),
        }
    }

    fn arrive(&mut self, now_ms: u64, wait: CapacityWait) -> Vec<Effect> {
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        let until_ms = match wait {
            CapacityWait::Never => {
                return vec![Effect::Refuse {
                    ticket,
                    refusal: CapacityRefusal::WaitEnded,
                }];
            }
            CapacityWait::Millis(millis) => Some(now_ms.saturating_add(millis)),
            CapacityWait::Forever => None,
        };
        self.waiters.push(Waiter {
            ticket,
            since_ms: now_ms,
            until_ms,
        });
        let mut effects = vec![Effect::Waiting {
            ticket,
            since_ms: now_ms,
        }];
        if let Some(due_ms) = until_ms {
            effects.push(Effect::WakeAt { ticket, due_ms });
        }
        effects
    }

    fn retry_head(&self) -> Vec<Effect> {
        self.waiters
            .first()
            .map(|w| Effect::Retry { ticket: w.ticket })
            .into_iter()
            .collect()
    }

    fn remove(&mut self, ticket: u64) -> bool {
        let before = self.waiters.len();
        self.waiters.retain(|w| w.ticket != ticket);
        self.waiters.len() != before
    }
}

#[cfg(test)]
#[path = "capacity_wait_tests.rs"]
mod tests;
