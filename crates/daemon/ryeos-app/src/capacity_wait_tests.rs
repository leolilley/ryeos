use super::*;

fn arrive(queue: &mut CapacityQueue, now_ms: u64, wait: CapacityWait) -> Vec<Effect> {
    queue.step(Event::NoCapacity { now_ms, wait })
}

#[test]
fn a_launch_waits_then_is_admitted_when_a_leaf_is_freed() {
    let mut queue = CapacityQueue::new();
    let effects = arrive(&mut queue, 1_000, CapacityWait::Millis(5_000));
    assert_eq!(
        effects,
        [
            Effect::Waiting {
                ticket: 0,
                since_ms: 1_000
            },
            Effect::WakeAt {
                ticket: 0,
                due_ms: 6_000
            }
        ]
    );
    assert!(queue.has_waiters());
    assert_eq!(
        queue.step(Event::CapacityFreed),
        [Effect::Retry { ticket: 0 }]
    );
    assert_eq!(
        queue.step(Event::Attempted {
            ticket: 0,
            allocated: true
        }),
        [Effect::Admit { ticket: 0 }]
    );
    assert!(!queue.has_waiters());
}

#[test]
fn a_wait_that_runs_out_is_refused_naming_the_policy_field() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Millis(2_000));
    // Before the due time nothing ends.
    assert!(
        queue
            .step(Event::TimerDue {
                ticket: 0,
                now_ms: 1_999
            })
            .is_empty()
    );
    let effects = queue.step(Event::TimerDue {
        ticket: 0,
        now_ms: 2_000,
    });
    assert_eq!(
        effects,
        [Effect::Refuse {
            ticket: 0,
            refusal: CapacityRefusal::WaitEnded
        }]
    );
    let message = CapacityRefusal::WaitEnded.message();
    assert!(
        message.starts_with("launch_capacity_wait_ended"),
        "{message}"
    );
    assert!(
        message.contains("process_scopes.capacity_wait_seconds"),
        "{message}"
    );
    assert!(!queue.has_waiters());
}

#[test]
fn zero_refuses_at_once_and_never_queues() {
    let mut queue = CapacityQueue::new();
    assert_eq!(
        arrive(&mut queue, 10, CapacityWait::Never),
        [Effect::Refuse {
            ticket: 0,
            refusal: CapacityRefusal::WaitEnded
        }]
    );
    assert!(!queue.has_waiters());
    assert_eq!(
        CapacityWait::from_policy_seconds(Some(0)),
        CapacityWait::Never
    );
}

#[test]
fn null_never_times_out() {
    let mut queue = CapacityQueue::new();
    assert_eq!(
        CapacityWait::from_policy_seconds(None),
        CapacityWait::Forever
    );
    let effects = arrive(&mut queue, 0, CapacityWait::Forever);
    assert_eq!(
        effects,
        [Effect::Waiting {
            ticket: 0,
            since_ms: 0
        }]
    );
    assert!(
        queue
            .step(Event::TimerDue {
                ticket: 0,
                now_ms: u64::MAX
            })
            .is_empty()
    );
    assert!(queue.has_waiters());
}

#[test]
fn a_stop_ends_every_wait_typed_in_arrival_order() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Forever);
    arrive(&mut queue, 1, CapacityWait::Millis(10));
    let effects = queue.step(Event::Stop);
    assert_eq!(
        effects,
        [
            Effect::Refuse {
                ticket: 0,
                refusal: CapacityRefusal::Interrupted
            },
            Effect::Refuse {
                ticket: 1,
                refusal: CapacityRefusal::Interrupted
            }
        ]
    );
    assert_eq!(
        CapacityRefusal::Interrupted.code(),
        "launch_capacity_wait_interrupted"
    );
    assert!(!queue.has_waiters());
}

#[test]
fn a_late_timer_whose_waiter_is_gone_changes_nothing() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Millis(1_000));
    queue.step(Event::Attempted {
        ticket: 0,
        allocated: true,
    });
    // The wait was already served: its timer firing later is nothing.
    assert!(
        queue
            .step(Event::TimerDue {
                ticket: 0,
                now_ms: 5_000
            })
            .is_empty()
    );
    assert!(!queue.has_waiters());
    // An answer for a ticket the queue never held changes nothing either.
    assert!(
        queue
            .step(Event::Attempted {
                ticket: 9,
                allocated: true
            })
            .is_empty()
    );
}

#[test]
fn waiters_are_served_in_arrival_order() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Forever);
    arrive(&mut queue, 1, CapacityWait::Forever);
    // Only the earlier waiter is asked to retry.
    assert_eq!(
        queue.step(Event::CapacityFreed),
        [Effect::Retry { ticket: 0 }]
    );
    // A still-full answer leaves the order alone and asks nobody else.
    assert!(
        queue
            .step(Event::Attempted {
                ticket: 0,
                allocated: false
            })
            .is_empty()
    );
    assert_eq!(
        queue.step(Event::CapacityFreed),
        [Effect::Retry { ticket: 0 }]
    );
    // The head is admitted, and the next one is then offered the turn.
    assert_eq!(
        queue.step(Event::Attempted {
            ticket: 0,
            allocated: true
        }),
        [Effect::Admit { ticket: 0 }, Effect::Retry { ticket: 1 }]
    );
    assert_eq!(
        queue.waiters().iter().map(|w| w.ticket).collect::<Vec<_>>(),
        [1]
    );
}

#[test]
fn an_ended_head_hands_its_turn_to_the_next_waiter() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Millis(100));
    arrive(&mut queue, 50, CapacityWait::Forever);
    let effects = queue.step(Event::TimerDue {
        ticket: 0,
        now_ms: 100,
    });
    assert_eq!(
        effects,
        [
            Effect::Refuse {
                ticket: 0,
                refusal: CapacityRefusal::WaitEnded
            },
            Effect::Retry { ticket: 1 }
        ]
    );
}
