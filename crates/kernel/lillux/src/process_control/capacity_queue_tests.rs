use super::*;

fn arrive(queue: &mut CapacityQueue, now_ms: u64, wait: CapacityWait) -> Vec<Effect> {
    queue.step(Event::NoCapacity {
        now_ms,
        wait,
        max_waiters: 2,
        freed_since_attempt: false,
    })
}

fn retry(ticket: u64, attempt: u64) -> Effect {
    Effect::Retry { ticket, attempt }
}

fn answer(queue: &mut CapacityQueue, ticket: u64, attempt: u64, allocated: bool) -> Vec<Effect> {
    queue.step(Event::Attempted {
        ticket,
        attempt,
        allocated,
    })
}

fn refuse(ticket: u64, refusal: CapacityRefusal) -> Effect {
    Effect::Refuse { ticket, refusal }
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
    assert_eq!(queue.step(Event::CapacityFreed), [retry(0, 0)]);
    assert_eq!(
        answer(&mut queue, 0, 0, true),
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
    assert_eq!(effects, [refuse(0, CapacityRefusal::WaitEnded)]);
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
        [refuse(0, CapacityRefusal::WaitEnded)]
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
            refuse(0, CapacityRefusal::Interrupted),
            refuse(1, CapacityRefusal::Interrupted)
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
    queue.step(Event::CapacityFreed);
    answer(&mut queue, 0, 0, true);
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
    // A still-full answer for a waiter the queue never held changes nothing.
    assert!(answer(&mut queue, 9, 0, false).is_empty());
}

#[test]
fn waiters_are_served_in_arrival_order() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Forever);
    arrive(&mut queue, 1, CapacityWait::Forever);
    // Only the earlier waiter is asked to retry.
    assert_eq!(queue.step(Event::CapacityFreed), [retry(0, 0)]);
    // A still-full answer leaves the order alone and asks nobody else.
    assert!(answer(&mut queue, 0, 0, false).is_empty());
    assert_eq!(queue.step(Event::CapacityFreed), [retry(0, 1)]);
    // The head is admitted, and the next one is then offered the turn.
    assert_eq!(
        answer(&mut queue, 0, 1, true),
        [Effect::Admit { ticket: 0 }, retry(1, 2)]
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
        [refuse(0, CapacityRefusal::WaitEnded), retry(1, 0)]
    );
}

#[test]
fn two_freed_leaves_while_a_retry_is_out_give_one_retry() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Forever);
    assert_eq!(queue.step(Event::CapacityFreed), [retry(0, 0)]);
    // The head's retry has not answered yet: no second retry goes out.
    assert!(queue.step(Event::CapacityFreed).is_empty());
    assert_eq!(
        answer(&mut queue, 0, 0, true),
        [Effect::Admit { ticket: 0 }]
    );
    // A second answer for the same attempt finds nothing held: what it
    // allocated is released, not admitted twice.
    assert_eq!(
        answer(&mut queue, 0, 0, true),
        [Effect::Release { ticket: 0 }]
    );
}

#[test]
fn a_timer_during_the_heads_retry_refuses_it_and_the_success_is_released() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Millis(100));
    assert_eq!(queue.step(Event::CapacityFreed), [retry(0, 0)]);
    let effects = queue.step(Event::TimerDue {
        ticket: 0,
        now_ms: 100,
    });
    assert_eq!(effects, [refuse(0, CapacityRefusal::WaitEnded)]);
    // The retry that was out then succeeds: nobody holds it, so it is released.
    assert_eq!(
        answer(&mut queue, 0, 0, true),
        [Effect::Release { ticket: 0 }]
    );
    assert!(!queue.has_waiters());
}

#[test]
fn a_stop_during_a_retry_releases_the_success() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Forever);
    queue.step(Event::CapacityFreed);
    assert_eq!(
        queue.step(Event::Stop),
        [refuse(0, CapacityRefusal::Interrupted)]
    );
    assert_eq!(
        answer(&mut queue, 0, 0, true),
        [Effect::Release { ticket: 0 }]
    );
}

#[test]
fn a_success_for_a_ticket_the_queue_never_held_is_released() {
    let mut queue = CapacityQueue::new();
    assert_eq!(
        answer(&mut queue, 9, 3, true),
        [Effect::Release { ticket: 9 }]
    );
    // And a success naming the wrong attempt of a waiter that is held does
    // not admit it.
    arrive(&mut queue, 0, CapacityWait::Forever);
    queue.step(Event::CapacityFreed);
    assert_eq!(
        answer(&mut queue, 0, 7, true),
        [Effect::Release { ticket: 0 }]
    );
    assert!(queue.has_waiters());
}

#[test]
fn a_leaf_freed_during_a_failed_retry_gives_one_new_retry_at_once() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Forever);
    assert_eq!(queue.step(Event::CapacityFreed), [retry(0, 0)]);
    // A leaf is freed while that retry is out, after the allocator looked.
    assert!(queue.step(Event::CapacityFreed).is_empty());
    // The retry comes back full: exactly one new retry goes out, not none.
    assert_eq!(answer(&mut queue, 0, 0, false), [retry(0, 1)]);
    // And with nothing freed meanwhile, a failed retry waits for the next one.
    assert!(answer(&mut queue, 0, 1, false).is_empty());
    assert_eq!(queue.step(Event::CapacityFreed), [retry(0, 2)]);
}

#[test]
fn a_launch_that_finds_the_queue_full_is_refused_naming_the_field() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Forever);
    arrive(&mut queue, 1, CapacityWait::Forever);
    // The bound is two: a third does not queue.
    assert_eq!(
        arrive(&mut queue, 2, CapacityWait::Forever),
        [refuse(2, CapacityRefusal::QueueFull)]
    );
    assert_eq!(queue.waiters().len(), 2);
    let message = CapacityRefusal::QueueFull.message();
    assert!(
        message.starts_with("launch_capacity_queue_full"),
        "{message}"
    );
    assert!(
        message.contains("process_scopes.capacity_waiters_max"),
        "{message}"
    );
    // A zero wait is refused as an ended wait, not as a full queue.
    assert_eq!(
        arrive(&mut queue, 3, CapacityWait::Never),
        [refuse(3, CapacityRefusal::WaitEnded)]
    );
}

#[test]
fn an_abandoned_wait_leaves_the_queue_and_the_next_waiter_gets_its_turn() {
    let mut queue = CapacityQueue::new();
    arrive(&mut queue, 0, CapacityWait::Forever);
    arrive(&mut queue, 1, CapacityWait::Forever);
    assert_eq!(queue.step(Event::Abandon { ticket: 0 }), [retry(1, 0)]);
    assert_eq!(queue.waiters().len(), 1);
    assert!(queue.step(Event::Abandon { ticket: 0 }).is_empty());
}

#[test]
fn a_leaf_freed_after_the_first_attempt_began_gives_the_arrival_a_retry_at_once() {
    let mut queue = CapacityQueue::new();
    let effects = queue.step(Event::NoCapacity {
        now_ms: 0,
        wait: CapacityWait::Forever,
        max_waiters: 2,
        freed_since_attempt: true,
    });
    assert_eq!(
        effects,
        [
            Effect::Waiting {
                ticket: 0,
                since_ms: 0
            },
            retry(0, 0)
        ]
    );
    // A launch that saw no free leaf just waits.
    let calm = arrive(&mut queue, 1, CapacityWait::Forever);
    assert!(!calm.iter().any(|e| matches!(e, Effect::Retry { .. })));
}

#[test]
fn a_site_that_cannot_wait_is_refused_with_its_own_message_under_the_same_code() {
    let mut queue = CapacityQueue::new();
    assert_eq!(
        arrive(&mut queue, 0, CapacityWait::NotHere),
        [refuse(0, CapacityRefusal::NoWaitHere)]
    );
    assert_eq!(
        CapacityRefusal::NoWaitHere.code(),
        CapacityRefusal::WaitEnded.code()
    );
    let message = CapacityRefusal::NoWaitHere.message();
    assert!(message.contains("starts without waiting"), "{message}");
    assert!(!message.contains("capacity_wait_seconds"), "{message}");
    assert!(queue.waiters().is_empty());
}
