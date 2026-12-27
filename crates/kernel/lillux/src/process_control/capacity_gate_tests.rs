use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

type Try = CapacityAttempt<u32, String>;

fn full() -> Try {
    CapacityAttempt::Full
}

#[test]
fn a_free_delegation_hands_back_the_scope_without_waiting() {
    let gate = CapacityGate::detached();
    let got = gate.acquire(
        CapacityWait::Never,
        2,
        || CapacityAttempt::Got::<_, String>(7),
        |_| {},
    );
    assert_eq!(got.unwrap(), 7);
}

#[test]
fn a_zero_wait_refuses_a_full_delegation_at_once() {
    let gate = CapacityGate::detached();
    let got = gate.acquire(CapacityWait::Never, 2, full, |_| {});
    assert!(matches!(
        got,
        Err(CapacityGateError::Refused(CapacityRefusal::WaitEnded))
    ));
}

#[test]
fn a_timed_wait_ends_at_its_deadline_without_a_freed_leaf() {
    let gate = CapacityGate::detached();
    let started = Instant::now();
    let got = gate.acquire(CapacityWait::Millis(120), 2, full, |_| {});
    assert!(matches!(
        got,
        Err(CapacityGateError::Refused(CapacityRefusal::WaitEnded))
    ));
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert!(gate.waiters().is_empty());
}

#[test]
fn a_waiter_is_admitted_when_a_leaf_is_freed() {
    let gate = Arc::new(CapacityGate::detached());
    let free = Arc::new(AtomicBool::new(false));
    let waiter = {
        let (gate, free) = (Arc::clone(&gate), Arc::clone(&free));
        thread::spawn(move || {
            gate.acquire(
                CapacityWait::Forever,
                2,
                || {
                    if free.load(Ordering::SeqCst) {
                        CapacityAttempt::Got::<_, String>(9)
                    } else {
                        CapacityAttempt::Full
                    }
                },
                |_| {},
            )
        })
    };
    while gate.waiters().is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    free.store(true, Ordering::SeqCst);
    gate.capacity_freed();
    assert_eq!(waiter.join().unwrap().unwrap(), 9);
    assert!(gate.waiters().is_empty());
}

#[test]
fn a_stop_ends_a_wait_without_end_promptly_and_refuses_later_launches() {
    let gate = Arc::new(CapacityGate::detached());
    let waiters: Vec<_> = (0..3)
        .map(|_| {
            let gate = Arc::clone(&gate);
            thread::spawn(move || gate.acquire(CapacityWait::Forever, 8, full, |_| {}))
        })
        .collect();
    while gate.waiters().len() < 3 {
        thread::sleep(Duration::from_millis(5));
    }
    let started = Instant::now();
    gate.stop();
    for waiter in waiters {
        assert!(matches!(
            waiter.join().unwrap(),
            Err(CapacityGateError::Refused(CapacityRefusal::Interrupted))
        ));
    }
    assert!(started.elapsed() < Duration::from_millis(500));
    let later = gate.acquire(CapacityWait::Forever, 8, full, |_| {});
    assert!(matches!(
        later,
        Err(CapacityGateError::Refused(CapacityRefusal::Interrupted))
    ));
}

#[test]
fn a_launch_finding_the_queue_full_is_refused_and_holds_no_place() {
    let gate = Arc::new(CapacityGate::detached());
    let holder = {
        let gate = Arc::clone(&gate);
        thread::spawn(move || gate.acquire(CapacityWait::Forever, 1, full, |_| {}))
    };
    while gate.waiters().is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    let refused = gate.acquire(CapacityWait::Forever, 1, full, |_| {});
    assert!(matches!(
        refused,
        Err(CapacityGateError::Refused(CapacityRefusal::QueueFull))
    ));
    assert_eq!(gate.waiters().len(), 1);
    gate.stop();
    holder.join().unwrap().unwrap_err();
}

#[test]
fn a_retry_that_fails_for_another_reason_leaves_the_queue() {
    let gate = Arc::new(CapacityGate::detached());
    let calls = Arc::new(AtomicUsize::new(0));
    let waiter = {
        let (gate, calls) = (Arc::clone(&gate), Arc::clone(&calls));
        thread::spawn(move || {
            gate.acquire(
                CapacityWait::Forever,
                2,
                || {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        CapacityAttempt::Full
                    } else {
                        CapacityAttempt::Failed("refused".to_owned())
                    }
                },
                |_: u32| {},
            )
        })
    };
    while gate.waiters().is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    gate.capacity_freed();
    assert!(matches!(
        waiter.join().unwrap(),
        Err(CapacityGateError::Failed(message)) if message == "refused"
    ));
    assert!(gate.waiters().is_empty());
}

#[test]
fn a_spurious_wakeup_with_no_event_changes_nothing() {
    let gate = Arc::new(CapacityGate::detached());
    let waiter = {
        let gate = Arc::clone(&gate);
        thread::spawn(move || gate.acquire(CapacityWait::Forever, 2, full, |_| {}))
    };
    while gate.waiters().is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    gate.wake.notify_all();
    thread::sleep(Duration::from_millis(50));
    assert_eq!(gate.waiters().len(), 1);
    gate.stop();
    waiter.join().unwrap().unwrap_err();
}

#[test]
fn the_status_reading_counts_waiters_and_reports_none_when_nothing_waits() {
    let gate = Arc::new(CapacityGate::detached());
    assert_eq!(gate.waiting(), None);
    let waiter = {
        let gate = Arc::clone(&gate);
        thread::spawn(move || gate.acquire(CapacityWait::Forever, 2, full, |_| {}))
    };
    while gate.waiters().is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(gate.waiting().map(|(launches, _)| launches), Some(1));
    gate.stop();
    waiter.join().unwrap().unwrap_err();
    assert_eq!(gate.waiting(), None);
}

#[test]
fn a_scope_a_retry_allocated_for_a_launch_stopped_meanwhile_is_released() {
    let gate = Arc::new(CapacityGate::detached());
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let released = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let waiter = {
        let (gate, released, calls) =
            (Arc::clone(&gate), Arc::clone(&released), Arc::clone(&calls));
        thread::spawn(move || {
            gate.acquire(
                CapacityWait::Forever,
                2,
                || {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        return CapacityAttempt::Full;
                    }
                    // The retry is out: hold it while the node stops.
                    entered_tx.send(()).unwrap();
                    go_rx.recv().unwrap();
                    CapacityAttempt::Got::<_, String>(5)
                },
                |_scope: u32| {
                    released.fetch_add(1, Ordering::SeqCst);
                },
            )
        })
    };
    while gate.waiters().is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    gate.capacity_freed();
    entered_rx.recv().unwrap();
    gate.stop();
    go_tx.send(()).unwrap();
    assert!(matches!(
        waiter.join().unwrap(),
        Err(CapacityGateError::Refused(CapacityRefusal::Interrupted))
    ));
    assert_eq!(released.load(Ordering::SeqCst), 1);
}

#[test]
fn a_leaf_freed_between_the_first_full_answer_and_joining_the_queue_is_not_lost() {
    let gate = Arc::new(CapacityGate::detached());
    let calls = Arc::new(AtomicUsize::new(0));
    let result = {
        let (gate_inner, calls) = (Arc::clone(&gate), Arc::clone(&calls));
        gate.acquire(
            CapacityWait::Forever,
            2,
            move || {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    // The first attempt finds the delegation full; a leaf is
                    // freed before the launch joins the queue.
                    gate_inner.capacity_freed();
                    CapacityAttempt::Full
                } else {
                    CapacityAttempt::Got::<_, String>(3)
                }
            },
            |_| {},
        )
    };
    assert_eq!(result.unwrap(), 3);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(gate.waiters().is_empty());
}
