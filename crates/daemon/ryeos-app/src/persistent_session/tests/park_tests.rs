//! Parking exclusive sessions for an online maintenance pass: a turn in flight
//! is waited for, a session that stays busy refuses with its id, a request that
//! arrives while parked waits for the release, and the release is complete.

use super::*;
use std::sync::atomic::AtomicBool;

fn bound_session(pool: &PersistentSessionPool, name: &str) -> (String, Arc<SessionProcess>) {
    let id = name.repeat(64)[..64].to_owned();
    pool.reserve_exclusive(&id, &test_lifecycle(), &test_wire())
        .unwrap()
        .bind(fake_framed_session().unwrap())
        .unwrap();
    let process = {
        let state = pool.inner.state.lock().unwrap();
        Arc::clone(&state.exclusive.get(&id).unwrap().process)
    };
    (id, process)
}

fn retire(pool: &PersistentSessionPool, id: &str, process: &SessionProcess) {
    process.leased.store(false, Ordering::Release);
    assert_eq!(
        pool.retire_exclusive(id).unwrap(),
        ExclusiveRetirementOutcome::Reaped
    );
}

#[test]
fn a_node_with_no_exclusive_session_parks_nothing() {
    let pool = PersistentSessionPool::new();
    let parked = pool
        .park_exclusive_sessions(Duration::from_millis(50), 1)
        .unwrap();
    assert!(parked.session_ids().is_empty());
}

#[test]
fn a_turn_in_flight_is_waited_for_and_the_session_is_held_until_the_release() {
    let pool = PersistentSessionPool::new();
    let (id, process) = bound_session(&pool, "a");
    process.leased.store(true, Ordering::Release);
    let turn = {
        let process = Arc::clone(&process);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            process.leased.store(false, Ordering::Release);
        })
    };
    let parked = pool
        .park_exclusive_sessions(Duration::from_secs(5), 1)
        .unwrap();
    turn.join().unwrap();
    assert_eq!(parked.session_ids(), std::slice::from_ref(&id));
    assert!(process.leased.load(Ordering::Acquire), "held while parked");
    drop(parked);
    assert!(!process.leased.load(Ordering::Acquire), "released on drop");
    assert!(pool.inner.state.lock().unwrap().parked.is_empty());
    retire(&pool, &id, &process);
}

#[test]
fn a_session_that_stays_busy_refuses_with_its_id_and_leaves_nothing_held() {
    let pool = PersistentSessionPool::new();
    let (idle_id, idle) = bound_session(&pool, "a");
    let (busy_id, busy) = bound_session(&pool, "b");
    busy.leased.store(true, Ordering::Release);
    let refusal = pool
        .park_exclusive_sessions(Duration::from_millis(60), 2)
        .err()
        .expect("the busy session cannot be parked");
    assert_eq!(refusal.session_id, busy_id);
    assert_eq!(refusal.attempts, 2);
    assert_eq!(refusal.wait_millis, 60);
    assert!(
        !idle.leased.load(Ordering::Acquire),
        "the session parked before the refusal is released"
    );
    assert!(
        busy.leased.load(Ordering::Acquire),
        "the turn in flight is untouched"
    );
    assert!(pool.inner.state.lock().unwrap().parked.is_empty());
    retire(&pool, &idle_id, &idle);
    retire(&pool, &busy_id, &busy);
}

#[test]
fn a_request_for_a_parked_session_waits_for_the_release() {
    let pool = PersistentSessionPool::new();
    let (id, process) = bound_session(&pool, "a");
    let parked = pool
        .park_exclusive_sessions(Duration::from_millis(100), 1)
        .unwrap();
    let granted = Arc::new(AtomicBool::new(false));
    let waiter = {
        let (pool, id, process, granted) = (
            pool.clone(),
            id.clone(),
            Arc::clone(&process),
            Arc::clone(&granted),
        );
        std::thread::spawn(move || {
            pool.lease_exclusive(&id, &process, None, "busy").unwrap();
            granted.store(true, Ordering::Release);
        })
    };
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        !granted.load(Ordering::Acquire),
        "the request waits while the session is parked"
    );
    drop(parked);
    waiter.join().unwrap();
    assert!(granted.load(Ordering::Acquire));
    retire(&pool, &id, &process);
}

#[test]
fn an_unparked_busy_session_is_refused_as_busy_not_waited_for() {
    let pool = PersistentSessionPool::new();
    let (id, process) = bound_session(&pool, "a");
    process.leased.store(true, Ordering::Release);
    let error = pool
        .lease_exclusive(&id, &process, None, "the session is busy")
        .unwrap_err();
    assert!(error.to_string().contains("the session is busy"));
    retire(&pool, &id, &process);
}

#[test]
fn a_start_in_flight_is_waited_for_and_its_session_is_parked_once_bound() {
    let pool = PersistentSessionPool::new();
    let id = "c".repeat(64);
    let reservation = pool
        .reserve_exclusive(&id, &test_lifecycle(), &test_wire())
        .unwrap();
    let bind = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        reservation.bind(fake_framed_session().unwrap()).unwrap();
    });
    let parked = pool
        .park_exclusive_sessions(Duration::from_secs(5), 1)
        .unwrap();
    bind.join().unwrap();
    assert_eq!(parked.session_ids(), std::slice::from_ref(&id));
    let process = {
        let state = pool.inner.state.lock().unwrap();
        Arc::clone(&state.exclusive.get(&id).unwrap().process)
    };
    drop(parked);
    retire(&pool, &id, &process);
}

#[test]
fn a_start_that_never_settles_refuses_with_its_id_and_parks_nothing() {
    let pool = PersistentSessionPool::new();
    let id = "d".repeat(64);
    let reservation = pool
        .reserve_exclusive(&id, &test_lifecycle(), &test_wire())
        .unwrap();
    let refusal = pool
        .park_exclusive_sessions(Duration::from_millis(60), 2)
        .err()
        .expect("a start still in flight refuses");
    assert_eq!(refusal.session_id, id);
    assert_eq!(refusal.attempts, 2);
    assert!(pool.inner.state.lock().unwrap().parked.is_empty());
    drop(reservation);
}

#[test]
fn a_cancelled_wait_releases_what_it_parked_and_ends_before_the_bound() {
    let pool = PersistentSessionPool::new();
    let (idle_id, idle) = bound_session(&pool, "a");
    let (busy_id, busy) = bound_session(&pool, "b");
    busy.leased.store(true, Ordering::Release);
    let cancel = ParkCancel::new();
    let stopper = {
        let cancel = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            cancel.cancel();
        })
    };
    let started = std::time::Instant::now();
    let stop = pool
        .park_exclusive_sessions_cancellable(Duration::from_secs(30), 2, &cancel)
        .err()
        .expect("the wait was cancelled");
    stopper.join().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "ended near the cancel, not at the 60 s bound"
    );
    assert_eq!(
        stop,
        SessionParkStop::Interrupted {
            released: vec![idle_id.clone()]
        },
        "the idle session was parked first and is named as released"
    );
    assert!(
        !idle.leased.load(Ordering::Acquire),
        "the parked session is released"
    );
    assert!(pool.inner.state.lock().unwrap().parked.is_empty());
    assert!(
        busy.leased.load(Ordering::Acquire),
        "the busy turn is untouched"
    );
    busy.leased.store(false, Ordering::Release);
    retire(&pool, &idle_id, &idle);
    retire(&pool, &busy_id, &busy);
}

#[test]
fn a_wait_cancelled_before_it_starts_parks_nothing() {
    let pool = PersistentSessionPool::new();
    let (id, process) = bound_session(&pool, "a");
    process.leased.store(true, Ordering::Release);
    let cancel = ParkCancel::new();
    cancel.cancel();
    let stop = pool
        .park_exclusive_sessions_cancellable(Duration::from_secs(30), 2, &cancel)
        .err()
        .expect("cancelled");
    assert_eq!(stop, SessionParkStop::Interrupted { released: vec![] });
    assert!(pool.inner.state.lock().unwrap().parked.is_empty());
    process.leased.store(false, Ordering::Release);
    retire(&pool, &id, &process);
}
