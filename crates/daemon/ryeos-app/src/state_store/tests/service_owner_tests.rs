//! A close waits for holders of a Store clone, within its budget.
use super::*;

/// A blocking worker still holding the Store lets go inside the close's wait:
/// the close finishes instead of refusing with a live owner.
#[test]
fn close_waits_for_a_registered_holder_that_lets_go() {
    let store = test_store();
    let held = Arc::clone(store.store());
    let guard = held.register_service_owner("test worker");
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        held_tx.send(()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        drop(guard);
        drop(held);
    });
    held_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap();
    store
        .close_within(std::time::Duration::from_secs(30))
        .expect("close waits for the holder");
    holder.join().unwrap();
}
