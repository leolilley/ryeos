//! Lets a test stop an apply between a receipt-first operation's receipt and
//! its effect, as a kill there would, so the next run finds exactly what a
//! killed run leaves. Only `test-support` builds it.

use std::sync::atomic::{AtomicBool, Ordering};

static STOP_BEFORE_EFFECT: AtomicBool = AtomicBool::new(false);

/// The next receipt written stops its apply before the effect.
pub fn stop_before_next_effect() {
    STOP_BEFORE_EFFECT.store(true, Ordering::SeqCst);
}

pub(super) fn take() -> bool {
    STOP_BEFORE_EFFECT.swap(false, Ordering::SeqCst)
}
