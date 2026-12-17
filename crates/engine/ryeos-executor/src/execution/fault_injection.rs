//! A fault seam for end-to-end tests of what a caller is told when a run
//! fails after its thread exists. It is compiled only under the executor's
//! `test-support` feature, so no release build contains it, and it is armed
//! only by a test's own call: nothing in config, environment or a request
//! selects it.

use std::sync::Mutex;

/// The place in a run where an armed fault fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// The blocking spawn task of a waited run panics.
    Spawn,
    /// Observing the reaped process fails.
    Observe,
    /// Settling the reaped process fails.
    Settle,
}

static ARMED: Mutex<Vec<(Site, String)>> = Mutex::new(Vec::new());

/// Make the next pass through `site` fail once with `text` as its cause.
pub fn arm(site: Site, text: &str) {
    ARMED
        .lock()
        .expect("fault seam lock")
        .push((site, text.to_owned()));
}

/// Forget every armed fault.
pub fn disarm_all() {
    ARMED.lock().expect("fault seam lock").clear();
}

/// The armed cause for `site`, taken so it fires once.
pub(crate) fn take(site: Site) -> Option<String> {
    let mut armed = ARMED.lock().expect("fault seam lock");
    let at = armed
        .iter()
        .position(|(armed_site, _)| *armed_site == site)?;
    Some(armed.remove(at).1)
}
