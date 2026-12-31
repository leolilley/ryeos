//! Whether the client that made the request is still there.
//!
//! A route handler runs on its own task so a dropped request never cancels
//! admission or execution. Work that only serves the caller, such as a wait to
//! park sessions for GC, still needs to know the caller has gone. The
//! dispatcher scopes one flag around each handler and raises it when the
//! request future is dropped (a closed connection, an interrupt, a client
//! timeout), whatever the caller. Code that waits on behalf of the caller reads
//! it with [`current`].

use std::future::Future;

use ryeos_app::persistent_session::ParkCancel;

tokio::task_local! {
    static CLIENT_GONE: ParkCancel;
}

/// Raises the flag when dropped. The dispatcher holds it for as long as it
/// awaits the handler.
pub struct ClientGoneGuard(ParkCancel);

impl ClientGoneGuard {
    pub fn new(flag: ParkCancel) -> Self {
        Self(flag)
    }
}

impl Drop for ClientGoneGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Run `future` with `flag` as the current request's flag.
pub fn scope<F: Future>(flag: ParkCancel, future: F) -> impl Future<Output = F::Output> {
    CLIENT_GONE.scope(flag, future)
}

/// The current request's flag, if the code runs under a dispatched handler.
pub fn current() -> Option<ParkCancel> {
    CLIENT_GONE.try_with(ParkCancel::clone).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_dropped_guard_raises_the_flag_the_handler_reads() {
        let flag = ParkCancel::new();
        let guard = ClientGoneGuard::new(flag.clone());
        let seen = scope(flag.clone(), async { current().unwrap() }).await;
        assert!(!seen.is_cancelled());
        drop(guard);
        assert!(seen.is_cancelled());
        assert!(current().is_none());
    }
}
