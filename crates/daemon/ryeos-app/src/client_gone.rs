//! Whether the client that made the request is still there.
//!
//! A route handler runs on its own task so a dropped request never cancels
//! admission or execution. Work that only serves the caller, such as a wait to
//! park sessions for GC, still needs to know the caller has gone. The
//! dispatcher scopes one flag around each handler and raises it when the
//! request future is dropped (a closed connection, an interrupt, a client
//! timeout), whatever the caller. Code that waits on behalf of the caller reads
//! it with [`current`]. Every task the state tracker spawns carries the flag of
//! the request that spawned it, so it reaches the service however many tasks
//! the request's work passes through.

use std::future::Future;

use crate::persistent_session::ParkCancel;

tokio::task_local! {
    static CLIENT_GONE: ParkCancel;
}

/// Raises the flag when dropped before the request was answered. The
/// dispatcher holds it while it awaits the handler and calls [`answered`] when
/// a response is ready: a request answered early (a detached launch, a client
/// timeout) has its work continue server-side and nobody to leave.
///
/// [`answered`]: ClientGoneGuard::answered
pub struct ClientGoneGuard(Option<ParkCancel>);

impl ClientGoneGuard {
    pub fn new(flag: ParkCancel) -> Self {
        Self(Some(flag))
    }

    /// The request got its answer; dropping the guard no longer raises the flag.
    pub fn answered(mut self) {
        self.0 = None;
    }
}

impl Drop for ClientGoneGuard {
    fn drop(&mut self) {
        if let Some(flag) = self.0.take() {
            flag.cancel();
        }
    }
}

/// Run `future` under the current request's flag, if there is one. For a spawn
/// that carries the request's work onto another task.
pub fn carry<F: Future>(future: F) -> impl Future<Output = F::Output> {
    let flag = current();
    async move {
        match flag {
            Some(flag) => CLIENT_GONE.scope(flag, future).await,
            None => future.await,
        }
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
        let answered = ParkCancel::new();
        ClientGoneGuard::new(answered.clone()).answered();
        assert!(!answered.is_cancelled());
        let carried = scope(flag.clone(), async {
            tokio::spawn(carry(async { current().is_some() }))
                .await
                .unwrap()
        })
        .await;
        assert!(carried);
        assert!(current().is_none());
    }
}
