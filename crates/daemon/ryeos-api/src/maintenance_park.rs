//! Parking live persistent sessions before an online GC takes its gates.

use std::sync::Arc;

use anyhow::Result;
use ryeos_app::persistent_session::{ParkCancel, ParkedExclusiveSessions, SessionParkStop};
use ryeos_app::state::AppState;

/// The typed code of a GC that could not park a live session.
pub const GC_SESSION_NOT_PARKED_CODE: &str = "gc_session_not_parked";

/// The typed code of a GC that stopped waiting to park because its request was
/// dropped (the client went away). The reason is the same for every caller.
pub const GC_INTERRUPTED_CODE: &str = "gc_interrupted";
/// The recorded reason of a [`GC_INTERRUPTED_CODE`] outcome.
pub const GC_INTERRUPTED_REASON: &str = "client_gone";

/// What parks and releases sessions, so the ordering is testable without a
/// daemon.
pub trait SessionParker: Send + Sync + 'static {
    type Held: Send + 'static;
    fn park(
        &self,
        wait_millis: u64,
        attempts: u32,
        cancel: &ParkCancel,
    ) -> std::result::Result<Self::Held, SessionParkStop>;
    fn ids(held: &Self::Held) -> Vec<String>;
}

impl SessionParker for ryeos_app::persistent_session::PersistentSessionPool {
    type Held = ParkedExclusiveSessions;
    fn park(
        &self,
        wait_millis: u64,
        attempts: u32,
        cancel: &ParkCancel,
    ) -> std::result::Result<Self::Held, SessionParkStop> {
        self.park_exclusive_sessions_cancellable(
            std::time::Duration::from_millis(wait_millis),
            attempts,
            cancel,
        )
    }
    fn ids(held: &Self::Held) -> Vec<String> {
        held.session_ids()
    }
}

/// The sessions an online GC parked. Dropping it releases them, on every exit
/// path of the GC.
pub struct ParkedForGc<P: SessionParker> {
    _held: P::Held,
    ids: Vec<String>,
}

impl<P: SessionParker> ParkedForGc<P> {
    pub fn ids(&self) -> &[String] {
        &self.ids
    }
}

/// Sets the cancel flag when dropped, so a request that goes away (the person's
/// interrupt, a closed connection) stops the parking wait running on the
/// blocking thread, which dropping the awaiting future alone would not.
struct CancelOnDrop(ParkCancel);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Park every live session on a blocking thread. A session that cannot be
/// parked within the declared bound refuses with the typed code, naming the
/// session, the bound and the attempts made. If the request is dropped while
/// the wait runs, the wait ends, releases what it parked and records a warning
/// with the reason; GC never reaches its gates.
pub async fn park_for_gc<P: SessionParker>(
    parker: Arc<P>,
    wait_millis: u64,
    attempts: u32,
) -> Result<ParkedForGc<P>> {
    park_for_gc_until(parker, wait_millis, attempts, ParkCancel::new()).await
}

/// [`park_for_gc`] that also stops when `cancel` is raised, for a caller whose
/// request has its own flag.
pub async fn park_for_gc_until<P: SessionParker>(
    parker: Arc<P>,
    wait_millis: u64,
    attempts: u32,
    cancel: ParkCancel,
) -> Result<ParkedForGc<P>> {
    let outcome = {
        let _stop_on_drop = CancelOnDrop(cancel.clone());
        let blocking_cancel = cancel.clone();
        tokio::task::spawn_blocking(move || {
            let outcome = parker.park(wait_millis, attempts, &blocking_cancel);
            if let Err(SessionParkStop::Interrupted { released }) = &outcome {
                // Nobody is left to read an answer, so the log is the record.
                tracing::warn!(
                    code = GC_INTERRUPTED_CODE,
                    reason = GC_INTERRUPTED_REASON,
                    released_sessions = ?released,
                    "online GC stopped waiting to park live sessions: its request went away"
                );
            }
            outcome
        })
        .await
        .map_err(|error| anyhow::anyhow!("session parking task failed: {error}"))?
    };
    match outcome {
        Ok(held) => Ok(ParkedForGc {
            ids: P::ids(&held),
            _held: held,
        }),
        Err(SessionParkStop::Interrupted { released }) => Err(anyhow::Error::new(
            ryeos_app::handler_error::HandlerError::Structured {
                code: GC_INTERRUPTED_CODE.to_owned(),
                status: 409,
                body: serde_json::json!({
                    "code": GC_INTERRUPTED_CODE,
                    "error": "online GC stopped waiting to park live sessions",
                    "reason": GC_INTERRUPTED_REASON,
                    "retryable": true,
                    "released_sessions": released,
                }),
            },
        )),
        Err(SessionParkStop::Refused(refusal)) => Err(anyhow::Error::new(
            ryeos_app::handler_error::HandlerError::Structured {
                code: GC_SESSION_NOT_PARKED_CODE.to_owned(),
                status: 409,
                body: serde_json::json!({
                    "code": GC_SESSION_NOT_PARKED_CODE,
                    "error": refusal.to_string(),
                    "retryable": true,
                    "session_id": refusal.session_id,
                    "wait_millis": refusal.wait_millis,
                    "attempts": refusal.attempts,
                }),
            },
        )),
    }
}

/// Park the live sessions of this node under its signed maintenance policy.
pub async fn park_live_sessions(
    state: &AppState,
) -> Result<ParkedForGc<ryeos_app::persistent_session::PersistentSessionPool>> {
    let policy = state
        .node_policy
        .require::<ryeos_scheduler_contract::NodeMaintenancePolicy>()?;
    let request_flag = crate::client_gone::current();
    tracing::info!(
        carried = request_flag.is_some(),
        "online GC parks live sessions"
    );
    park_for_gc_until(
        Arc::new((*state.persistent_sessions).clone()),
        policy.gc_park_wait_millis,
        policy.gc_park_retries,
        request_flag.unwrap_or_default(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Log(Mutex<Vec<String>>);
    struct Fake {
        log: Arc<Log>,
        refuse: bool,
        block_until_cancelled: bool,
    }
    struct Held(Arc<Log>);
    impl Drop for Held {
        fn drop(&mut self) {
            self.0.0.lock().unwrap().push("release".into());
        }
    }
    impl SessionParker for Fake {
        type Held = Held;
        fn park(
            &self,
            _wait: u64,
            attempts: u32,
            cancel: &ParkCancel,
        ) -> std::result::Result<Held, SessionParkStop> {
            self.log.0.lock().unwrap().push("park".into());
            if self.block_until_cancelled {
                while !cancel.is_cancelled() {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                self.log.0.lock().unwrap().push("cancelled".into());
                return Err(SessionParkStop::Interrupted {
                    released: vec!["s1".into()],
                });
            }
            if self.refuse {
                return Err(SessionParkStop::Refused(
                    ryeos_app::persistent_session::SessionParkRefusal {
                        session_id: "s1".into(),
                        wait_millis: 5,
                        attempts,
                    },
                ));
            }
            Ok(Held(Arc::clone(&self.log)))
        }
        fn ids(_held: &Held) -> Vec<String> {
            vec!["s1".into()]
        }
    }

    fn fake(refuse: bool) -> (Arc<Fake>, Arc<Log>) {
        let log = Arc::new(Log::default());
        (
            Arc::new(Fake {
                log: Arc::clone(&log),
                refuse,
                block_until_cancelled: false,
            }),
            log,
        )
    }

    fn steps(log: &Log) -> Vec<String> {
        log.0.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn parks_before_the_gates_and_releases_after_resume() {
        let (parker, log) = fake(false);
        let parked = park_for_gc(parker, 5, 2).await.unwrap();
        log.0.lock().unwrap().push("quiesce".into());
        log.0.lock().unwrap().push("resume".into());
        assert_eq!(parked.ids(), ["s1"]);
        drop(parked);
        assert_eq!(steps(&log), ["park", "quiesce", "resume", "release"]);
    }

    #[tokio::test]
    async fn releases_when_the_gc_ends_in_error() {
        let (parker, log) = fake(false);
        let result: Result<()> = async {
            let _parked = park_for_gc(parker, 5, 2).await?;
            anyhow::bail!("gc failed after parking")
        }
        .await;
        assert!(result.is_err());
        assert_eq!(steps(&log), ["park", "release"]);
    }

    #[tokio::test]
    async fn a_refusal_is_typed_names_the_session_and_leaves_nothing_held() {
        let (parker, log) = fake(true);
        let error = park_for_gc(parker, 5, 2).await.err().unwrap();
        let handler = error
            .downcast_ref::<ryeos_app::handler_error::HandlerError>()
            .expect("typed");
        match handler {
            ryeos_app::handler_error::HandlerError::Structured { code, body, .. } => {
                assert_eq!(code, GC_SESSION_NOT_PARKED_CODE);
                assert_eq!(body["session_id"], "s1");
                assert_eq!(body["attempts"], 2);
                assert_eq!(body["wait_millis"], 5);
            }
            other => panic!("not structured: {other:?}"),
        }
        assert_eq!(steps(&log), ["park"], "no release: nothing was held");
    }

    #[tokio::test]
    async fn a_dropped_request_stops_the_blocking_wait_before_the_gates() {
        let log = Arc::new(Log::default());
        let parker = Arc::new(Fake {
            log: Arc::clone(&log),
            refuse: false,
            block_until_cancelled: true,
        });
        // The request goes away while the wait runs: the future is dropped.
        let waiting = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            park_for_gc(Arc::clone(&parker), 5_000, 2),
        )
        .await;
        assert!(waiting.is_err(), "the wait was still running");
        // The blocking thread sees the flag and ends on its own.
        for _ in 0..200 {
            if steps(&log).contains(&"cancelled".to_owned()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(steps(&log), ["park", "cancelled"], "no gate was reached");
    }
}
