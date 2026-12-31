//! Detached tasks that hold the application state.
//!
//! A task spawned with `tokio::spawn` and handed a clone of the application
//! state keeps a clone of the live Store (and the scheduler gate) until it
//! returns, however its spawner is torn down. Shutdown has to close the
//! scheduler database and the live Store, and that close refuses while any
//! clone is alive. The tasks that hold the state are therefore spawned through
//! this tracker, and shutdown joins it first. The join waits for the tasks to
//! finish, up to the shutdown grace the caller passes; it does not poll or
//! retry. A task still running at that deadline is counted, logged by the
//! caller, and left to the close, which then refuses with the Store's real
//! error instead of hiding the live task.
//!
//! The tracker admits a task only while open, and counts it until the task's
//! future, including everything it captured, has been dropped. A spawn refused
//! because the tracker has closed drops its future unrun: whatever the future
//! owned (a launch claim, for one) is released by its own drop, so nothing is
//! left claimed.

use std::collections::BTreeMap;
use std::future::Future;
use std::panic::Location;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinHandle;

#[cfg(feature = "crash-qualification-test-support")]
tokio::task_local! {
    /// Set for the whole of a task spawned through the tracker. A task spawned
    /// bare from inside it does not inherit it, so it names membership exactly.
    /// Feature-only: the qualification boundary reads it; production carries no
    /// such probe.
    static TRACKED: ();
}

/// How a tracked task is named: the label its spawner gave it, or the source
/// line that admitted it when none was given.
enum Label {
    Named(String),
    Site(&'static Location<'static>),
}

impl Label {
    fn text(&self) -> String {
        match self {
            Self::Named(name) => name.clone(),
            Self::Site(site) => format!("{}:{}", site.file(), site.line()),
        }
    }
}

#[derive(Default)]
struct Counts {
    closed: bool,
    live: usize,
    /// What each live member is, by admission order, so a task still running
    /// at the join deadline can be named.
    labels: BTreeMap<u64, Label>,
    next_id: u64,
}

#[derive(Default)]
struct Inner {
    counts: Mutex<Counts>,
    idle: Notify,
    closing: Notify,
}

#[derive(Clone, Default)]
pub struct AppStateTasks {
    inner: Arc<Inner>,
}

/// The refusal code of a request that arrives after shutdown closed the
/// tracker, or that is still waiting when it does.
pub const SHUTDOWN_REFUSAL_CODE: &str = "daemon_shutting_down";

/// A request arrived after shutdown closed the tracker.
#[derive(Debug)]
pub struct AppStateTasksClosed;

impl std::fmt::Display for AppStateTasksClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the daemon is shutting down and admits no new request")
    }
}

impl std::error::Error for AppStateTasksClosed {}

/// Decrements the live count when dropped. It is declared before the future
/// inside the wrapper, so it drops after the future and its captures.
struct Member(Arc<Inner>, u64);

impl Drop for Member {
    fn drop(&mut self) {
        let mut counts = self.0.counts.lock().unwrap_or_else(|p| p.into_inner());
        counts.live = counts.live.saturating_sub(1);
        counts.labels.remove(&self.1);
        if counts.live == 0 {
            self.0.idle.notify_waiters();
        }
    }
}

/// A place in the tracker held before the work starts. A caller that must not
/// leave durable state behind when shutdown refuses it reserves first, before
/// the state is written, then spawns without a way to be refused. The join
/// counts a reservation like a running task, so shutdown waits for it; an
/// unused reservation releases its place when dropped.
pub struct AppStateTasksReservation {
    member: Member,
}

impl AppStateTasksReservation {
    pub fn spawn<F>(self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let member = self.member;
        // Boxed once, here: the futures spawned through the tracker can be
        // very large (a resume dispatch holds the whole admission), and every
        // wrapper below would otherwise move another copy of one by value onto
        // the spawning thread's stack, which a debug build's daemon main
        // thread does not have room for. The wrappers hold only the pointer.
        let future = Box::pin(future);
        let owned = crate::client_gone::carry(async move {
            let _member = member;
            future.await
        });
        #[cfg(feature = "crash-qualification-test-support")]
        let owned = TRACKED.scope((), owned);
        tokio::spawn(owned)
    }
}

impl AppStateTasks {
    /// Take a place in the tracker, or learn that shutdown has closed it.
    #[track_caller]
    pub fn reserve(&self) -> Result<AppStateTasksReservation, AppStateTasksClosed> {
        self.admit(Label::Site(Location::caller()))
    }

    /// As `reserve`, naming the task so a join that ends with it still live
    /// can say what it is (a UDS request owner is named by its method).
    pub fn reserve_labelled(
        &self,
        label: impl Into<String>,
    ) -> Result<AppStateTasksReservation, AppStateTasksClosed> {
        self.admit(Label::Named(label.into()))
    }

    fn admit(&self, label: Label) -> Result<AppStateTasksReservation, AppStateTasksClosed> {
        let mut counts = self.inner.counts.lock().unwrap_or_else(|p| p.into_inner());
        if counts.closed {
            return Err(AppStateTasksClosed);
        }
        counts.live += 1;
        let id = counts.next_id;
        counts.next_id += 1;
        counts.labels.insert(id, label);
        drop(counts);
        Ok(AppStateTasksReservation {
            member: Member(Arc::clone(&self.inner), id),
        })
    }

    #[track_caller]
    pub fn spawn<F>(&self, future: F) -> Result<JoinHandle<F::Output>, AppStateTasksClosed>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        Ok(self.reserve()?.spawn(future))
    }

    /// `spawn` for a task named by its spawner.
    pub fn spawn_labelled<F>(
        &self,
        label: impl Into<String>,
        future: F,
    ) -> Result<JoinHandle<F::Output>, AppStateTasksClosed>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        Ok(self.reserve_labelled(label)?.spawn(future))
    }

    /// Admission stays open through the running-thread drain, so a runtime that
    /// finishes during the drain can still finalize and still start a launch;
    /// every such task is in the count. It closes when this join begins, so
    /// nothing is admitted after the join starts.
    /// Close admission and wait until every admitted task has finished and
    /// dropped what it held. Returns how many were still running at the
    /// deadline (zero when all were joined).
    pub async fn close_and_join(&self, deadline: Duration) -> usize {
        self.inner
            .counts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .closed = true;
        self.inner.closing.notify_waiters();
        let wait = async {
            loop {
                let notified = self.inner.idle.notified();
                tokio::pin!(notified);
                // Register before reading the count so a task that finishes
                // between the read and the wait still wakes this loop.
                notified.as_mut().enable();
                if self.live() == 0 {
                    return;
                }
                notified.await;
            }
        };
        let _ = tokio::time::timeout(deadline, wait).await;
        self.live()
    }

    /// Resolves once the tracker has closed, that is, once the join has begun.
    pub async fn closed(&self) {
        loop {
            let notified = self.inner.closing.notified();
            tokio::pin!(notified);
            // Register before reading the flag so a close between the read and
            // the wait still wakes this loop.
            notified.as_mut().enable();
            if self
                .inner
                .counts
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .closed
            {
                return;
            }
            notified.await;
        }
    }

    /// Run `work` unless the tracker closes first. A request that writes
    /// nothing uses this so shutdown can end it at any moment: it answers with
    /// [`AppStateTasksClosed`] instead of holding the join to the end of its
    /// own timeout. Closing wins over work that is ready at the same time.
    pub async fn unless_closed<F: std::future::Future>(
        &self,
        work: F,
    ) -> Result<F::Output, AppStateTasksClosed> {
        tokio::select! {
            biased;
            () = self.closed() => Err(AppStateTasksClosed),
            output = work => Ok(output),
        }
    }

    /// Whether the calling code runs inside a task this tracker (or any
    /// tracker) admitted. A task spawned bare from such a task is not.
    /// Feature-only, read by the qualification boundary alone.
    #[cfg(feature = "crash-qualification-test-support")]
    pub fn running_in_tracked_task() -> bool {
        TRACKED.try_with(|_| ()).is_ok()
    }

    /// What each task still live is, in admission order: its spawner's label,
    /// or the `file:line` that admitted it. For a log and a custody record that
    /// name what outlived the join; it changes nothing about admission or the
    /// wait.
    pub fn live_labels(&self) -> Vec<String> {
        self.inner
            .counts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .labels
            .values()
            .map(Label::text)
            .collect()
    }

    /// The live tasks' labels grouped with a count each, in first-seen order,
    /// at most `max_groups` groups and then "and N more": a bounded line for a
    /// record a person reads (`runtime.get_thread x3, runtime.mark_running`).
    pub fn live_label_summary(&self, max_groups: usize) -> String {
        let mut groups: Vec<(String, usize)> = Vec::new();
        for label in self.live_labels() {
            match groups.iter_mut().find(|(seen, _)| *seen == label) {
                Some((_, count)) => *count += 1,
                None => groups.push((label, 1)),
            }
        }
        let hidden = groups.len().saturating_sub(max_groups);
        let mut parts: Vec<String> = groups
            .into_iter()
            .take(max_groups)
            .map(|(label, count)| match count {
                1 => label,
                count => format!("{label} x{count}"),
            })
            .collect();
        if hidden > 0 {
            parts.push(format!("and {hidden} more"));
        }
        parts.join(", ")
    }

    pub fn live(&self) -> usize {
        self.inner
            .counts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .live
    }
}

/// Feature-only hold slot for a task the tracker admitted: see the module.
#[cfg(feature = "crash-qualification-test-support")]
pub mod phase_hold;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn a_blocked_request_ends_soon_after_the_tracker_closes() {
        let owners = AppStateTasks::default();
        // Work that would block for a day: only the close can end it.
        let blocked = owners.unless_closed(tokio::time::sleep(Duration::from_secs(86_400)));
        let closer = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            owners.close_and_join(Duration::from_millis(10)).await;
        };
        let (ended, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(blocked, closer)
        })
        .await
        .expect("a close ends the blocked request promptly");
        assert!(matches!(ended, Err(AppStateTasksClosed)));
        // Work that finishes first is not refused.
        let open = AppStateTasks::default();
        assert_eq!(open.unless_closed(async { 7 }).await.ok(), Some(7));
    }

    #[tokio::test]
    async fn close_and_join_waits_for_a_task_and_for_what_it_captured() {
        let owners = AppStateTasks::default();
        let held = Arc::new(());
        let (release, gate) = oneshot::channel::<()>();
        let captured = Arc::clone(&held);
        let handle = owners
            .spawn(async move {
                let _captured = captured;
                let _ = gate.await;
            })
            .expect("open tracker admits");
        assert_eq!(owners.live(), 1);

        let join = owners.close_and_join(Duration::from_secs(30));
        tokio::pin!(join);
        tokio::select! {
            biased;
            _ = join.as_mut() => panic!("the join must not finish while the task is parked"),
            _ = std::future::ready(()) => {}
        }

        release.send(()).expect("task is waiting");
        assert_eq!(join.await, 0);
        handle.await.expect("task finished");
        assert_eq!(
            Arc::strong_count(&held),
            1,
            "the captured clone is gone once the join returns"
        );
    }

    #[tokio::test]
    async fn a_task_still_live_at_the_deadline_is_named_by_where_it_was_admitted() {
        let owners = AppStateTasks::default();
        let (release, gate) = oneshot::channel::<()>();
        let admitted_at = line!() + 2;
        let handle = owners
            .spawn(async move {
                let _ = gate.await;
            })
            .expect("open tracker admits");
        let quick = owners.spawn(async {}).expect("open tracker admits");
        quick.await.expect("finished");

        assert_eq!(owners.close_and_join(Duration::from_millis(20)).await, 1);
        let sites = owners.live_labels();
        assert_eq!(sites.len(), 1, "only the parked task is named: {sites:?}");
        assert!(
            sites[0].ends_with(&format!("app_state_tasks.rs:{admitted_at}")),
            "{sites:?}"
        );

        release.send(()).expect("task is waiting");
        handle.await.expect("task finished");
        assert!(owners.live_labels().is_empty());
    }

    #[tokio::test]
    async fn a_labelled_task_still_live_at_the_deadline_is_named_by_its_label() {
        let owners = AppStateTasks::default();
        let (release, gate) = oneshot::channel::<()>();
        let handle = owners
            .spawn_labelled("runtime.spawn_follow_child", async move {
                let _ = gate.await;
            })
            .expect("open tracker admits");

        assert_eq!(owners.close_and_join(Duration::from_millis(20)).await, 1);
        assert_eq!(owners.live_labels(), vec!["runtime.spawn_follow_child"]);

        release.send(()).expect("task is waiting");
        handle.await.expect("task finished");
        assert!(owners.live_labels().is_empty());
    }

    #[tokio::test]
    async fn the_live_summary_groups_counts_and_caps() {
        let owners = AppStateTasks::default();
        let (release, _) = tokio::sync::broadcast::channel::<()>(1);
        let mut handles = Vec::new();
        for label in ["a", "b", "a", "c", "a", "d"] {
            let mut gate = release.subscribe();
            handles.push(
                owners
                    .spawn_labelled(label, async move {
                        let _ = gate.recv().await;
                    })
                    .expect("open tracker admits"),
            );
        }
        assert_eq!(owners.live_label_summary(8), "a x3, b, c, d");
        assert_eq!(owners.live_label_summary(2), "a x3, b, and 2 more");
        drop(release);
        for handle in handles {
            handle.await.expect("task finished");
        }
    }

    #[cfg(feature = "crash-qualification-test-support")]
    #[tokio::test]
    async fn a_task_knows_it_is_tracked_and_a_bare_spawn_inside_it_is_not() {
        let tasks = AppStateTasks::default();
        assert!(!AppStateTasks::running_in_tracked_task());
        let (tracked, bare) = tasks
            .spawn(async {
                let bare = tokio::spawn(async { AppStateTasks::running_in_tracked_task() })
                    .await
                    .expect("bare task finished");
                (AppStateTasks::running_in_tracked_task(), bare)
            })
            .expect("open tracker admits")
            .await
            .expect("tracked task finished");
        assert!(tracked, "a task spawned through the tracker is tracked");
        assert!(!bare, "a bare spawn from inside it is not");
    }

    #[tokio::test]
    async fn a_reservation_holds_its_place_until_it_spawns_or_drops() {
        let owners = AppStateTasks::default();
        let reservation = owners.reserve().expect("open tracker admits");
        assert_eq!(owners.live(), 1, "a reservation is counted");
        // Close does not wait for ever on an unused reservation: dropping it
        // releases the place.
        let join = owners.close_and_join(Duration::from_secs(30));
        tokio::pin!(join);
        tokio::select! {
            biased;
            _ = join.as_mut() => panic!("the join must wait for the reservation"),
            _ = std::future::ready(()) => {}
        }
        // A reservation taken before the close still spawns, and cannot be
        // refused.
        let handle = reservation.spawn(async { 7 });
        assert_eq!(join.await, 0);
        assert_eq!(handle.await.expect("task finished"), 7);
        assert!(owners.reserve().is_err(), "no reservation after the close");
    }

    #[tokio::test]
    async fn an_unused_reservation_releases_its_place() {
        let owners = AppStateTasks::default();
        drop(owners.reserve().expect("open tracker admits"));
        assert_eq!(owners.live(), 0);
        assert_eq!(owners.close_and_join(Duration::from_secs(1)).await, 0);
    }

    #[tokio::test]
    async fn a_closed_tracker_refuses_new_tasks() {
        let owners = AppStateTasks::default();
        assert_eq!(owners.close_and_join(Duration::from_secs(1)).await, 0);
        assert!(owners.spawn(async {}).is_err());
    }

    #[tokio::test]
    async fn a_refused_task_is_dropped_unrun_and_releases_what_it_owned() {
        let tasks = AppStateTasks::default();
        assert_eq!(tasks.close_and_join(Duration::from_secs(1)).await, 0);
        let owned = Arc::new(());
        let ran = Arc::new(Mutex::new(false));
        let captured = Arc::clone(&owned);
        let ran_in_task = Arc::clone(&ran);
        let refused = tasks.spawn(async move {
            let _captured = captured;
            *ran_in_task.lock().unwrap() = true;
        });
        assert!(refused.is_err(), "a closed tracker refuses the task");
        assert!(!*ran.lock().unwrap(), "a refused task never runs");
        assert_eq!(
            Arc::strong_count(&owned),
            1,
            "the refused future dropped what it owned, so a launch claim it held is released"
        );
    }

    #[tokio::test]
    async fn the_deadline_reports_the_tasks_still_running() {
        let owners = AppStateTasks::default();
        let (_release, gate) = oneshot::channel::<()>();
        let _handle = owners
            .spawn(async move {
                let _ = gate.await;
            })
            .expect("open tracker admits");
        assert_eq!(owners.close_and_join(Duration::from_millis(50)).await, 1);
    }
}
