//! One live writer per checkout.
//!
//! A live worker session writes the person's own checkout directly. While it
//! does, nothing else may write that checkout: not a second session, not a
//! live `/execute` run, not a local apply of a published result. The stored
//! rule is the `live_checkout_lock` table: one row per holder of one checkout,
//! each `exclusive` or `shared`. A session holds its checkout `exclusive` for
//! its whole lifetime. A live writing run holds it `shared`, so live runs may
//! overlap each other but never a session. Apply holds it `exclusive` for the
//! length of the apply. A take that conflicts is refused, typed
//! [`LIVE_CHECKOUT_HELD`]; it never writes alongside the holder.
//!
//! A holder that is a thread is released when that thread is finalized, and,
//! after a crash or a kill, by startup reconcile once the thread is terminal
//! or absent. A holder that is not a thread (an apply) lives only inside one
//! daemon process, so reconcile releases it once that process's generation is
//! gone.

use super::*;

/// Typed refusal code of a conflicting take.
pub const LIVE_CHECKOUT_HELD: &str = "live_checkout_held";

/// Most rows one checkout may hold. Live runs are bounded far below this by
/// the node's own concurrency; a larger count is a fault, not a workload.
const MAX_HOLDERS_PER_CHECKOUT: usize = 256;

/// How a holder holds its checkout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveCheckoutLockMode {
    /// Nothing else may hold the checkout.
    Exclusive,
    /// Other shared holders may hold the checkout too; an exclusive one may not.
    Shared,
}

impl LiveCheckoutLockMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exclusive => "exclusive",
            Self::Shared => "shared",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "exclusive" => Ok(Self::Exclusive),
            "shared" => Ok(Self::Shared),
            other => bail!("invalid live checkout lock mode `{other}`"),
        }
    }
}

/// One stored holder of one checkout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveCheckoutHolder {
    pub checkout_key: String,
    pub holder_id: String,
    pub mode: LiveCheckoutLockMode,
    /// The thread whose lifetime the hold follows, when the holder is one.
    pub owner_thread_id: Option<String>,
    /// The lifeline the hold was taken under: the daemon generation of the
    /// process that took it.
    pub lifeline_id: String,
    pub acquired_at_ms: i64,
}

/// A request to hold a checkout.
#[derive(Debug, Clone, Copy)]
pub struct LiveCheckoutLockTake<'a> {
    pub checkout_key: &'a str,
    pub holder_id: &'a str,
    pub mode: LiveCheckoutLockMode,
    pub owner_thread_id: Option<&'a str>,
}

/// The answer to a take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveCheckoutLockOutcome {
    /// The holder now holds the checkout in the requested mode (or already
    /// held it exclusive, which covers a shared request).
    Taken,
    /// Another holder holds the checkout in a conflicting mode. Nothing was
    /// written.
    Held { holders: Vec<LiveCheckoutHolder> },
}

/// The typed error a caller returns for [`LiveCheckoutLockOutcome::Held`].
#[derive(Debug, Clone, thiserror::Error)]
#[error(
    "live_checkout_held: this checkout is held by another live writer ({holder_count} holder(s), \
     {mode} hold); nothing was written"
)]
pub struct LiveCheckoutHeld {
    pub holder_count: usize,
    pub mode: &'static str,
}

impl LiveCheckoutHeld {
    pub fn from_holders(holders: &[LiveCheckoutHolder]) -> Self {
        let mode = if holders
            .iter()
            .any(|holder| holder.mode == LiveCheckoutLockMode::Exclusive)
        {
            "exclusive"
        } else {
            "shared"
        };
        Self {
            holder_count: holders.len(),
            mode,
        }
    }
}

fn validate_lock_text(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
        bail!("live checkout lock {label} is not a bounded printable identifier");
    }
    Ok(())
}

fn holder_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, String, String, Option<String>, String, i64)> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn decode_holder(
    (checkout_key, holder_id, mode, owner_thread_id, lifeline_id, acquired_at_ms): (
        String,
        String,
        String,
        Option<String>,
        String,
        i64,
    ),
) -> Result<LiveCheckoutHolder> {
    Ok(LiveCheckoutHolder {
        checkout_key,
        holder_id,
        mode: LiveCheckoutLockMode::parse(&mode)?,
        owner_thread_id,
        lifeline_id,
        acquired_at_ms,
    })
}

const HOLDER_COLUMNS: &str =
    "checkout_key, holder_id, mode, owner_thread_id, lifeline_id, acquired_at_ms";

fn holders_of(conn: &Connection, checkout_key: &str) -> Result<Vec<LiveCheckoutHolder>> {
    let mut statement = conn.prepare(&format!(
        "SELECT {HOLDER_COLUMNS} FROM live_checkout_lock
          WHERE checkout_key=?1 ORDER BY holder_id LIMIT ?2"
    ))?;
    let rows = statement
        .query_map(
            params![checkout_key, (MAX_HOLDERS_PER_CHECKOUT + 1) as i64],
            holder_from_row,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.len() > MAX_HOLDERS_PER_CHECKOUT {
        bail!("live checkout holds more holders than its bound");
    }
    rows.into_iter().map(decode_holder).collect()
}

impl RuntimeDb {
    /// Hold `take.checkout_key` for `take.holder_id`.
    ///
    /// - An exclusive take is admitted when no other holder holds the
    ///   checkout. A holder that already holds it shared is upgraded in place.
    /// - A shared take is admitted when no other holder holds it exclusive. A
    ///   holder that already holds it exclusive keeps the exclusive hold.
    /// - Taking again what is already held refreshes the lifeline only.
    ///
    /// A conflicting take writes nothing and answers with every holder.
    pub fn take_live_checkout_lock(
        &self,
        take: &LiveCheckoutLockTake<'_>,
    ) -> Result<LiveCheckoutLockOutcome> {
        validate_lock_text("checkout key", take.checkout_key)?;
        validate_lock_text("holder", take.holder_id)?;
        if let Some(thread_id) = take.owner_thread_id {
            validate_runtime_thread_id(thread_id)?;
        }
        self.conn.with_sql(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let holders = holders_of(&tx, take.checkout_key)?;
            let others: Vec<LiveCheckoutHolder> = holders
                .iter()
                .filter(|holder| holder.holder_id != take.holder_id)
                .cloned()
                .collect();
            let own = holders
                .iter()
                .find(|holder| holder.holder_id == take.holder_id);
            if let Some(own) = own
                && own.owner_thread_id.as_deref() != take.owner_thread_id
            {
                bail!("live checkout holder changed its owner thread");
            }
            let conflict = match take.mode {
                LiveCheckoutLockMode::Exclusive => !others.is_empty(),
                LiveCheckoutLockMode::Shared => others
                    .iter()
                    .any(|holder| holder.mode == LiveCheckoutLockMode::Exclusive),
            };
            if conflict {
                return Ok(LiveCheckoutLockOutcome::Held { holders: others });
            }
            if others.len() >= MAX_HOLDERS_PER_CHECKOUT {
                bail!("live checkout holds more holders than its bound");
            }
            let mode = match (own.map(|holder| holder.mode), take.mode) {
                (Some(LiveCheckoutLockMode::Exclusive), _) => LiveCheckoutLockMode::Exclusive,
                (_, requested) => requested,
            };
            let now = lillux::time::timestamp_millis() as i64;
            tx.execute(
                "INSERT INTO live_checkout_lock(
                    checkout_key, holder_id, mode, owner_thread_id, lifeline_id, acquired_at_ms
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(checkout_key, holder_id) DO UPDATE SET
                    mode=excluded.mode,
                    lifeline_id=excluded.lifeline_id",
                params![
                    take.checkout_key,
                    take.holder_id,
                    mode.as_str(),
                    take.owner_thread_id,
                    daemon_generation_id(),
                    now,
                ],
            )?;
            tx.commit()?;
            Ok(LiveCheckoutLockOutcome::Taken)
        })
    }

    /// Release every hold of `holder_id`. Returns the number of rows removed.
    pub fn release_live_checkout_lock(&self, holder_id: &str) -> Result<usize> {
        self.conn.with_sql(|conn| {
            Ok(conn.execute(
                "DELETE FROM live_checkout_lock WHERE holder_id=?1",
                params![holder_id],
            )?)
        })
    }

    /// Release every hold whose owner thread is `thread_id`.
    pub fn release_live_checkout_locks_of_thread(&self, thread_id: &str) -> Result<usize> {
        self.conn.with_sql(|conn| {
            Ok(conn.execute(
                "DELETE FROM live_checkout_lock WHERE owner_thread_id=?1",
                params![thread_id],
            )?)
        })
    }

    /// Every holder of one checkout.
    pub fn live_checkout_holders(&self, checkout_key: &str) -> Result<Vec<LiveCheckoutHolder>> {
        self.conn.with_sql(|conn| holders_of(conn, checkout_key))
    }

    /// Every stored hold, for reconcile.
    pub fn live_checkout_locks(&self) -> Result<Vec<LiveCheckoutHolder>> {
        self.conn.with_sql(|conn| {
            let mut statement = conn.prepare(&format!(
                "SELECT {HOLDER_COLUMNS} FROM live_checkout_lock ORDER BY checkout_key, holder_id"
            ))?;
            let rows = statement
                .query_map([], holder_from_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.into_iter().map(decode_holder).collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take<'a>(
        key: &'a str,
        holder: &'a str,
        mode: LiveCheckoutLockMode,
        thread: Option<&'a str>,
    ) -> LiveCheckoutLockTake<'a> {
        LiveCheckoutLockTake {
            checkout_key: key,
            holder_id: holder,
            mode,
            owner_thread_id: thread,
        }
    }

    #[test]
    fn a_session_holds_its_checkout_exclusive_and_refuses_every_other_writer() {
        use LiveCheckoutLockMode::{Exclusive, Shared};
        let db = crate::runtime_db::test_native::TestRuntime::open_temporary();
        assert_eq!(
            db.take_live_checkout_lock(&take(
                "project:a",
                "T-session",
                Exclusive,
                Some("T-session")
            ))
            .unwrap(),
            LiveCheckoutLockOutcome::Taken
        );
        for (holder, mode, thread) in [
            ("T-second", Exclusive, Some("T-second")),
            ("T-run", Shared, Some("T-run")),
            ("apply:1", Exclusive, None),
        ] {
            let outcome = db
                .take_live_checkout_lock(&take("project:a", holder, mode, thread))
                .unwrap();
            let LiveCheckoutLockOutcome::Held { holders } = outcome else {
                panic!("{holder} was admitted beside an exclusive session");
            };
            assert_eq!(holders.len(), 1);
            assert_eq!(holders[0].holder_id, "T-session");
        }
        assert_eq!(db.live_checkout_holders("project:a").unwrap().len(), 1);
        // Another checkout is independent.
        assert_eq!(
            db.take_live_checkout_lock(&take("project:b", "T-run", Shared, Some("T-run")))
                .unwrap(),
            LiveCheckoutLockOutcome::Taken
        );
    }

    #[test]
    fn live_runs_share_a_checkout_and_a_session_cannot_join_them() {
        use LiveCheckoutLockMode::{Exclusive, Shared};
        let db = crate::runtime_db::test_native::TestRuntime::open_temporary();
        for holder in ["T-run-1", "T-run-2"] {
            assert_eq!(
                db.take_live_checkout_lock(&take("path:/w", holder, Shared, Some(holder)))
                    .unwrap(),
                LiveCheckoutLockOutcome::Taken
            );
        }
        assert!(matches!(
            db.take_live_checkout_lock(&take("path:/w", "T-session", Exclusive, Some("T-session")))
                .unwrap(),
            LiveCheckoutLockOutcome::Held { .. }
        ));
        assert!(matches!(
            db.take_live_checkout_lock(&take("path:/w", "apply:1", Exclusive, None))
                .unwrap(),
            LiveCheckoutLockOutcome::Held { .. }
        ));
    }

    #[test]
    fn a_sessions_own_root_hold_upgrades_and_is_kept_until_its_release() {
        use LiveCheckoutLockMode::{Exclusive, Shared};
        let db = crate::runtime_db::test_native::TestRuntime::open_temporary();
        db.take_live_checkout_lock(&take("project:a", "T-root", Shared, Some("T-root")))
            .unwrap();
        assert_eq!(
            db.take_live_checkout_lock(&take("project:a", "T-root", Exclusive, Some("T-root")))
                .unwrap(),
            LiveCheckoutLockOutcome::Taken
        );
        // A later shared take by the same holder never downgrades it.
        db.take_live_checkout_lock(&take("project:a", "T-root", Shared, Some("T-root")))
            .unwrap();
        let holders = db.live_checkout_holders("project:a").unwrap();
        assert_eq!(holders.len(), 1);
        assert_eq!(holders[0].mode, Exclusive);
        // Releasing someone else, or another thread, leaves it held.
        assert_eq!(db.release_live_checkout_lock("T-other").unwrap(), 0);
        assert_eq!(
            db.release_live_checkout_locks_of_thread("T-other").unwrap(),
            0
        );
        assert!(matches!(
            db.take_live_checkout_lock(&take("project:a", "T-run", Shared, Some("T-run")))
                .unwrap(),
            LiveCheckoutLockOutcome::Held { .. }
        ));
        assert_eq!(
            db.release_live_checkout_locks_of_thread("T-root").unwrap(),
            1
        );
        assert_eq!(
            db.take_live_checkout_lock(&take("project:a", "T-run", Shared, Some("T-run")))
                .unwrap(),
            LiveCheckoutLockOutcome::Taken
        );
    }

    #[test]
    fn a_holder_cannot_move_to_another_owner_thread() {
        use LiveCheckoutLockMode::Shared;
        let db = crate::runtime_db::test_native::TestRuntime::open_temporary();
        db.take_live_checkout_lock(&take("project:a", "T-run", Shared, Some("T-run")))
            .unwrap();
        assert!(
            db.take_live_checkout_lock(&take("project:a", "T-run", Shared, Some("T-other")))
                .is_err()
        );
    }
}
