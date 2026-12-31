//! The threads whose retained project snapshot a pinned request names.
//!
//! A copy-on-write run that retains its result holds two snapshots a caller
//! may legitimately pin again: the base it started from and the result it
//! left. Which identity owns such a run is stored on the thread row, so a
//! request naming one of these snapshots can be judged at that owner without
//! walking any head history.

use anyhow::Context;

use crate::objects::{
    ExecutionProjectAuthority, PinnedProjectRealization, PinnedTerminalPublication,
};
use crate::projection::ProjectionDb;

/// One thread that retains the snapshot, with the identity that owns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedSnapshotHolder {
    pub thread_id: String,
    /// The identity id the projection records as the thread's owner, or
    /// `None` for a thread owned by no identity.
    pub owner: Option<String>,
}

/// The copy-on-write, result-retaining threads whose base or result snapshot
/// is `snapshot_hash`. A thread that discards its result and a read-only one
/// never appear. A running thread does, from the moment its base is set, so
/// its base is reachable before it has a result. The answer is read from the
/// projection alone and never from the content store, so a hash no row names
/// is "held by no one".
pub fn retained_snapshot_holders(
    db: &ProjectionDb,
    snapshot_hash: &str,
) -> anyhow::Result<Vec<RetainedSnapshotHolder>> {
    db.with_sql(|connection| {
        let mut statement = connection
            .prepare(
                "SELECT thread_id, owner, project_authority_json FROM threads \
                 WHERE base_project_snapshot_hash = ?1 OR result_project_snapshot_hash = ?1 \
                 ORDER BY thread_id",
            )
            .context("prepare retained_snapshot_holders")?;
        let rows = statement
            .query_map([snapshot_hash], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .context("query retained_snapshot_holders")?;
        let mut holders = Vec::new();
        for row in rows {
            let (thread_id, owner, authority_json) =
                row.context("read retained_snapshot_holders row")?;
            let authority: ExecutionProjectAuthority = serde_json::from_str(&authority_json)
                .with_context(|| format!("decode project authority of thread {thread_id}"))?;
            if retains_result(&authority) {
                holders.push(RetainedSnapshotHolder { thread_id, owner });
            }
        }
        Ok(holders)
    })
}

fn retains_result(authority: &ExecutionProjectAuthority) -> bool {
    matches!(
        authority,
        ExecutionProjectAuthority::PinnedGeneration {
            realization: PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::RetainResult,
            },
            ..
        }
    )
}

#[cfg(test)]
mod tests;
