//! The owner column of the thread projection.
//!
//! A thread's owner is the identity stamped on its own birth event, or, when
//! that carries none (a child or continuation admitted without one), the
//! identity stamped on its chain root's birth; a chain whose root carries none
//! (a node-started chain) is owned by no identity. The projection derives the
//! owner when it writes a thread row and again when it projects a birth event,
//! so the column holds the same answer whichever of the two arrives first, and
//! a rebuild from stored events fills it for every thread.
//!
//! A birth that does not read, or whose stamp is not an identity, is an error
//! of the projection: it is never taken for a birth without a stamp.

use anyhow::Context;
use rusqlite::{Connection, OptionalExtension};

use super::ProjectionDb;
use crate::principal_id::PrincipalId;

/// The largest birth payload read for its owner stamp.
const BIRTH_PAYLOAD_BYTES: i64 = 1024 * 1024;

/// The identity stamped on `thread_id`'s own birth event: `None` when the
/// projection holds no birth for it or the birth carries no stamp. A birth
/// that does not read, is over the size bound, or whose stamp is not an
/// identity is an error of the projection, never "no stamp": a child would
/// otherwise fall back to its chain root's owner.
fn birth_stamp(
    connection: &Connection,
    chain_root_id: &str,
    thread_id: &str,
) -> anyhow::Result<Option<PrincipalId>> {
    let birth: Option<(i64, Vec<u8>)> = connection
        .query_row(
            "SELECT length(payload), payload FROM events
             WHERE thread_id = ?1 AND event_type = ?2 AND chain_root_id = ?3
             ORDER BY thread_seq LIMIT 1",
            rusqlite::params![thread_id, crate::event_types::THREAD_CREATED, chain_root_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .with_context(|| format!("read the birth event of thread {thread_id}"))?;
    let Some((length, payload)) = birth else {
        return Ok(None);
    };
    anyhow::ensure!(
        length <= BIRTH_PAYLOAD_BYTES,
        "thread `{thread_id}`: its birth event is {length} bytes, over the {BIRTH_PAYLOAD_BYTES} read for its owner stamp"
    );
    let payload: serde_json::Value = serde_json::from_slice(&payload)
        .with_context(|| format!("thread `{thread_id}`: malformed birth payload"))?;
    crate::owner_stamp::read(&payload)
        .map_err(|error| anyhow::anyhow!("thread `{thread_id}`: {error}"))
}

/// The owner of `thread_id` in chain `chain_root_id` by the rule above.
pub(super) fn effective_owner(
    connection: &Connection,
    chain_root_id: &str,
    thread_id: &str,
) -> anyhow::Result<Option<PrincipalId>> {
    match birth_stamp(connection, chain_root_id, thread_id)? {
        Some(owner) => Ok(Some(owner)),
        None if thread_id != chain_root_id => birth_stamp(connection, chain_root_id, chain_root_id),
        None => Ok(None),
    }
}

/// The owner a thread row is written with: the one already recorded when
/// the row exists (a birth never changes, and the birth's projection keeps
/// the column current), else the owner derived now.
pub(super) fn owner_for_row(
    connection: &Connection,
    chain_root_id: &str,
    thread_id: &str,
) -> anyhow::Result<Option<String>> {
    let existing: Option<Option<String>> = connection
        .query_row(
            "SELECT owner FROM threads WHERE thread_id = ?1 AND chain_root_id = ?2",
            rusqlite::params![thread_id, chain_root_id],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("read the recorded owner of thread {thread_id}"))?;
    match existing {
        Some(owner) => Ok(owner),
        None => Ok(effective_owner(connection, chain_root_id, thread_id)?.map(|id| id.to_string())),
    }
}

fn set_owner(connection: &Connection, chain_root_id: &str, thread_id: &str) -> anyhow::Result<()> {
    let owner = effective_owner(connection, chain_root_id, thread_id)?.map(|id| id.to_string());
    connection
        .execute(
            "UPDATE threads SET owner = ?1 WHERE thread_id = ?2 AND chain_root_id = ?3",
            rusqlite::params![owner, thread_id, chain_root_id],
        )
        .with_context(|| format!("project the owner of thread {thread_id}"))?;
    Ok(())
}

/// Derive the owner again once `thread_id`'s birth event is projected: that
/// thread's row, and, for a chain root, every row of its chain still without
/// an owner (a thread whose row was written before its root's birth).
pub(super) fn refresh_after_birth(
    connection: &Connection,
    chain_root_id: &str,
    thread_id: &str,
) -> anyhow::Result<()> {
    set_owner(connection, chain_root_id, thread_id)?;
    if thread_id != chain_root_id {
        return Ok(());
    }
    let unowned: Vec<String> = {
        let mut statement = connection
            .prepare(
                "SELECT thread_id FROM threads
                 WHERE chain_root_id = ?1 AND owner IS NULL AND thread_id != ?1",
            )
            .context("prepare the unowned threads of a chain")?;
        statement
            .query_map([chain_root_id], |row| row.get(0))
            .context("read the unowned threads of a chain")?
            .collect::<Result<_, _>>()
            .context("read an unowned thread of a chain")?
    };
    for thread in unowned {
        set_owner(connection, chain_root_id, &thread)?;
    }
    Ok(())
}

/// The owner the projection holds for thread `thread_id` of chain
/// `chain_root_id`: `None` for a thread owned by no identity or not projected.
pub fn thread_owner(
    db: &ProjectionDb,
    chain_root_id: &str,
    thread_id: &str,
) -> anyhow::Result<Option<PrincipalId>> {
    db.with_sql(|connection| {
        let owner: Option<Option<String>> = connection
            .query_row(
                "SELECT owner FROM threads WHERE thread_id = ?1 AND chain_root_id = ?2",
                rusqlite::params![thread_id, chain_root_id],
                |row| row.get(0),
            )
            .optional()
            .with_context(|| format!("read the owner of thread {thread_id}"))?;
        owner
            .flatten()
            .map(|text| {
                text.parse::<PrincipalId>()
                    .map_err(|error| anyhow::anyhow!("thread `{thread_id}` owner column: {error}"))
            })
            .transpose()
    })
}

#[cfg(test)]
#[path = "owner_tests.rs"]
mod tests;
