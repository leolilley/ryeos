//! The record of the programs a node has launched.
//!
//! A launch of a program with no admitted content identity hashes the bytes
//! it is about to run and asks this table about the program's path. The
//! first launch of a path records its digest; the open row of a path is the
//! digest later launches are compared with. A row that a launch replaced is
//! closed, not deleted, so the history of a path stays readable. A runtime
//! store reset starts the record again from the first launch after it.

use super::*;

pub(super) const JOURNAL_SQL: &str = r#"
CREATE TABLE isolation_program_record (
    record_id INTEGER PRIMARY KEY,
    path TEXT NOT NULL CHECK (length(path) > 0),
    digest TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL,
    superseded_at_ms INTEGER,
    replaced_by_digest TEXT,
    CHECK ((superseded_at_ms IS NULL) = (replaced_by_digest IS NULL))
);
CREATE UNIQUE INDEX idx_isolation_program_record_open
    ON isolation_program_record(path) WHERE superseded_at_ms IS NULL;
"#;

/// How the open record of a path stood against a launch's digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramRecordOutcome {
    Recorded,
    Unchanged,
    Changed { recorded_digest: String },
}

/// One row a doctor shows: a program the node has launched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramRecordRow {
    pub path: String,
    pub digest: String,
    pub recorded_at_ms: i64,
    pub superseded_at_ms: Option<i64>,
}

fn open_digest(conn: &Connection, path: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT digest FROM isolation_program_record
              WHERE path=?1 AND superseded_at_ms IS NULL",
            [path],
            |row| row.get::<_, String>(0),
        )
        .optional()?)
}

impl RuntimeDb {
    /// Record `digest` for `path` when the path has no open record, then say
    /// how the open record stands against `digest`. Of two first launches of
    /// one path, the unique open row lets exactly one insert win; the other
    /// reads it back and is compared.
    pub fn program_record_or_compare(
        &self,
        path: &str,
        digest: &str,
        now_ms: i64,
    ) -> Result<ProgramRecordOutcome> {
        self.conn.with_sql(|conn| {
            let tx = conn.unchecked_transaction()?;
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO isolation_program_record(path, digest, recorded_at_ms)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![path, digest, now_ms],
            )?;
            let outcome = if inserted == 1 {
                ProgramRecordOutcome::Recorded
            } else {
                match open_digest(&tx, path)? {
                    Some(recorded) if recorded == digest => ProgramRecordOutcome::Unchanged,
                    Some(recorded_digest) => ProgramRecordOutcome::Changed { recorded_digest },
                    None => anyhow::bail!("the program record of {path} could not be read back"),
                }
            };
            tx.commit()?;
            Ok(outcome)
        })
    }

    /// Close the open record of `path` that holds `replaced_digest` and open
    /// one for `digest`. A path whose open record is another digest is left
    /// as it is.
    pub fn program_record_supersede(
        &self,
        path: &str,
        replaced_digest: &str,
        digest: &str,
        now_ms: i64,
    ) -> Result<()> {
        self.conn.with_sql(|conn| {
            let tx = conn.unchecked_transaction()?;
            let closed = tx.execute(
                "UPDATE isolation_program_record
                    SET superseded_at_ms=?3, replaced_by_digest=?4
                  WHERE path=?1 AND digest=?2 AND superseded_at_ms IS NULL",
                rusqlite::params![path, replaced_digest, now_ms, digest],
            )?;
            if closed == 1 {
                tx.execute(
                    "INSERT INTO isolation_program_record(path, digest, recorded_at_ms)
                     VALUES (?1, ?2, ?3)",
                    rusqlite::params![path, digest, now_ms],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// The programs the node has launched, open records first by path, then
    /// the closed ones, for the doctor. Bounded by `limit`.
    pub fn program_records(&self, limit: usize) -> Result<Vec<ProgramRecordRow>> {
        self.conn.with_sql(|conn| {
            let mut statement = conn.prepare(
                "SELECT path, digest, recorded_at_ms, superseded_at_ms
                   FROM isolation_program_record
                  ORDER BY superseded_at_ms IS NOT NULL, path, record_id
                  LIMIT ?1",
            )?;
            let rows = statement
                .query_map([i64::try_from(limit).unwrap_or(i64::MAX)], |row| {
                    Ok(ProgramRecordRow {
                        path: row.get(0)?,
                        digest: row.get(1)?,
                        recorded_at_ms: row.get(2)?,
                        superseded_at_ms: row.get(3)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }
}

/// The program records of the store at `db_path`, read without opening the
/// store for writing, for a doctor that runs beside a node. A store that is
/// absent, or older than the table, holds none.
pub fn read_program_records(
    db_path: &std::path::Path,
    limit: usize,
) -> Result<Vec<ProgramRecordRow>> {
    if !db_path.is_file() {
        return Ok(Vec::new());
    }
    let conn = Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let present: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='isolation_program_record')",
        [],
        |row| row.get(0),
    )?;
    if !present {
        return Ok(Vec::new());
    }
    let mut statement = conn.prepare(
        "SELECT path, digest, recorded_at_ms, superseded_at_ms
           FROM isolation_program_record
          ORDER BY superseded_at_ms IS NOT NULL, path, record_id
          LIMIT ?1",
    )?;
    let rows = statement
        .query_map([i64::try_from(limit).unwrap_or(i64::MAX)], |row| {
            Ok(ProgramRecordRow {
                path: row.get(0)?,
                digest: row.get(1)?,
                recorded_at_ms: row.get(2)?,
                superseded_at_ms: row.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Every row decodes: a digest that is not lower-case hex is a corrupt record.
pub(super) fn validate_current(conn: &Connection) -> Result<()> {
    let mut statement =
        conn.prepare("SELECT path, digest, replaced_by_digest FROM isolation_program_record")?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (path, digest, replaced_by) in rows {
        for held in std::iter::once(&digest).chain(replaced_by.as_ref()) {
            anyhow::ensure!(
                held.len() == lillux::HASH_HEX_LEN
                    && held
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "the program record of {path} holds a digest that is not lower-case hex"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "isolation_program_record_tests.rs"]
mod tests;
