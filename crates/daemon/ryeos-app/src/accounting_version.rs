//! The accounting ledger's stored format version: the typed refusal an open
//! raises for a ledger whose version this binary does not run, and the
//! header reader a stopped-node command uses to learn that version without
//! opening the database.
//!
//! The ledger has no migration and no legacy reader. An older ledger is cured
//! by `ryeos node reset accounting-ledger`, which removes the ledger and its
//! financial anchor together; a newer ledger is never reset (there is no
//! downgrade).

use std::ffi::OsStr;
use std::io::Read;

use anyhow::{Context, Result, bail};

/// The one command that cures an older ledger.
pub const ACCOUNTING_LEDGER_RESET_CURE: &str = "ryeos node reset accounting-ledger";

/// What an operator is told for a ledger newer than this binary.
pub const ACCOUNTING_LEDGER_NEWER_CURE: &str = "run a ryeos build that supports this ledger version; a newer ledger is never reset and there is no downgrade";

/// What an operator does about a ledger with a non-empty write-ahead log: the
/// file header may be stale, so the version is not read until the log is in
/// the file. SQLite's own checkpoint applies the log without decoding a row.
pub const ACCOUNTING_LEDGER_WAL_CURE: &str = "with the node stopped, apply the write-ahead log to the ledger file with SQLite's own checkpoint: `sqlite3 <runtime state dir>/accounting.sqlite3 'PRAGMA wal_checkpoint(TRUNCATE);'` (it decodes no row and empties the log), then run `ryeos node reset accounting-ledger --confirm` again";

/// A ledger whose stored schema version is not the version this binary runs.
/// Fields are structured: a reader never parses the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerVersionUnsupported {
    pub stored: i32,
    pub expected: i32,
    pub cure: String,
}

impl LedgerVersionUnsupported {
    pub const CODE: &'static str = "ledger_version_unsupported";

    /// The refusal for a ledger at `stored` under a binary at `expected`; the
    /// cure names the reset verb only for an older ledger.
    pub fn new(stored: i32, expected: i32) -> Self {
        let cure = if stored < expected {
            ACCOUNTING_LEDGER_RESET_CURE
        } else {
            ACCOUNTING_LEDGER_NEWER_CURE
        };
        Self {
            stored,
            expected,
            cure: cure.to_owned(),
        }
    }

    pub fn code(&self) -> &'static str {
        Self::CODE
    }

    /// The structured fields a refusal carries on every error surface.
    pub fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "stored": self.stored,
            "expected": self.expected,
            "cure": self.cure,
        })
    }

    /// The refusal in `error`'s cause chain, if any.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for LedgerVersionUnsupported {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: the accounting ledger is at schema version {} and this build runs {}; hard \
             admission stays fail-closed. Cure: {}",
            Self::CODE,
            self.stored,
            self.expected,
            self.cure
        )
    }
}

impl std::error::Error for LedgerVersionUnsupported {}

/// The two header fields of a ledger file that name its format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerHeader {
    pub application_id: i32,
    pub user_version: i32,
}

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const HEADER_LEN: usize = 100;
const USER_VERSION_OFFSET: usize = 60;
const APPLICATION_ID_OFFSET: usize = 68;

/// Decode the format fields from the first 100 bytes of a SQLite database
/// file. Both are big-endian signed 32-bit integers.
pub fn parse_ledger_header(header: &[u8]) -> Result<LedgerHeader> {
    if header.len() < HEADER_LEN || &header[..16] != SQLITE_MAGIC {
        bail!("the accounting ledger file does not begin with a SQLite database header");
    }
    let field = |offset: usize| -> i32 {
        i32::from_be_bytes([
            header[offset],
            header[offset + 1],
            header[offset + 2],
            header[offset + 3],
        ])
    };
    Ok(LedgerHeader {
        application_id: field(APPLICATION_ID_OFFSET),
        user_version: field(USER_VERSION_OFFSET),
    })
}

/// Read the ledger's format fields from its file header under `runtime`
/// without opening the database, so nothing is created, read or modified and
/// no row is decoded. `None` when no ledger file exists. The header holds the
/// last checkpointed page, so a caller must refuse a ledger whose write-ahead
/// log is non-empty (see [`wal_is_empty`]).
pub fn read_ledger_header(runtime: &lillux::PinnedDirectory) -> Result<Option<LedgerHeader>> {
    let Some(mut file) = runtime
        .open_regular(
            OsStr::new(crate::accounting_db::ACCOUNTING_DB_FILENAME),
            false,
        )
        .context("open the accounting ledger file")?
    else {
        return Ok(None);
    };
    let mut header = [0_u8; HEADER_LEN];
    let mut filled = 0;
    while filled < HEADER_LEN {
        let count = file
            .read(&mut header[filled..])
            .context("read the accounting ledger header")?;
        if count == 0 {
            break;
        }
        filled += count;
    }
    parse_ledger_header(&header[..filled]).map(Some)
}

/// Whether the ledger has no pending write-ahead-log content: no `-wal` file,
/// or one of length zero.
pub fn wal_is_empty(runtime: &lillux::PinnedDirectory) -> Result<bool> {
    let name = format!("{}-wal", crate::accounting_db::ACCOUNTING_DB_FILENAME);
    let Some(file) = runtime
        .open_regular(OsStr::new(&name), false)
        .context("open the accounting ledger write-ahead log")?
    else {
        return Ok(true);
    };
    Ok(file
        .metadata()
        .context("measure the accounting ledger write-ahead log")?
        .len()
        == 0)
}

/// Plant a ledger-shaped WAL-mode database under `target` whose newest
/// content (application id and `version`) sits only in a non-empty `-wal`,
/// so the main file's header is stale. `scratch` is a directory the live
/// source connection uses; the files are copied while it is open.
#[cfg(any(test, feature = "test-support"))]
pub fn plant_ledger_with_pending_wal(
    scratch: &std::path::Path,
    target: &std::path::Path,
    version: i32,
) -> Result<()> {
    let name = crate::accounting_db::ACCOUNTING_DB_FILENAME;
    let source = scratch.join(name);
    let conn = rusqlite::Connection::open(&source)?;
    conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get::<_, String>(0))?;
    conn.execute_batch("PRAGMA wal_autocheckpoint=0; CREATE TABLE planted (x INTEGER);")?;
    conn.execute_batch(&format!(
        "PRAGMA application_id={}; PRAGMA user_version={version};",
        crate::accounting_db::ACCOUNTING_APP_ID
    ))?;
    std::fs::copy(&source, target.join(name))?;
    std::fs::copy(
        scratch.join(format!("{name}-wal")),
        target.join(format!("{name}-wal")),
    )?;
    drop(conn);
    Ok(())
}

/// The operator step [`ACCOUNTING_LEDGER_WAL_CURE`] names, run through
/// rusqlite: checkpoint the log into the ledger file under `dir`.
#[cfg(any(test, feature = "test-support"))]
pub fn checkpoint_ledger_wal(dir: &std::path::Path) -> Result<()> {
    let conn = rusqlite::Connection::open(dir.join(crate::accounting_db::ACCOUNTING_DB_FILENAME))?;
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    anyhow::ensure!(busy == 0, "the checkpoint was busy");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(application_id: i32, user_version: i32) -> Vec<u8> {
        let mut bytes = vec![0_u8; HEADER_LEN];
        bytes[..16].copy_from_slice(SQLITE_MAGIC);
        bytes[USER_VERSION_OFFSET..USER_VERSION_OFFSET + 4]
            .copy_from_slice(&user_version.to_be_bytes());
        bytes[APPLICATION_ID_OFFSET..APPLICATION_ID_OFFSET + 4]
            .copy_from_slice(&application_id.to_be_bytes());
        bytes
    }

    #[test]
    fn the_header_fields_decode() {
        let parsed = parse_ledger_header(&header(0x5259_4143, 7)).unwrap();
        assert_eq!(parsed.application_id, 0x5259_4143);
        assert_eq!(parsed.user_version, 7);
    }

    #[test]
    fn a_short_or_foreign_header_is_refused() {
        assert!(parse_ledger_header(&[0_u8; 99]).is_err());
        let mut foreign = header(0x5259_4143, 7);
        foreign[0] = b'X';
        assert!(parse_ledger_header(&foreign).is_err());
    }

    #[test]
    fn the_cure_names_the_verb_only_for_an_older_ledger() {
        let older = LedgerVersionUnsupported::new(7, 8);
        assert_eq!(older.cure, ACCOUNTING_LEDGER_RESET_CURE);
        assert_eq!(older.code(), "ledger_version_unsupported");
        assert_eq!(older.details()["stored"], 7);
        assert_eq!(older.details()["expected"], 8);
        let newer = LedgerVersionUnsupported::new(9, 8);
        assert!(!newer.cure.contains("reset accounting-ledger"));
        let error = anyhow::Error::new(newer.clone()).context("open");
        assert_eq!(LedgerVersionUnsupported::find(&error), Some(&newer));
    }

    #[test]
    fn the_header_reader_and_the_wal_check_read_a_planted_file() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = lillux::PinnedDirectory::open(dir.path()).unwrap().unwrap();
        assert_eq!(read_ledger_header(&runtime).unwrap(), None);
        assert!(wal_is_empty(&runtime).unwrap());
        let mut bytes = header(0x5259_4143, 3);
        bytes.resize(4096, 0);
        std::fs::write(
            dir.path()
                .join(crate::accounting_db::ACCOUNTING_DB_FILENAME),
            &bytes,
        )
        .unwrap();
        assert_eq!(
            read_ledger_header(&runtime).unwrap().unwrap().user_version,
            3
        );
        std::fs::write(dir.path().join("accounting.sqlite3-wal"), b"").unwrap();
        assert!(wal_is_empty(&runtime).unwrap());
        std::fs::write(dir.path().join("accounting.sqlite3-wal"), b"x").unwrap();
        assert!(!wal_is_empty(&runtime).unwrap());
    }
}
