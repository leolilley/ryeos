//! Query layer for the ryeos-state projection database.
//!
//! Provides typed read accessors for all projection tables plus
//! a small write helper for thread facets.

use anyhow::Context;
use rusqlite::OptionalExtension;
use std::collections::HashMap;
use std::path::PathBuf;

use crate::objects::{CapturedThreadHistoryPolicy, ExecutionProjectAuthority};
use crate::projection::ProjectionDb;

/// Stay below SQLite's conservative host-parameter ceiling regardless of the
/// connection's compile-time `MAX_VARIABLE_NUMBER`.
const THREAD_ID_QUERY_BATCH: usize = 500;

// ============= Row types =============

#[derive(Debug, Clone)]
pub struct ThreadRow {
    pub thread_id: String,
    pub chain_root_id: String,
    pub kind: String,
    pub status: String,
    pub item_ref: String,
    pub executor_ref: String,
    pub launch_mode: String,
    pub current_site_id: String,
    pub origin_site_id: String,
    pub upstream_thread_id: Option<String>,
    pub requested_by: Option<String>,
    pub project_root: Option<String>,
    pub project_authority: ExecutionProjectAuthority,
    pub admitted_launch_capsule_hash: Option<String>,
    pub base_project_snapshot_hash: Option<String>,
    pub result_project_snapshot_hash: Option<String>,
    pub result_workspace_output_capture_hash: Option<String>,
    pub captured_history_policy: Option<CapturedThreadHistoryPolicy>,
    pub created_at: String,
    pub updated_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

impl ThreadRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let captured_policy_json: Option<String> = row.get("captured_history_policy_json")?;
        let captured_history_policy = captured_policy_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
        let project_authority_json: String = row.get("project_authority_json")?;
        let project_authority = serde_json::from_str(&project_authority_json).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
        Ok(Self {
            thread_id: row.get("thread_id")?,
            chain_root_id: row.get("chain_root_id")?,
            kind: row.get("kind")?,
            status: row.get("status")?,
            item_ref: row.get("item_ref")?,
            executor_ref: row.get("executor_ref")?,
            launch_mode: row.get("launch_mode")?,
            current_site_id: row.get("current_site_id")?,
            origin_site_id: row.get("origin_site_id")?,
            upstream_thread_id: row.get("upstream_thread_id")?,
            requested_by: row.get("requested_by")?,
            project_root: row.get("project_root")?,
            project_authority,
            admitted_launch_capsule_hash: row.get("admitted_launch_capsule_hash")?,
            base_project_snapshot_hash: row.get("base_project_snapshot_hash")?,
            result_project_snapshot_hash: row.get("result_project_snapshot_hash")?,
            result_workspace_output_capture_hash: row
                .get("result_workspace_output_capture_hash")?,
            captured_history_policy,
            created_at: row.get("created_at")?,
            updated_at: row.get("updated_at")?,
            started_at: row.get("started_at")?,
            finished_at: row.get("finished_at")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct EventRow {
    pub event_id: i64,
    pub event_hash: String,
    pub chain_root_id: String,
    pub chain_seq: i64,
    pub thread_id: String,
    pub thread_seq: i64,
    pub event_type: String,
    pub durability: String,
    pub ts: String,
    pub prev_chain_event_hash: Option<String>,
    pub prev_thread_event_hash: Option<String>,
    pub payload: Vec<u8>,
}

impl EventRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            event_id: row.get("event_id")?,
            event_hash: row.get("event_hash")?,
            chain_root_id: row.get("chain_root_id")?,
            chain_seq: row.get("chain_seq")?,
            thread_id: row.get("thread_id")?,
            thread_seq: row.get("thread_seq")?,
            event_type: row.get("event_type")?,
            durability: row.get("durability")?,
            ts: row.get("ts")?,
            prev_chain_event_hash: row.get("prev_chain_event_hash")?,
            prev_thread_event_hash: row.get("prev_thread_event_hash")?,
            payload: row.get("payload")?,
        })
    }

    fn replay_serialized_size_upper_bound(&self) -> anyhow::Result<usize> {
        // Covers JSON keys, punctuation, numeric fields, and the outer record
        // framing. Dynamic strings are measured after JSON escaping and the
        // payload is already stored as encoded JSON.
        let mut bytes = self
            .payload
            .len()
            .checked_add(512)
            .context("replay event serialized byte count overflow")?;
        for value in [
            &self.event_hash,
            &self.chain_root_id,
            &self.thread_id,
            &self.event_type,
            &self.durability,
            &self.ts,
        ] {
            bytes = bytes
                .checked_add(serde_json::to_vec(value)?.len())
                .context("replay event serialized byte count overflow")?;
        }
        for value in [
            self.prev_chain_event_hash.as_ref(),
            self.prev_thread_event_hash.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            bytes = bytes
                .checked_add(serde_json::to_vec(value)?.len())
                .context("replay event serialized byte count overflow")?;
        }
        Ok(bytes)
    }
}

#[derive(Debug, Clone)]
pub struct ReplayEventRowsPage {
    pub rows: Vec<EventRow>,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainEventRefRow {
    pub chain_root_id: String,
    pub chain_seq: i64,
    pub event_hash: String,
    pub thread_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainEventNavigationRows {
    pub previous: Option<ChainEventRefRow>,
    pub current: Option<ChainEventRefRow>,
    pub next: Option<ChainEventRefRow>,
    pub live_head: Option<ChainEventRefRow>,
}

#[derive(Debug, Clone)]
pub struct ThreadResultRow {
    pub thread_id: String,
    pub chain_root_id: String,
    pub status: String,
    pub result: Option<Vec<u8>>,
    pub outcome_code: Option<String>,
    pub error: Option<String>,
    pub updated_at: String,
}

impl ThreadResultRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            thread_id: row.get("thread_id")?,
            chain_root_id: row.get("chain_root_id")?,
            status: row.get("status")?,
            result: row.get("result")?,
            outcome_code: row.get("outcome_code")?,
            error: row.get("error")?,
            updated_at: row.get("updated_at")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ThreadEdgeRow {
    pub chain_root_id: String,
    pub parent_thread_id: String,
    pub child_thread_id: String,
    pub spawn_seq: Option<i64>,
    pub spawn_reason: Option<String>,
}

/// One row in a bounded execution-tree closure. `tree_parent_thread_id` and
/// `relation` describe the structural edge selected by the durable projection;
/// `depth` is returned for diagnostics only (clients derive presentation from
/// ids/parents rather than trusting server-authored indentation).
#[derive(Debug, Clone)]
pub struct ExecutionTreeRow {
    pub thread: ThreadRow,
    pub tree_parent_thread_id: Option<String>,
    pub relation: String,
    pub depth: usize,
    pub has_children: bool,
}

impl ExecutionTreeRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            thread: ThreadRow::from_row(row)?,
            tree_parent_thread_id: row.get("tree_parent_thread_id")?,
            relation: row.get("tree_relation")?,
            depth: row.get::<_, i64>("tree_depth")?.max(0) as usize,
            has_children: row.get("tree_has_children")?,
        })
    }
}

impl ThreadEdgeRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            chain_root_id: row.get("chain_root_id")?,
            parent_thread_id: row.get("parent_thread_id")?,
            child_thread_id: row.get("child_thread_id")?,
            spawn_seq: row.get("spawn_seq")?,
            spawn_reason: row.get("spawn_reason")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ArtifactRow {
    pub chain_root_id: String,
    pub thread_id: String,
    pub kind: String,
    pub metadata: Option<Vec<u8>>,
    pub created_at: String,
}

impl ArtifactRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            chain_root_id: row.get("chain_root_id")?,
            thread_id: row.get("thread_id")?,
            kind: row.get("kind")?,
            metadata: row.get("metadata")?,
            created_at: row.get("created_at")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct FacetRow {
    pub thread_id: String,
    pub key: String,
    pub value: Vec<u8>,
}

impl FacetRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            thread_id: row.get("thread_id")?,
            key: row.get("key")?,
            value: row.get("value")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ThreadUsageLatestRow {
    pub thread_id: String,
    pub chain_root_id: String,
    pub chain_seq: i64,
    pub thread_seq: i64,
    pub completed_turns: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub spend_usd: f64,
    pub spawns_used: i64,
    pub started_at: String,
    pub settled_at: String,
    pub last_settled_turn_seq: i64,
    pub elapsed_ms: i64,
    pub provider_id: Option<String>,
    pub model: Option<String>,
    pub profile: Option<String>,
}

impl ThreadUsageLatestRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            thread_id: row.get("thread_id")?,
            chain_root_id: row.get("chain_root_id")?,
            chain_seq: row.get("chain_seq")?,
            thread_seq: row.get("thread_seq")?,
            completed_turns: row.get("completed_turns")?,
            input_tokens: row.get("input_tokens")?,
            output_tokens: row.get("output_tokens")?,
            spend_usd: row.get("spend_usd")?,
            spawns_used: row.get("spawns_used")?,
            started_at: row.get("started_at")?,
            settled_at: row.get("settled_at")?,
            last_settled_turn_seq: row.get("last_settled_turn_seq")?,
            elapsed_ms: row.get("elapsed_ms")?,
            provider_id: row.get("provider_id")?,
            model: row.get("model")?,
            profile: row.get("profile")?,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ThreadUsageTotals {
    pub thread_count: i64,
    pub completed_turns: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub spend_usd: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadUsageSubjectRow {
    pub chain_root_id: String,
    pub namespace: String,
    pub subject: String,
    pub asserted_by: Option<String>,
    pub created_at: String,
}

impl ThreadUsageSubjectRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            chain_root_id: row.get("chain_root_id")?,
            namespace: row.get("namespace")?,
            subject: row.get("subject")?,
            asserted_by: row.get("asserted_by")?,
            created_at: row.get("created_at")?,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct UsageSummaryFilter<'a> {
    pub namespace: Option<&'a str>,
    pub subject: Option<&'a str>,
    pub asserted_by: Option<&'a str>,
    pub settled_at_gte: Option<&'a str>,
    pub settled_at_lt: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UsageSummaryRow {
    pub namespace: String,
    pub subject: String,
    pub provider_id: Option<String>,
    pub model: Option<String>,
    pub profile: Option<String>,
    pub chain_count: i64,
    pub thread_count: i64,
    pub completed_turns: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub spend_usd: f64,
}

impl UsageSummaryRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            namespace: row.get("namespace")?,
            subject: row.get("subject")?,
            provider_id: row.get("provider_id")?,
            model: row.get("model")?,
            profile: row.get("profile")?,
            chain_count: row.get("chain_count")?,
            thread_count: row.get("thread_count")?,
            completed_turns: row.get("completed_turns")?,
            input_tokens: row.get("input_tokens")?,
            output_tokens: row.get("output_tokens")?,
            spend_usd: row.get("spend_usd")?,
        })
    }
}

/// A usage window read: threads whose latest effective usage settled in
/// `[settled_at_gte, settled_at_lt)`. `asserted_by` confines the read to
/// threads whose usage subject that principal asserted; `None` is the whole
/// node.
#[derive(Debug, Clone)]
pub struct UsageWindowFilter<'a> {
    pub asserted_by: Option<&'a str>,
    pub settled_at_gte: &'a str,
    pub settled_at_lt: &'a str,
}

/// Window totals for one provider/model/profile. The projection carries no
/// unit for `spend_usd`, so a row has none.
#[derive(Debug, Clone, PartialEq)]
pub struct UsageWindowRow {
    pub provider_id: Option<String>,
    pub model: Option<String>,
    pub profile: Option<String>,
    pub thread_count: i64,
    pub completed_turns: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub spend_usd: f64,
}

/// One thread whose effective usage settled in a usage window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageWindowThread {
    pub thread_id: String,
    pub chain_root_id: String,
    pub settled_at: String,
    pub output_tokens: i64,
}

// ============= Query functions =============

const THREAD_COLUMNS: &str = r#"
    thread_id, chain_root_id, kind, status,
    item_ref, executor_ref, launch_mode,
    current_site_id, origin_site_id, upstream_thread_id, requested_by, project_root,
    project_authority_json, admitted_launch_capsule_hash,
    base_project_snapshot_hash, result_project_snapshot_hash, result_workspace_output_capture_hash,
    captured_history_policy_json, created_at, updated_at, started_at, finished_at
"#;

pub fn get_thread(db: &ProjectionDb, thread_id: &str) -> anyhow::Result<Option<ThreadRow>> {
    db.with_sql(|connection| {
        let sql = &format!("SELECT {THREAD_COLUMNS} FROM threads WHERE thread_id = ?");
        let mut stmt = connection.prepare(sql).context("prepare get_thread")?;
        stmt.query_row([thread_id], ThreadRow::from_row)
            .optional()
            .context("query get_thread")
    })
}

/// Fetch selected projected thread rows in bounded batches.
pub fn get_threads_many(
    db: &ProjectionDb,
    thread_ids: &[String],
) -> anyhow::Result<Vec<ThreadRow>> {
    db.with_sql(|connection| {
        let mut threads = Vec::new();
        for batch in thread_ids.chunks(THREAD_ID_QUERY_BATCH) {
            let placeholders = std::iter::repeat_n("?", batch.len())
                .collect::<Vec<_>>()
                .join(",");
            if placeholders.is_empty() {
                continue;
            }
            let sql =
                format!("SELECT {THREAD_COLUMNS} FROM threads WHERE thread_id IN ({placeholders})");
            let mut stmt = connection
                .prepare(&sql)
                .context("prepare get_threads_many")?;
            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(batch.iter()),
                    ThreadRow::from_row,
                )
                .context("query get_threads_many")?;
            threads.extend(
                rows.collect::<rusqlite::Result<Vec<_>>>()
                    .context("read get_threads_many rows")?,
            );
        }
        Ok(threads)
    })
}

pub fn list_threads_by_chain(
    db: &ProjectionDb,
    chain_root_id: &str,
) -> anyhow::Result<Vec<ThreadRow>> {
    db.with_sql(|connection| {
        let sql = &format!(
            "SELECT {THREAD_COLUMNS} FROM threads WHERE chain_root_id = ? ORDER BY created_at"
        );
        let mut stmt = connection
            .prepare(sql)
            .context("prepare list_threads_by_chain")?;
        let rows = stmt
            .query_map([chain_root_id], ThreadRow::from_row)
            .context("query list_threads_by_chain")?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    })
}

pub fn list_threads_by_status(
    db: &ProjectionDb,
    statuses: &[&str],
) -> anyhow::Result<Vec<ThreadRow>> {
    db.with_sql(|connection| {
        if statuses.is_empty() {
            return Ok(vec![]);
        }
        let placeholders: Vec<&str> = statuses.iter().map(|_| "?").collect();
        let sql = &format!(
            "SELECT {THREAD_COLUMNS} FROM threads WHERE status IN ({}) ORDER BY created_at",
            placeholders.join(", ")
        );
        let mut stmt = connection
            .prepare(sql)
            .context("prepare list_threads_by_status")?;
        let params: Vec<&dyn rusqlite::types::ToSql> = statuses
            .iter()
            .map(|s| s as &dyn rusqlite::types::ToSql)
            .collect();
        let rows = stmt
            .query_map(params.as_slice(), ThreadRow::from_row)
            .context("query list_threads_by_status")?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    })
}

pub fn list_threads(db: &ProjectionDb, limit: usize) -> anyhow::Result<Vec<ThreadRow>> {
    db.with_sql(|connection| {
        let sql = &format!("SELECT {THREAD_COLUMNS} FROM threads ORDER BY created_at LIMIT ?");
        let mut stmt = connection.prepare(sql).context("prepare list_threads")?;
        let rows = stmt
            .query_map([limit], ThreadRow::from_row)
            .context("query list_threads")?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    })
}

/// List threads with optional principal filtering.
///
/// When `filter_principal` is `Some(fp)`, only threads with
/// `requested_by = fp` are returned. `None` returns all threads.
/// Row ordering for a thread listing. `Default` is the oldest-first order
/// (public `threads.list`, CLI); `Newest` is newest-first — the "what just
/// ran" order, which matters because the limit truncates (oldest-first +
/// limit returns the OLDEST rows); `Watch` is the operator watch-console
/// order: active threads (non-terminal status) first, then newest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThreadSort {
    #[default]
    Default,
    Newest,
    Watch,
}

/// Position in one projection-candidate listing. This is a locator, never
/// authorization evidence: every returned row still needs signed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadListCursor {
    pub created_at: String,
    pub thread_id: String,
    pub watch_terminal: bool,
}

impl ThreadListCursor {
    pub fn from_position(created_at: &str, thread_id: &str, status: &str) -> Self {
        Self {
            created_at: created_at.to_owned(),
            thread_id: thread_id.to_owned(),
            watch_terminal: TERMINAL_STATUSES.contains(&status),
        }
    }

    pub fn from_row(row: &ThreadRow) -> Self {
        Self::from_position(&row.created_at, &row.thread_id, &row.status)
    }
}

/// One raw projection candidate page is bounded independently of any caller's
/// desired number of signed, authorized results.
pub const MAX_THREAD_CANDIDATE_PAGE: usize = 256;

pub fn list_threads_filtered(
    db: &ProjectionDb,
    limit: usize,
    filter_principal: Option<&str>,
) -> anyhow::Result<Vec<ThreadRow>> {
    list_threads_sorted(db, limit, filter_principal, ThreadSort::Default)
}

/// Optional filters for a thread listing. `principal` is the authorization
/// scope (public listings restrict to the caller's own threads, matched
/// EXACTLY); `status`/`kind`/`requested_by` are the operator dashboard's
/// optional facets, matched by substring so a type-to-filter box narrows.
/// Every `None` field is simply omitted from the `WHERE`, so an unset filter
/// widens rather than empties the list. Set fields are ANDed.
#[derive(Debug, Clone, Default)]
pub struct ThreadListFilter {
    pub principal: Option<String>,
    /// The owner scope: only threads the projection records as owned by
    /// this identity, matched exactly. A thread owned by no identity is in
    /// no owner's list.
    pub owner: Option<crate::principal_id::PrincipalId>,
    pub status: Option<String>,
    pub kind: Option<String>,
    pub requested_by: Option<String>,
    /// Cohort/fleet membership: keep only threads carrying facet `key == value`
    /// (e.g. `("fleet", "<run id>")`). Exact match — a cohort id is not a
    /// substring search.
    pub facet: Option<(String, String)>,
    /// Keep only ACTIVE (non-terminal) threads — the agent's live cognition,
    /// what the one key is running now rather than the settled history.
    pub active_only: bool,
    /// Exclude item refs beginning with any of these prefixes. Exclusions are
    /// applied in SQL before ordering and limit.
    pub exclude_item_prefixes: Vec<String>,
    /// Exclude threads whose kind is exactly one of these names. Applied in
    /// SQL before ordering and limit.
    pub exclude_kinds: Vec<String>,
    /// Exact local project scope: rows whose project root is one of these
    /// checkouts. `Some` of an empty list matches no row; unattributed rows
    /// never match. `None` leaves the scope open.
    pub project_roots: Option<Vec<PathBuf>>,
}

pub fn list_threads_sorted(
    db: &ProjectionDb,
    limit: usize,
    filter_principal: Option<&str>,
    sort: ThreadSort,
) -> anyhow::Result<Vec<ThreadRow>> {
    list_threads_query(
        db,
        limit,
        &ThreadListFilter {
            principal: filter_principal.map(str::to_string),
            ..Default::default()
        },
        sort,
    )
}

/// The general thread listing: optional [`ThreadListFilter`] + [`ThreadSort`].
/// The `Watch` order sorts active-before-terminal, then newest — for the
/// operator dashboard — without changing the default order the public list /
/// CLI use. Ordering is applied BEFORE `LIMIT`, so a limited watch list still
/// shows the most relevant (active + recent) rows. Each present filter is ANDed
/// (principal exact, dashboard facets substring); absent ones are omitted so
/// the list stays wide.
pub fn list_threads_query(
    db: &ProjectionDb,
    limit: usize,
    filter: &ThreadListFilter,
    sort: ThreadSort,
) -> anyhow::Result<Vec<ThreadRow>> {
    list_threads_query_after(db, limit, filter, sort, None)
}

/// Read the next bounded page of *candidate* rows. The cursor follows the
/// SQL ordering exactly, including the thread-id tie-breaker and Watch's
/// active/terminal partition. It is not a signed listing or a stable snapshot
/// across concurrent projection changes.
pub fn list_threads_candidate_page(
    db: &ProjectionDb,
    limit: usize,
    filter: &ThreadListFilter,
    sort: ThreadSort,
    after: Option<&ThreadListCursor>,
) -> anyhow::Result<Vec<ThreadRow>> {
    anyhow::ensure!(
        (1..=MAX_THREAD_CANDIDATE_PAGE).contains(&limit),
        "thread candidate page limit must be between 1 and {MAX_THREAD_CANDIDATE_PAGE}"
    );
    list_threads_query_after(db, limit, filter, sort, after)
}

fn list_threads_query_after(
    db: &ProjectionDb,
    limit: usize,
    filter: &ThreadListFilter,
    sort: ThreadSort,
    after: Option<&ThreadListCursor>,
) -> anyhow::Result<Vec<ThreadRow>> {
    db.with_sql(|connection| {
        // Terminal statuses inlined from the shared constant (stable substrate
        // vocabulary, not user input), so `active` = status NOT terminal.
        let order = match sort {
            ThreadSort::Default => "ORDER BY created_at, thread_id".to_string(),
            ThreadSort::Newest => "ORDER BY created_at DESC, thread_id DESC".to_string(),
            ThreadSort::Watch => {
                let terminal_in = TERMINAL_STATUSES
                    .iter()
                    .map(|s| format!("'{s}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "ORDER BY CASE WHEN status IN ({terminal_in}) THEN 1 ELSE 0 END, created_at DESC, thread_id DESC"
                )
            }
        };
        // Build the WHERE from the present filters only; each contributes one bound
        // parameter, so there is no injection surface and an absent filter widens.
        // The owner-scope `principal` is EXACT (an authorization boundary must not
        // widen by substring); the dashboard facets are substring (contains) so a
        // type-to-filter box narrows as the operator types.
        let mut conditions: Vec<String> = Vec::new();
        let mut params: Vec<&dyn rusqlite::types::ToSql> = Vec::new();
        // `thread_facets.value` is a BLOB, so bind the facet value as bytes to match
        // (a TEXT param would compare unequal to the stored BLOB). Precomputed here so
        // the owned Vec outlives the borrowed params slice.
        let facet_value_bytes: Option<Vec<u8>> =
            filter.facet.as_ref().map(|(_, v)| v.as_bytes().to_vec());
        let owner_text: Option<String> = filter.owner.as_ref().map(ToString::to_string);
        if let Some(principal) = &filter.principal {
            conditions.push("requested_by = ?".into());
            params.push(principal);
        }
        if let Some(owner) = &owner_text {
            conditions.push("owner = ?".into());
            params.push(owner);
        }
        if let Some(status) = &filter.status {
            conditions.push("status LIKE '%' || ? || '%'".into());
            params.push(status);
        }
        if let Some(kind) = &filter.kind {
            conditions.push("kind LIKE '%' || ? || '%'".into());
            params.push(kind);
        }
        if let Some(requested_by) = &filter.requested_by {
            conditions.push("requested_by LIKE '%' || ? || '%'".into());
            params.push(requested_by);
        }
        if let (Some((key, _)), Some(value_bytes)) = (&filter.facet, &facet_value_bytes) {
            conditions.push(
                "thread_id IN (SELECT thread_id FROM thread_facets WHERE key = ? AND value = ?)"
                    .into(),
            );
            params.push(key);
            params.push(value_bytes);
        }
        if filter.active_only {
            // Active = not terminal. The six terminal statuses are stable substrate
            // vocabulary (see TERMINAL_STATUSES), inlined as a fixed placeholder
            // list so this stays a borrowed &str condition.
            conditions.push("status NOT IN (?, ?, ?, ?, ?, ?)".into());
            for status in TERMINAL_STATUSES.iter() {
                params.push(status);
            }
        }
        for prefix in &filter.exclude_item_prefixes {
            if prefix.is_empty() {
                continue;
            }
            // Keep the literal, case-sensitive semantics of Rust starts_with;
            // LIKE would interpret '%' and '_' in an authored prefix as wildcards.
            conditions.push("substr(item_ref, 1, length(?)) != ?".into());
            params.push(prefix);
            params.push(prefix);
        }
        for kind in &filter.exclude_kinds {
            conditions.push("kind != ?".into());
            params.push(kind);
        }
        let project_roots = filter.project_roots.as_ref().map(|roots| {
            roots
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        });
        if let Some(project_roots) = &project_roots {
            if project_roots.is_empty() {
                conditions.push("0".into());
            } else {
                let marks = vec!["?"; project_roots.len()].join(", ");
                conditions.push(format!("project_root IN ({marks})"));
                for root in project_roots {
                    params.push(root);
                }
            }
        }
        let cursor_rank = after.map(|cursor| i64::from(cursor.watch_terminal));
        if let Some(cursor) = after {
            anyhow::ensure!(
                !cursor.created_at.is_empty() && !cursor.thread_id.is_empty(),
                "thread candidate cursor has an empty ordering coordinate"
            );
            match sort {
                ThreadSort::Default => {
                    conditions
                        .push("(created_at > ? OR (created_at = ? AND thread_id > ?))".into());
                    params.extend([
                        &cursor.created_at as &dyn rusqlite::types::ToSql,
                        &cursor.created_at,
                        &cursor.thread_id,
                    ]);
                }
                ThreadSort::Newest => {
                    conditions
                        .push("(created_at < ? OR (created_at = ? AND thread_id < ?))".into());
                    params.extend([
                        &cursor.created_at as &dyn rusqlite::types::ToSql,
                        &cursor.created_at,
                        &cursor.thread_id,
                    ]);
                }
                ThreadSort::Watch => {
                    let terminal_in = TERMINAL_STATUSES
                        .iter()
                        .map(|s| format!("'{s}'"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let rank = format!("CASE WHEN status IN ({terminal_in}) THEN 1 ELSE 0 END");
                    conditions.push(format!(
                        "({rank} > ? OR ({rank} = ? AND \
                         (created_at < ? OR (created_at = ? AND thread_id < ?))))"
                    ));
                    let rank = cursor_rank
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("cursor rank missing for a cursor"))?;
                    params.extend([
                        rank as &dyn rusqlite::types::ToSql,
                        rank,
                        &cursor.created_at,
                        &cursor.created_at,
                        &cursor.thread_id,
                    ]);
                }
            }
        }
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let sql = format!("SELECT {THREAD_COLUMNS} FROM threads {where_clause} {order} LIMIT ?");
        params.push(&limit);
        let mut stmt = connection
            .prepare(&sql)
            .context("prepare list_threads_query")?;
        let rows = stmt
            .query_map(params.as_slice(), ThreadRow::from_row)
            .context("query list_threads_query")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("decode list_threads_query rows")
    })
}

const TERMINAL_STATUSES: [&str; 6] = [
    "completed",
    "failed",
    "cancelled",
    "killed",
    "timed_out",
    "continued",
];

pub fn active_thread_count(db: &ProjectionDb) -> anyhow::Result<i64> {
    db.with_sql(|connection| {
        let placeholders: Vec<&str> = TERMINAL_STATUSES.iter().map(|_| "?").collect();
        let sql = &format!(
            "SELECT COUNT(*) FROM threads WHERE status NOT IN ({})",
            placeholders.join(", ")
        );
        let params: Vec<&dyn rusqlite::types::ToSql> = TERMINAL_STATUSES
            .iter()
            .map(|s| s as &dyn rusqlite::types::ToSql)
            .collect();
        let count: i64 = connection
            .query_row(sql, params.as_slice(), |row| row.get(0))
            .context("query active_thread_count")?;
        Ok(count)
    })
}

pub fn get_thread_result(
    db: &ProjectionDb,
    thread_id: &str,
) -> anyhow::Result<Option<ThreadResultRow>> {
    db.with_sql(|connection| {
        let max_content_bytes = crate::objects::MAX_THREAD_RESULT_CONTENT_BYTES;
        // Current thread/result identity columns are much smaller than this
        // allowance. Keeping a separate overhead budget avoids rejecting a result
        // exactly at its content ceiling while still bounding the complete SQLite
        // row before materialization.
        let max_row_bytes = max_content_bytes
            .checked_add(64 * 1024)
            .context("thread result row byte maximum overflow")?;
        let lengths = connection
            .query_row(
                "SELECT length(result), length(CAST(error AS BLOB)), \
                        COALESCE(length(CAST(thread_id AS BLOB)), 0) \
                      + COALESCE(length(CAST(chain_root_id AS BLOB)), 0) \
                      + COALESCE(length(CAST(status AS BLOB)), 0) \
                      + COALESCE(length(result), 0) \
                      + COALESCE(length(CAST(outcome_code AS BLOB)), 0) \
                      + COALESCE(length(CAST(error AS BLOB)), 0) \
                      + COALESCE(length(CAST(updated_at AS BLOB)), 0) \
                 FROM thread_results WHERE thread_id = ?1",
                [thread_id],
                |row| {
                    Ok((
                        row.get::<_, Option<i64>>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .context("query get_thread_result lengths")?;
        let Some((result_bytes, error_bytes, row_bytes)) = lengths else {
            return Ok(None);
        };
        let result_bytes = usize::try_from(result_bytes.unwrap_or(0))
            .context("thread result has an invalid byte length")?;
        let error_bytes = usize::try_from(error_bytes.unwrap_or(0))
            .context("thread error has an invalid byte length")?;
        let row_bytes =
            usize::try_from(row_bytes).context("thread result row has an invalid length")?;
        if result_bytes > max_content_bytes {
            anyhow::bail!(
                "thread {thread_id} result is {result_bytes} bytes; maximum is {max_content_bytes}"
            );
        }
        if error_bytes > max_content_bytes {
            anyhow::bail!(
                "thread {thread_id} error is {error_bytes} bytes; maximum is {max_content_bytes}"
            );
        }
        let total_bytes = result_bytes
            .checked_add(error_bytes)
            .context("thread result content byte count overflow")?;
        if total_bytes > max_content_bytes {
            anyhow::bail!(
                "thread {thread_id} result and error total {total_bytes} bytes; maximum is {max_content_bytes}"
            );
        }
        if row_bytes > max_row_bytes {
            anyhow::bail!(
                "thread {thread_id} result row is {row_bytes} bytes; maximum is {max_row_bytes}"
            );
        }

        let max_content_bytes_sql = i64::try_from(max_content_bytes)
            .context("thread result byte maximum exceeds SQLite i64")?;
        let max_row_bytes_sql =
            i64::try_from(max_row_bytes).context("thread result row maximum exceeds SQLite i64")?;
        let mut stmt = connection
            .prepare(
                "SELECT thread_id, chain_root_id, status, result, outcome_code, error, updated_at \
                 FROM thread_results WHERE thread_id = ?1 \
                   AND (result IS NULL OR length(result) <= ?2) \
                   AND (error IS NULL OR length(CAST(error AS BLOB)) <= ?2) \
                   AND COALESCE(length(result), 0) \
                       + COALESCE(length(CAST(error AS BLOB)), 0) <= ?2 \
                   AND COALESCE(length(CAST(thread_id AS BLOB)), 0) \
                       + COALESCE(length(CAST(chain_root_id AS BLOB)), 0) \
                       + COALESCE(length(CAST(status AS BLOB)), 0) \
                       + COALESCE(length(result), 0) \
                       + COALESCE(length(CAST(outcome_code AS BLOB)), 0) \
                       + COALESCE(length(CAST(error AS BLOB)), 0) \
                       + COALESCE(length(CAST(updated_at AS BLOB)), 0) <= ?3",
            )
            .context("prepare get_thread_result")?;
        let row = stmt
            .query_row(
                rusqlite::params![thread_id, max_content_bytes_sql, max_row_bytes_sql],
                ThreadResultRow::from_row,
            )
            .optional()
            .context("query get_thread_result")?;
        row.map(Some).ok_or_else(|| {
            anyhow::anyhow!(
                "thread {thread_id} result changed after its bounded length preflight or exceeds the byte maximum"
            )
        })
    })
}

pub fn list_thread_artifacts_bounded(
    db: &ProjectionDb,
    thread_id: &str,
    limit: usize,
    max_kind_bytes: usize,
    max_metadata_bytes: usize,
    max_total_metadata_bytes: usize,
) -> anyhow::Result<Vec<ArtifactRow>> {
    db.with_sql(|connection| {
        if limit == 0 {
            anyhow::bail!("thread artifact limit must be positive");
        }
        let mut stmt = connection
            .prepare(
                "SELECT chain_root_id, thread_id, \
                        CASE WHEN length(CAST(kind AS BLOB)) <= ?3 THEN kind ELSE NULL END AS kind, \
                        CASE WHEN metadata IS NULL OR length(metadata) <= ?4 THEN metadata ELSE NULL END AS metadata, \
                        created_at, length(CAST(kind AS BLOB)) AS kind_len, \
                        length(metadata) AS metadata_len \
                 FROM thread_artifacts WHERE thread_id = ?1 \
                 ORDER BY created_at, artifact_id LIMIT ?2",
            )
            .context("prepare bounded thread artifacts")?;
        let sql_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let mut rows = stmt
            .query(rusqlite::params![
                thread_id,
                sql_limit,
                i64::try_from(max_kind_bytes).unwrap_or(i64::MAX),
                i64::try_from(max_metadata_bytes).unwrap_or(i64::MAX),
            ])
            .context("query bounded thread artifacts")?;
        let mut artifacts = Vec::with_capacity(limit.min(32));
        let mut total_metadata_bytes = 0usize;
        while let Some(row) = rows.next().context("read bounded thread artifact row")? {
            if artifacts.len() == limit {
                anyhow::bail!("thread {thread_id} exceeds the {limit}-artifact maximum");
            }
            let kind_len = usize::try_from(row.get::<_, i64>("kind_len")?)
                .context("thread artifact kind has an invalid length")?;
            if kind_len == 0 || kind_len > max_kind_bytes {
                anyhow::bail!(
                    "thread {thread_id} artifact kind is {kind_len} bytes; maximum is {max_kind_bytes}"
                );
            }
            let metadata_len = row.get::<_, Option<i64>>("metadata_len")?.unwrap_or(0);
            let metadata_len = usize::try_from(metadata_len)
                .context("thread artifact metadata has an invalid negative/oversized length")?;
            if metadata_len > max_metadata_bytes {
                anyhow::bail!(
                    "thread {thread_id} artifact metadata is {metadata_len} bytes; maximum is {max_metadata_bytes}"
                );
            }
            total_metadata_bytes = total_metadata_bytes
                .checked_add(metadata_len)
                .context("thread artifact metadata total overflow")?;
            if total_metadata_bytes > max_total_metadata_bytes {
                anyhow::bail!(
                    "thread {thread_id} artifact metadata exceeds the {max_total_metadata_bytes}-byte total"
                );
            }
            // Read the BLOB only after its SQLite length has passed the bound.
            artifacts.push(ArtifactRow::from_row(row)?);
        }
        Ok(artifacts)
    })
}

pub fn thread_artifact_stats(
    db: &ProjectionDb,
    thread_id: &str,
) -> anyhow::Result<(usize, usize, usize)> {
    db.with_sql(|connection| {
        let (count, kind_bytes, metadata_bytes): (i64, i64, i64) = connection.query_row(
            "SELECT COUNT(*), COALESCE(SUM(length(CAST(kind AS BLOB))), 0), \
                    COALESCE(SUM(COALESCE(length(metadata), 0)), 0) \
             FROM thread_artifacts WHERE thread_id = ?",
            [thread_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        Ok((
            usize::try_from(count).context("thread artifact count is invalid")?,
            usize::try_from(kind_bytes).context("thread artifact kind byte total is invalid")?,
            usize::try_from(metadata_bytes).context("thread artifact byte total is invalid")?,
        ))
    })
}

pub fn list_thread_children(db: &ProjectionDb, parent_id: &str) -> anyhow::Result<Vec<ThreadRow>> {
    db.with_sql(|connection| {
        let sql = &format!(
            "SELECT {THREAD_COLUMNS} FROM threads \
             WHERE thread_id IN (\
                 SELECT child_thread_id FROM thread_edges WHERE parent_thread_id = ?\
             ) ORDER BY created_at"
        );
        let mut stmt = connection
            .prepare(sql)
            .context("prepare list_thread_children")?;
        let rows = stmt
            .query_map([parent_id], ThreadRow::from_row)
            .context("query list_thread_children")?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    })
}

pub fn list_thread_edges(
    db: &ProjectionDb,
    chain_root_id: &str,
) -> anyhow::Result<Vec<ThreadEdgeRow>> {
    db.with_sql(|connection| {
        let mut stmt = connection
            .prepare(
                "SELECT chain_root_id, parent_thread_id, child_thread_id, spawn_seq, spawn_reason \
                 FROM thread_edges WHERE chain_root_id = ? ORDER BY spawn_seq IS NULL, spawn_seq, rowid",
            )
            .context("prepare list_thread_edges")?;
        let rows = stmt
            .query_map([chain_root_id], ThreadEdgeRow::from_row)
            .context("query list_thread_edges")?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    })
}

pub fn thread_edge_exists(
    db: &ProjectionDb,
    parent_thread_id: &str,
    child_thread_id: &str,
) -> anyhow::Result<bool> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT EXISTS (
                    SELECT 1 FROM thread_edges
                    WHERE parent_thread_id = ?1 AND child_thread_id = ?2
                )",
                rusqlite::params![parent_thread_id, child_thread_id],
                |row| row.get(0),
            )
            .context("query thread_edge_exists")
    })
}

/// Whether a `child_thread_spawned` event already derived the parent→child
/// edge. A same-chain child also has an edge derived from its
/// `upstream_thread_id` (no source event); that edge does not count, so the
/// lineage event is still owed for such a child.
pub fn thread_spawn_event_edge_exists(
    db: &ProjectionDb,
    parent_thread_id: &str,
    child_thread_id: &str,
) -> anyhow::Result<bool> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT EXISTS (
                    SELECT 1 FROM thread_edges
                    WHERE parent_thread_id = ?1 AND child_thread_id = ?2
                      AND source_event_hash IS NOT NULL
                )",
                rusqlite::params![parent_thread_id, child_thread_id],
                |row| row.get(0),
            )
            .context("query thread_spawn_event_edge_exists")
    })
}

/// Resolve `selected_thread_id` to the oldest reachable execution ancestor,
/// then return a deterministic pre-order closure over both durable edge kinds:
/// continuation (`threads.upstream_thread_id`) and cross-chain spawn
/// (`thread_edges`). The caller supplies hard depth/node bounds; cycles are
/// rejected by the path guard instead of making the query unbounded.
pub fn execution_tree(
    db: &ProjectionDb,
    selected_thread_id: &str,
    max_depth: usize,
    row_limit: usize,
) -> anyhow::Result<Vec<ExecutionTreeRow>> {
    db.with_sql(|connection| {
        let sql = r#"
            WITH RECURSIVE
            edges(parent_thread_id, child_thread_id, relation, created_at) AS (
                SELECT
                    e.parent_thread_id,
                    e.child_thread_id,
                    -- The relation is the parent's signed decision: an edge
                    -- derived from a `child_thread_spawned` event is `follow`
                    -- or `spawned`, whatever the child's chain; a chain
                    -- successor is `continued` only when the parent signed
                    -- `thread_continued`. The verifier proves each label
                    -- against the signed event and refuses an edge with none.
                    CASE
                        WHEN MAX(CASE WHEN e.source_event_hash IS NOT NULL
                                       AND e.spawn_reason = 'follow' THEN 1 ELSE 0 END) = 1
                            THEN 'follow'
                        WHEN MAX(CASE WHEN e.source_event_hash IS NOT NULL THEN 1 ELSE 0 END) = 1
                            THEN 'spawned'
                        WHEN MAX(
                            CASE WHEN child.upstream_thread_id = e.parent_thread_id THEN 1 ELSE 0 END
                        ) = 1
                            AND EXISTS (
                                SELECT 1 FROM events continued
                                WHERE continued.thread_id = e.parent_thread_id
                                  AND continued.event_type = 'thread_continued'
                            )
                            THEN 'continued'
                        WHEN MAX(CASE WHEN e.spawn_reason = 'follow' THEN 1 ELSE 0 END) = 1
                            THEN 'follow'
                        ELSE 'spawned'
                    END,
                    MIN(COALESCE(NULLIF(e.created_at, ''), child.created_at))
                FROM thread_edges e
                JOIN threads child ON child.thread_id = e.child_thread_id
                GROUP BY e.parent_thread_id, e.child_thread_id
            ),
            ancestors(thread_id, depth, path) AS (
                SELECT ?1, 0, ',' || ?1 || ','
                WHERE EXISTS (SELECT 1 FROM threads WHERE thread_id = ?1)
                UNION ALL
                SELECT e.parent_thread_id,
                       a.depth + 1,
                       a.path || e.parent_thread_id || ','
                FROM ancestors a
                JOIN edges e ON e.child_thread_id = a.thread_id
                WHERE a.depth < ?2
                  AND instr(a.path, ',' || e.parent_thread_id || ',') = 0
            ),
            root(thread_id) AS (
                SELECT thread_id
                FROM ancestors
                ORDER BY depth DESC, thread_id
                LIMIT 1
            ),
            walk(thread_id, parent_thread_id, relation, depth, path, sort_path) AS (
                SELECT root.thread_id,
                       NULL,
                       'root',
                       0,
                       ',' || root.thread_id || ',',
                       (SELECT created_at FROM threads WHERE thread_id = root.thread_id)
                           || ':' || root.thread_id
                FROM root
                UNION ALL
                SELECT e.child_thread_id,
                       e.parent_thread_id,
                       e.relation,
                       w.depth + 1,
                       w.path || e.child_thread_id || ',',
                       w.sort_path || '/' || e.created_at || ':' || e.child_thread_id
                FROM walk w
                JOIN edges e ON e.parent_thread_id = w.thread_id
                WHERE w.depth < ?2
                  AND instr(w.path, ',' || e.child_thread_id || ',') = 0
            )
            SELECT
                t.thread_id, t.chain_root_id, t.kind, t.status,
                t.item_ref, t.executor_ref, t.launch_mode,
                t.current_site_id, t.origin_site_id, t.upstream_thread_id,
                t.requested_by, t.project_root, t.project_authority_json,
                t.admitted_launch_capsule_hash,
                t.base_project_snapshot_hash, t.result_project_snapshot_hash, t.result_workspace_output_capture_hash,
                t.captured_history_policy_json,
                t.created_at, t.updated_at, t.started_at, t.finished_at,
                walk.parent_thread_id AS tree_parent_thread_id,
                walk.relation AS tree_relation,
                walk.depth AS tree_depth,
                EXISTS (
                    SELECT 1 FROM edges child_edge
                    WHERE child_edge.parent_thread_id = walk.thread_id
                ) AS tree_has_children
            FROM walk
            JOIN threads t ON t.thread_id = walk.thread_id
            ORDER BY walk.sort_path
            LIMIT ?3
        "#;
        let max_depth = i64::try_from(max_depth).context("execution tree depth is too large")?;
        let row_limit = i64::try_from(row_limit).context("execution tree row limit is too large")?;
        let mut stmt = connection
            .prepare(sql)
            .context("prepare execution_tree")?;
        let rows = stmt
            .query_map(
                rusqlite::params![selected_thread_id, max_depth, row_limit],
                ExecutionTreeRow::from_row,
            )
            .context("query execution_tree")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("read execution_tree rows")
    })
}

/// How many events of each type are stored for one thread. A single grouped
/// count: it needs no bound, so it cannot answer partially.
pub fn count_thread_events_by_type(
    db: &ProjectionDb,
    chain_root_id: &str,
    thread_id: &str,
) -> anyhow::Result<std::collections::BTreeMap<String, u64>> {
    db.with_sql(|connection| {
        let mut statement = connection
            .prepare(
                "SELECT event_type, COUNT(*) FROM events \
                 WHERE chain_root_id = ?1 AND thread_id = ?2 GROUP BY event_type",
            )
            .context("prepare count_thread_events_by_type")?;
        let rows = statement
            .query_map(rusqlite::params![chain_root_id, thread_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .context("query count_thread_events_by_type")?;
        let mut counts = std::collections::BTreeMap::new();
        for row in rows {
            let (event_type, count) = row.context("read count_thread_events_by_type row")?;
            counts.insert(
                event_type,
                u64::try_from(count).context("event count is negative")?,
            );
        }
        Ok(counts)
    })
}

/// One stored event placed in time: its type, its stamp and the `approval_id`
/// string its payload carries, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventStamp {
    pub event_type: String,
    /// The event's `YYYY-MM-DDTHH:MM:SSZ` stamp, whole seconds.
    pub ts: String,
    pub approval_id: Option<String>,
}

/// The stored events of one thread whose type is one of `event_types`, oldest
/// first. The payload is not returned: only its `approval_id` string is read.
/// A payload without a string `approval_id` reads as `None`.
pub fn thread_event_stamps(
    db: &ProjectionDb,
    chain_root_id: &str,
    thread_id: &str,
    event_types: &[&str],
) -> anyhow::Result<Vec<EventStamp>> {
    if event_types.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = (0..event_types.len())
        .map(|index| format!("?{}", index + 3))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT event_type, ts, payload \
         FROM events WHERE chain_root_id = ?1 AND thread_id = ?2 \
         AND event_type IN ({placeholders}) ORDER BY chain_seq"
    );
    db.with_sql(|connection| {
        let mut statement = connection
            .prepare(&sql)
            .context("prepare thread_event_stamps")?;
        let mut arguments: Vec<&str> = vec![chain_root_id, thread_id];
        arguments.extend(event_types.iter().copied());
        let rows = statement
            .query_map(rusqlite::params_from_iter(arguments), |row| {
                let payload: Vec<u8> = row.get(2)?;
                Ok(EventStamp {
                    event_type: row.get(0)?,
                    ts: row.get(1)?,
                    approval_id: serde_json::from_slice::<serde_json::Value>(&payload)
                        .ok()
                        .and_then(|value| {
                            value
                                .get("approval_id")
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                        }),
                })
            })
            .context("query thread_event_stamps")?;
        let mut stamps = Vec::new();
        for row in rows {
            stamps.push(row.context("read thread_event_stamps row")?);
        }
        Ok(stamps)
    })
}

pub fn replay_events(
    db: &ProjectionDb,
    chain_root_id: &str,
    thread_id: Option<&str>,
    after_seq: Option<i64>,
    limit: usize,
) -> anyhow::Result<Vec<EventRow>> {
    db.with_sql(|connection| {
        let mut sql = String::from(
            "SELECT event_id, event_hash, chain_root_id, chain_seq, thread_id, thread_seq, \
                    event_type, durability, ts, prev_chain_event_hash, \
                    prev_thread_event_hash, payload \
             FROM events WHERE chain_root_id = ?",
        );
        let mut params: Vec<Box<dyn rusqlite::types::ToSql>> =
            vec![Box::new(chain_root_id.to_string())];

        if let Some(tid) = thread_id {
            sql.push_str(" AND thread_id = ?");
            params.push(Box::new(tid.to_string()));
        }
        if let Some(seq) = after_seq {
            sql.push_str(" AND chain_seq > ?");
            params.push(Box::new(seq));
        }

        sql.push_str(" ORDER BY chain_seq LIMIT ?");
        let sql_limit = i64::try_from(limit).context("replay_events limit exceeds SQLite i64")?;
        params.push(Box::new(sql_limit));

        let mut stmt = connection.prepare(&sql).context("prepare replay_events")?;

        let param_refs: Vec<&dyn rusqlite::types::ToSql> =
            params.iter().map(|p| p.as_ref()).collect();
        let rows = stmt
            .query_map(param_refs.as_slice(), EventRow::from_row)
            .context("query replay_events")?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    })
}

/// Replay a bounded page without materializing an unbounded event history.
///
/// The byte budget is a conservative upper bound for serialized response
/// records, including escaped metadata strings and JSON payload bytes. One
/// extra capped row may be inspected to determine whether another page exists.
pub fn replay_events_bounded(
    db: &ProjectionDb,
    chain_root_id: &str,
    thread_id: Option<&str>,
    after_seq: Option<i64>,
    limit: usize,
    max_serialized_bytes: usize,
) -> anyhow::Result<ReplayEventRowsPage> {
    replay_events_of_types_bounded(
        db,
        chain_root_id,
        thread_id,
        after_seq,
        limit,
        max_serialized_bytes,
        None,
    )
}

/// [`replay_events_bounded`] limited to events whose type is one of
/// `event_types` (`None` keeps every type). The limit and the byte budget
/// count only the matching events, and the page's `has_more` refers to them.
pub fn replay_events_of_types_bounded(
    db: &ProjectionDb,
    chain_root_id: &str,
    thread_id: Option<&str>,
    after_seq: Option<i64>,
    limit: usize,
    max_serialized_bytes: usize,
    event_types: Option<&[String]>,
) -> anyhow::Result<ReplayEventRowsPage> {
    replay_events_range_bounded(
        db,
        chain_root_id,
        thread_id,
        after_seq,
        None,
        limit,
        max_serialized_bytes,
        false,
        event_types,
    )
}

/// Replay a bounded chain prefix ending at an exact durable chain sequence.
///
/// Unlike client-side truncation, the upper bound is part of the SQL query so
/// a historical cut never materializes events beyond its claimed frontier.
pub fn replay_events_through_bounded(
    db: &ProjectionDb,
    chain_root_id: &str,
    thread_id: Option<&str>,
    after_seq: Option<i64>,
    through_seq: i64,
    limit: usize,
    max_serialized_bytes: usize,
) -> anyhow::Result<ReplayEventRowsPage> {
    replay_events_range_bounded(
        db,
        chain_root_id,
        thread_id,
        after_seq,
        Some(through_seq),
        limit,
        max_serialized_bytes,
        false,
        None,
    )
}

/// Locate the most recent bounded page for one execution thread, optionally
/// ending at a chain cut. Rows are returned in chronological order; `has_more`
/// means older rows were not included. The caller must authenticate every
/// locator against canonical signed content.
pub fn recent_thread_events_bounded(
    db: &ProjectionDb,
    chain_root_id: &str,
    thread_id: &str,
    through_seq: Option<i64>,
    limit: usize,
    max_serialized_bytes: usize,
) -> anyhow::Result<ReplayEventRowsPage> {
    replay_events_range_bounded(
        db,
        chain_root_id,
        Some(thread_id),
        None,
        through_seq,
        limit,
        max_serialized_bytes,
        true,
        None,
    )
}

fn replay_events_range_bounded(
    db: &ProjectionDb,
    chain_root_id: &str,
    thread_id: Option<&str>,
    after_seq: Option<i64>,
    through_seq: Option<i64>,
    limit: usize,
    max_serialized_bytes: usize,
    newest_first: bool,
    event_types: Option<&[String]>,
) -> anyhow::Result<ReplayEventRowsPage> {
    db.with_sql(|connection| {
        if limit == 0 {
            anyhow::bail!("replay_events_bounded limit must be greater than zero");
        }
        if max_serialized_bytes == 0 {
            anyhow::bail!("replay_events_bounded byte budget must be greater than zero");
        }

        // Returning NULL for an oversized legacy payload lets us reject it before
        // rusqlite allocates the BLOB. Current writers cannot create such a row
        // because the complete ThreadEvent object has the same or smaller ceiling.
        let mut sql = String::from(
            "SELECT event_id, event_hash, chain_root_id, chain_seq, thread_id, thread_seq, \
                    event_type, durability, ts, prev_chain_event_hash, \
                    prev_thread_event_hash, \
                    CASE WHEN length(payload) <= ? THEN payload ELSE NULL END AS payload, \
                    length(payload) AS payload_bytes \
             FROM events WHERE chain_root_id = ?",
        );
        let max_event_payload_bytes = crate::objects::MAX_THREAD_EVENT_SERIALIZED_BYTES;
        let sql_max_event_payload_bytes = i64::try_from(max_event_payload_bytes)
            .context("thread event byte limit exceeds SQLite i64")?;
        let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = vec![
            Box::new(sql_max_event_payload_bytes),
            Box::new(chain_root_id.to_string()),
        ];

        if let Some(tid) = thread_id {
            sql.push_str(" AND thread_id = ?");
            params.push(Box::new(tid.to_string()));
        }
        if let Some(seq) = after_seq {
            sql.push_str(" AND chain_seq > ?");
            params.push(Box::new(seq));
        }
        if let Some(seq) = through_seq {
            sql.push_str(" AND chain_seq <= ?");
            params.push(Box::new(seq));
        }
        if let Some(event_types) = event_types {
            if event_types.is_empty() {
                anyhow::bail!("replay_events_bounded event type filter must not be empty");
            }
            sql.push_str(" AND event_type IN (");
            for (index, event_type) in event_types.iter().enumerate() {
                sql.push_str(if index == 0 { "?" } else { ", ?" });
                params.push(Box::new(event_type.clone()));
            }
            sql.push(')');
        }

        sql.push_str(if newest_first {
            " ORDER BY chain_seq DESC LIMIT ?"
        } else {
            " ORDER BY chain_seq LIMIT ?"
        });
        let query_limit = limit
            .checked_add(1)
            .context("replay_events_bounded limit overflow")?;
        let sql_limit =
            i64::try_from(query_limit).context("replay_events_bounded limit exceeds SQLite i64")?;
        params.push(Box::new(sql_limit));

        let mut stmt = connection
            .prepare(&sql)
            .context("prepare replay_events_bounded")?;
        let param_refs: Vec<&dyn rusqlite::types::ToSql> =
            params.iter().map(|p| p.as_ref()).collect();
        let mut query_rows = stmt
            .query(param_refs.as_slice())
            .context("query replay_events_bounded")?;

        let mut rows = Vec::with_capacity(limit.min(64));
        let mut serialized_bytes = 0usize;
        let mut has_more = false;
        while let Some(row) = query_rows
            .next()
            .context("read replay_events_bounded row")?
        {
            if rows.len() == limit {
                has_more = true;
                break;
            }

            let payload_bytes_i64: i64 = row
                .get("payload_bytes")
                .context("read replay event payload byte count")?;
            let payload_bytes = usize::try_from(payload_bytes_i64)
                .context("replay event payload has invalid byte count")?;
            if payload_bytes > max_event_payload_bytes {
                anyhow::bail!(
                    "replay event payload is {} bytes (max {})",
                    payload_bytes,
                    max_event_payload_bytes
                );
            }

            let event = EventRow::from_row(row).context("decode replay_events_bounded row")?;
            let event_bytes = event.replay_serialized_size_upper_bound()?;
            let next_serialized_bytes = serialized_bytes
                .checked_add(event_bytes)
                .context("replay page serialized byte count overflow")?;
            if next_serialized_bytes > max_serialized_bytes {
                if rows.is_empty() {
                    anyhow::bail!(
                        "single replay event requires {} serialized bytes (page budget {})",
                        event_bytes,
                        max_serialized_bytes
                    );
                }
                has_more = true;
                break;
            }

            serialized_bytes = next_serialized_bytes;
            rows.push(event);
        }

        if newest_first {
            rows.reverse();
        }
        Ok(ReplayEventRowsPage { rows, has_more })
    })
}

/// Return source-authoritative navigation around one event in a single braid.
/// No timestamp participates in this ordering.
pub fn chain_event_navigation(
    db: &ProjectionDb,
    chain_root_id: &str,
    chain_seq: i64,
) -> anyhow::Result<ChainEventNavigationRows> {
    fn read(
        db: &ProjectionDb,
        sql: &str,
        chain_root_id: &str,
        chain_seq: Option<i64>,
    ) -> anyhow::Result<Option<ChainEventRefRow>> {
        db.with_sql(|connection| {
            let map = |row: &rusqlite::Row<'_>| {
                Ok(ChainEventRefRow {
                    chain_root_id: row.get(0)?,
                    chain_seq: row.get(1)?,
                    event_hash: row.get(2)?,
                    thread_id: row.get(3)?,
                })
            };
            match chain_seq {
                Some(chain_seq) => connection
                    .query_row(sql, rusqlite::params![chain_root_id, chain_seq], map)
                    .optional()
                    .context("query chain event navigation"),
                None => connection
                    .query_row(sql, [chain_root_id], map)
                    .optional()
                    .context("query chain event live head"),
            }
        })
    }

    Ok(ChainEventNavigationRows {
        previous: read(
            db,
            "SELECT chain_root_id, chain_seq, event_hash, thread_id FROM events \
             WHERE chain_root_id = ? AND chain_seq < ? ORDER BY chain_seq DESC LIMIT 1",
            chain_root_id,
            Some(chain_seq),
        )?,
        current: read(
            db,
            "SELECT chain_root_id, chain_seq, event_hash, thread_id FROM events \
             WHERE chain_root_id = ? AND chain_seq = ? LIMIT 1",
            chain_root_id,
            Some(chain_seq),
        )?,
        next: read(
            db,
            "SELECT chain_root_id, chain_seq, event_hash, thread_id FROM events \
             WHERE chain_root_id = ? AND chain_seq > ? ORDER BY chain_seq LIMIT 1",
            chain_root_id,
            Some(chain_seq),
        )?,
        live_head: read(
            db,
            "SELECT chain_root_id, chain_seq, event_hash, thread_id FROM events \
             WHERE chain_root_id = ? ORDER BY chain_seq DESC LIMIT 1",
            chain_root_id,
            None,
        )?,
    })
}

/// The chain's highest-`chain_seq` projected event: the chain's head as the
/// projection holds it. `None` when the chain has no projected event.
pub fn chain_live_head(
    db: &ProjectionDb,
    chain_root_id: &str,
) -> anyhow::Result<Option<ChainEventRefRow>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT chain_root_id, chain_seq, event_hash, thread_id FROM events \
                 WHERE chain_root_id = ? ORDER BY chain_seq DESC LIMIT 1",
                [chain_root_id],
                |row| {
                    Ok(ChainEventRefRow {
                        chain_root_id: row.get(0)?,
                        chain_seq: row.get(1)?,
                        event_hash: row.get(2)?,
                        thread_id: row.get(3)?,
                    })
                },
            )
            .optional()
            .context("query chain_live_head")
    })
}

/// The projected `child_thread_spawned` event in which `parent_thread_id`
/// named `child_thread_id`, located through the edge that event derived (an
/// edge derived from `upstream_thread_id` alone has no source event and does
/// not count). `None` when no such event was projected. The earliest such
/// event when the parent's history names the child more than once.
pub fn thread_spawn_event(
    db: &ProjectionDb,
    parent_thread_id: &str,
    child_thread_id: &str,
) -> anyhow::Result<Option<ChainEventRefRow>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT ev.chain_root_id, ev.chain_seq, ev.event_hash, ev.thread_id \
                 FROM thread_edges e JOIN events ev ON ev.event_hash = e.source_event_hash \
                 WHERE e.parent_thread_id = ?1 AND e.child_thread_id = ?2 \
                   AND ev.thread_id = ?1 AND ev.event_type = 'child_thread_spawned' \
                 ORDER BY ev.chain_seq LIMIT 1",
                rusqlite::params![parent_thread_id, child_thread_id],
                |row| {
                    Ok(ChainEventRefRow {
                        chain_root_id: row.get(0)?,
                        chain_seq: row.get(1)?,
                        event_hash: row.get(2)?,
                        thread_id: row.get(3)?,
                    })
                },
            )
            .optional()
            .context("query thread_spawn_event")
    })
}

/// The thread that owns the chain's highest-`chain_seq` event — the thread a
/// live tail should currently follow. `chain_seq` is monotonic within a chain,
/// so this is collision-free (unlike ordering threads by `created_at`).
/// Returns `None` when the chain has no events yet.
pub fn chain_head_thread(db: &ProjectionDb, chain_root_id: &str) -> anyhow::Result<Option<String>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT thread_id FROM events WHERE chain_root_id = ? \
                 ORDER BY chain_seq DESC LIMIT 1",
                [chain_root_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .context("query chain_head_thread")
    })
}

/// The continuation successor of `thread_id`, if one exists. Reads the
/// `thread_continued` event payload (`{ successor_thread_id, reason }`) written
/// in the same transaction that creates the successor. Authoritative — unlike
/// `thread_edges`, whose `upstream_thread_id`-derived edges do not distinguish a
/// continuation successor from a compose-context child. Returns `None` for a
/// thread that has not been continued.
pub fn continuation_successor(
    db: &ProjectionDb,
    thread_id: &str,
) -> anyhow::Result<Option<String>> {
    db.with_sql(|connection| {
        let payload: Option<Vec<u8>> = connection
            .query_row(
                "SELECT payload FROM events \
                 WHERE thread_id = ? AND event_type = 'thread_continued' \
                 ORDER BY chain_seq DESC LIMIT 1",
                [thread_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .context("query continuation_successor")?;
        let Some(bytes) = payload else {
            return Ok(None);
        };
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).context("parse thread_continued payload")?;
        Ok(value
            .get("successor_thread_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()))
    })
}

/// Raw batch counterpart to [`continuation_successor`]. JSON decoding is left
/// to the caller so it can happen after releasing an outer store lock.
pub fn continuation_successor_payloads(
    db: &ProjectionDb,
    thread_ids: &[String],
    max_items: usize,
    max_payload_bytes: usize,
    max_total_bytes: usize,
) -> anyhow::Result<HashMap<String, Vec<u8>>> {
    latest_event_payloads_bounded(
        db,
        thread_ids,
        crate::event_types::THREAD_CONTINUED,
        max_items,
        max_payload_bytes,
        max_total_bytes,
    )
}

/// Load bounded terminal-error previews for a thread-list page.
///
/// SQLite applies the size guard before returning text, so one pathological
/// terminal payload cannot make a lightweight dashboard poll allocate the full
/// result. Oversized errors receive a stable inspect hint instead.
pub fn thread_result_error_previews(
    db: &ProjectionDb,
    thread_ids: &[String],
    max_items: usize,
    max_error_bytes: usize,
) -> anyhow::Result<HashMap<String, String>> {
    db.with_sql(|connection| {
        if thread_ids.is_empty() {
            return Ok(HashMap::new());
        }
        if thread_ids.len() > max_items {
            anyhow::bail!(
                "thread error preview requested {} threads; maximum is {max_items}",
                thread_ids.len()
            );
        }
        let sql_max = i64::try_from(max_error_bytes)
            .context("thread error preview byte maximum exceeds SQLite i64")?;
        let mut previews = HashMap::new();
        for batch in thread_ids.chunks(THREAD_ID_QUERY_BATCH) {
            let placeholders = std::iter::repeat_n("?", batch.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT thread_id, CASE \
                     WHEN length(CAST(error AS BLOB)) <= ? THEN error \
                     ELSE '\"terminal error exceeds list preview limit; inspect thread for full error\"' \
                 END \
                 FROM thread_results \
                 WHERE error IS NOT NULL AND thread_id IN ({placeholders})"
            );
            let mut params = Vec::with_capacity(batch.len() + 1);
            params.push(rusqlite::types::Value::Integer(sql_max));
            params.extend(batch.iter().cloned().map(rusqlite::types::Value::Text));
            let mut stmt = connection
                .prepare(&sql)
                .context("prepare bounded thread error previews")?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .context("query bounded thread error previews")?;
            for row in rows {
                let (thread_id, error) = row.context("read bounded thread error preview")?;
                previews.insert(thread_id, error);
            }
        }
        Ok(previews)
    })
}

/// Return the latest payload of one event type for each selected thread.
/// Aggregate/count-only queries prove the full page fits before a second pass
/// selects any BLOB. The guarded CASE remains a defense against drift or a
/// malformed projection outside the daemon's serialized state-store lock.
fn latest_event_payloads_bounded(
    db: &ProjectionDb,
    thread_ids: &[String],
    event_type: &str,
    max_items: usize,
    max_payload_bytes: usize,
    max_total_bytes: usize,
) -> anyhow::Result<HashMap<String, Vec<u8>>> {
    db.with_sql(|connection| {
        if thread_ids.is_empty() {
            return Ok(HashMap::new());
        }
        if max_items == 0 {
            anyhow::bail!("latest event payload item budget must be positive");
        }

        let mut total_items = 0usize;
        let mut total_bytes = 0usize;
        for batch in thread_ids.chunks(THREAD_ID_QUERY_BATCH) {
            let placeholders = std::iter::repeat_n("?", batch.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT COUNT(*), COALESCE(SUM(length(e.payload)), 0), \
                        COALESCE(MAX(length(e.payload)), 0) \
                 FROM events e INNER JOIN ( \
                     SELECT thread_id, MAX(thread_seq) AS thread_seq FROM events \
                     WHERE event_type = ? AND thread_id IN ({placeholders}) \
                     GROUP BY thread_id \
                 ) latest ON latest.thread_id = e.thread_id \
                         AND latest.thread_seq = e.thread_seq \
                 WHERE e.event_type = ?"
            );
            let mut params = Vec::with_capacity(batch.len() + 2);
            params.push(rusqlite::types::Value::Text(event_type.to_string()));
            params.extend(batch.iter().cloned().map(rusqlite::types::Value::Text));
            params.push(rusqlite::types::Value::Text(event_type.to_string()));
            let (items, bytes, largest): (i64, i64, i64) =
                connection
                    .query_row(&sql, rusqlite::params_from_iter(params.iter()), |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                    })?;
            let items = usize::try_from(items).context("latest event payload count is invalid")?;
            let bytes = usize::try_from(bytes).context("latest event payload total is invalid")?;
            let largest = usize::try_from(largest).context("latest event payload length is invalid")?;
            if largest > max_payload_bytes {
                anyhow::bail!(
                    "latest {event_type} payload is {largest} bytes; maximum is {max_payload_bytes}"
                );
            }
            total_items = total_items
                .checked_add(items)
                .context("latest event payload count overflow")?;
            total_bytes = total_bytes
                .checked_add(bytes)
                .context("latest event payload byte total overflow")?;
            if total_items > max_items {
                anyhow::bail!(
                    "latest {event_type} payloads contain {total_items} items; maximum is {max_items}"
                );
            }
            if total_bytes > max_total_bytes {
                anyhow::bail!(
                    "latest {event_type} payloads total {total_bytes} bytes; maximum is {max_total_bytes}"
                );
            }
        }

        let mut payloads = HashMap::with_capacity(total_items);
        for batch in thread_ids.chunks(THREAD_ID_QUERY_BATCH) {
            let placeholders = std::iter::repeat_n("?", batch.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT e.thread_id, \
                        CASE WHEN length(e.payload) <= ? THEN e.payload ELSE NULL END, \
                        length(e.payload) \
                 FROM events e INNER JOIN ( \
                     SELECT thread_id, MAX(thread_seq) AS thread_seq FROM events \
                     WHERE event_type = ? AND thread_id IN ({placeholders}) \
                     GROUP BY thread_id \
                 ) latest ON latest.thread_id = e.thread_id \
                         AND latest.thread_seq = e.thread_seq \
                 WHERE e.event_type = ?"
            );
            let mut params = Vec::with_capacity(batch.len() + 3);
            params.push(rusqlite::types::Value::Integer(
                i64::try_from(max_payload_bytes).unwrap_or(i64::MAX),
            ));
            params.push(rusqlite::types::Value::Text(event_type.to_string()));
            params.extend(batch.iter().cloned().map(rusqlite::types::Value::Text));
            params.push(rusqlite::types::Value::Text(event_type.to_string()));
            let mut stmt = connection
                .prepare(&sql)
                .context("prepare bounded latest event payloads")?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<Vec<u8>>>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .context("query bounded latest event payloads")?;
            for row in rows {
                let (thread_id, payload, payload_len) =
                    row.context("read bounded latest event payload row")?;
                let payload_len = usize::try_from(payload_len)
                    .context("latest event payload has an invalid length")?;
                if payload_len > max_payload_bytes {
                    anyhow::bail!(
                        "latest {event_type} payload is {payload_len} bytes; maximum is {max_payload_bytes}"
                    );
                }
                let payload = payload.ok_or_else(|| {
                    anyhow::anyhow!("bounded latest {event_type} payload unexpectedly returned NULL")
                })?;
                payloads.insert(thread_id, payload);
            }
        }
        Ok(payloads)
    })
}

/// The `successor_request_fingerprint` recorded in the source's `thread_continued`
/// payload, if any. Used to dedup operator double-submits: a follow-up whose
/// fingerprint matches the recorded one resolves to the existing successor; a
/// different fingerprint is a conflict. `None` when the source is not continued,
/// or when its successor predates fingerprinting (e.g. a machine continuation,
/// which records no operator fingerprint).
pub fn continuation_fingerprint(
    db: &ProjectionDb,
    thread_id: &str,
) -> anyhow::Result<Option<String>> {
    db.with_sql(|connection| {
        let payload: Option<Vec<u8>> = connection
            .query_row(
                "SELECT payload FROM events \
                 WHERE thread_id = ? AND event_type = 'thread_continued' \
                 ORDER BY chain_seq DESC LIMIT 1",
                [thread_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .context("query continuation_fingerprint")?;
        let Some(bytes) = payload else {
            return Ok(None);
        };
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).context("parse thread_continued payload")?;
        Ok(value
            .get("successor_request_fingerprint")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()))
    })
}

/// # Follow lineage: the two projected edge kinds
///
/// A graph `follow:` relationship spans two distinct lineage links. Both are
/// recorded in the projection, but from different durable events:
///
/// 1. **Parent → resume-successor (within-chain, projected).** When a followed
///    child terminates, the suspended parent is resumed by minting a successor
///    in the SAME chain (`upstream_thread_id = parent`, same `chain_root_id`).
///    `project_thread_snapshot` derives a `thread_edges` row for it
///    (`spawn_reason = 'spawned'`), and the `thread_continued` payload carries
///    [`ContinuationReasonMarker::GraphFollowResume`] as its `reason` — that
///    marker (read via [`continuation_edge`]) is the discriminator that tells a
///    follow-resume successor from an ordinary segment-cut continuation.
///
/// 2. **Parent → followed child chain root (cross-chain, projected).** The
///    followed child is spawned as a FRESH ROOT — its own `chain_root_id`, no
///    `upstream_thread_id` — so the executor emits `child_thread_spawned` on the
///    parent braid with `spawn_reason = 'follow'`. Event projection derives the
///    cross-chain edge exactly like an ordinary graph dispatch. The runtime DB
///    child link remains a separate operational copy for stop cascading.
///
/// Daemon-owned markers stored as the `reason` on a `thread_continued` edge.
/// Centralizes the wire value so it is not a scattered string literal a runtime
/// could typo or spoof. Machine continuations carry a free-form *log* reason
/// (e.g. `turn_limit`); only this OPERATOR marker is daemon-reserved, and even
/// then the request fingerprint is what actually proves an operator edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuationReasonMarker {
    /// An operator follow-up (the explicit-user-turn path).
    OperatorFollowUp,
    /// A parent resuming after a followed child chain terminates. Daemon-written
    /// only — runtime-facing continuation paths scrub all reserved markers — so
    /// it needs no fingerprint to be trusted.
    GraphFollowResume,
}

impl ContinuationReasonMarker {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OperatorFollowUp => "operator_follow_up",
            Self::GraphFollowResume => "graph_follow_resume",
        }
    }

    /// Parse a reserved marker string; `None` for anything caller-supplied
    /// (deliberately not `std::str::FromStr` — absence is the common case).
    pub fn parse_marker(value: &str) -> Option<Self> {
        match value {
            "operator_follow_up" => Some(Self::OperatorFollowUp),
            "graph_follow_resume" => Some(Self::GraphFollowResume),
            _ => None,
        }
    }

    /// Whether `value` is any daemon-reserved marker. Runtime-facing continuation
    /// paths scrub these from caller-supplied reasons so a runtime cannot forge
    /// an operator reset or a depth-exempt follow edge.
    pub fn is_reserved_str(value: &str) -> bool {
        Self::parse_marker(value).is_some()
    }
}

/// `(successor_thread_id, reason, request_fingerprint)` — the tuple
/// [`continuation_edge`] yields.
pub type ContinuationEdge = (String, Option<String>, Option<String>);

/// The continuation EDGE on a source's `thread_continued` payload, if any:
/// `(successor_thread_id, reason, request_fingerprint)`. The fingerprint is
/// present only on OPERATOR follow-ups (`create_or_get_continuation` records it);
/// a machine continuation never does, so it cannot spoof the operator marker by
/// passing `reason == "operator_follow_up"`. Returns `None` when there is no
/// `thread_continued` event or its payload names no successor.
pub fn continuation_edge(
    db: &ProjectionDb,
    thread_id: &str,
) -> anyhow::Result<Option<ContinuationEdge>> {
    db.with_sql(|connection| {
        let payload: Option<Vec<u8>> = connection
            .query_row(
                "SELECT payload FROM events \
                 WHERE thread_id = ? AND event_type = 'thread_continued' \
                 ORDER BY chain_seq DESC LIMIT 1",
                [thread_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .context("query continuation_edge")?;
        let Some(bytes) = payload else {
            return Ok(None);
        };
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).context("parse thread_continued payload")?;
        let Some(successor) = value
            .get("successor_thread_id")
            .and_then(|v| v.as_str())
            .map(str::to_string)
        else {
            return Ok(None);
        };
        let reason = value
            .get("reason")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let fingerprint = value
            .get("successor_request_fingerprint")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        Ok(Some((successor, reason, fingerprint)))
    })
}

/// Count CONSECUTIVE MACHINE continuations ending at `thread_id`, walking
/// `upstream_thread_id`. Each hop counts ONLY if it is a VERIFIED machine
/// continuation edge:
///
/// - the `upstream` actually has a `thread_continued` edge whose
///   `successor_thread_id` IS the current thread — a bare `upstream_thread_id`
///   from a non-continuation parent/child relationship (e.g. a compose-context
///   child) is not a continuation and stops the walk; and
/// - it is not an OPERATOR follow-up — an operator link is `reason ==
///   "operator_follow_up"` AND carries the operator-only request fingerprint, so
///   a machine continuation cannot reset the cap by spoofing the reason. An
///   operator follow-up RESETS the count (a long operator conversation is never
///   capped).
///
/// Stops at `cap`, an operator link, a non-continuation edge, or the chain root —
/// O(min(actual_depth, cap)) lookups. Bounds the length of an autonomous run.
pub fn consecutive_machine_continuation_depth(
    db: &ProjectionDb,
    thread_id: &str,
    cap: u32,
) -> anyhow::Result<u32> {
    let mut count = 0u32;
    let mut current = thread_id.to_string();
    while count < cap {
        let Some(row) = get_thread(db, &current)? else {
            break;
        };
        let Some(upstream) = row.upstream_thread_id else {
            break; // chain root
        };
        // The edge that created `current` lives on `upstream`'s thread_continued.
        let Some((successor, reason, fingerprint)) = continuation_edge(db, &upstream)? else {
            break; // upstream has no continuation edge — `current`'s upstream link
            // is not a continuation (e.g. a compose-context child)
        };
        if successor != current {
            break; // upstream continued to a DIFFERENT thread — not this one
        }
        if reason.as_deref() == Some(ContinuationReasonMarker::OperatorFollowUp.as_str())
            && fingerprint.is_some()
        {
            break; // VERIFIED operator link resets the autonomous run
        }
        if reason.as_deref() == Some(ContinuationReasonMarker::GraphFollowResume.as_str()) {
            break; // graph follow-resume edge (daemon-only marker) — structural
            // progress, not an autonomous segment-cut; resets the run
        }
        count += 1; // verified machine continuation link
        current = upstream;
    }
    Ok(count)
}

pub fn latest_thread_events(
    db: &ProjectionDb,
    thread_id: &str,
    limit: usize,
) -> anyhow::Result<Vec<EventRow>> {
    db.with_sql(|connection| {
        let mut stmt = connection
            .prepare(
                "SELECT event_id, event_hash, chain_root_id, chain_seq, thread_id, thread_seq, \
                    event_type, durability, ts, prev_chain_event_hash, \
                    prev_thread_event_hash, payload \
             FROM events WHERE thread_id = ? ORDER BY chain_seq DESC LIMIT ?",
            )
            .context("prepare latest_thread_events")?;
        let rows = stmt
            .query_map((thread_id, limit as i64), EventRow::from_row)
            .context("query latest_thread_events")?;
        let mut events: Vec<EventRow> = rows.filter_map(|r| r.ok()).collect();
        events.reverse();
        Ok(events)
    })
}

/// Return the newest event of one exact type on a thread. The event chain is
/// authoritative; this indexed projection is only the bounded lookup path.
pub fn latest_thread_event_by_type(
    db: &ProjectionDb,
    thread_id: &str,
    event_type: &str,
) -> anyhow::Result<Option<EventRow>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT event_id, event_hash, chain_root_id, chain_seq, thread_id, thread_seq, \
                        event_type, durability, ts, prev_chain_event_hash, \
                        prev_thread_event_hash, payload \
                 FROM events \
                 WHERE thread_id = ?1 AND event_type = ?2 \
                 ORDER BY thread_seq DESC LIMIT 1",
                rusqlite::params![thread_id, event_type],
                EventRow::from_row,
            )
            .optional()
            .context("query latest thread event by type")
    })
}

pub fn latest_thread_event_by_type_prefix(
    db: &ProjectionDb,
    thread_id: &str,
    event_type_prefix: &str,
) -> anyhow::Result<Option<EventRow>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT event_id, event_hash, chain_root_id, chain_seq, thread_id, thread_seq, \
                        event_type, durability, ts, prev_chain_event_hash, \
                        prev_thread_event_hash, payload \
                 FROM events \
                 WHERE thread_id = ?1 AND substr(event_type, 1, length(?2)) = ?2 \
                 ORDER BY thread_seq DESC LIMIT 1",
                rusqlite::params![thread_id, event_type_prefix],
                EventRow::from_row,
            )
            .optional()
            .context("query latest thread event by type prefix")
    })
}

/// Look up at most three operation-addressed control events. Single-receipt
/// owners still refuse more than one; two-transition owners can detect an
/// excess third record instead of silently hiding a contradictory history.
pub fn thread_events_by_type_operation_id(
    db: &ProjectionDb,
    thread_id: &str,
    event_type: &str,
    operation_id: &str,
) -> anyhow::Result<Vec<EventRow>> {
    db.with_sql(|connection| {
        let mut stmt = connection
            .prepare(
                "SELECT e.event_id, e.event_hash, e.chain_root_id, e.chain_seq, e.thread_id, \
                        e.thread_seq, e.event_type, e.durability, e.ts, \
                        e.prev_chain_event_hash, e.prev_thread_event_hash, e.payload \
                 FROM event_operation_index AS operation \
                 JOIN events AS e ON e.event_hash = operation.event_hash \
                 WHERE operation.thread_id = ?1 AND operation.event_type = ?2 \
                   AND operation.operation_id = ?3 \
                 ORDER BY operation.chain_seq LIMIT 3",
            )
            .context("prepare thread operation event lookup")?;
        let rows = stmt
            .query_map(
                rusqlite::params![thread_id, event_type, operation_id],
                EventRow::from_row,
            )
            .context("query thread operation event lookup")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("decode thread operation event lookup")
    })
}

/// Operation ids of the thread's tool calls that have a recorded
/// `tool_call_start` and no recorded `tool_call_result`, in operation-id order
/// after `after`, at most `limit`. Read from the operation index the projection
/// derives from the event chain.
pub fn open_tool_call_operations(
    db: &ProjectionDb,
    thread_id: &str,
    after: Option<&str>,
    limit: usize,
) -> anyhow::Result<Vec<String>> {
    db.with_sql(|connection| {
        let mut statement = connection
            .prepare(
                "SELECT DISTINCT start.operation_id FROM event_operation_index AS start \
                 WHERE start.thread_id = ?1 AND start.event_type = ?2 \
                   AND (?3 IS NULL OR start.operation_id > ?3) \
                   AND NOT EXISTS (SELECT 1 FROM event_operation_index AS result \
                       WHERE result.thread_id = ?1 AND result.event_type = ?4 \
                         AND result.operation_id = start.operation_id) \
                 ORDER BY start.operation_id LIMIT ?5",
            )
            .context("prepare open tool call lookup")?;
        let rows = statement
            .query_map(
                rusqlite::params![
                    thread_id,
                    crate::event_types::TOOL_CALL_START,
                    after,
                    crate::event_types::TOOL_CALL_RESULT,
                    i64::try_from(limit).unwrap_or(i64::MAX),
                ],
                |row| row.get::<_, String>(0),
            )
            .context("query open tool calls")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("decode open tool calls")
    })
}

/// Bounded singleton-invariant lookup on the existing thread/event-type index.
/// At most two rows are returned: two prove a duplicate without scanning the
/// complete thread history.
pub fn thread_events_by_type(
    db: &ProjectionDb,
    thread_id: &str,
    event_type: &str,
) -> anyhow::Result<Vec<EventRow>> {
    db.with_sql(|connection| {
        let mut statement = connection
            .prepare(
                "SELECT event_id, event_hash, chain_root_id, chain_seq, thread_id, \
                        thread_seq, event_type, durability, ts, prev_chain_event_hash, \
                        prev_thread_event_hash, payload \
                 FROM events WHERE thread_id = ?1 AND event_type = ?2 \
                 ORDER BY thread_seq LIMIT 2",
            )
            .context("prepare singleton thread event lookup")?;
        let rows = statement
            .query_map(rusqlite::params![thread_id, event_type], EventRow::from_row)
            .context("query singleton thread event lookup")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("decode singleton thread event lookup")
    })
}

/// Return the newest generic state-anchor milestone on one placement thread.
///
/// This uses the ordinary durable event projection and its
/// `(thread_id, event_type, thread_seq)` index.  The JSON predicate is applied
/// only to that thread's milestone rows; no chain replay or parallel
/// checkpoint registry is involved.
pub fn latest_state_anchor_event(
    db: &ProjectionDb,
    thread_id: &str,
) -> anyhow::Result<Option<EventRow>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT event_id, event_hash, chain_root_id, chain_seq, thread_id, thread_seq, \
                        event_type, durability, ts, prev_chain_event_hash, \
                        prev_thread_event_hash, payload \
                 FROM events \
                 WHERE thread_id = ?1 \
                   AND event_type = 'milestone' \
                   AND json_extract(CAST(payload AS TEXT), '$.kind') = 'state_anchor' \
                 ORDER BY thread_seq DESC \
                 LIMIT 1",
                [thread_id],
                EventRow::from_row,
            )
            .optional()
            .context("query latest_state_anchor_event")
    })
}

/// Newest generic state anchor across all continuation placements of one
/// stable execution chain.
pub fn latest_chain_state_anchor_event(
    db: &ProjectionDb,
    chain_root_id: &str,
) -> anyhow::Result<Option<EventRow>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT event_id, event_hash, chain_root_id, chain_seq, thread_id, thread_seq, \
                        event_type, durability, ts, prev_chain_event_hash, \
                        prev_thread_event_hash, payload \
                 FROM events \
                 WHERE chain_root_id = ?1 \
                   AND event_type = 'milestone' \
                   AND json_extract(CAST(payload AS TEXT), '$.kind') = 'state_anchor' \
                 ORDER BY chain_seq DESC \
                 LIMIT 1",
                [chain_root_id],
                EventRow::from_row,
            )
            .optional()
            .context("query latest_chain_state_anchor_event")
    })
}

/// Latest durable events across every thread on the node — the node-wide
/// activity feed. Append order (`event_id` is the autoincrement insert
/// order), returned oldest-first after the reverse so feeds read
/// top-to-bottom like a replay. `exclude_types` drops kinds the caller
/// declares as noise (e.g. seat facet writes); the query itself carries
/// no event vocabulary.
pub fn latest_node_events(
    db: &ProjectionDb,
    limit: usize,
    exclude_types: &[String],
) -> anyhow::Result<Vec<EventRow>> {
    db.with_sql(|connection| {
        let mut sql = String::from(
            "SELECT event_id, event_hash, chain_root_id, chain_seq, thread_id, thread_seq, \
                event_type, durability, ts, prev_chain_event_hash, \
                prev_thread_event_hash, payload \
             FROM events",
        );
        if !exclude_types.is_empty() {
            sql.push_str(" WHERE event_type NOT IN (");
            sql.push_str(&vec!["?"; exclude_types.len()].join(","));
            sql.push(')');
        }
        sql.push_str(" ORDER BY event_id DESC LIMIT ?");
        let mut stmt = connection
            .prepare(&sql)
            .context("prepare latest_node_events")?;
        let mut params: Vec<rusqlite::types::Value> = exclude_types
            .iter()
            .map(|t| rusqlite::types::Value::Text(t.clone()))
            .collect();
        params.push(rusqlite::types::Value::Integer(limit as i64));
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params), EventRow::from_row)
            .context("query latest_node_events")?;
        let mut events: Vec<EventRow> = rows.filter_map(|r| r.ok()).collect();
        events.reverse();
        Ok(events)
    })
}

/// Per-status thread counts for the node pulse: non-terminal statuses
/// always count (they are "now"), terminal statuses count only when the
/// thread was last touched inside the window (`since_iso`, inclusive —
/// ISO-8601 strings compare lexically).
pub fn thread_status_counts(
    db: &ProjectionDb,
    since_iso: &str,
) -> anyhow::Result<Vec<(String, i64)>> {
    db.with_sql(|connection| {
        let mut stmt = connection
            .prepare(
                "SELECT status, COUNT(*) AS n FROM threads \
                 WHERE status IN ('created', 'running') OR updated_at >= ? \
                 GROUP BY status ORDER BY status",
            )
            .context("prepare thread_status_counts")?;
        let rows = stmt
            .query_map([since_iso], |row| Ok((row.get(0)?, row.get(1)?)))
            .context("query thread_status_counts")?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    })
}

pub fn get_facets_bounded(
    db: &ProjectionDb,
    thread_id: &str,
    limit: usize,
    max_key_bytes: usize,
    max_value_bytes: usize,
    max_content_bytes: usize,
) -> anyhow::Result<Vec<FacetRow>> {
    db.with_sql(|connection| {
        if limit == 0 {
            anyhow::bail!("thread facet limit must be positive");
        }
        let mut stmt = connection
            .prepare(
                "SELECT thread_id, \
                        CASE WHEN length(CAST(key AS BLOB)) <= ?3 THEN key ELSE NULL END AS key, \
                        CASE WHEN length(value) <= ?4 THEN value ELSE NULL END AS value, \
                        length(CAST(key AS BLOB)) AS key_len, \
                        length(value) AS value_len \
                 FROM thread_facets WHERE thread_id = ?1 ORDER BY key LIMIT ?2",
            )
            .context("prepare bounded thread facets")?;
        let sql_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let mut rows = stmt
            .query(rusqlite::params![
                thread_id,
                sql_limit,
                i64::try_from(max_key_bytes).unwrap_or(i64::MAX),
                i64::try_from(max_value_bytes).unwrap_or(i64::MAX),
            ])
            .context("query bounded thread facets")?;
        let mut facets = Vec::with_capacity(limit.min(32));
        let mut content_bytes = 0usize;
        while let Some(row) = rows.next().context("read bounded thread facet row")? {
            if facets.len() == limit {
                anyhow::bail!("thread {thread_id} exceeds the {limit}-facet maximum");
            }
            let key_len = usize::try_from(row.get::<_, i64>("key_len")?)
                .context("thread facet key has an invalid length")?;
            let value_len = usize::try_from(row.get::<_, i64>("value_len")?)
                .context("thread facet value has an invalid length")?;
            if key_len > max_key_bytes || value_len > max_value_bytes {
                anyhow::bail!(
                    "thread {thread_id} facet exceeds bounds (key={key_len}/{max_key_bytes}, value={value_len}/{max_value_bytes})"
                );
            }
            content_bytes = content_bytes
                .checked_add(key_len)
                .and_then(|bytes| bytes.checked_add(value_len))
                .context("thread facet content total overflow")?;
            if content_bytes > max_content_bytes {
                anyhow::bail!(
                    "thread {thread_id} facet content exceeds the {max_content_bytes}-byte total"
                );
            }
            // Read the BLOB only after SQLite's length has passed the bound.
            facets.push(FacetRow::from_row(row)?);
        }
        Ok(facets)
    })
}

pub fn thread_facet_stats(db: &ProjectionDb, thread_id: &str) -> anyhow::Result<(usize, usize)> {
    db.with_sql(|connection| {
        let (count, content_bytes): (i64, i64) = connection.query_row(
            "SELECT COUNT(*), \
                    COALESCE(SUM(length(CAST(key AS BLOB)) + length(value)), 0) \
             FROM thread_facets WHERE thread_id = ?",
            [thread_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((
            usize::try_from(count).context("thread facet count is invalid")?,
            usize::try_from(content_bytes).context("thread facet byte total is invalid")?,
        ))
    })
}

pub fn thread_facet_value_bytes(
    db: &ProjectionDb,
    thread_id: &str,
    key: &str,
) -> anyhow::Result<Option<usize>> {
    db.with_sql(|connection| {
        let value_bytes = connection
            .query_row(
                "SELECT length(value) FROM thread_facets WHERE thread_id = ?1 AND key = ?2",
                rusqlite::params![thread_id, key],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        value_bytes
            .map(|bytes| usize::try_from(bytes).context("thread facet value length is invalid"))
            .transpose()
    })
}

/// One facet's text, or `None` when the thread has no such facet, the value is
/// over `max_value_bytes`, or it is not UTF-8. The length is judged in SQL
/// before the BLOB is read.
pub fn thread_facet_text(
    db: &ProjectionDb,
    thread_id: &str,
    key: &str,
    max_value_bytes: usize,
) -> anyhow::Result<Option<String>> {
    db.with_sql(|connection| {
        let value: Option<Option<Vec<u8>>> = connection
            .query_row(
                "SELECT CASE WHEN length(value) <= ?3 THEN value ELSE NULL END \
                 FROM thread_facets WHERE thread_id = ?1 AND key = ?2",
                rusqlite::params![
                    thread_id,
                    key,
                    i64::try_from(max_value_bytes).unwrap_or(i64::MAX)
                ],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?;
        Ok(value
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok()))
    })
}

/// Aggregate facet cardinality/content for selected threads without selecting
/// any value BLOBs. Callers use this as a preflight before the guarded fetch.
pub fn thread_facet_stats_many(
    db: &ProjectionDb,
    thread_ids: &[String],
) -> anyhow::Result<Vec<(String, usize, usize)>> {
    db.with_sql(|connection| {
        if thread_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut stats = Vec::new();
        for batch in thread_ids.chunks(THREAD_ID_QUERY_BATCH) {
            let placeholders = std::iter::repeat_n("?", batch.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT thread_id, COUNT(*), \
                        COALESCE(SUM(length(CAST(key AS BLOB)) + length(value)), 0) \
                 FROM thread_facets WHERE thread_id IN ({placeholders}) GROUP BY thread_id"
            );
            let mut stmt = connection
                .prepare(&sql)
                .context("prepare many-facet stats")?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(batch.iter()), |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .context("query many-facet stats")?;
            for row in rows {
                let (thread_id, items, content_bytes) = row?;
                stats.push((
                    thread_id,
                    usize::try_from(items).context("many-facet count is invalid")?,
                    usize::try_from(content_bytes).context("many-facet byte total is invalid")?,
                ));
            }
        }
        Ok(stats)
    })
}

/// Fetch facets for a selected thread page with global item/content budgets and
/// per-row CASE guards. The caller must run `thread_facet_stats_many` first
/// under the same lock to keep aggregate allocation fail-before-read.
pub fn get_facets_many_bounded(
    db: &ProjectionDb,
    thread_ids: &[String],
    max_items: usize,
    max_key_bytes: usize,
    max_value_bytes: usize,
    max_content_bytes: usize,
) -> anyhow::Result<Vec<FacetRow>> {
    db.with_sql(|connection| {
        if thread_ids.is_empty() {
            return Ok(Vec::new());
        }
        if max_items == 0 {
            anyhow::bail!("many-facet item budget must be positive");
        }
        let mut facets = Vec::new();
        let mut content_bytes = 0usize;
        for batch in thread_ids.chunks(THREAD_ID_QUERY_BATCH) {
            // The CASE guards appear before the IN list in SQL text. Use explicit
            // parameter numbers for the ids: if these were anonymous `?` slots,
            // SQLite would number them after the earlier ?N guards and the actual
            // parameter count would exceed the values supplied for every batch
            // containing more than one thread.
            let placeholders = (1..=batch.len())
                .map(|index| format!("?{index}"))
                .collect::<Vec<_>>()
                .join(",");
            let key_bound_param = batch.len() + 1;
            let value_bound_param = batch.len() + 2;
            let limit_param = batch.len() + 3;
            let sql = format!(
                "SELECT thread_id, \
                        CASE WHEN length(CAST(key AS BLOB)) <= ?{key_bound_param} THEN key ELSE NULL END AS key, \
                        CASE WHEN length(value) <= ?{value_bound_param} THEN value ELSE NULL END AS value, \
                        length(CAST(key AS BLOB)) AS key_len, length(value) AS value_len \
                 FROM thread_facets WHERE thread_id IN ({placeholders}) \
                 ORDER BY thread_id, key LIMIT ?{limit_param}"
            );
            let remaining = max_items.saturating_sub(facets.len());
            let mut params = batch
                .iter()
                .cloned()
                .map(rusqlite::types::Value::Text)
                .collect::<Vec<_>>();
            params.push(rusqlite::types::Value::Integer(
                i64::try_from(max_key_bytes).unwrap_or(i64::MAX),
            ));
            params.push(rusqlite::types::Value::Integer(
                i64::try_from(max_value_bytes).unwrap_or(i64::MAX),
            ));
            params.push(rusqlite::types::Value::Integer(
                i64::try_from(remaining.saturating_add(1)).unwrap_or(i64::MAX),
            ));
            let mut stmt = connection
                .prepare(&sql)
                .context("prepare bounded many-facet query")?;
            let mut rows = stmt
                .query(rusqlite::params_from_iter(params.iter()))
                .context("query bounded many-facet rows")?;
            while let Some(row) = rows.next().context("read bounded many-facet row")? {
                if facets.len() == max_items {
                    anyhow::bail!("selected thread facets exceed the {max_items}-item maximum");
                }
                let key_len = usize::try_from(row.get::<_, i64>("key_len")?)
                    .context("many-facet key has an invalid length")?;
                let value_len = usize::try_from(row.get::<_, i64>("value_len")?)
                    .context("many-facet value has an invalid length")?;
                if key_len > max_key_bytes || value_len > max_value_bytes {
                    anyhow::bail!(
                        "selected thread facet exceeds per-entry bounds (key={key_len}/{max_key_bytes}, value={value_len}/{max_value_bytes})"
                    );
                }
                content_bytes = content_bytes
                    .checked_add(key_len)
                    .and_then(|bytes| bytes.checked_add(value_len))
                    .context("many-facet content total overflow")?;
                if content_bytes > max_content_bytes {
                    anyhow::bail!(
                        "selected thread facet content exceeds the {max_content_bytes}-byte maximum"
                    );
                }
                facets.push(FacetRow::from_row(row)?);
            }
        }
        Ok(facets)
    })
}

/// A graph thread's current node: the `(node, step)` of its latest
/// `graph_step_started` event. A cheap per-thread "where is it right now" for a
/// live fleet overview — a single indexed row read, not a full-trace replay.
/// `None` for a thread that has emitted no graph step (non-graph, or not yet
/// started).
pub fn current_graph_node(
    db: &ProjectionDb,
    thread_id: &str,
) -> anyhow::Result<Option<(String, u32)>> {
    db.with_sql(|connection| {
        let conn = connection;
        let mut stmt = conn
            .prepare(
                "SELECT payload FROM events
                 WHERE thread_id = ?1 AND event_type = ?2
                 ORDER BY thread_seq DESC LIMIT 1",
            )
            .context("prepare current_graph_node")?;
        let mut rows = stmt
            .query_map(
                rusqlite::params![thread_id, crate::event_types::GRAPH_STEP_STARTED],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .context("query current_graph_node")?;
        let Some(row) = rows.next() else {
            return Ok(None);
        };
        let payload: serde_json::Value = serde_json::from_slice(&row.context("read step payload")?)
            .context("decode graph_step_started payload")?;
        let node = payload
            .get("node")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let step = payload
            .get("step")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as u32;
        Ok(node.map(|n| (n, step)))
    })
}

/// Latest graph-step payload per selected thread, fetched in bounded grouped
/// queries. Callers decode after releasing any outer store lock.
pub fn current_graph_node_payloads(
    db: &ProjectionDb,
    thread_ids: &[String],
    max_items: usize,
    max_payload_bytes: usize,
    max_total_bytes: usize,
) -> anyhow::Result<HashMap<String, Vec<u8>>> {
    latest_event_payloads_bounded(
        db,
        thread_ids,
        crate::event_types::GRAPH_STEP_STARTED,
        max_items,
        max_payload_bytes,
        max_total_bytes,
    )
}

const THREAD_USAGE_LATEST_COLUMNS: &str = r#"
    thread_id, chain_root_id, chain_seq, thread_seq,
    completed_turns, input_tokens, output_tokens, spend_usd, spawns_used,
    started_at, settled_at, last_settled_turn_seq, elapsed_ms,
    provider_id, model, profile
"#;

const EFFECTIVE_USAGE_CTE: &str = r#"
    WITH RECURSIVE
    continuation_edges(source_thread_id, successor_thread_id, chain_root_id) AS (
        SELECT
            e.thread_id AS source_thread_id,
            json_extract(CAST(e.payload AS TEXT), '$.successor_thread_id') AS successor_thread_id,
            e.chain_root_id AS chain_root_id
        FROM events e
        JOIN threads src
          ON src.thread_id = e.thread_id
         AND src.chain_root_id = e.chain_root_id
        -- NB: do NOT gate on src.status = 'continued'. An operator follow-up
        -- preserves a completed/failed predecessor's status, yet its successor's
        -- usage is cumulative; gating on `continued` would drop that edge and
        -- double-count the predecessor. The `thread_continued` event plus the
        -- successor's `upstream_thread_id` linkage below already prove the edge.
        JOIN threads succ
          ON succ.thread_id = json_extract(CAST(e.payload AS TEXT), '$.successor_thread_id')
         AND succ.chain_root_id = e.chain_root_id
         AND succ.upstream_thread_id = e.thread_id
        WHERE e.event_type = 'thread_continued'
          AND json_extract(CAST(e.payload AS TEXT), '$.successor_thread_id') IS NOT NULL
    ),
    continuation_paths(source_thread_id, descendant_thread_id, chain_root_id) AS (
        SELECT source_thread_id, successor_thread_id, chain_root_id
        FROM continuation_edges

        UNION

        SELECT
            p.source_thread_id,
            ce.successor_thread_id,
            p.chain_root_id
        FROM continuation_paths p
        JOIN continuation_edges ce
          ON ce.source_thread_id = p.descendant_thread_id
         AND ce.chain_root_id = p.chain_root_id
    ),
    effective_usage AS (
        SELECT u.*
        FROM thread_usage_latest u
        WHERE NOT EXISTS (
            SELECT 1
            FROM continuation_paths p
            JOIN thread_usage_latest downstream
              ON downstream.thread_id = p.descendant_thread_id
             AND downstream.chain_root_id = p.chain_root_id
            WHERE p.source_thread_id = u.thread_id
              AND p.chain_root_id = u.chain_root_id
        )
    )
"#;

pub fn get_thread_usage_latest(
    db: &ProjectionDb,
    thread_id: &str,
) -> anyhow::Result<Option<ThreadUsageLatestRow>> {
    db.with_sql(|connection| {
        let sql = &format!(
            "SELECT {THREAD_USAGE_LATEST_COLUMNS} FROM thread_usage_latest WHERE thread_id = ?"
        );
        let mut stmt = connection
            .prepare(sql)
            .context("prepare get_thread_usage_latest")?;
        stmt.query_row([thread_id], ThreadUsageLatestRow::from_row)
            .optional()
            .context("query get_thread_usage_latest")
    })
}

pub fn sum_thread_usage_latest_by_chain(
    db: &ProjectionDb,
    chain_root_id: &str,
) -> anyhow::Result<ThreadUsageTotals> {
    db.with_sql(|connection| {
        let sql = format!(
            "{EFFECTIVE_USAGE_CTE}
             SELECT
                COUNT(DISTINCT u.thread_id) AS thread_count,
                COALESCE(SUM(u.completed_turns), 0) AS completed_turns,
                COALESCE(SUM(u.input_tokens), 0) AS input_tokens,
                COALESCE(SUM(u.output_tokens), 0) AS output_tokens,
                COALESCE(SUM(u.spend_usd), 0.0) AS spend_usd
             FROM effective_usage u
             WHERE u.chain_root_id = ?"
        );
        connection
            .query_row(&sql, [chain_root_id], |row| {
                Ok(ThreadUsageTotals {
                    thread_count: row.get("thread_count")?,
                    completed_turns: row.get("completed_turns")?,
                    input_tokens: row.get("input_tokens")?,
                    output_tokens: row.get("output_tokens")?,
                    spend_usd: row.get("spend_usd")?,
                })
            })
            .context("query sum_thread_usage_latest_by_chain")
    })
}

/// The chain's effective usage per thread, as [`sum_thread_usage_latest_by_chain`]
/// counts it but kept apart by thread, so a caller that may see only some of
/// the chain's threads can sum just those.
pub fn thread_usage_latest_by_chain(
    db: &ProjectionDb,
    chain_root_id: &str,
) -> anyhow::Result<Vec<(String, ThreadUsageTotals)>> {
    db.with_sql(|connection| {
        let sql = format!(
            "{EFFECTIVE_USAGE_CTE}
             SELECT
                u.thread_id AS thread_id,
                COALESCE(SUM(u.completed_turns), 0) AS completed_turns,
                COALESCE(SUM(u.input_tokens), 0) AS input_tokens,
                COALESCE(SUM(u.output_tokens), 0) AS output_tokens,
                COALESCE(SUM(u.spend_usd), 0.0) AS spend_usd
             FROM effective_usage u
             WHERE u.chain_root_id = ?
             GROUP BY u.thread_id"
        );
        let mut statement = connection
            .prepare(&sql)
            .context("prepare thread_usage_latest_by_chain")?;
        let rows = statement
            .query_map([chain_root_id], |row| {
                Ok((
                    row.get::<_, String>("thread_id")?,
                    ThreadUsageTotals {
                        thread_count: 1,
                        completed_turns: row.get("completed_turns")?,
                        input_tokens: row.get("input_tokens")?,
                        output_tokens: row.get("output_tokens")?,
                        spend_usd: row.get("spend_usd")?,
                    },
                ))
            })
            .context("query thread_usage_latest_by_chain")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("read thread_usage_latest_by_chain")
    })
}

/// Node-wide usage settled inside the window (`since_iso`, inclusive) —
/// the pulse's "what did cognition cost lately". Same continuation-aware
/// dedup as the per-chain totals: a settled successor's cumulative row
/// supersedes its predecessors, so reseeded continuations never
/// double-count.
pub fn sum_thread_usage_latest_since(
    db: &ProjectionDb,
    since_iso: &str,
) -> anyhow::Result<ThreadUsageTotals> {
    db.with_sql(|connection| {
        let sql = format!(
            "{EFFECTIVE_USAGE_CTE}
             SELECT
                COUNT(DISTINCT u.thread_id) AS thread_count,
                COALESCE(SUM(u.completed_turns), 0) AS completed_turns,
                COALESCE(SUM(u.input_tokens), 0) AS input_tokens,
                COALESCE(SUM(u.output_tokens), 0) AS output_tokens,
                COALESCE(SUM(u.spend_usd), 0.0) AS spend_usd
             FROM effective_usage u
             WHERE u.settled_at >= ?"
        );
        connection
            .query_row(&sql, [since_iso], |row| {
                Ok(ThreadUsageTotals {
                    thread_count: row.get("thread_count")?,
                    completed_turns: row.get("completed_turns")?,
                    input_tokens: row.get("input_tokens")?,
                    output_tokens: row.get("output_tokens")?,
                    spend_usd: row.get("spend_usd")?,
                })
            })
            .context("query sum_thread_usage_latest_since")
    })
}

pub fn get_thread_usage_subject(
    db: &ProjectionDb,
    chain_root_id: &str,
) -> anyhow::Result<Option<ThreadUsageSubjectRow>> {
    db.with_sql(|connection| {
        let mut stmt = connection
            .prepare(
                "SELECT chain_root_id, namespace, subject, asserted_by, created_at \
                 FROM thread_usage_subjects WHERE chain_root_id = ?",
            )
            .context("prepare get_thread_usage_subject")?;
        stmt.query_row([chain_root_id], ThreadUsageSubjectRow::from_row)
            .optional()
            .context("query get_thread_usage_subject")
    })
}

pub fn summarize_usage_by_subject(
    db: &ProjectionDb,
    filter: UsageSummaryFilter<'_>,
) -> anyhow::Result<Vec<UsageSummaryRow>> {
    db.with_sql(|connection| {
        let sql = format!(
            "{EFFECTIVE_USAGE_CTE}
             SELECT
                s.namespace AS namespace,
                s.subject AS subject,
                u.provider_id AS provider_id,
                u.model AS model,
                u.profile AS profile,
                COUNT(DISTINCT s.chain_root_id) AS chain_count,
                COUNT(DISTINCT u.thread_id) AS thread_count,
                COALESCE(SUM(u.completed_turns), 0) AS completed_turns,
                COALESCE(SUM(u.input_tokens), 0) AS input_tokens,
                COALESCE(SUM(u.output_tokens), 0) AS output_tokens,
                COALESCE(SUM(u.spend_usd), 0.0) AS spend_usd
             FROM thread_usage_subjects s
             JOIN effective_usage u ON u.chain_root_id = s.chain_root_id
             WHERE (?1 IS NULL OR s.namespace = ?1)
               AND (?2 IS NULL OR s.subject = ?2)
               AND (?3 IS NULL OR s.asserted_by = ?3)
               AND (?4 IS NULL OR u.settled_at >= ?4)
               AND (?5 IS NULL OR u.settled_at < ?5)
             GROUP BY s.namespace, s.subject, u.provider_id, u.model, u.profile
             ORDER BY s.namespace, s.subject, u.provider_id, u.model, u.profile"
        );
        let mut stmt = connection
            .prepare(&sql)
            .context("prepare summarize_usage_by_subject")?;
        let rows = stmt
            .query_map(
                rusqlite::params![
                    filter.namespace,
                    filter.subject,
                    filter.asserted_by,
                    filter.settled_at_gte,
                    filter.settled_at_lt,
                ],
                UsageSummaryRow::from_row,
            )
            .context("query summarize_usage_by_subject")?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    })
}

/// Effective usage settled in a window, grouped by provider/model/profile.
/// Same continuation-aware rows and window rule as
/// [`summarize_usage_by_subject`] (`settled_at` inclusive start, exclusive end).
pub fn summarize_usage_window(
    db: &ProjectionDb,
    filter: UsageWindowFilter<'_>,
) -> anyhow::Result<Vec<UsageWindowRow>> {
    db.with_sql(|connection| {
        let sql = format!(
            "{EFFECTIVE_USAGE_CTE}
             SELECT
                u.provider_id AS provider_id,
                u.model AS model,
                u.profile AS profile,
                COUNT(DISTINCT u.thread_id) AS thread_count,
                COALESCE(SUM(u.completed_turns), 0) AS completed_turns,
                COALESCE(SUM(u.input_tokens), 0) AS input_tokens,
                COALESCE(SUM(u.output_tokens), 0) AS output_tokens,
                COALESCE(SUM(u.spend_usd), 0.0) AS spend_usd
             FROM effective_usage u
             WHERE (?1 IS NULL OR EXISTS (
                    SELECT 1 FROM thread_usage_subjects s
                    WHERE s.chain_root_id = u.chain_root_id AND s.asserted_by = ?1))
               AND u.settled_at >= ?2
               AND u.settled_at < ?3
             GROUP BY u.provider_id, u.model, u.profile
             ORDER BY u.provider_id, u.model, u.profile"
        );
        let mut stmt = connection
            .prepare(&sql)
            .context("prepare summarize_usage_window")?;
        let rows = stmt
            .query_map(
                rusqlite::params![
                    filter.asserted_by,
                    filter.settled_at_gte,
                    filter.settled_at_lt
                ],
                |row| {
                    Ok(UsageWindowRow {
                        provider_id: row.get("provider_id")?,
                        model: row.get("model")?,
                        profile: row.get("profile")?,
                        thread_count: row.get("thread_count")?,
                        completed_turns: row.get("completed_turns")?,
                        input_tokens: row.get("input_tokens")?,
                        output_tokens: row.get("output_tokens")?,
                        spend_usd: row.get("spend_usd")?,
                    })
                },
            )
            .context("query summarize_usage_window")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("read summarize_usage_window")
    })
}

/// The newest `limit` threads whose effective usage settled in the window,
/// newest `settled_at` first (thread id descending breaks ties).
pub fn list_usage_window_threads(
    db: &ProjectionDb,
    filter: UsageWindowFilter<'_>,
    limit: i64,
) -> anyhow::Result<Vec<UsageWindowThread>> {
    db.with_sql(|connection| {
        let sql = format!(
            "{EFFECTIVE_USAGE_CTE}
             SELECT u.thread_id AS thread_id, u.chain_root_id AS chain_root_id,
                    u.settled_at AS settled_at, u.output_tokens AS output_tokens
             FROM effective_usage u
             WHERE (?1 IS NULL OR EXISTS (
                    SELECT 1 FROM thread_usage_subjects s
                    WHERE s.chain_root_id = u.chain_root_id AND s.asserted_by = ?1))
               AND u.settled_at >= ?2
               AND u.settled_at < ?3
             ORDER BY u.settled_at DESC, u.thread_id DESC
             LIMIT ?4"
        );
        let mut stmt = connection
            .prepare(&sql)
            .context("prepare list_usage_window_threads")?;
        let rows = stmt
            .query_map(
                rusqlite::params![
                    filter.asserted_by,
                    filter.settled_at_gte,
                    filter.settled_at_lt,
                    limit
                ],
                |row| {
                    Ok(UsageWindowThread {
                        thread_id: row.get("thread_id")?,
                        chain_root_id: row.get("chain_root_id")?,
                        settled_at: row.get("settled_at")?,
                        output_tokens: row.get("output_tokens")?,
                    })
                },
            )
            .context("query list_usage_window_threads")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("read list_usage_window_threads")
    })
}

// ============= Provider attempt budget projection =============

const PROVIDER_ATTEMPT_BUDGET_COLUMNS: &str = r#"
    attempt_id, transition_sequence, budget_authority_site_id, ledger_epoch,
    execution_budget_id, root_chain_id, audit_chain_root_id, directive_budget_id,
    thread_id, turn, attempt_number, transition, observation,
    reserved_usd_nanos, budget_charge_usd_nanos, provider_actual_usd_nanos,
    released_usd_nanos, charge_basis, reason, config_hash,
    provider_id, model, profile, occurred_at_ms, chain_seq
"#;

#[derive(Debug, Clone, PartialEq)]
pub struct ProviderAttemptBudgetRow {
    pub attempt_id: String,
    pub transition_sequence: i64,
    pub budget_authority_site_id: String,
    pub ledger_epoch: i64,
    pub execution_budget_id: String,
    pub root_chain_id: String,
    pub audit_chain_root_id: String,
    pub directive_budget_id: Option<String>,
    pub thread_id: String,
    pub turn: i64,
    pub attempt_number: i64,
    pub transition: String,
    pub observation: bool,
    pub reserved_usd_nanos: i64,
    pub budget_charge_usd_nanos: Option<i64>,
    pub provider_actual_usd_nanos: Option<i64>,
    pub released_usd_nanos: Option<i64>,
    pub charge_basis: Option<String>,
    pub reason: Option<String>,
    pub config_hash: String,
    pub provider_id: String,
    pub model: String,
    pub profile: Option<String>,
    pub occurred_at_ms: i64,
    pub chain_seq: i64,
}

impl ProviderAttemptBudgetRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            attempt_id: row.get("attempt_id")?,
            transition_sequence: row.get("transition_sequence")?,
            budget_authority_site_id: row.get("budget_authority_site_id")?,
            ledger_epoch: row.get("ledger_epoch")?,
            execution_budget_id: row.get("execution_budget_id")?,
            root_chain_id: row.get("root_chain_id")?,
            audit_chain_root_id: row.get("audit_chain_root_id")?,
            directive_budget_id: row.get("directive_budget_id")?,
            thread_id: row.get("thread_id")?,
            turn: row.get("turn")?,
            attempt_number: row.get("attempt_number")?,
            transition: row.get("transition")?,
            observation: row.get::<_, i64>("observation")? != 0,
            reserved_usd_nanos: row.get("reserved_usd_nanos")?,
            budget_charge_usd_nanos: row.get("budget_charge_usd_nanos")?,
            provider_actual_usd_nanos: row.get("provider_actual_usd_nanos")?,
            released_usd_nanos: row.get("released_usd_nanos")?,
            charge_basis: row.get("charge_basis")?,
            reason: row.get("reason")?,
            config_hash: row.get("config_hash")?,
            provider_id: row.get("provider_id")?,
            model: row.get("model")?,
            profile: row.get("profile")?,
            occurred_at_ms: row.get("occurred_at_ms")?,
            chain_seq: row.get("chain_seq")?,
        })
    }
}

pub fn get_provider_attempt_budget_latest(
    db: &ProjectionDb,
    attempt_id: &str,
) -> anyhow::Result<Option<ProviderAttemptBudgetRow>> {
    db.with_sql(|connection| {
        let sql = format!(
            "SELECT {PROVIDER_ATTEMPT_BUDGET_COLUMNS} FROM provider_attempt_budget_latest \
             WHERE attempt_id = ?"
        );
        let mut stmt = connection
            .prepare(&sql)
            .context("prepare get_provider_attempt_budget_latest")?;
        stmt.query_row([attempt_id], ProviderAttemptBudgetRow::from_row)
            .optional()
            .context("query get_provider_attempt_budget_latest")
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderAttemptBudgetTransitionIdentity {
    pub transition_id: String,
    pub attempt_id: String,
    pub transition_sequence: i64,
    pub payload_fingerprint: String,
    pub chain_seq: i64,
}

pub fn get_provider_attempt_budget_transition_identity(
    db: &ProjectionDb,
    transition_id: &str,
) -> anyhow::Result<Option<ProviderAttemptBudgetTransitionIdentity>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT transition_id, attempt_id, transition_sequence,
                        payload_fingerprint, chain_seq
                 FROM provider_attempt_budget_transition_once
                 WHERE transition_id = ?1",
                [transition_id],
                |row| {
                    Ok(ProviderAttemptBudgetTransitionIdentity {
                        transition_id: row.get(0)?,
                        attempt_id: row.get(1)?,
                        transition_sequence: row.get(2)?,
                        payload_fingerprint: row.get(3)?,
                        chain_seq: row.get(4)?,
                    })
                },
            )
            .optional()
            .context("query provider attempt budget transition identity")
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceBudgetTransitionIdentity {
    pub transition_id: String,
    pub operation_id: String,
    pub transition_sequence: i64,
    pub payload_fingerprint: String,
    pub chain_seq: i64,
}

pub fn get_resource_budget_transition_identity(
    db: &ProjectionDb,
    transition_id: &str,
) -> anyhow::Result<Option<ResourceBudgetTransitionIdentity>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT transition_id, operation_id, transition_sequence,
                        payload_fingerprint, chain_seq
                 FROM resource_budget_transition_once WHERE transition_id=?1",
                [transition_id],
                |row| {
                    Ok(ResourceBudgetTransitionIdentity {
                        transition_id: row.get(0)?,
                        operation_id: row.get(1)?,
                        transition_sequence: row.get(2)?,
                        payload_fingerprint: row.get(3)?,
                        chain_seq: row.get(4)?,
                    })
                },
            )
            .optional()
            .context("query resource budget transition identity")
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectObservationIdentity {
    pub observation_id: String,
    pub chain_root_id: String,
    pub thread_id: String,
    pub source_definition_ref: String,
    pub source_effective_definition_digest: String,
    pub namespace: String,
    pub stable_id: String,
    pub payload_fingerprint: String,
    pub event_hash: String,
    pub chain_seq: i64,
}

pub fn get_project_observation_identity(
    db: &ProjectionDb,
    observation_id: &str,
) -> anyhow::Result<Option<ProjectObservationIdentity>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT observation_id, chain_root_id, thread_id,
                        source_definition_ref, source_effective_definition_digest,
                        namespace, stable_id, payload_fingerprint, event_hash, chain_seq
                 FROM project_observation_once
                 WHERE observation_id = ?1",
                [observation_id],
                |row| {
                    Ok(ProjectObservationIdentity {
                        observation_id: row.get(0)?,
                        chain_root_id: row.get(1)?,
                        thread_id: row.get(2)?,
                        source_definition_ref: row.get(3)?,
                        source_effective_definition_digest: row.get(4)?,
                        namespace: row.get(5)?,
                        stable_id: row.get(6)?,
                        payload_fingerprint: row.get(7)?,
                        event_hash: row.get(8)?,
                        chain_seq: row.get(9)?,
                    })
                },
            )
            .optional()
            .context("query project observation identity")
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderCallObservationIdentity {
    pub observation_id: String,
    pub chain_root_id: String,
    pub thread_id: String,
    pub turn: u32,
    pub attempt_number: u32,
    pub effect_coordinate_digest: String,
    pub source: String,
    pub answer_digest: String,
    pub record_hash: String,
    pub publication: String,
    pub event_hash: String,
    pub chain_seq: i64,
}

pub fn get_provider_call_observation_identity(
    db: &ProjectionDb,
    observation_id: &str,
) -> anyhow::Result<Option<ProviderCallObservationIdentity>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT observation_id, chain_root_id, thread_id, turn,
                        attempt_number, effect_coordinate_digest, source,
                        answer_digest, record_hash, publication, event_hash, chain_seq
                 FROM provider_call_observation_once
                WHERE observation_id = ?1",
                [observation_id],
                |row| {
                    let raw_turn = row.get::<_, i64>(3)?;
                    let turn = u32::try_from(raw_turn)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(3, raw_turn))?;
                    let raw_attempt_number = row.get::<_, i64>(4)?;
                    let attempt_number = u32::try_from(raw_attempt_number).map_err(|_| {
                        rusqlite::Error::IntegralValueOutOfRange(4, raw_attempt_number)
                    })?;
                    Ok(ProviderCallObservationIdentity {
                        observation_id: row.get(0)?,
                        chain_root_id: row.get(1)?,
                        thread_id: row.get(2)?,
                        turn,
                        attempt_number,
                        effect_coordinate_digest: row.get(5)?,
                        source: row.get(6)?,
                        answer_digest: row.get(7)?,
                        record_hash: row.get(8)?,
                        publication: row.get(9)?,
                        event_hash: row.get(10)?,
                        chain_seq: row.get(11)?,
                    })
                },
            )
            .optional()
            .context("query provider-call observation identity")
    })
}

pub fn get_event_by_hash(db: &ProjectionDb, event_hash: &str) -> anyhow::Result<Option<EventRow>> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT event_id, event_hash, chain_root_id, chain_seq, thread_id, thread_seq,
                        event_type, durability, ts, prev_chain_event_hash,
                        prev_thread_event_hash, payload
                 FROM events WHERE event_hash = ?1",
                [event_hash],
                EventRow::from_row,
            )
            .optional()
            .context("query event by hash")
    })
}

/// Bounded filter for the accounting summary/drill-down service. Money is
/// aggregated in integer nanos; identifiers stay in bounded detail rows.
#[derive(Debug, Clone, Default)]
pub struct AccountingSummaryFilter<'a> {
    pub occurred_at_gte_ms: Option<i64>,
    pub occurred_at_lt_ms: Option<i64>,
    pub provider_id: Option<&'a str>,
    pub model: Option<&'a str>,
    pub profile: Option<&'a str>,
    pub transition: Option<&'a str>,
    pub execution_budget_id: Option<&'a str>,
    pub unresolved_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AccountingSummaryTotals {
    pub attempt_count: i64,
    pub reserved_usd_nanos: i64,
    pub budget_charge_usd_nanos: i64,
    pub provider_actual_usd_nanos: i64,
    pub released_usd_nanos: i64,
    pub reservation_denied_count: i64,
    pub charged_reserved_maximum_count: i64,
    pub bound_violation_count: i64,
    pub unresolved_count: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountingProjectionBounds {
    pub retained_attempt_count: i64,
    pub oldest_occurred_at_ms: Option<i64>,
    pub newest_occurred_at_ms: Option<i64>,
}

pub fn provider_attempt_budget_projection_bounds(
    db: &ProjectionDb,
) -> anyhow::Result<AccountingProjectionBounds> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT COUNT(*), MIN(occurred_at_ms), MAX(occurred_at_ms)
                 FROM provider_attempt_budget_latest",
                [],
                |row| {
                    Ok(AccountingProjectionBounds {
                        retained_attempt_count: row.get(0)?,
                        oldest_occurred_at_ms: row.get(1)?,
                        newest_occurred_at_ms: row.get(2)?,
                    })
                },
            )
            .context("query provider attempt budget projection bounds")
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceCostSummary {
    pub operation_count: i64,
    pub settled_operation_count: i64,
    pub unresolved_operation_count: i64,
    pub budget_charge_usd_nanos: i64,
}

/// Exact resource purchases directly owned by one thread. This never joins
/// provider attempts and never expands into descendants; callers must retain
/// that direct basis rather than presenting it as a rollup.
pub fn summarize_direct_resource_cost(
    db: &ProjectionDb,
    thread_id: &str,
) -> anyhow::Result<ResourceCostSummary> {
    db.with_sql(|connection| {
        connection
            .query_row(
                "SELECT COUNT(*),
                        COALESCE(SUM(transition IN (
                            'reconciled', 'charged_reserved_maximum',
                            'reservation_bound_violated', 'advisory_reconciled',
                            'released_unissued', 'advisory_released_unissued',
                            'reservation_denied'
                        )), 0),
                        COALESCE(SUM(transition IN (
                            'reserved', 'issued', 'advisory_pending', 'advisory_issued'
                        )), 0),
                        COALESCE(SUM(COALESCE(budget_charge_usd_nanos, 0)), 0)
                 FROM resource_budget_latest WHERE thread_id=?1",
                [thread_id],
                |row| {
                    Ok(ResourceCostSummary {
                        operation_count: row.get(0)?,
                        settled_operation_count: row.get(1)?,
                        unresolved_operation_count: row.get(2)?,
                        budget_charge_usd_nanos: row.get(3)?,
                    })
                },
            )
            .context("query direct resource cost summary")
    })
}

pub fn summarize_provider_attempt_budget(
    db: &ProjectionDb,
    filter: &AccountingSummaryFilter<'_>,
) -> anyhow::Result<AccountingSummaryTotals> {
    db.with_sql(|connection| {
        let sql = "SELECT
                COUNT(*) AS attempt_count,
                COALESCE(SUM(reserved_usd_nanos), 0) AS reserved,
                COALESCE(SUM(COALESCE(budget_charge_usd_nanos, 0)), 0) AS charged,
                COALESCE(SUM(COALESCE(provider_actual_usd_nanos, 0)), 0) AS actual,
                COALESCE(SUM(COALESCE(released_usd_nanos, 0)), 0) AS released,
                COALESCE(SUM(transition = 'reservation_denied'), 0) AS denied,
                COALESCE(SUM(transition = 'charged_reserved_maximum'), 0) AS charged_max,
                COALESCE(SUM(transition = 'reservation_bound_violated'), 0) AS violated,
                COALESCE(SUM(transition IN ('reserved', 'issued')), 0) AS unresolved
             FROM provider_attempt_budget_latest
             WHERE (?1 IS NULL OR occurred_at_ms >= ?1)
               AND (?2 IS NULL OR occurred_at_ms < ?2)
               AND (?3 IS NULL OR provider_id = ?3)
               AND (?4 IS NULL OR model = ?4)
               AND (?5 IS NULL OR profile = ?5)
               AND (?6 IS NULL OR transition = ?6)
               AND (?7 IS NULL OR execution_budget_id = ?7)
               AND (NOT ?8 OR transition IN ('reserved', 'issued'))";
        let mut stmt = connection
            .prepare(sql)
            .context("prepare summarize_provider_attempt_budget")?;
        stmt.query_row(
            rusqlite::params![
                filter.occurred_at_gte_ms,
                filter.occurred_at_lt_ms,
                filter.provider_id,
                filter.model,
                filter.profile,
                filter.transition,
                filter.execution_budget_id,
                filter.unresolved_only,
            ],
            |row| {
                Ok(AccountingSummaryTotals {
                    attempt_count: row.get("attempt_count")?,
                    reserved_usd_nanos: row.get("reserved")?,
                    budget_charge_usd_nanos: row.get("charged")?,
                    provider_actual_usd_nanos: row.get("actual")?,
                    released_usd_nanos: row.get("released")?,
                    reservation_denied_count: row.get("denied")?,
                    charged_reserved_maximum_count: row.get("charged_max")?,
                    bound_violation_count: row.get("violated")?,
                    unresolved_count: row.get("unresolved")?,
                })
            },
        )
        .context("query summarize_provider_attempt_budget")
    })
}

/// Bounded drill-down page over the latest-transition projection.
///
/// Pagination keys on `attempt_id` ALONE — the only immutable column. The
/// natural-feeling `(occurred_at_ms, attempt_id)` keyset is wrong here:
/// `occurred_at_ms` is the LATEST transition's timestamp, so a row that
/// settles between pages moves in the sort order and is skipped or
/// double-counted. Callers pin the time window inside their cursor so every
/// page of one pagination sees the same window.
pub fn list_provider_attempt_budget(
    db: &ProjectionDb,
    filter: &AccountingSummaryFilter<'_>,
    limit: u32,
    after_attempt_id: Option<&str>,
) -> anyhow::Result<Vec<ProviderAttemptBudgetRow>> {
    db.with_sql(|connection| {
        let sql = format!(
            "SELECT {PROVIDER_ATTEMPT_BUDGET_COLUMNS} FROM provider_attempt_budget_latest
             WHERE (?1 IS NULL OR occurred_at_ms >= ?1)
               AND (?2 IS NULL OR occurred_at_ms < ?2)
               AND (?3 IS NULL OR provider_id = ?3)
               AND (?4 IS NULL OR model = ?4)
               AND (?5 IS NULL OR profile = ?5)
               AND (?6 IS NULL OR transition = ?6)
               AND (?7 IS NULL OR execution_budget_id = ?7)
               AND (NOT ?8 OR transition IN ('reserved', 'issued'))
               AND (?9 IS NULL OR attempt_id > ?9)
             ORDER BY attempt_id
             LIMIT ?10"
        );
        let mut stmt = connection
            .prepare(&sql)
            .context("prepare list_provider_attempt_budget")?;
        let rows = stmt
            .query_map(
                rusqlite::params![
                    filter.occurred_at_gte_ms,
                    filter.occurred_at_lt_ms,
                    filter.provider_id,
                    filter.model,
                    filter.profile,
                    filter.transition,
                    filter.execution_budget_id,
                    filter.unresolved_only,
                    after_attempt_id,
                    limit,
                ],
                ProviderAttemptBudgetRow::from_row,
            )
            .context("query list_provider_attempt_budget")?;
        rows.collect::<Result<Vec<_>, _>>()
            .context("collect list_provider_attempt_budget")
    })
}

// ============= Tests =============

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::thread_event::NewEvent;
    use crate::objects::thread_snapshot::{
        CapturedItemTrustClass, CapturedNodeHistoryPolicyProvenance, CapturedPolicyProvenance,
        CapturedThreadHistoryPolicy, ThreadHistoryRetention, ThreadSnapshotBuilder, ThreadStatus,
    };
    use crate::projection::{project_event, project_thread_edge, project_thread_snapshot};
    use serde_json::json;

    fn test_db() -> crate::test_support::TestProjection {
        crate::test_support::TestProjection::open()
    }

    fn budget_transition_event(chain_seq: u64, config_hash: &str) -> crate::ThreadEvent {
        budget_transition_event_on_chain("T-root", chain_seq, config_hash)
    }

    fn budget_transition_event_on_chain(
        chain_root_id: &str,
        chain_seq: u64,
        config_hash: &str,
    ) -> crate::ThreadEvent {
        let attempt_id = "A-projection";
        NewEvent::new(
            chain_root_id,
            "T-runtime",
            crate::event_types::PROVIDER_ATTEMPT_BUDGET_TRANSITION_V1,
        )
        .chain_seq(chain_seq)
        .thread_seq(chain_seq)
        .payload(
            serde_json::to_value(ryeos_accounting::ProviderAttemptBudgetTransitionV1 {
                version: ryeos_accounting::PROVIDER_ATTEMPT_BUDGET_TRANSITION_VERSION,
                transition_id: ryeos_accounting::transition_id(attempt_id, 1),
                transition_sequence: 1,
                attempt_id: attempt_id.to_string(),
                budget_authority_site_id: "S-site".to_string(),
                ledger_epoch: 1,
                execution_budget_id: "B-execution".to_string(),
                root_chain_id: "T-root".to_string(),
                audit_chain_root_id: "T-root".to_string(),
                directive_budget_id: Some("D-directive".to_string()),
                thread_id: "T-runtime".to_string(),
                turn: 1,
                attempt_number: 1,
                transition: ryeos_accounting::AttemptBudgetState::Reserved,
                observation: false,
                config_hash: config_hash.to_string(),
                provider_id: "provider".to_string(),
                model: "model".to_string(),
                profile: None,
                reserved_usd_nanos: 500_000_000,
                budget_charge_usd_nanos: None,
                provider_actual_usd_nanos: None,
                released_usd_nanos: None,
                charge_basis: None,
                occurred_at_ms: 1_000,
                reason: None,
            })
            .unwrap(),
        )
        .build_with_ts("2026-07-24T00:00:00Z".to_string())
    }

    fn resource_transition_event(
        chain_seq: u64,
        transition_sequence: u32,
        transition: ryeos_accounting::ResourceBudgetState,
    ) -> crate::ThreadEvent {
        resource_transition_event_for(
            "R-projection",
            "T-runtime",
            chain_seq,
            transition_sequence,
            transition,
        )
    }

    fn resource_transition_event_for(
        operation_id: &str,
        thread_id: &str,
        chain_seq: u64,
        transition_sequence: u32,
        transition: ryeos_accounting::ResourceBudgetState,
    ) -> crate::ThreadEvent {
        let charged = matches!(
            transition,
            ryeos_accounting::ResourceBudgetState::Reconciled
                | ryeos_accounting::ResourceBudgetState::ChargedReservedMaximum
                | ryeos_accounting::ResourceBudgetState::ReservationBoundViolated
        );
        let observed = matches!(
            transition,
            ryeos_accounting::ResourceBudgetState::Reconciled
                | ryeos_accounting::ResourceBudgetState::ReservationBoundViolated
                | ryeos_accounting::ResourceBudgetState::AdvisoryReconciled
        );
        let advisory = matches!(
            transition,
            ryeos_accounting::ResourceBudgetState::AdvisoryPending
                | ryeos_accounting::ResourceBudgetState::AdvisoryReleasedUnissued
                | ryeos_accounting::ResourceBudgetState::AdvisoryIssued
                | ryeos_accounting::ResourceBudgetState::AdvisoryReconciled
        );
        NewEvent::new(
            "T-root",
            thread_id,
            crate::event_types::RESOURCE_BUDGET_TRANSITION_V1,
        )
        .chain_seq(chain_seq)
        .thread_seq(chain_seq)
        .payload(
            serde_json::to_value(ryeos_accounting::ResourceBudgetTransitionV1 {
                version: ryeos_accounting::RESOURCE_BUDGET_TRANSITION_VERSION,
                transition_id: ryeos_accounting::transition_id(operation_id, transition_sequence),
                transition_sequence,
                operation_id: operation_id.to_string(),
                budget_authority_site_id: "S-site".to_string(),
                ledger_epoch: 1,
                execution_budget_id: "B-execution".to_string(),
                root_chain_id: "T-root".to_string(),
                audit_chain_root_id: "T-root".to_string(),
                thread_id: thread_id.to_string(),
                launch_generation: "G-launch".to_string(),
                owner_incarnation: "I-process".to_string(),
                stable_resource_id: "gpu-0".to_string(),
                authority_digest: ryeos_accounting::HexDigest::new("a".repeat(64)).unwrap(),
                transition,
                reserved_usd_nanos: if advisory { 0 } else { 2_000_000 },
                budget_charge_usd_nanos: charged.then_some(1_500_000),
                usage_digest: observed
                    .then(|| ryeos_accounting::HexDigest::new("b".repeat(64)).unwrap()),
                occurred_at_ms: 1_000 + i64::from(transition_sequence),
            })
            .unwrap(),
        )
        .build_with_ts("2026-07-24T00:00:00Z".to_string())
    }

    #[test]
    fn accounting_transition_projection_retains_exact_append_once_identity() {
        let db = test_db();
        assert_eq!(
            provider_attempt_budget_projection_bounds(&db).unwrap(),
            AccountingProjectionBounds::default()
        );
        let event = budget_transition_event(1, "cfg");
        project_event(&db, &event).unwrap();
        // Re-projecting the exact same chain event is semantically
        // idempotent.
        project_event(&db, &event).unwrap();

        let transition_id = ryeos_accounting::transition_id("A-projection", 1);
        let identity = get_provider_attempt_budget_transition_identity(&db, &transition_id)
            .unwrap()
            .unwrap();
        assert_eq!(identity.attempt_id, "A-projection");
        assert_eq!(identity.transition_sequence, 1);
        assert_eq!(identity.chain_seq, 1);
        assert_eq!(
            identity.payload_fingerprint,
            lillux::sha256_hex(lillux::canonical_json(&event.payload).unwrap().as_bytes())
        );
        assert_eq!(
            provider_attempt_budget_projection_bounds(&db).unwrap(),
            AccountingProjectionBounds {
                retained_attempt_count: 1,
                oldest_occurred_at_ms: Some(1_000),
                newest_occurred_at_ms: Some(1_000),
            }
        );
    }

    #[test]
    fn accounting_transition_projection_tolerates_identical_replay_at_later_chain_seq() {
        // A lost publisher ack can legally re-append a byte-identical
        // transition at a later chain position; the projection must not
        // poison itself — the first projected chain_seq stays
        // authoritative.
        let db = test_db();
        project_event(&db, &budget_transition_event(1, "cfg")).unwrap();
        project_event(&db, &budget_transition_event(7, "cfg")).unwrap();
        let transition_id = ryeos_accounting::transition_id("A-projection", 1);
        let identity = get_provider_attempt_budget_transition_identity(&db, &transition_id)
            .unwrap()
            .unwrap();
        assert_eq!(identity.chain_seq, 1);
    }

    #[test]
    fn accounting_transition_projection_rejects_identical_payload_on_a_different_chain() {
        // The replay tolerance is same-chain only: a byte-identical payload
        // appended to a chain other than its declared audit chain is an
        // integrity failure, not a benign duplicate.
        let db = test_db();
        project_event(&db, &budget_transition_event(1, "cfg")).unwrap();
        let error =
            project_event(&db, &budget_transition_event_on_chain("T-other", 2, "cfg")).unwrap_err();
        assert!(format!("{error:#}").contains("declares audit chain"));
    }

    #[test]
    fn accounting_transition_projection_rejects_reused_id_with_changed_payload() {
        let db = test_db();
        project_event(&db, &budget_transition_event(1, "cfg")).unwrap();
        let error = project_event(&db, &budget_transition_event(2, "changed")).unwrap_err();
        assert!(format!("{error:#}").contains("contradicts its projected publication identity"));
    }

    #[test]
    fn resource_transition_projection_is_typed_monotonic_and_append_once() {
        use ryeos_accounting::ResourceBudgetState::{Issued, Reconciled, Reserved};

        let db = test_db();
        let reserved = resource_transition_event(1, 1, Reserved);
        project_event(&db, &reserved).unwrap();
        project_event(&db, &reserved).unwrap();
        project_event(&db, &resource_transition_event(2, 2, Issued)).unwrap();
        project_event(&db, &resource_transition_event(3, 3, Reconciled)).unwrap();

        let transition_id = ryeos_accounting::transition_id("R-projection", 3);
        let identity = get_resource_budget_transition_identity(&db, &transition_id)
            .unwrap()
            .unwrap();
        assert_eq!(identity.operation_id, "R-projection");
        assert_eq!(identity.transition_sequence, 3);
        assert_eq!(identity.chain_seq, 3);

        let regression = resource_transition_event(4, 4, Reserved);
        let error = project_event(&db, &regression).unwrap_err();
        assert!(format!("{error:#}").contains("illegal resource budget transition"));

        let mut contradictory = resource_transition_event(5, 1, Reserved);
        contradictory.payload["occurred_at_ms"] = json!(9_999);
        let error = project_event(&db, &contradictory).unwrap_err();
        assert!(format!("{error:#}").contains("contradicts its projected publication identity"));
    }

    #[test]
    fn advisory_projection_retains_partial_then_accepts_exact_completion() {
        use ryeos_accounting::ResourceBudgetState::{
            AdvisoryIssued, AdvisoryPending, AdvisoryReconciled,
        };

        let db = test_db();
        project_event(&db, &resource_transition_event(1, 1, AdvisoryPending)).unwrap();
        project_event(&db, &resource_transition_event(2, 2, AdvisoryIssued)).unwrap();

        let mut partial = resource_transition_event(3, 3, AdvisoryIssued);
        partial.payload["usage_digest"] = json!("b".repeat(64));
        project_event(&db, &partial).unwrap();
        let pending = summarize_direct_resource_cost(&db, "T-runtime").unwrap();
        assert_eq!(pending.operation_count, 1);
        assert_eq!(pending.settled_operation_count, 0);
        assert_eq!(pending.unresolved_operation_count, 1);

        project_event(&db, &resource_transition_event(4, 4, AdvisoryReconciled)).unwrap();
        let settled = summarize_direct_resource_cost(&db, "T-runtime").unwrap();
        assert_eq!(settled.operation_count, 1);
        assert_eq!(settled.settled_operation_count, 1);
        assert_eq!(settled.unresolved_operation_count, 0);
        assert_eq!(settled.budget_charge_usd_nanos, 0);
    }

    #[test]
    fn direct_resource_cost_summary_covers_every_terminal_and_pending_branch() {
        use ryeos_accounting::ResourceBudgetState as S;

        let db = test_db();
        let scenarios: &[(&str, &str, &[S], i64, i64)] = &[
            ("denied", "T-denied", &[S::ReservationDenied], 1, 0),
            (
                "released",
                "T-released",
                &[S::Reserved, S::ReleasedUnissued],
                1,
                0,
            ),
            (
                "charged-max",
                "T-charged-max",
                &[S::Reserved, S::Issued, S::ChargedReservedMaximum],
                1,
                1_500_000,
            ),
            (
                "max-refined",
                "T-max-refined",
                &[
                    S::Reserved,
                    S::Issued,
                    S::ChargedReservedMaximum,
                    S::Reconciled,
                ],
                1,
                1_500_000,
            ),
            (
                "violated",
                "T-violated",
                &[S::Reserved, S::Issued, S::ReservationBoundViolated],
                1,
                1_500_000,
            ),
            (
                "advisory-released",
                "T-advisory-released",
                &[S::AdvisoryPending, S::AdvisoryReleasedUnissued],
                1,
                0,
            ),
            (
                "advisory-reconciled",
                "T-advisory-reconciled",
                &[S::AdvisoryPending, S::AdvisoryIssued, S::AdvisoryReconciled],
                1,
                0,
            ),
            ("pending", "T-pending", &[S::Reserved], 0, 0),
            (
                "advisory-pending",
                "T-advisory-pending",
                &[S::AdvisoryPending, S::AdvisoryIssued],
                0,
                0,
            ),
        ];

        let mut chain_seq = 10u64;
        for (operation, thread, transitions, settled, charge) in scenarios {
            for (index, transition) in transitions.iter().copied().enumerate() {
                project_event(
                    &db,
                    &resource_transition_event_for(
                        &format!("R-{operation}"),
                        thread,
                        chain_seq,
                        u32::try_from(index + 1).unwrap(),
                        transition,
                    ),
                )
                .unwrap();
                chain_seq += 1;
            }
            let summary = summarize_direct_resource_cost(&db, thread).unwrap();
            assert_eq!(summary.operation_count, 1, "{operation}");
            assert_eq!(summary.settled_operation_count, *settled, "{operation}");
            assert_eq!(
                summary.unresolved_operation_count,
                1 - *settled,
                "{operation}"
            );
            assert_eq!(summary.budget_charge_usd_nanos, *charge, "{operation}");
        }
    }

    fn insert_thread(
        db: &ProjectionDb,
        thread_id: &str,
        chain_root_id: &str,
        status: ThreadStatus,
    ) {
        insert_thread_with_upstream(db, thread_id, chain_root_id, status, None);
    }

    fn insert_thread_with_upstream(
        db: &ProjectionDb,
        thread_id: &str,
        chain_root_id: &str,
        status: ThreadStatus,
        upstream_thread_id: Option<&str>,
    ) {
        let mut builder = ThreadSnapshotBuilder::new(
            thread_id,
            chain_root_id,
            "directive",
            "directive:system/test",
            "directive-runtime",
        )
        .status(status)
        .upstream_thread_id(upstream_thread_id.map(str::to_string))
        .created_at("2026-06-01T00:00:00Z".to_string());
        builder = match status {
            ThreadStatus::Created => builder.updated_at("2026-06-01T00:00:00Z".to_string()),
            ThreadStatus::Running => builder
                .started_at(Some("2026-06-01T00:00:01Z".to_string()))
                .updated_at("2026-06-01T00:00:01Z".to_string()),
            status if status.is_terminal() => builder
                .started_at(Some("2026-06-01T00:00:01Z".to_string()))
                .finished_at(Some("2026-06-01T00:00:02Z".to_string()))
                .updated_at("2026-06-01T00:00:02Z".to_string()),
            _ => unreachable!("ThreadStatus vocabulary is exhaustive"),
        };
        if thread_id == chain_root_id {
            builder = builder.captured_history_policy(Some(CapturedThreadHistoryPolicy {
                retention: ThreadHistoryRetention::Durable,
                canonical_item_ref: "directive:system/test".to_string(),
                item_content_hash: "11".repeat(32),
                item_signer_fingerprint: Some("22".repeat(32)),
                item_trust_class: CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: "33".repeat(32),
                resolved_from: CapturedPolicyProvenance::NodeDefault {
                    node_policy: CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }));
        }
        let snapshot = builder.build();
        project_thread_snapshot(db, &snapshot, chain_root_id).unwrap();
    }

    fn project_continuation_event(
        db: &ProjectionDb,
        chain_root_id: &str,
        source_thread_id: &str,
        successor_thread_id: &str,
        chain_seq: u64,
    ) {
        let event = NewEvent::new(chain_root_id, source_thread_id, "thread_continued")
            .chain_seq(chain_seq)
            .thread_seq(chain_seq)
            .payload(json!({
                "successor_thread_id": successor_thread_id,
                "reason": "test",
            }))
            .build_with_ts(format!("2026-06-01T00:{chain_seq:02}:00Z"));
        project_event(db, &event).unwrap();
    }

    /// Project a `thread_continued` edge. `reason`/`fingerprint` are optional;
    /// the OPERATOR path carries `Some("operator_follow_up")` + `Some(fp)`, a
    /// MACHINE link carries a free-form reason + no fingerprint.
    fn project_cont_edge(
        db: &ProjectionDb,
        chain_root_id: &str,
        source_thread_id: &str,
        successor_thread_id: &str,
        chain_seq: u64,
        reason: Option<&str>,
        fingerprint: Option<&str>,
    ) {
        let mut payload = json!({ "successor_thread_id": successor_thread_id });
        if let Some(r) = reason {
            payload["reason"] = json!(r);
        }
        if let Some(fp) = fingerprint {
            payload["successor_request_fingerprint"] = json!(fp);
        }
        let event = NewEvent::new(chain_root_id, source_thread_id, "thread_continued")
            .chain_seq(chain_seq)
            .thread_seq(chain_seq)
            .payload(payload)
            .build_with_ts(format!("2026-06-01T00:{chain_seq:02}:00Z"));
        project_event(db, &event).unwrap();
    }

    #[test]
    fn machine_depth_counts_verified_machine_links() {
        // root → A → B → C, all MACHINE links (reason turn_limit, no fingerprint).
        let db = test_db();
        insert_thread(&db, "root", "K", ThreadStatus::Continued);
        insert_thread_with_upstream(&db, "A", "K", ThreadStatus::Continued, Some("root"));
        insert_thread_with_upstream(&db, "B", "K", ThreadStatus::Continued, Some("A"));
        insert_thread_with_upstream(&db, "C", "K", ThreadStatus::Created, Some("B"));
        project_cont_edge(&db, "K", "root", "A", 1, Some("turn_limit"), None);
        project_cont_edge(&db, "K", "A", "B", 2, Some("turn_limit"), None);
        project_cont_edge(&db, "K", "B", "C", 3, Some("turn_limit"), None);
        assert_eq!(
            consecutive_machine_continuation_depth(&db, "C", 100).unwrap(),
            3
        );
        // The cap bounds the walk.
        assert_eq!(
            consecutive_machine_continuation_depth(&db, "C", 2).unwrap(),
            2
        );
        // A chain root (no upstream) has depth 0.
        assert_eq!(
            consecutive_machine_continuation_depth(&db, "root", 100).unwrap(),
            0
        );
        // An old machine edge with a MISSING reason still counts as machine.
        let db_m = test_db();
        insert_thread(&db_m, "r", "Km", ThreadStatus::Continued);
        insert_thread_with_upstream(&db_m, "s", "Km", ThreadStatus::Created, Some("r"));
        project_cont_edge(&db_m, "Km", "r", "s", 1, None, None);
        assert_eq!(
            consecutive_machine_continuation_depth(&db_m, "s", 100).unwrap(),
            1
        );
    }

    #[test]
    fn machine_depth_ignores_non_continuation_upstream() {
        // `upstream_thread_id` set with NO thread_continued edge (e.g. a
        // compose-context child) must NOT count as a machine continuation.
        let db = test_db();
        insert_thread(&db, "parent", "K", ThreadStatus::Running);
        insert_thread_with_upstream(&db, "child", "K", ThreadStatus::Created, Some("parent"));
        // no continuation edge projected for parent
        assert_eq!(
            consecutive_machine_continuation_depth(&db, "child", 100).unwrap(),
            0
        );

        // An upstream that continued to a DIFFERENT successor must not count for
        // this thread.
        let db2 = test_db();
        insert_thread(&db2, "p", "K2", ThreadStatus::Continued);
        insert_thread_with_upstream(&db2, "x", "K2", ThreadStatus::Created, Some("p"));
        project_cont_edge(&db2, "K2", "p", "OTHER", 1, Some("turn_limit"), None); // p → OTHER, not x
        assert_eq!(
            consecutive_machine_continuation_depth(&db2, "x", 100).unwrap(),
            0
        );
    }

    #[test]
    fn machine_depth_operator_reset_requires_fingerprint() {
        // A VERIFIED operator link (reason + fingerprint) resets the run.
        let db = test_db();
        insert_thread(&db, "r", "K", ThreadStatus::Continued);
        insert_thread_with_upstream(&db, "a", "K", ThreadStatus::Completed, Some("r"));
        insert_thread_with_upstream(&db, "c", "K", ThreadStatus::Created, Some("a"));
        project_cont_edge(
            &db,
            "K",
            "r",
            "a",
            1,
            Some(ContinuationReasonMarker::OperatorFollowUp.as_str()),
            Some("sha256:fp"),
        );
        project_cont_edge(&db, "K", "a", "c", 2, Some("turn_limit"), None);
        // from c: c←a machine (1); a←r operator (verified) → stop. depth 1.
        assert_eq!(
            consecutive_machine_continuation_depth(&db, "c", 100).unwrap(),
            1
        );

        // A machine link SPOOFING reason "operator_follow_up" WITHOUT a fingerprint
        // must NOT reset — it counts as machine, so the cap cannot be bypassed.
        let db2 = test_db();
        insert_thread(&db2, "r", "K2", ThreadStatus::Continued);
        insert_thread_with_upstream(&db2, "a", "K2", ThreadStatus::Continued, Some("r"));
        insert_thread_with_upstream(&db2, "c", "K2", ThreadStatus::Created, Some("a"));
        // spoofed marker, NO fingerprint
        project_cont_edge(
            &db2,
            "K2",
            "r",
            "a",
            1,
            Some(ContinuationReasonMarker::OperatorFollowUp.as_str()),
            None,
        );
        project_cont_edge(&db2, "K2", "a", "c", 2, Some("turn_limit"), None);
        // from c: c←a machine (1); a←r spoofed-operator-no-fp → counts machine (2).
        assert_eq!(
            consecutive_machine_continuation_depth(&db2, "c", 100).unwrap(),
            2
        );
    }

    #[test]
    fn machine_depth_resets_on_graph_follow_resume() {
        // A graph follow-resume edge (daemon-only marker, no fingerprint) is
        // structural progress, not an autonomous run, so it resets the count: a
        // machine edge above it has depth 1, not prior-depth + 1.
        let db = test_db();
        insert_thread(&db, "r", "K", ThreadStatus::Continued);
        insert_thread_with_upstream(&db, "a", "K", ThreadStatus::Continued, Some("r"));
        insert_thread_with_upstream(&db, "c", "K", ThreadStatus::Created, Some("a"));
        project_cont_edge(
            &db,
            "K",
            "r",
            "a",
            1,
            Some(ContinuationReasonMarker::GraphFollowResume.as_str()),
            None,
        );
        project_cont_edge(&db, "K", "a", "c", 2, Some("turn_limit"), None);
        // from c: c←a machine (1); a←r follow-resume → stop. depth 1.
        assert_eq!(
            consecutive_machine_continuation_depth(&db, "c", 100).unwrap(),
            1
        );
    }

    fn project_usage_event(
        db: &ProjectionDb,
        chain_root_id: &str,
        thread_id: &str,
        chain_seq: u64,
        input_tokens: u64,
        output_tokens: u64,
    ) {
        let event = NewEvent::new(chain_root_id, thread_id, "thread_usage")
            .chain_seq(chain_seq)
            .thread_seq(chain_seq)
            .payload(json!({
                "completed_turns": chain_seq,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "spend_usd": ryeos_accounting::UsdNanos::from_nanos(
                    i64::try_from((input_tokens + output_tokens) * 1_000_000).unwrap()
                )
                .unwrap(),
                "spawns_used": 0,
                "started_at": "2026-06-01T00:00:00Z",
                "settled_at": format!("2026-06-01T00:0{chain_seq}:00Z"),
                "last_settled_turn_seq": chain_seq,
                "elapsed_ms": chain_seq * 100,
            }))
            .build_with_ts(format!("2026-06-01T00:0{chain_seq}:00Z"));
        project_event(db, &event).unwrap();
    }

    #[test]
    fn get_thread_returns_inserted_thread() {
        let db = test_db();
        insert_thread(&db, "T-1", "chain-A", ThreadStatus::Created);

        let row = get_thread(&db, "T-1").unwrap().unwrap();
        assert_eq!(row.thread_id, "T-1");
        assert_eq!(row.chain_root_id, "chain-A");
        assert_eq!(row.status, "created");
        assert_eq!(row.kind, "directive");
        assert_eq!(row.launch_mode, "wait");
    }

    #[test]
    fn get_thread_returns_none_for_missing() {
        let db = test_db();
        assert!(get_thread(&db, "nope").unwrap().is_none());
    }

    #[test]
    fn list_threads_by_chain_filters_correctly() {
        let db = test_db();
        insert_thread(&db, "T-1", "chain-A", ThreadStatus::Created);
        insert_thread(&db, "T-2", "chain-A", ThreadStatus::Running);
        insert_thread(&db, "T-3", "chain-B", ThreadStatus::Created);

        let rows = list_threads_by_chain(&db, "chain-A").unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.chain_root_id == "chain-A"));

        let rows_b = list_threads_by_chain(&db, "chain-B").unwrap();
        assert_eq!(rows_b.len(), 1);
        assert_eq!(rows_b[0].thread_id, "T-3");
    }

    #[test]
    fn list_threads_by_chain_empty() {
        let db = test_db();
        let rows = list_threads_by_chain(&db, "chain-X").unwrap();
        assert!(rows.is_empty());
    }

    #[test]
    fn list_threads_by_status_filters() {
        let db = test_db();
        insert_thread(&db, "T-1", "chain-A", ThreadStatus::Created);
        insert_thread(&db, "T-2", "chain-A", ThreadStatus::Running);
        insert_thread(&db, "T-3", "chain-A", ThreadStatus::Completed);

        let rows = list_threads_by_status(&db, &["created", "running"]).unwrap();
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn list_threads_limits() {
        let db = test_db();
        insert_thread(&db, "T-1", "chain-A", ThreadStatus::Created);
        insert_thread(&db, "T-2", "chain-A", ThreadStatus::Created);

        let rows = list_threads(&db, 1).unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn active_thread_count_excludes_terminal() {
        let db = test_db();
        insert_thread(&db, "T-1", "chain-A", ThreadStatus::Created);
        insert_thread(&db, "T-2", "chain-A", ThreadStatus::Running);
        insert_thread(&db, "T-3", "chain-A", ThreadStatus::Completed);
        insert_thread(&db, "T-4", "chain-A", ThreadStatus::Failed);

        assert_eq!(active_thread_count(&db).unwrap(), 2);
    }

    #[test]
    fn get_thread_result_returns_none_when_missing() {
        let db = test_db();
        assert!(get_thread_result(&db, "T-x").unwrap().is_none());
    }

    #[test]
    fn get_thread_result_rejects_oversized_blob_before_reading_it() {
        let db = test_db();
        let oversized = i64::try_from(crate::objects::MAX_THREAD_RESULT_CONTENT_BYTES + 1).unwrap();
        db.with_sql(|connection| {
            Ok(connection.execute(
                "INSERT INTO thread_results \
                 (thread_id, chain_root_id, status, result, updated_at) \
                 VALUES ('T-large', 'chain-A', 'completed', zeroblob(?1), 'now')",
                [oversized],
            )?)
        })
        .unwrap();

        let error = get_thread_result(&db, "T-large").unwrap_err();
        assert!(error.to_string().contains("result is"));
        assert!(error.to_string().contains("maximum"));
    }

    #[test]
    fn get_thread_result_accepts_content_larger_than_one_event() {
        let db = test_db();
        let content = vec![b'x'; crate::objects::MAX_THREAD_EVENT_SERIALIZED_BYTES + 1];
        db.with_sql(|connection| {
            Ok(connection.execute(
                "INSERT INTO thread_results \
                 (thread_id, chain_root_id, status, result, updated_at) \
                 VALUES ('T-result', 'chain-A', 'completed', ?1, 'now')",
                [&content],
            )?)
        })
        .unwrap();

        let row = get_thread_result(&db, "T-result")
            .unwrap()
            .expect("result row");
        assert_eq!(row.result.as_deref(), Some(content.as_slice()));
    }

    #[test]
    fn thread_result_error_previews_bound_oversized_errors() {
        let db = test_db();
        db.with_sql(|connection| {
            Ok(connection.execute(
                "INSERT INTO thread_results \
                 (thread_id, chain_root_id, status, error, updated_at) \
                 VALUES ('T-small', 'T-small', 'failed', ?1, 'now'), \
                        ('T-large', 'T-large', 'failed', ?2, 'now')",
                rusqlite::params![
                    r#"{"result":"use ?? for fallback"}"#,
                    serde_json::json!({ "result": "x".repeat(128) }).to_string(),
                ],
            )?)
        })
        .unwrap();

        let previews = thread_result_error_previews(
            &db,
            &["T-small".to_string(), "T-large".to_string()],
            2,
            64,
        )
        .unwrap();
        assert_eq!(previews["T-small"], r#"{"result":"use ?? for fallback"}"#);
        assert!(previews["T-large"].contains("inspect thread"));
    }

    #[test]
    fn list_thread_children_via_edges() {
        let db = test_db();
        insert_thread(&db, "T-parent", "chain-A", ThreadStatus::Running);
        insert_thread(&db, "T-child1", "chain-A", ThreadStatus::Created);
        insert_thread(&db, "T-child2", "chain-A", ThreadStatus::Created);

        project_thread_edge(
            &db,
            "chain-A",
            "T-parent",
            "T-child1",
            Some(1),
            Some("spawn"),
        )
        .unwrap();
        project_thread_edge(&db, "chain-A", "T-parent", "T-child2", Some(2), None).unwrap();

        let children = list_thread_children(&db, "T-parent").unwrap();
        assert_eq!(children.len(), 2);
        let ids: Vec<&str> = children.iter().map(|c| c.thread_id.as_str()).collect();
        assert!(ids.contains(&"T-child1"));
        assert!(ids.contains(&"T-child2"));
    }

    #[test]
    fn list_thread_edges_by_chain() {
        let db = test_db();
        project_thread_edge(&db, "chain-A", "T-p", "T-c1", Some(1), Some("reason")).unwrap();
        project_thread_edge(&db, "chain-A", "T-p", "T-c2", None, None).unwrap();

        let edges = list_thread_edges(&db, "chain-A").unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0].parent_thread_id, "T-p");
        assert_eq!(edges[0].child_thread_id, "T-c1");
        assert_eq!(edges[0].spawn_seq, Some(1));
        assert_eq!(edges[0].spawn_reason, Some("reason".to_string()));
        assert_eq!(edges[1].spawn_seq, None);
    }

    #[test]
    fn execution_tree_resolves_root_and_combines_spawn_and_continuation_edges() {
        let db = test_db();
        insert_thread(&db, "T-root", "T-root", ThreadStatus::Running);
        insert_thread(&db, "T-child", "T-child", ThreadStatus::Running);
        insert_thread(&db, "T-resume", "T-root", ThreadStatus::Created);
        insert_thread(&db, "T-sub", "T-sub", ThreadStatus::Created);
        db.with_sql(|connection| {
            Ok(connection.execute(
                "UPDATE threads SET upstream_thread_id = 'T-root' WHERE thread_id = 'T-resume'",
                [],
            )?)
        })
        .unwrap();
        // The parent's signed handoff is what makes `T-resume` a continuation.
        db.with_sql(|connection| Ok(connection.execute(
            "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
             VALUES (?, 'T-root', 9, 'T-root', 9, 'thread_continued', 'durable', '2026-01-01T00:00:09Z', X'00')",
            ["f".repeat(64)],
        )?)).unwrap();
        project_thread_edge(&db, "T-root", "T-root", "T-child", Some(1), Some("follow")).unwrap();
        project_thread_edge(
            &db,
            "T-root",
            "T-root",
            "T-resume",
            Some(2),
            Some("spawned"),
        )
        .unwrap();
        project_thread_edge(
            &db,
            "T-child",
            "T-child",
            "T-sub",
            Some(1),
            Some("dispatch"),
        )
        .unwrap();

        let rows = execution_tree(&db, "T-sub", 16, 20).unwrap();
        assert_eq!(rows.first().unwrap().thread.thread_id, "T-root");
        let by_id = rows
            .iter()
            .map(|row| (row.thread.thread_id.as_str(), row))
            .collect::<HashMap<_, _>>();
        assert_eq!(by_id["T-child"].relation, "follow");
        assert_eq!(by_id["T-resume"].relation, "continued");
        assert_eq!(by_id["T-sub"].relation, "spawned");
        assert_eq!(
            by_id["T-sub"].tree_parent_thread_id.as_deref(),
            Some("T-child")
        );
        assert_eq!(by_id["T-sub"].depth, 2);
    }

    /// A same-chain child holds one edge derived from its `upstream_thread_id`
    /// (no source event) and, once the daemon writes its lineage event, a second
    /// edge derived from that event. The tree walks pairs, so the child is one
    /// row, and only the event-derived edge counts as the lineage event.
    #[test]
    fn execution_tree_collapses_the_derived_and_event_edges_of_one_pair() {
        let db = test_db();
        insert_thread(&db, "T-root", "T-root", ThreadStatus::Running);
        insert_thread_with_upstream(
            &db,
            "T-child",
            "T-root",
            ThreadStatus::Running,
            Some("T-root"),
        );
        let pair_rows = |db: &ProjectionDb| {
            list_thread_edges(db, "T-root")
                .unwrap()
                .into_iter()
                .filter(|edge| {
                    edge.parent_thread_id == "T-root" && edge.child_thread_id == "T-child"
                })
                .count()
        };
        if pair_rows(&db) == 0 {
            project_thread_edge(&db, "T-root", "T-root", "T-child", None, Some("spawned")).unwrap();
        }
        assert_eq!(
            pair_rows(&db),
            1,
            "one edge derived from upstream_thread_id"
        );
        assert!(
            !thread_spawn_event_edge_exists(&db, "T-root", "T-child").unwrap(),
            "the derived edge is not the lineage event"
        );

        db.with_sql(|connection| {
            Ok(connection.execute(
                "INSERT INTO thread_edges (
                    chain_root_id, parent_thread_id, child_thread_id, spawn_seq,
                    spawn_reason, source_event_hash, created_at
                ) VALUES ('T-root', 'T-root', 'T-child', NULL, 'dispatch', ?, '2026-06-01T00:00:03Z')",
                [&"e".repeat(64)],
            )?)
        })
        .unwrap();
        assert_eq!(pair_rows(&db), 2, "both rows for the one pair");
        assert!(thread_spawn_event_edge_exists(&db, "T-root", "T-child").unwrap());

        let rows = execution_tree(&db, "T-child", 16, 20).unwrap();
        assert_eq!(
            rows.iter()
                .filter(|row| row.thread.thread_id == "T-child")
                .count(),
            1,
            "the pair is one tree row"
        );
        assert_eq!(rows.len(), 2, "the root and the child, nothing doubled");
    }

    #[test]
    fn replay_events_filters_by_thread_and_seq() {
        let db = test_db();
        db.with_sql(|connection| Ok(connection.execute(
            "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
             VALUES (?, 'chain-A', 1, 'T-1', 0, 'start', 'durable', '2026-01-01T00:00:00Z', X'00')",
            ["a".repeat(64)],
        )?)).unwrap();
        db.with_sql(|connection| Ok(connection.execute(
            "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
             VALUES (?, 'chain-A', 2, 'T-1', 1, 'step', 'durable', '2026-01-01T00:01:00Z', X'01')",
            ["b".repeat(64)],
        )?)).unwrap();
        db.with_sql(|connection| Ok(connection.execute(
            "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
             VALUES (?, 'chain-A', 3, 'T-2', 0, 'start', 'durable', '2026-01-01T00:02:00Z', X'02')",
            ["c".repeat(64)],
        )?)).unwrap();

        let all = replay_events(&db, "chain-A", None, None, 10).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].event_hash, "a".repeat(64));

        let filtered = replay_events(&db, "chain-A", Some("T-1"), None, 10).unwrap();
        assert_eq!(filtered.len(), 2);

        let after = replay_events(&db, "chain-A", Some("T-1"), Some(1), 10).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].chain_seq, 2);
    }

    #[test]
    fn chain_head_thread_is_owner_of_highest_chain_seq_event() {
        let db = test_db();
        // No events yet -> no head.
        assert_eq!(chain_head_thread(&db, "chain-A").unwrap(), None);

        db.with_sql(|connection| Ok(connection.execute(
            "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
             VALUES (?, 'chain-A', 1, 'T-1', 0, 'start', 'durable', '2026-01-01T00:00:00Z', X'00')",
            ["d".repeat(64)],
        )?)).unwrap();
        assert_eq!(
            chain_head_thread(&db, "chain-A").unwrap(),
            Some("T-1".to_string())
        );

        // Chain advances to a successor: the head follows the latest event,
        // independent of insertion timestamps.
        db.with_sql(|connection| Ok(connection.execute(
            "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
             VALUES (?, 'chain-A', 2, 'T-2', 0, 'start', 'durable', '2026-01-01T00:00:00Z', X'01')",
            ["e".repeat(64)],
        )?)).unwrap();
        assert_eq!(
            chain_head_thread(&db, "chain-A").unwrap(),
            Some("T-2".to_string())
        );

        // A different chain is unaffected.
        assert_eq!(chain_head_thread(&db, "chain-B").unwrap(), None);
    }

    #[test]
    fn bounded_chain_cut_and_navigation_use_chain_sequence_only() {
        let db = test_db();
        for seq in 1..=4_i64 {
            let event_hash = format!("{seq:064x}");
            // Deliberately reverse timestamps: navigation must remain braid-ordered.
            let timestamp = format!("2026-01-01T00:00:0{}Z", 5 - seq);
            db.with_sql(|connection| {
                Ok(connection.execute(
                    "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, \
                 thread_seq, event_type, durability, ts, payload) \
                 VALUES (?, 'chain-cut', ?, 'T-cut', ?, 'step', 'durable', ?, X'7B7D')",
                    rusqlite::params![event_hash, seq, seq, timestamp],
                )?)
            })
            .unwrap();
        }

        let cut = replay_events_through_bounded(&db, "chain-cut", None, None, 2, 10, 1024 * 1024)
            .unwrap();
        assert_eq!(
            cut.rows.iter().map(|row| row.chain_seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(!cut.has_more);

        let navigation = chain_event_navigation(&db, "chain-cut", 2).unwrap();
        assert_eq!(navigation.previous.unwrap().chain_seq, 1);
        assert_eq!(navigation.current.unwrap().chain_seq, 2);
        assert_eq!(navigation.next.unwrap().chain_seq, 3);
        assert_eq!(navigation.live_head.unwrap().chain_seq, 4);
        assert!(
            chain_event_navigation(&db, "chain-cut", 99)
                .unwrap()
                .current
                .is_none()
        );
    }

    #[test]
    fn latest_thread_events_returns_last_n_in_chronological_order() {
        let db = test_db();
        for seq in 1..=4 {
            let event_hash = format!("{seq:064x}");
            db.with_sql(|connection| Ok(connection.execute(
                "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
                 VALUES (?, 'chain-A', ?, 'T-1', ?, 'step', 'durable', '2026-01-01T00:00:00Z', X'00')",
                (&event_hash, seq, seq),
            )?))
            .unwrap();
        }

        let latest = latest_thread_events(&db, "T-1", 2).unwrap();
        assert_eq!(latest.len(), 2);
        assert_eq!(latest[0].chain_seq, 3);
        assert_eq!(latest[1].chain_seq, 4);
    }

    #[test]
    fn seat_control_queries_keep_thread_type_prefix_and_operation_filters_exact() {
        let db = test_db();
        for (seq, thread_id, event_type, operation_id) in [
            (1_i64, "T-1", "seat.facet", "op-one"),
            (2, "T-1", "ui_seat.append_receipt.v1", "op-one"),
            (3, "T-1", "ui_seat.append_receipt.v1", "op-one-suffix"),
            (4, "T-2", "ui_seat.append_receipt.v1", "op-one"),
        ] {
            let event_hash = format!("{seq:064x}");
            let payload = serde_json::to_vec(&json!({ "operation_id": operation_id })).unwrap();
            db.with_sql(|connection| Ok(connection.execute(
                "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
                 VALUES (?, 'chain-A', ?, ?, ?, ?, 'durable', '2026-01-01T00:00:00Z', ?)",
                rusqlite::params![&event_hash, seq, thread_id, seq, event_type, payload],
            )?))
            .unwrap();
            db.with_sql(|connection| {
                Ok(connection.execute(
                    "INSERT INTO event_operation_index (
                    event_hash, thread_id, event_type, operation_id, chain_seq
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![event_hash, thread_id, event_type, operation_id, seq],
                )?)
            })
            .unwrap();
        }

        let latest = latest_thread_event_by_type(&db, "T-1", "ui_seat.append_receipt.v1")
            .unwrap()
            .unwrap();
        assert_eq!(latest.chain_seq, 3);
        let latest_seat = latest_thread_event_by_type_prefix(&db, "T-1", "seat.")
            .unwrap()
            .unwrap();
        assert_eq!(latest_seat.chain_seq, 1);
        let exact =
            thread_events_by_type_operation_id(&db, "T-1", "ui_seat.append_receipt.v1", "op-one")
                .unwrap();
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].chain_seq, 2);
    }

    #[test]
    fn latest_state_anchor_uses_the_existing_milestone_event_index() {
        let db = test_db();
        for (seq, kind) in [
            (1_i64, "state_anchor"),
            (2, "ordinary_milestone"),
            (3, "state_anchor"),
        ] {
            let event_hash = format!("{seq:064x}");
            let payload = serde_json::to_vec(&serde_json::json!({"kind":kind})).unwrap();
            db.with_sql(|connection| Ok(connection.execute(
                "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
                 VALUES (?, 'chain-A', ?, 'T-1', ?, 'milestone', 'durable', '2026-01-01T00:00:00Z', ?)",
                rusqlite::params![event_hash, seq, seq, payload],
            )?))
            .unwrap();
        }
        db.with_sql(|connection| Ok(connection.execute(
            "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
             VALUES (?, 'chain-A', 4, 'T-2', 1, 'milestone', 'durable', '2026-01-01T00:00:00Z', ?)",
            rusqlite::params!["f".repeat(64), serde_json::to_vec(&serde_json::json!({"kind":"state_anchor"})).unwrap()],
        )?))
        .unwrap();

        let latest = latest_state_anchor_event(&db, "T-1")
            .unwrap()
            .expect("latest anchor");
        assert_eq!(latest.chain_seq, 3);
        assert_eq!(latest.event_hash, format!("{:064x}", 3));
        assert!(
            latest_state_anchor_event(&db, "T-missing")
                .unwrap()
                .is_none()
        );
        let chain_latest = latest_chain_state_anchor_event(&db, "chain-A")
            .unwrap()
            .expect("chain anchor");
        assert_eq!(chain_latest.thread_id, "T-2");
        assert_eq!(chain_latest.chain_seq, 4);
    }

    #[test]
    fn list_thread_artifacts_empty() {
        let db = test_db();
        let arts =
            list_thread_artifacts_bounded(&db, "T-1", 512, 1024, 256 * 1024, 4 * 1024 * 1024)
                .unwrap();
        assert!(arts.is_empty());
    }

    #[test]
    fn bounded_many_facets_binds_multiple_thread_ids_before_guard_params() {
        let db = test_db();
        for (thread_id, key, value) in [
            ("T-1", "fleet", b"alpha".as_slice()),
            ("T-2", "team", b"beta".as_slice()),
        ] {
            db.with_sql(|connection| {
                Ok(connection.execute(
                    "INSERT INTO thread_facets (thread_id, key, value, updated_at)
                     VALUES (?1, ?2, ?3, '2026-01-01T00:00:00Z')",
                    rusqlite::params![thread_id, key, value],
                )?)
            })
            .unwrap();
        }

        let thread_ids = vec!["T-1".to_string(), "T-2".to_string()];
        let facets = get_facets_many_bounded(&db, &thread_ids, 8, 32, 32, 128).unwrap();
        assert_eq!(facets.len(), 2);
        assert_eq!(facets[0].thread_id, "T-1");
        assert_eq!(facets[0].key, "fleet");
        assert_eq!(facets[0].value.as_slice(), b"alpha");
        assert_eq!(facets[1].thread_id, "T-2");
        assert_eq!(facets[1].key, "team");
        assert_eq!(facets[1].value.as_slice(), b"beta");
    }

    #[test]
    fn thread_usage_latest_keeps_newest_cumulative_event() {
        let db = test_db();
        insert_thread(&db, "T-1", "chain-A", ThreadStatus::Completed);

        project_usage_event(&db, "chain-A", "T-1", 1, 100, 10);
        project_usage_event(&db, "chain-A", "T-1", 2, 175, 25);
        project_usage_event(&db, "chain-A", "T-1", 1, 100, 10);

        let latest = get_thread_usage_latest(&db, "T-1").unwrap().unwrap();
        assert_eq!(latest.chain_seq, 2);
        assert_eq!(latest.input_tokens, 175);
        assert_eq!(latest.output_tokens, 25);
        assert_eq!(latest.completed_turns, 2);

        let totals = sum_thread_usage_latest_by_chain(&db, "chain-A").unwrap();
        assert_eq!(totals.thread_count, 1);
        assert_eq!(totals.input_tokens, 175);
        assert_eq!(totals.output_tokens, 25);
    }

    fn project_cumulative_usage(
        db: &ProjectionDb,
        chain_seq: u64,
        completed_turns: u64,
        input_tokens: u64,
        output_tokens: u64,
    ) {
        let event = NewEvent::new("chain-A", "T-1", "thread_usage")
            .chain_seq(chain_seq)
            .thread_seq(chain_seq)
            .payload(json!({
                "completed_turns": completed_turns,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "spend_usd": ryeos_accounting::UsdNanos::from_nanos(
                    i64::try_from((input_tokens + output_tokens) * 1_000_000).unwrap()
                )
                .unwrap(),
                "spawns_used": 0,
                "started_at": "2026-06-01T00:00:00Z",
                "settled_at": "2026-06-01T00:05:00Z",
                "last_settled_turn_seq": completed_turns,
                "elapsed_ms": 100,
            }))
            .build_with_ts("2026-06-01T00:05:00Z".to_string());
        project_event(db, &event).unwrap();
    }

    #[test]
    fn thread_usage_latest_keeps_the_greater_cumulative_value_not_the_later_chain_seq() {
        let db = test_db();
        insert_thread(&db, "T-1", "chain-A", ThreadStatus::Running);

        // The higher chain position carries the lower cumulative figures, so
        // it is not a newer reading and the row stays on the greater one.
        project_cumulative_usage(&db, 3, 3, 300, 30);
        project_cumulative_usage(&db, 9, 2, 200, 20);
        let held = get_thread_usage_latest(&db, "T-1").unwrap().unwrap();
        assert_eq!(held.chain_seq, 3);
        assert_eq!(held.completed_turns, 3);
        assert_eq!(held.input_tokens, 300);

        // A mixed event (some figures higher, one lower) is not cumulative
        // either, whatever its position.
        project_cumulative_usage(&db, 10, 4, 250, 40);
        let held = get_thread_usage_latest(&db, "T-1").unwrap().unwrap();
        assert_eq!(held.chain_seq, 3);

        // An earlier chain position that carries the greater cumulative
        // figures takes the row.
        project_cumulative_usage(&db, 2, 5, 500, 50);
        let held = get_thread_usage_latest(&db, "T-1").unwrap().unwrap();
        assert_eq!(held.chain_seq, 2);
        assert_eq!(held.completed_turns, 5);
        assert_eq!(held.output_tokens, 50);

        // Re-projecting the same event changes nothing.
        project_cumulative_usage(&db, 2, 5, 500, 50);
        let held = get_thread_usage_latest(&db, "T-1").unwrap().unwrap();
        assert_eq!(held.chain_seq, 2);
        assert_eq!(held.input_tokens, 500);
    }

    #[test]
    fn thread_usage_latest_projects_provider_model_metadata() {
        let db = test_db();
        insert_thread(&db, "T-1", "chain-A", ThreadStatus::Completed);

        let event = NewEvent::new("chain-A", "T-1", "thread_usage")
            .chain_seq(1)
            .thread_seq(1)
            .payload(json!({
                "completed_turns": 1,
                "input_tokens": 100,
                "output_tokens": 10,
                "spend_usd": "0.11",
                "spawns_used": 0,
                "started_at": "2026-06-01T00:00:00Z",
                "settled_at": "2026-06-01T00:01:00Z",
                "last_settled_turn_seq": 1,
                "elapsed_ms": 100,
                "provider_id": "openrouter",
                "model": "anthropic/claude-sonnet-4.5",
                "profile": "default",
            }))
            .build_with_ts("2026-06-01T00:01:00Z".to_string());
        project_event(&db, &event).unwrap();

        let latest = get_thread_usage_latest(&db, "T-1").unwrap().unwrap();
        assert_eq!(latest.provider_id.as_deref(), Some("openrouter"));
        assert_eq!(latest.model.as_deref(), Some("anthropic/claude-sonnet-4.5"));
        assert_eq!(latest.profile.as_deref(), Some("default"));
    }

    #[test]
    fn usage_totals_exclude_continued_source_threads() {
        let db = test_db();
        insert_thread(&db, "T-source", "chain-A", ThreadStatus::Running);
        project_usage_event(&db, "chain-A", "T-source", 1, 100, 10);
        insert_thread(&db, "T-source", "chain-A", ThreadStatus::Continued);

        insert_thread_with_upstream(
            &db,
            "T-successor",
            "chain-A",
            ThreadStatus::Completed,
            Some("T-source"),
        );
        project_continuation_event(&db, "chain-A", "T-source", "T-successor", 2);
        project_usage_event(&db, "chain-A", "T-successor", 3, 150, 15);

        let totals = sum_thread_usage_latest_by_chain(&db, "chain-A").unwrap();
        assert_eq!(totals.thread_count, 1);
        assert_eq!(totals.input_tokens, 150);
        assert_eq!(totals.output_tokens, 15);
    }

    #[test]
    fn usage_totals_exclude_completed_operator_source_threads() {
        // Operator follow-up: the predecessor stays `completed` (its terminal
        // snapshot is preserved), but its successor's usage is cumulative. The
        // predecessor must still be superseded — not double-counted — even
        // though its status is not `continued`.
        let db = test_db();
        insert_thread(&db, "T-source", "chain-A", ThreadStatus::Running);
        project_usage_event(&db, "chain-A", "T-source", 1, 100, 10);
        insert_thread(&db, "T-source", "chain-A", ThreadStatus::Completed);

        insert_thread_with_upstream(
            &db,
            "T-successor",
            "chain-A",
            ThreadStatus::Completed,
            Some("T-source"),
        );
        project_continuation_event(&db, "chain-A", "T-source", "T-successor", 2);
        project_usage_event(&db, "chain-A", "T-successor", 3, 150, 15);

        let totals = sum_thread_usage_latest_by_chain(&db, "chain-A").unwrap();
        assert_eq!(
            totals.thread_count, 1,
            "completed predecessor must be superseded"
        );
        assert_eq!(totals.input_tokens, 150);
        assert_eq!(totals.output_tokens, 15);
    }

    #[test]
    fn usage_totals_keep_continued_source_until_successor_reports_usage() {
        let db = test_db();
        insert_thread(&db, "T-source", "chain-A", ThreadStatus::Running);
        project_usage_event(&db, "chain-A", "T-source", 1, 100, 10);
        insert_thread(&db, "T-source", "chain-A", ThreadStatus::Continued);
        insert_thread_with_upstream(
            &db,
            "T-successor",
            "chain-A",
            ThreadStatus::Running,
            Some("T-source"),
        );
        project_continuation_event(&db, "chain-A", "T-source", "T-successor", 2);

        let totals = sum_thread_usage_latest_by_chain(&db, "chain-A").unwrap();
        assert_eq!(totals.thread_count, 1);
        assert_eq!(totals.input_tokens, 100);
        assert_eq!(totals.output_tokens, 10);
    }

    #[test]
    fn usage_totals_resolve_multihop_continuation_to_newest_usage_bearing_thread() {
        let db = test_db();
        insert_thread(&db, "T-a", "chain-A", ThreadStatus::Running);
        project_usage_event(&db, "chain-A", "T-a", 1, 100, 10);
        insert_thread(&db, "T-a", "chain-A", ThreadStatus::Continued);
        insert_thread_with_upstream(&db, "T-b", "chain-A", ThreadStatus::Running, Some("T-a"));
        project_continuation_event(&db, "chain-A", "T-a", "T-b", 2);
        project_usage_event(&db, "chain-A", "T-b", 3, 150, 15);
        insert_thread_with_upstream(&db, "T-b", "chain-A", ThreadStatus::Continued, Some("T-a"));
        insert_thread_with_upstream(&db, "T-c", "chain-A", ThreadStatus::Running, Some("T-b"));
        project_continuation_event(&db, "chain-A", "T-b", "T-c", 4);

        let totals = sum_thread_usage_latest_by_chain(&db, "chain-A").unwrap();
        assert_eq!(totals.thread_count, 1);
        assert_eq!(totals.input_tokens, 150);
        assert_eq!(totals.output_tokens, 15);

        project_usage_event(&db, "chain-A", "T-c", 5, 200, 20);
        let totals = sum_thread_usage_latest_by_chain(&db, "chain-A").unwrap();
        assert_eq!(totals.thread_count, 1);
        assert_eq!(totals.input_tokens, 200);
        assert_eq!(totals.output_tokens, 20);
    }

    #[test]
    fn usage_totals_do_not_treat_normal_child_as_continuation_successor() {
        let db = test_db();
        insert_thread(&db, "T-parent", "chain-A", ThreadStatus::Continued);
        project_usage_event(&db, "chain-A", "T-parent", 1, 100, 10);
        insert_thread_with_upstream(
            &db,
            "T-child",
            "chain-A",
            ThreadStatus::Completed,
            Some("T-parent"),
        );
        project_usage_event(&db, "chain-A", "T-child", 2, 50, 5);

        let totals = sum_thread_usage_latest_by_chain(&db, "chain-A").unwrap();
        assert_eq!(totals.thread_count, 2);
        assert_eq!(totals.input_tokens, 150);
        assert_eq!(totals.output_tokens, 15);
    }

    #[test]
    fn usage_totals_ignore_invalid_continuation_successor_relationship() {
        let db = test_db();
        insert_thread(&db, "T-source", "chain-A", ThreadStatus::Continued);
        project_usage_event(&db, "chain-A", "T-source", 1, 100, 10);
        insert_thread_with_upstream(
            &db,
            "T-not-successor",
            "chain-A",
            ThreadStatus::Completed,
            Some("T-other"),
        );
        project_continuation_event(&db, "chain-A", "T-source", "T-not-successor", 2);
        project_usage_event(&db, "chain-A", "T-not-successor", 3, 50, 5);

        let totals = sum_thread_usage_latest_by_chain(&db, "chain-A").unwrap();
        assert_eq!(totals.thread_count, 2);
        assert_eq!(totals.input_tokens, 150);
        assert_eq!(totals.output_tokens, 15);
    }

    #[test]
    fn thread_created_projects_usage_subject() {
        let db = test_db();
        let event = NewEvent::new("T-root", "T-root", "thread_created")
            .chain_seq(1)
            .thread_seq(1)
            .payload(json!({
                "kind": "directive",
                "item_ref": "directive:apps/example-app/ai_chat",
                "executor_ref": "runtime:directive-runtime",
                "launch_mode": "wait",
                "usage_subject": {
                    "namespace": "example-app",
                    "subject": "csm01"
                },
                "usage_subject_asserted_by": "fp:backend"
            }))
            .build_with_ts("2026-06-01T00:00:00Z".to_string());
        project_event(&db, &event).unwrap();

        let row = get_thread_usage_subject(&db, "T-root").unwrap().unwrap();
        assert_eq!(row.namespace, "example-app");
        assert_eq!(row.subject, "csm01");
        assert_eq!(row.asserted_by.as_deref(), Some("fp:backend"));
        assert_eq!(row.created_at, "2026-06-01T00:00:00Z");
    }

    #[test]
    fn usage_summary_groups_by_subject_and_asserted_by() {
        let db = test_db();

        insert_thread(&db, "T-a", "T-a", ThreadStatus::Completed);
        let event = NewEvent::new("T-a", "T-a", "thread_created")
            .chain_seq(1)
            .thread_seq(1)
            .payload(json!({
                "kind": "directive",
                "item_ref": "directive:apps/example-app/ai_chat",
                "executor_ref": "runtime:directive-runtime",
                "launch_mode": "wait",
                "usage_subject": { "namespace": "example-app", "subject": "user-a" },
                "usage_subject_asserted_by": "fp:backend"
            }))
            .build_with_ts("2026-06-01T00:00:00Z".to_string());
        project_event(&db, &event).unwrap();
        project_usage_event(&db, "T-a", "T-a", 2, 100, 10);

        insert_thread(&db, "T-b", "T-b", ThreadStatus::Completed);
        let event = NewEvent::new("T-b", "T-b", "thread_created")
            .chain_seq(1)
            .thread_seq(1)
            .payload(json!({
                "kind": "directive",
                "item_ref": "directive:apps/example-app/ai_chat",
                "executor_ref": "runtime:directive-runtime",
                "launch_mode": "wait",
                "usage_subject": { "namespace": "example-app", "subject": "user-b" },
                "usage_subject_asserted_by": "fp:other"
            }))
            .build_with_ts("2026-06-01T00:00:00Z".to_string());
        project_event(&db, &event).unwrap();
        project_usage_event(&db, "T-b", "T-b", 2, 300, 30);

        let rows = summarize_usage_by_subject(
            &db,
            UsageSummaryFilter {
                namespace: Some("example-app"),
                asserted_by: Some("fp:backend"),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].namespace, "example-app");
        assert_eq!(rows[0].subject, "user-a");
        assert_eq!(rows[0].chain_count, 1);
        assert_eq!(rows[0].thread_count, 1);
        assert_eq!(rows[0].input_tokens, 100);
        assert_eq!(rows[0].output_tokens, 10);
    }

    #[test]
    fn usage_summary_uses_continuation_effective_usage() {
        let db = test_db();
        insert_thread(&db, "T-root", "T-root", ThreadStatus::Running);
        let event = NewEvent::new("T-root", "T-root", "thread_created")
            .chain_seq(1)
            .thread_seq(1)
            .payload(json!({
                "kind": "directive",
                "item_ref": "directive:apps/example-app/ai_chat",
                "executor_ref": "runtime:directive-runtime",
                "launch_mode": "wait",
                "usage_subject": { "namespace": "example-app", "subject": "user-a" },
                "usage_subject_asserted_by": "fp:backend"
            }))
            .build_with_ts("2026-06-01T00:00:00Z".to_string());
        project_event(&db, &event).unwrap();
        project_usage_event(&db, "T-root", "T-root", 2, 100, 10);
        insert_thread(&db, "T-root", "T-root", ThreadStatus::Continued);
        insert_thread_with_upstream(
            &db,
            "T-successor",
            "T-root",
            ThreadStatus::Completed,
            Some("T-root"),
        );
        project_continuation_event(&db, "T-root", "T-root", "T-successor", 3);
        project_usage_event(&db, "T-root", "T-successor", 4, 150, 15);

        let rows = summarize_usage_by_subject(
            &db,
            UsageSummaryFilter {
                namespace: Some("example-app"),
                asserted_by: Some("fp:backend"),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].thread_count, 1);
        assert_eq!(rows[0].input_tokens, 150);
        assert_eq!(rows[0].output_tokens, 15);
    }

    /// A settled usage row for a chain-root thread with an exact `settled_at`.
    fn plant_window_usage(
        db: &ProjectionDb,
        thread_id: &str,
        asserted_by: &str,
        settled_at: &str,
        output_tokens: u64,
    ) {
        insert_thread(db, thread_id, thread_id, ThreadStatus::Completed);
        let created = NewEvent::new(thread_id, thread_id, "thread_created")
            .chain_seq(1)
            .thread_seq(1)
            .payload(json!({
                "kind": "directive",
                "item_ref": "directive:apps/example-app/ai_chat",
                "executor_ref": "runtime:directive-runtime",
                "launch_mode": "wait",
                "usage_subject": { "namespace": "example-app", "subject": thread_id },
                "usage_subject_asserted_by": asserted_by
            }))
            .build_with_ts("2026-06-01T00:00:00Z".to_string());
        project_event(db, &created).unwrap();
        let usage = NewEvent::new(thread_id, thread_id, "thread_usage")
            .chain_seq(2)
            .thread_seq(2)
            .payload(json!({
                "completed_turns": 1,
                "input_tokens": 100,
                "output_tokens": output_tokens,
                "spend_usd": ryeos_accounting::UsdNanos::from_nanos(1_000_000).unwrap(),
                "spawns_used": 0,
                "started_at": "2026-06-01T00:00:00Z",
                "settled_at": settled_at,
                "last_settled_turn_seq": 1,
                "elapsed_ms": 0,
            }))
            .build_with_ts(settled_at.to_string());
        project_event(db, &usage).unwrap();
    }

    const WINDOW_START: &str = "2026-06-02T10:00:00Z";
    const WINDOW_END: &str = "2026-06-02T11:00:00Z";

    fn window<'a>(asserted_by: Option<&'a str>) -> UsageWindowFilter<'a> {
        UsageWindowFilter {
            asserted_by,
            settled_at_gte: WINDOW_START,
            settled_at_lt: WINDOW_END,
        }
    }

    #[test]
    fn usage_window_start_is_inclusive_and_end_is_exclusive() {
        let db = test_db();
        plant_window_usage(&db, "T-before", "fp:a", "2026-06-02T09:59:59Z", 1);
        plant_window_usage(&db, "T-at-start", "fp:a", WINDOW_START, 2);
        plant_window_usage(&db, "T-inside", "fp:a", "2026-06-02T10:30:00Z", 4);
        plant_window_usage(&db, "T-last-second", "fp:a", "2026-06-02T10:59:59Z", 8);
        plant_window_usage(&db, "T-at-end", "fp:a", WINDOW_END, 16);

        let rows = summarize_usage_window(&db, window(None)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].thread_count, 3);
        assert_eq!(rows[0].output_tokens, 2 + 4 + 8);
        assert_eq!(rows[0].input_tokens, 300);
        assert_eq!(rows[0].completed_turns, 3);

        let threads = list_usage_window_threads(&db, window(None), 10).unwrap();
        let ids: Vec<&str> = threads.iter().map(|t| t.thread_id.as_str()).collect();
        assert_eq!(ids, ["T-last-second", "T-inside", "T-at-start"]);
    }

    #[test]
    fn usage_window_own_scope_is_the_asserting_principal_and_node_is_everyone() {
        let db = test_db();
        plant_window_usage(&db, "T-mine", "fp:a", "2026-06-02T10:10:00Z", 5);
        plant_window_usage(&db, "T-theirs", "fp:b", "2026-06-02T10:20:00Z", 7);

        let own = summarize_usage_window(&db, window(Some("fp:a"))).unwrap();
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].thread_count, 1);
        assert_eq!(own[0].output_tokens, 5);
        let own_threads = list_usage_window_threads(&db, window(Some("fp:a")), 10).unwrap();
        assert_eq!(own_threads.len(), 1);
        assert_eq!(own_threads[0].thread_id, "T-mine");

        let node = summarize_usage_window(&db, window(None)).unwrap();
        assert_eq!(node[0].thread_count, 2);
        assert_eq!(node[0].output_tokens, 12);
        assert!(
            summarize_usage_window(&db, window(Some("fp:nobody")))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn usage_window_thread_list_is_newest_first_and_limited() {
        let db = test_db();
        for (index, minute) in [10, 11, 12, 13].iter().enumerate() {
            plant_window_usage(
                &db,
                &format!("T-{index}"),
                "fp:a",
                &format!("2026-06-02T10:{minute}:00Z"),
                1,
            );
        }
        let threads = list_usage_window_threads(&db, window(None), 2).unwrap();
        let ids: Vec<&str> = threads.iter().map(|t| t.thread_id.as_str()).collect();
        assert_eq!(ids, ["T-3", "T-2"]);
        // The aggregate is not limited: it counts the whole window.
        assert_eq!(
            summarize_usage_window(&db, window(None)).unwrap()[0].thread_count,
            4
        );
    }

    /// Raw insert with a controlled `created_at`, so watch ordering (which lives
    /// in SQL) can be asserted deterministically across timestamps.
    fn insert_thread_at(db: &ProjectionDb, id: &str, status: &str, created_at: &str) {
        db.with_sql(|connection| Ok(connection.execute(
                "INSERT INTO threads \
                 (thread_id, chain_root_id, kind, status, item_ref, executor_ref, \
                  launch_mode, current_site_id, origin_site_id, project_authority_json, created_at, updated_at) \
                 VALUES (?1, ?1, 'directive', ?2, 'directive:test', 'test/exec', \
                  'wait', 'site:test', 'site:test', ?4, ?3, ?3)",
                rusqlite::params![
                    id,
                    status,
                    created_at,
                    r#"{"kind":"projectless","environment":{"kind":"none"}}"#
                ],
            )?))
            .unwrap();
    }

    #[test]
    fn watch_sort_orders_active_first_then_newest_limit_after() {
        let db = test_db();
        insert_thread_at(&db, "T-old-run", "running", "2026-01-01T00:00:00Z");
        insert_thread_at(&db, "T-old-done", "completed", "2026-02-01T00:00:00Z");
        insert_thread_at(&db, "T-new-run", "running", "2026-03-01T00:00:00Z");
        insert_thread_at(&db, "T-new-done", "completed", "2026-04-01T00:00:00Z");

        // Watch: active (non-terminal) before terminal, newest-first per bucket.
        let watch = list_threads_sorted(&db, 10, None, ThreadSort::Watch).unwrap();
        assert_eq!(
            watch
                .iter()
                .map(|r| r.thread_id.as_str())
                .collect::<Vec<_>>(),
            ["T-new-run", "T-old-run", "T-new-done", "T-old-done"]
        );

        // Default order is unchanged: oldest-first by created_at.
        let default = list_threads_filtered(&db, 10, None).unwrap();
        assert_eq!(
            default
                .iter()
                .map(|r| r.thread_id.as_str())
                .collect::<Vec<_>>(),
            ["T-old-run", "T-old-done", "T-new-run", "T-new-done"]
        );

        // LIMIT applies AFTER watch ordering — the single row is the top active,
        // not an arbitrary oldest row.
        let top = list_threads_sorted(&db, 1, None, ThreadSort::Watch).unwrap();
        assert_eq!(
            top.iter().map(|r| r.thread_id.as_str()).collect::<Vec<_>>(),
            ["T-new-run"]
        );
    }

    #[test]
    fn recent_bounded_thread_page_keeps_live_tail_and_late_cut_anchor() {
        let db = test_db();
        for seq in 1..=7_i64 {
            let event_hash = format!("{seq:064x}");
            db.with_sql(|connection| Ok(connection.execute(
                "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
                 VALUES (?, 'chain-recent', ?, 'T-recent', ?, 'step', 'durable', '2026-01-01T00:00:00Z', X'7B7D')",
                (&event_hash, seq, seq),
            )?))
            .unwrap();
        }
        let live =
            recent_thread_events_bounded(&db, "chain-recent", "T-recent", None, 3, 1024 * 1024)
                .unwrap();
        assert_eq!(
            live.rows
                .iter()
                .map(|row| row.chain_seq)
                .collect::<Vec<_>>(),
            vec![5, 6, 7]
        );
        assert!(live.has_more);

        let cut =
            recent_thread_events_bounded(&db, "chain-recent", "T-recent", Some(6), 3, 1024 * 1024)
                .unwrap();
        assert_eq!(
            cut.rows.iter().map(|row| row.chain_seq).collect::<Vec<_>>(),
            vec![4, 5, 6]
        );
        assert!(cut.has_more);
        assert!(
            recent_thread_events_bounded(&db, "chain-recent", "T-recent", None, 0, 1024).is_err()
        );
    }

    #[test]
    fn singleton_event_lookup_returns_two_rows_per_exact_type() {
        let db = test_db();
        for (seq, thread_id, event_type) in [
            (1_i64, "T-1", "marker.a"),
            (2, "T-1", "marker.b"),
            (3, "T-1", "marker.b"),
            (4, "T-1", "marker.b"),
            (5, "T-2", "marker.b"),
        ] {
            let event_hash = format!("{seq:064x}");
            db.with_sql(|connection| Ok(connection.execute(
                "INSERT INTO events (event_hash, chain_root_id, chain_seq, thread_id, thread_seq, event_type, durability, ts, payload) \
                 VALUES (?, 'chain-A', ?, ?, ?, ?, 'durable', '2026-01-01T00:00:00Z', X'7B7D')",
                rusqlite::params![&event_hash, seq, thread_id, seq, event_type],
            )?))
            .unwrap();
        }
        let rows = thread_events_by_type(&db, "T-1", "marker.b").unwrap();
        assert_eq!(
            rows.iter().map(|row| row.chain_seq).collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(
            thread_events_by_type(&db, "T-1", "marker.a").unwrap().len(),
            1
        );
        assert!(
            thread_events_by_type(&db, "T-1", "marker.")
                .unwrap()
                .is_empty()
        );
        assert!(
            thread_events_by_type(&db, "T-1", "marker.b-suffix")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn candidate_pages_follow_complete_sort_tuple_without_skipping_equal_timestamps() {
        let db = test_db();
        for (id, status, created_at) in [
            ("T-a", "running", "2026-01-01T00:00:00Z"),
            ("T-b", "running", "2026-01-01T00:00:00Z"),
            ("T-c", "completed", "2026-02-01T00:00:00Z"),
            ("T-d", "completed", "2026-02-01T00:00:00Z"),
        ] {
            insert_thread_at(&db, id, status, created_at);
        }
        for (sort, expected) in [
            (ThreadSort::Default, ["T-a", "T-b", "T-c", "T-d"]),
            (ThreadSort::Newest, ["T-d", "T-c", "T-b", "T-a"]),
            (ThreadSort::Watch, ["T-b", "T-a", "T-d", "T-c"]),
        ] {
            let mut after = None;
            let mut actual = Vec::new();
            loop {
                let page = list_threads_candidate_page(
                    &db,
                    1,
                    &ThreadListFilter::default(),
                    sort,
                    after.as_ref(),
                )
                .unwrap();
                let Some(row) = page.first() else { break };
                after = Some(ThreadListCursor::from_row(row));
                actual.push(row.thread_id.as_str().to_owned());
            }
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn candidate_page_preserves_filters_and_rejects_bad_limits_and_cursors() {
        let db = test_db();
        insert_thread_full(&db, "T-one", "running", "directive", "fp:one");
        insert_thread_full(&db, "T-two", "running", "directive", "fp:two");
        let filter = ThreadListFilter {
            principal: Some("fp:one".into()),
            active_only: true,
            ..Default::default()
        };
        let page = list_threads_candidate_page(&db, 2, &filter, ThreadSort::Watch, None).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].thread_id, "T-one");
        assert!(list_threads_candidate_page(&db, 0, &filter, ThreadSort::Watch, None).is_err());
        assert!(
            list_threads_candidate_page(
                &db,
                MAX_THREAD_CANDIDATE_PAGE + 1,
                &filter,
                ThreadSort::Watch,
                None,
            )
            .is_err()
        );
        let empty_cursor = ThreadListCursor {
            created_at: String::new(),
            thread_id: "T-one".into(),
            watch_terminal: false,
        };
        assert!(
            list_threads_candidate_page(&db, 1, &filter, ThreadSort::Default, Some(&empty_cursor))
                .is_err()
        );
    }

    #[test]
    fn candidate_page_propagates_projection_row_decode_failure() {
        let db = test_db();
        insert_thread_at(&db, "T-bad", "running", "2026-01-01T00:00:00Z");
        db.with_sql(|connection| {
            Ok(connection.execute(
                "UPDATE threads SET project_authority_json = 'not-json' WHERE thread_id = 'T-bad'",
                [],
            )?)
        })
        .unwrap();
        assert!(
            list_threads_candidate_page(
                &db,
                1,
                &ThreadListFilter::default(),
                ThreadSort::Default,
                None,
            )
            .is_err()
        );
    }

    /// Raw insert controlling kind and requested_by too, for filter assertions.
    fn insert_thread_full(
        db: &ProjectionDb,
        id: &str,
        status: &str,
        kind: &str,
        requested_by: &str,
    ) {
        db.with_sql(|connection| Ok(connection.execute(
                "INSERT INTO threads \
                 (thread_id, chain_root_id, kind, status, item_ref, executor_ref, \
                  launch_mode, current_site_id, origin_site_id, requested_by, project_authority_json, created_at, updated_at) \
                 VALUES (?1, ?1, ?2, ?3, 'directive:test', 'test/exec', \
                  'wait', 'site:test', 'site:test', ?4, ?5, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                rusqlite::params![
                    id,
                    kind,
                    status,
                    requested_by,
                    r#"{"kind":"projectless","environment":{"kind":"none"}}"#
                ],
            )?))
            .unwrap();
    }

    #[test]
    fn thread_filters_narrow_by_status_kind_source_and_widen_when_unset() {
        let db = test_db();
        insert_thread_full(&db, "T-1", "running", "directive", "fp:claude");
        insert_thread_full(&db, "T-2", "completed", "directive", "fp:amp");
        insert_thread_full(&db, "T-3", "running", "graph", "fp:claude");

        let ids = |rows: Vec<ThreadRow>| {
            let mut v = rows.iter().map(|r| r.thread_id.clone()).collect::<Vec<_>>();
            v.sort();
            v
        };

        // No filter → all rows: an unset filter widens, never empties.
        let all =
            list_threads_query(&db, 10, &ThreadListFilter::default(), ThreadSort::Default).unwrap();
        assert_eq!(ids(all), ["T-1", "T-2", "T-3"]);

        // Each present dashboard filter narrows by substring, so a partial
        // value (as a type-to-filter box produces) still matches.
        let running = list_threads_query(
            &db,
            10,
            &ThreadListFilter {
                status: Some("run".into()),
                ..Default::default()
            },
            ThreadSort::Default,
        )
        .unwrap();
        assert_eq!(ids(running), ["T-1", "T-3"]);

        let graph = list_threads_query(
            &db,
            10,
            &ThreadListFilter {
                kind: Some("graph".into()),
                ..Default::default()
            },
            ThreadSort::Default,
        )
        .unwrap();
        assert_eq!(ids(graph), ["T-3"]);

        let amp = list_threads_query(
            &db,
            10,
            &ThreadListFilter {
                requested_by: Some("fp:amp".into()),
                ..Default::default()
            },
            ThreadSort::Default,
        )
        .unwrap();
        assert_eq!(ids(amp), ["T-2"]);

        // Present filters are ANDed.
        let combined = list_threads_query(
            &db,
            10,
            &ThreadListFilter {
                status: Some("running".into()),
                requested_by: Some("fp:claude".into()),
                ..Default::default()
            },
            ThreadSort::Default,
        )
        .unwrap();
        assert_eq!(ids(combined), ["T-1", "T-3"]);
    }
}
