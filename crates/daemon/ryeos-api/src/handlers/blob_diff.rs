//! `blob/diff` — the line hunks between one file in two project snapshots.
//!
//! The sides are named as for `tree/diff` (`diff_side`). The file is found in
//! each side's tree by its `path`; a side that lacks it is an empty text, so a
//! path on one side only is all additions or all removals, and a path on
//! neither side is refused as not found. A blob over the item's
//! `max_blob_bytes` is refused before the diff runs, naming the side, its size
//! and the limit. A file that is not UTF-8 text answers `binary: true` with
//! both sides' sizes and no hunks. The line diff stops after the item's
//! `max_diff_edits` edits and keeps at most `max_hunks` hunks, each with the
//! item's `context_lines` of context, and says `truncated` when a bound cut it.

use std::io::Read as _;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::diff_side::{Side, Which, on_side, resolve_snapshot};
use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::handlers::tree_list::refusal_for;
use crate::line_diff::{self, Op};
use crate::project_tree_read::{TreeReadError, file_at, tree_of_snapshot};
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// The most bytes of either side's blob the diff reads.
const MAX_BLOB_BYTES_LIMIT: &str = "max_blob_bytes";
/// The most edits the line diff searches before it stops.
const MAX_DIFF_EDITS_LIMIT: &str = "max_diff_edits";
/// The most hunks one answer carries.
const MAX_HUNKS_LIMIT: &str = "max_hunks";
/// The unchanged lines kept around each change.
const CONTEXT_LINES_LIMIT: &str = "context_lines";

/// The limits this handler reads from its signed item.
pub const LIMITS: &[&str] = &[
    MAX_BLOB_BYTES_LIMIT,
    MAX_DIFF_EDITS_LIMIT,
    MAX_HUNKS_LIMIT,
    CONTEXT_LINES_LIMIT,
];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub from: Option<Side>,
    #[serde(default)]
    pub to: Option<Side>,
    /// The file's path relative to the project.
    #[serde(default)]
    pub path: Option<String>,
}

struct Bounds {
    max_blob_bytes: u64,
    max_diff_edits: usize,
    max_hunks: usize,
    context: usize,
}

fn over_limit(which: Which, size: u64, limit: u64) -> HandlerError {
    on_side(
        which,
        HandlerError::Structured {
            code: "blob_diff_over_limit".to_owned(),
            status: 413,
            body: json!({
                "code": "blob_diff_over_limit",
                "error": format!(
                    "the `{}` side's blob is {size} bytes and the service diffs at most {limit} \
                     bytes of each side (its `max_blob_bytes` limit)",
                    which.name()
                ),
                "size": size,
                "max_blob_bytes": limit,
                "retryable": false,
            }),
        },
    )
}

/// The bytes of `path` in the tree of `snapshot`, or `None` when the tree
/// holds no such file.
fn read_side(
    cas: &lillux::CasStore,
    which: Which,
    snapshot: &str,
    path: &str,
    max_blob_bytes: u64,
) -> Result<Option<Vec<u8>>, HandlerError> {
    let tree = tree_of_snapshot(cas, snapshot).map_err(refusal_for)?;
    let file = match file_at(cas, &tree, path) {
        Ok(file) => file,
        Err(TreeReadError::NoSuchFile(_)) => return Ok(None),
        Err(other) => return Err(refusal_for(other)),
    };
    if file.size > max_blob_bytes {
        return Err(over_limit(which, file.size, max_blob_bytes));
    }
    let Some((mut source, size)) = cas
        .open_blob(&file.blob_hash)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
    else {
        return Err(HandlerError::Internal(format!(
            "the tree names blob {}, which this node does not hold",
            file.blob_hash
        )));
    };
    if size > max_blob_bytes {
        return Err(over_limit(which, size, max_blob_bytes));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    source
        .by_ref()
        .take(max_blob_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if read > max_blob_bytes {
        return Err(over_limit(which, read, max_blob_bytes));
    }
    Ok(Some(bytes))
}

fn side_facts(bytes: &Option<Vec<u8>>) -> Value {
    json!({
        "present": bytes.is_some(),
        "size": bytes.as_ref().map_or(0, Vec::len),
    })
}

fn op_name(op: Op) -> &'static str {
    match op {
        Op::Context => "context",
        Op::Add => "add",
        Op::Remove => "remove",
    }
}

fn diff_answer(path: String, from: Option<Vec<u8>>, to: Option<Vec<u8>>, bounds: &Bounds) -> Value {
    let (from_facts, to_facts) = (side_facts(&from), side_facts(&to));
    fn text(bytes: &Option<Vec<u8>>) -> Option<&str> {
        match bytes {
            None => Some(""),
            Some(bytes) if bytes.contains(&0) => None,
            Some(bytes) => std::str::from_utf8(bytes).ok(),
        }
    }
    let (Some(old), Some(new)) = (text(&from), text(&to)) else {
        return json!({
            "path": path, "binary": true, "from": from_facts, "to": to_facts,
            "hunks": [], "truncated": false,
        });
    };
    let diff = line_diff::diff(
        &line_diff::split_lines(old),
        &line_diff::split_lines(new),
        bounds.context,
        bounds.max_diff_edits,
        bounds.max_hunks,
    );
    let hunks: Vec<Value> = diff
        .hunks
        .into_iter()
        .map(|hunk| {
            json!({
                "from_start": hunk.from_start,
                "from_lines": hunk.from_lines,
                "to_start": hunk.to_start,
                "to_lines": hunk.to_lines,
                "lines": hunk.lines.into_iter()
                    .map(|line| json!({"op": op_name(line.op), "text": line.text}))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "path": path, "binary": false, "from": from_facts, "to": to_facts,
        "hunks": hunks, "truncated": diff.truncated,
    })
}

fn limit(ctx: &HandlerContext, name: &str) -> Result<usize, HandlerError> {
    usize::try_from(ctx.service_limit(name)?)
        .map_err(|_| HandlerError::Internal(format!("the {name} limit does not fit")))
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let bounds = Bounds {
        max_blob_bytes: ctx.service_limit(MAX_BLOB_BYTES_LIMIT)?,
        max_diff_edits: limit(&ctx, MAX_DIFF_EDITS_LIMIT)?,
        max_hunks: limit(&ctx, MAX_HUNKS_LIMIT)?,
        context: limit(&ctx, CONTEXT_LINES_LIMIT)?,
    };
    let path = req.path.ok_or_else(|| {
        typed_refusal(
            "blob_diff_path_required",
            400,
            "blob/diff needs the file's `path`",
        )
    })?;
    let from = resolve_snapshot(Which::From, req.from, &ctx, &state)?;
    let to = resolve_snapshot(Which::To, req.to, &ctx, &state)?;
    tokio::task::spawn_blocking(move || {
        let cas_read = state
            .acquire_cas_read()
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
        let cas = cas_read.cas();
        let old = read_side(cas, Which::From, &from, &path, bounds.max_blob_bytes)?;
        let new = read_side(cas, Which::To, &to, &path, bounds.max_blob_bytes)?;
        if old.is_none() && new.is_none() {
            return Err(refusal_for(TreeReadError::NoSuchFile(path)));
        }
        Ok(diff_answer(path, old, new, &bounds))
    })
    .await
    .map_err(|e| HandlerError::Internal(format!("blob/diff read task stopped: {e}")))?
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:blob/diff",
    endpoint: "blob.diff",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
