//! `tree/diff` — the paths that differ between two project snapshots.
//!
//! Each side names a typed read root and optionally a snapshot digest (see
//! `diff_side`): a project head, or a snapshot reachable under a run's result
//! or a worker's candidate. The answer lists, in path order, the paths added
//! (only in `to`), removed (only in `from`) and changed (in both with a
//! different file object, which includes a change of mode alone), each with
//! its size and mode on the side or sides it exists on. A rename is a removed
//! path and an added one.
//!
//! Only the file objects of the paths it reports are read. It stops after the
//! service item's `max_items` differences and says `truncated` when another
//! was left; a diff of exactly `max_items` differences is not truncated.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::diff_side::{Side, Which, resolve_snapshot};
use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::handlers::tree_list::refusal_for;
use crate::project_tree_read::{file_facts, tree_of_snapshot};
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// The most differing paths one answer carries, from the signed service item.
const MAX_ITEMS_LIMIT: &str = "max_items";

/// The limits this handler reads from its signed item.
pub const LIMITS: &[&str] = &[MAX_ITEMS_LIMIT];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub from: Option<Side>,
    #[serde(default)]
    pub to: Option<Side>,
}

fn facts(cas: &lillux::CasStore, hash: &str) -> Result<Value, HandlerError> {
    let file = file_facts(cas, hash).map_err(refusal_for)?;
    Ok(json!({"size": file.size, "mode": file.normalized_mode}))
}

fn with_path(path: &str, facts: Value) -> Value {
    let mut entry = facts;
    entry["path"] = Value::String(path.to_owned());
    entry
}

/// Walk both file maps in path order and collect the first `max_items`
/// differences. Equal file objects cost one comparison and no read.
fn compare(
    cas: &lillux::CasStore,
    from: &BTreeMap<String, String>,
    to: &BTreeMap<String, String>,
    max_items: usize,
) -> Result<Value, HandlerError> {
    let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
    let mut emitted = 0usize;
    let mut truncated = false;
    let mut left = from.iter().peekable();
    let mut right = to.iter().peekable();
    loop {
        let step = match (left.peek(), right.peek()) {
            (None, None) => break,
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some((a, _)), Some((b, _))) => a.cmp(b),
        };
        let difference = match step {
            std::cmp::Ordering::Less => left.next().map(|(path, hash)| (path, Some(hash), None)),
            std::cmp::Ordering::Greater => {
                right.next().map(|(path, hash)| (path, None, Some(hash)))
            }
            std::cmp::Ordering::Equal => match (left.next(), right.next()) {
                (Some((path, a)), Some((_, b))) if a != b => Some((path, Some(a), Some(b))),
                _ => None,
            },
        };
        let Some((path, was, now)) = difference else {
            continue;
        };
        if emitted >= max_items {
            truncated = true;
            break;
        }
        emitted += 1;
        match (was, now) {
            (None, Some(hash)) => added.push(with_path(path, facts(cas, hash)?)),
            (Some(hash), None) => removed.push(with_path(path, facts(cas, hash)?)),
            (Some(a), Some(b)) => changed.push(json!({
                "path": path,
                "from": facts(cas, a)?,
                "to": facts(cas, b)?,
            })),
            (None, None) => {}
        }
    }
    Ok(json!({
        "added": added,
        "removed": removed,
        "changed": changed,
        "truncated": truncated,
    }))
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let max_items = usize::try_from(ctx.service_limit(MAX_ITEMS_LIMIT)?)
        .map_err(|_| HandlerError::Internal("the max_items limit does not fit".to_owned()))?;
    let from = resolve_snapshot(Which::From, req.from, &ctx, &state)?;
    let to = resolve_snapshot(Which::To, req.to, &ctx, &state)?;
    tokio::task::spawn_blocking(move || {
        let cas_read = state
            .acquire_cas_read()
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
        if from == to {
            return Ok(json!({"added": [], "removed": [], "changed": [], "truncated": false}));
        }
        let from_tree = tree_of_snapshot(cas_read.cas(), &from).map_err(refusal_for)?;
        let to_tree = tree_of_snapshot(cas_read.cas(), &to).map_err(refusal_for)?;
        compare(cas_read.cas(), &from_tree.files, &to_tree.files, max_items)
    })
    .await
    .map_err(|e| HandlerError::Internal(format!("tree/diff read task stopped: {e}")))?
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:tree/diff",
    endpoint: "tree.diff",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
