//! `tree/list` — one directory of a project head's captured tree.
//!
//! The read names a `project_head` root and a directory path (the project's
//! top directory when it names none). It answers that directory's entries, in
//! path order, and says `truncated` when more were left out because the
//! directory holds more than the service item's `max_items`. A directory that
//! holds exactly `max_items` entries answers all of them, not truncated.
//!
//! What it lists is the tree the capture kept; no ignore rule applies on the
//! way out. A project that was never pushed has no head and answers
//! `project_head_absent`.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::objects_read_scope::{ReadRoot, project_head_snapshot, root_required};
use crate::project_tree_read::{EntryKind, TreeReadError, list_directory, tree_of_snapshot};
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// The most entries one answer carries, from the signed service item.
const MAX_ITEMS_LIMIT: &str = "max_items";

/// The limits this handler reads from its signed item.
pub const LIMITS: &[&str] = &[MAX_ITEMS_LIMIT];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub root: Option<ReadRoot>,
    /// The directory to list, relative to the project; absent for the top.
    #[serde(default)]
    pub path: Option<String>,
}

pub(super) fn refusal_for(error: TreeReadError) -> HandlerError {
    match error {
        TreeReadError::InvalidPath(why) => typed_refusal("tree_path_invalid", 400, why),
        TreeReadError::NoSuchDirectory(path) => typed_refusal(
            "tree_directory_not_found",
            404,
            format!("the project head holds no directory `{path}`"),
        ),
        TreeReadError::NoSuchFile(path) => typed_refusal(
            "tree_file_not_found",
            404,
            format!("the project head holds no file `{path}`"),
        ),
        TreeReadError::Store(error) => HandlerError::Internal(format!("{error:#}")),
    }
}

pub(super) fn head_absent() -> HandlerError {
    typed_refusal(
        "project_head_absent",
        404,
        "the project has no head on this node: nothing was pushed",
    )
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let root = req.root.ok_or_else(|| root_required("tree/list"))?;
    let max_items = usize::try_from(ctx.service_limit(MAX_ITEMS_LIMIT)?)
        .map_err(|_| HandlerError::Internal("the max_items limit does not fit".to_owned()))?;
    let snapshot = project_head_snapshot(&root, &ctx, &state)?.ok_or_else(head_absent)?;
    let dir = req.path.unwrap_or_default();
    let listing = tokio::task::spawn_blocking(move || {
        let cas_read = state
            .acquire_cas_read()
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
        let tree = tree_of_snapshot(cas_read.cas(), &snapshot).map_err(refusal_for)?;
        let listing =
            list_directory(cas_read.cas(), &tree, &dir, max_items).map_err(refusal_for)?;
        Ok::<_, HandlerError>((dir, listing))
    })
    .await
    .map_err(|e| HandlerError::Internal(format!("tree/list read task stopped: {e}")))??;
    let (dir, listing) = listing;
    let entries: Vec<Value> = listing
        .entries
        .into_iter()
        .map(|entry| match entry.kind {
            EntryKind::Directory => json!({"name": entry.name, "kind": "directory"}),
            EntryKind::File { size, mode } => {
                json!({"name": entry.name, "kind": "file", "size": size, "mode": mode})
            }
        })
        .collect();
    Ok(json!({
        "path": dir,
        "entries": entries,
        "truncated": listing.truncated,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:tree/list",
    endpoint: "tree.list",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
