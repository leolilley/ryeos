//! `blob/read` — the bytes of one file in a project head's captured tree.
//!
//! The read names a `project_head` root and either the file's `path` or a blob
//! `digest`:
//!
//! - a `path` is found in the head's tree by its one key; nothing else in the
//!   tree is read. A `digest` sent beside it must be the digest the tree holds
//!   at that path, so a caller that pinned the content learns when it moved;
//! - a bare `digest` is judged as `objects/get` judges a blob hash: it must be
//!   reachable from the root.
//!
//! A blob larger than the service item's `max_result_bytes` is refused as
//! `blob_read_over_limit`, naming its size and the limit; no part of it is
//! sent. The bytes come back base64-encoded, labelled with the media type the
//! item declares for the file's extension (its declared default for a name
//! with none, and for a read by digest alone).

use std::io::Read as _;
use std::sync::Arc;

use base64::Engine as _;
use serde_json::{Value, json};

use super::tree_list::{head_absent, refusal_for};
use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::objects_read_scope::{
    ReadRoot, project_head_snapshot, require_blobs_in_scope, resolve_scope, root_required,
};
use crate::project_tree_read::{file_at, tree_of_snapshot};
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// The most blob bytes one answer carries, from the signed service item.
const MAX_RESULT_BYTES_LIMIT: &str = "max_result_bytes";

/// The most extensions the item's `media_types` table may name; read when the
/// item is loaded.
const MAX_MEDIA_TYPES_LIMIT: &str = ryeos_app::service_media_types::MAX_MEDIA_TYPES_LIMIT;

/// The limits this handler's signed item declares.
pub const LIMITS: &[&str] = &[MAX_RESULT_BYTES_LIMIT, MAX_MEDIA_TYPES_LIMIT];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub root: Option<ReadRoot>,
    /// The file's path relative to the project.
    #[serde(default)]
    pub path: Option<String>,
    /// A blob digest: the content a `path` must hold, or the blob to read
    /// when no path is given.
    #[serde(default)]
    pub digest: Option<String>,
}

fn over_limit(size: u64, limit: u64) -> HandlerError {
    HandlerError::Structured {
        code: "blob_read_over_limit".to_owned(),
        status: 413,
        body: json!({
            "code": "blob_read_over_limit",
            "error": format!(
                "the blob is {size} bytes and the service reads at most {limit} bytes \
                 (its `max_result_bytes` limit)"
            ),
            "size": size,
            "max_result_bytes": limit,
            "retryable": false,
        }),
    }
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let root = req.root.ok_or_else(|| root_required("blob/read"))?;
    let limit = ctx.service_limit(MAX_RESULT_BYTES_LIMIT)?;
    let (digest, path) = match (req.path, req.digest) {
        (None, None) => {
            return Err(typed_refusal(
                "blob_read_target_required",
                400,
                "blob/read needs the file's `path`, a blob `digest`, or both",
            ));
        }
        (Some(path), asserted) => {
            let snapshot = project_head_snapshot(&root, &ctx, &state)?.ok_or_else(head_absent)?;
            let state = state.clone();
            let found = tokio::task::spawn_blocking(move || {
                let cas_read = state
                    .acquire_cas_read()
                    .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
                let tree = tree_of_snapshot(cas_read.cas(), &snapshot).map_err(refusal_for)?;
                let file = file_at(cas_read.cas(), &tree, &path).map_err(refusal_for)?;
                Ok::<_, HandlerError>((file.blob_hash, path))
            })
            .await
            .map_err(|e| HandlerError::Internal(format!("blob/read lookup task stopped: {e}")))??;
            if let Some(asserted) = asserted
                && asserted != found.0
            {
                return Err(typed_refusal(
                    "blob_digest_mismatch",
                    409,
                    format!(
                        "`{}` holds blob {}, not the digest the request named",
                        found.1, found.0
                    ),
                ));
            }
            (found.0, Some(found.1))
        }
        (None, Some(digest)) => {
            let scope = resolve_scope(&root, &ctx, &state)?;
            require_blobs_in_scope(&scope, &root, std::slice::from_ref(&digest))?;
            (digest, None)
        }
    };
    let read_digest = digest.clone();
    let (size, bytes) = tokio::task::spawn_blocking(move || {
        let cas_read = state
            .acquire_cas_read()
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
        let Some((mut source, size)) = cas_read
            .cas()
            .open_blob(&read_digest)
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        else {
            return Err(typed_refusal(
                "blob_missing",
                404,
                format!("this node does not hold blob {read_digest}"),
            ));
        };
        if size > limit {
            return Err(over_limit(size, limit));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        source
            .by_ref()
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
        let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if read > limit {
            return Err(over_limit(read, limit));
        }
        Ok((read, bytes))
    })
    .await
    .map_err(|e| HandlerError::Internal(format!("blob/read task stopped: {e}")))??;
    let media_type = ctx.service_media_type(path.as_deref())?;
    let mut answer = json!({
        "digest": digest,
        "size": size,
        "media_type": media_type,
        "encoding": "base64",
        "data": base64::engine::general_purpose::STANDARD.encode(bytes),
    });
    if let Some(path) = path {
        answer["path"] = Value::String(path);
    }
    Ok(answer)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:blob/read",
    endpoint: "blob.read",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
