//! `threads.tree` — one thread's bounded execution tree, on the shared read
//! envelope.
//!
//! The selected thread is judged by the caller's thread reader first. The
//! projection then locates the tree's members, which carry no read authority:
//! every member is judged by the same reader against its signed subject and
//! every edge against its signed proof, all or nothing. One member the reader
//! may not read makes the whole tree absent, the same absence as an
//! unreadable thread; a tree is never answered with a member dropped. Every
//! member the reader may read is a row, whatever its kind. A signed key's
//! reader reaches the owners the service gate's scope reaches.
//!
//! The tree is bounded by depth and size, not paged, and its members are
//! located by a projection, so the answer never claims an exact total.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::owner_filter::OwnerFilter;
use crate::read_envelope::{
    Coverage, CoverageState, Page, ReadEnvelope, TotalBasis, authorization_digest, filter_digest,
    not_modified, revision_of,
};
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::grant_check::Proof;

use super::threads_list::{handler_error, signed_project, signers_for};

/// The capability the gate admits this service with.
const CAPABILITY: &str = "ryeos.execute.service.threads/tree";

/// The schema every answer of this read carries.
pub const SCHEMA: &str = "ryeos.read.threads.tree/v1";
/// The read's name in its revisions.
const READ: &str = "threads_tree";

const DEFAULT_MAX_DEPTH: usize = 32;
const MAX_DEPTH: usize = 64;
const DEFAULT_MAX_NODES: usize = 500;
const MAX_NODES: usize = 1_000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The thread whose tree is read. Blank or absent selects none.
    #[serde(default)]
    pub thread_id: Option<String>,
    /// Deepest level read, 1 to 64; 32 when absent.
    #[serde(default)]
    pub max_depth: Option<usize>,
    /// Most members read, 1 to 1000; 500 when absent.
    #[serde(default)]
    pub max_nodes: Option<usize>,
    #[serde(default)]
    pub if_revision: Option<String>,
}

/// The request's bounds, each within its range or its default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bounds {
    max_depth: usize,
    max_nodes: usize,
}

fn bounds(max_depth: Option<usize>, max_nodes: Option<usize>) -> HandlerResult<Bounds> {
    let max_depth = match max_depth {
        None => DEFAULT_MAX_DEPTH,
        Some(depth) if (1..=MAX_DEPTH).contains(&depth) => depth,
        Some(_) => {
            return Err(typed_refusal(
                "threads_tree_max_depth_invalid",
                400,
                format!("max_depth must be 1 to {MAX_DEPTH}"),
            ));
        }
    };
    let max_nodes = match max_nodes {
        None => DEFAULT_MAX_NODES,
        Some(nodes) if (1..=MAX_NODES).contains(&nodes) => nodes,
        Some(_) => {
            return Err(typed_refusal(
                "threads_tree_max_nodes_invalid",
                400,
                format!("max_nodes must be 1 to {MAX_NODES}"),
            ));
        }
    };
    Ok(Bounds {
        max_depth,
        max_nodes,
    })
}

/// The selected thread id; a blank one selects none.
fn selected_thread(thread_id: Option<&str>) -> Option<&str> {
    thread_id
        .map(str::trim)
        .filter(|thread_id| !thread_id.is_empty())
}

/// The caller's reader, the bounds and the selected thread as they enter the
/// revision.
#[derive(Serialize)]
struct FilterKey<'a> {
    reader: String,
    thread_id: Option<&'a str>,
    max_depth: usize,
    max_nodes: usize,
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    proof: &Proof,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    let bounds = bounds(req.max_depth, req.max_nodes)?;

    // A caller that reads no thread (no key, or a raw browser session) gets
    // an empty answer, never a reader made up from its principal string.
    // The reader reaches the owners the gate's scope reaches.
    let scope = OwnerFilter::for_call(&ctx, &state.engine.trust_store, proof, CAPABILITY);
    let Some(reader) = scope.thread_reader(&ctx) else {
        return no_reader_answer(&ctx, &state);
    };
    let thread_id = selected_thread(req.thread_id.as_deref());
    let filter = filter_digest(&FilterKey {
        reader: reader.judgement_text(),
        thread_id,
        max_depth: bounds.max_depth,
        max_nodes: bounds.max_nodes,
    })?;
    let authorization = authorization_digest(
        &reader.judgement_text(),
        &ctx.scopes,
        state.node_policy.generation_digest(),
    );

    let Some(thread_id) = thread_id else {
        let revision = revision_of(READ, &authorization, &[], &filter);
        if let Some(unchanged) = not_modified(req.if_revision.as_deref(), &revision) {
            return serde_json::to_value(unchanged)
                .map_err(|error| HandlerError::Internal(error.to_string()));
        }
        return serde_json::to_value(unselected_envelope(revision))
            .map_err(|error| HandlerError::Internal(error.to_string()));
    };

    ryeos_app::seat_authority::authorize_exact_thread_subjects(
        &ctx,
        &state,
        &reader,
        &[thread_id],
    )?;
    let mut tree = state
        .threads
        .execution_tree(thread_id, bounds.max_depth, bounds.max_nodes)
        .map_err(handler_error)?;
    let subjects = ryeos_app::thread_tree_read::authorize_execution_tree_subjects(
        &ctx,
        &state,
        &reader,
        &mut tree,
        thread_id,
        bounds.max_depth,
        bounds.max_nodes,
    )?;

    let mut keys = Vec::new();
    let mut rows = Vec::with_capacity(tree.threads.len());
    for member in &tree.threads {
        let mut row = serde_json::to_value(member)
            .map_err(|error| HandlerError::Internal(error.to_string()))?;
        let project = subjects
            .get(&member.thread.item.thread_id)
            .and_then(signed_project)
            .map(|identity| {
                json!({"identity": identity.to_string(), "name": identity.name().as_str()})
            });
        row["project"] = project.unwrap_or(Value::Null);
        if let Some(key) = member.thread.item.requested_by.as_deref() {
            keys.push(key.to_owned());
        }
        rows.push(row);
    }

    let root_thread_id = tree.root_thread_id.clone();
    let truncated = tree.truncated;
    let rows_digest = lillux::sha256_hex(
        serde_json::to_vec(&json!({
            "rows": rows,
            "root_thread_id": root_thread_id,
            "truncated": truncated,
        }))
        .map_err(|error| HandlerError::Internal(error.to_string()))?
        .as_slice(),
    );
    let revision = revision_of(
        READ,
        &authorization,
        &[("rows", rows_digest.as_str())],
        &filter,
    );
    if let Some(unchanged) = not_modified(req.if_revision.as_deref(), &revision) {
        return serde_json::to_value(unchanged)
            .map_err(|error| HandlerError::Internal(error.to_string()));
    }
    let envelope = ReadEnvelope::rows(
        SCHEMA,
        revision,
        tree_coverage(root_thread_id, truncated),
        rows,
        tree_page(truncated),
        signers_for(&keys, &state)?,
    );
    serde_json::to_value(envelope).map_err(|error| HandlerError::Internal(error.to_string()))
}

/// How complete a located tree is: observed through its signed edges, or
/// partial when a bound cut it short.
fn tree_coverage(root_thread_id: Option<String>, truncated: bool) -> Coverage {
    let coverage = if truncated {
        Coverage::with_reason(CoverageState::Partial, "bounded_tree_limit")
    } else {
        Coverage::with_reason(CoverageState::Observed, "projection_located_signed_edges")
    };
    coverage
        .with_extra("root_thread_id", json!(root_thread_id))
        .with_extra("truncated", json!(truncated))
}

/// A tree has no cursor and no exact total: its members are located by a
/// projection, and a cut tree has at least what it shows.
fn tree_page(truncated: bool) -> Page {
    Page {
        next_cursor: None,
        total: None,
        total_basis: if truncated {
            TotalBasis::AtLeast
        } else {
            TotalBasis::Unknown
        },
    }
}

/// The answer when no thread is named: no rows, and nothing more to read.
fn unselected_envelope(revision: String) -> ReadEnvelope<Value> {
    ReadEnvelope::rows(
        SCHEMA,
        revision,
        Coverage::with_reason(CoverageState::Complete, "thread_not_selected")
            .with_extra("root_thread_id", Value::Null)
            .with_extra("truncated", json!(false)),
        Vec::new(),
        tree_page(false),
        BTreeMap::new(),
    )
}

/// The answer for a caller that reads no thread: no rows.
fn no_reader_answer(ctx: &HandlerContext, state: &AppState) -> HandlerResult<Value> {
    let authorization = authorization_digest(
        &ctx.fingerprint,
        &ctx.scopes,
        state.node_policy.generation_digest(),
    );
    let revision = revision_of(READ, &authorization, &[], "no_reader");
    let envelope: ReadEnvelope<Value> = ReadEnvelope::rows(
        SCHEMA,
        revision,
        Coverage::complete(),
        Vec::new(),
        tree_page(false),
        BTreeMap::new(),
    );
    serde_json::to_value(envelope).map_err(|error| HandlerError::Internal(error.to_string()))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/tree",
    endpoint: "threads.tree",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, &proof, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal_code(error: HandlerError) -> String {
        match error {
            HandlerError::Structured { code, status, .. } => {
                assert_eq!(status, 400);
                code
            }
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }

    #[test]
    fn bounds_default_and_accept_their_ranges() {
        assert_eq!(
            bounds(None, None).unwrap(),
            Bounds {
                max_depth: 32,
                max_nodes: 500
            }
        );
        assert_eq!(
            bounds(Some(1), Some(1)).unwrap(),
            Bounds {
                max_depth: 1,
                max_nodes: 1
            }
        );
        assert_eq!(
            bounds(Some(64), Some(1_000)).unwrap(),
            Bounds {
                max_depth: 64,
                max_nodes: 1_000
            }
        );
    }

    #[test]
    fn bounds_outside_their_ranges_are_refused() {
        for depth in [0, 65] {
            assert_eq!(
                refusal_code(bounds(Some(depth), None).unwrap_err()),
                "threads_tree_max_depth_invalid"
            );
        }
        for nodes in [0, 1_001] {
            assert_eq!(
                refusal_code(bounds(None, Some(nodes)).unwrap_err()),
                "threads_tree_max_nodes_invalid"
            );
        }
    }

    #[test]
    fn a_blank_thread_id_selects_none() {
        assert_eq!(selected_thread(None), None);
        assert_eq!(selected_thread(Some("")), None);
        assert_eq!(selected_thread(Some("  ")), None);
        assert_eq!(selected_thread(Some(" T-1 ")), Some("T-1"));
    }

    #[test]
    fn the_unselected_answer_is_complete_with_no_rows() {
        let answer = serde_json::to_value(unselected_envelope("rev1:x".to_owned())).unwrap();
        assert_eq!(answer["schema"], SCHEMA);
        assert_eq!(answer["rows"], json!([]));
        assert_eq!(answer["coverage"]["state"], "complete");
        assert_eq!(answer["coverage"]["reason"], "thread_not_selected");
        assert_eq!(answer["coverage"]["root_thread_id"], Value::Null);
        assert_eq!(answer["coverage"]["truncated"], false);
        assert_eq!(answer["page"]["next_cursor"], Value::Null);
        assert_eq!(answer["page"]["total"], Value::Null);
        assert_eq!(answer["page"]["total_basis"], "unknown");
        assert!(answer.get("record").is_none_or(Value::is_null));
    }

    #[test]
    fn a_tree_never_claims_an_exact_total() {
        assert_eq!(tree_page(false).total_basis, TotalBasis::Unknown);
        assert_eq!(tree_page(true).total_basis, TotalBasis::AtLeast);
        assert!(tree_page(true).total.is_none());
        assert!(tree_page(true).next_cursor.is_none());
    }

    #[test]
    fn a_cut_tree_is_partial_and_a_whole_one_observed() {
        let whole = tree_coverage(Some("T-root".to_owned()), false);
        assert_eq!(whole.state, CoverageState::Observed);
        assert_eq!(whole.reason, Some("projection_located_signed_edges"));
        assert_eq!(whole.extra["root_thread_id"], "T-root");
        assert_eq!(whole.extra["truncated"], false);
        let cut = tree_coverage(Some("T-root".to_owned()), true);
        assert_eq!(cut.state, CoverageState::Partial);
        assert_eq!(cut.reason, Some("bounded_tree_limit"));
        assert_eq!(cut.extra["truncated"], true);
    }
}
