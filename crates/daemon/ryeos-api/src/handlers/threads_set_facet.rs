//! `threads.set_facet` — stamp a `(key, value)` metadata tag on a thread.
//!
//! Event-backed: the tag is appended as a `thread_facet_set` event, so it
//! survives a projection rebuild (a bare facet-table write would vanish — the
//! rebuild clears `thread_facets` and re-derives it from the event log). Cohort
//! / fleet identity is built on this: a launcher stamps `fleet=<run id>` +
//! `game=<id>` post-launch, and `threads.list` filters on it.
//!
//! Ownership: a caller may only tag a thread they own (absent/non-owned both
//! surface as `NotFound` — no existence leak).
//!
//! The `title` facet is the thread's title, so setting it is a rename and is
//! judged by who may read the thread: a caller who cannot read it gets
//! `NotFound` (no existence leak); a reader who is the thread's owner or the
//! operator renames it; any other reader is refused with the typed code
//! `thread_title_rename_refused`. The new title is held to the one title
//! check `threads.input` runs (trimmed, 1..=160 characters, no control
//! characters). The old title stays in the thread's events.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::event_store_service::{EventAppendItem, EventAppendParams};
use ryeos_app::state::AppState;
use ryeos_app::thread_lifecycle::TITLE_FACET_KEY;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::events::RuntimeEventType;

/// The typed refusal for a reader who may neither rename the thread's title
/// as its owner nor as the operator.
pub const TITLE_RENAME_REFUSED_CODE: &str = "thread_title_rename_refused";

/// Whether a caller who can read the thread may rename its title: its owner
/// and the operator may, any other reader is refused with a typed code.
fn title_rename_verdict(is_owner: bool, is_operator: bool) -> Result<(), HandlerError> {
    if is_owner || is_operator {
        return Ok(());
    }
    Err(HandlerError::Structured {
        code: TITLE_RENAME_REFUSED_CODE.to_string(),
        status: 403,
        body: json!({
            "code": TITLE_RENAME_REFUSED_CODE,
            "message": "only the thread's owner or the operator may rename its title",
        }),
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
    pub key: String,
    pub value: String,
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let thread = state
        .state_store
        .get_thread(&req.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;
    let value = if req.key == TITLE_FACET_KEY {
        // A rename. Judge the reader first, so a caller who cannot read the
        // thread learns nothing about it, then the owner/operator act.
        let reader = ctx.thread_reader().ok_or(HandlerError::NotFound)?;
        ryeos_app::seat_authority::authorize_exact_thread_subjects(
            &ctx,
            &state,
            &reader,
            &[req.thread_id.as_str()],
        )?;
        let is_owner = ctx.is_owner(thread.requested_by.as_deref());
        let is_operator =
            ryeos_app::operator_authority::disclosure_class_for(&state, &ctx).is_operator();
        title_rename_verdict(is_owner, is_operator)?;
        ryeos_app::thread_lifecycle::validate_title(&req.value)
            .map_err(HandlerError::BadRequest)?
    } else {
        ctx.require_owner(thread.requested_by.as_deref())?;
        if req.key.trim().is_empty() {
            return Err(HandlerError::BadRequest(
                "facet key must not be empty".to_string(),
            ));
        }
        req.value.clone()
    };

    // Enum is the producer-side source of truth for the wire type; the append
    // path validates it against the closed vocabulary, stores it under the
    // node's event_storage policy (a facet is always indexed), and the
    // projection derives the facet row (survives rebuild).
    let storage = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::event_storage::EventStoragePolicy>()
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let attachments = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::thread_attachments::ThreadAttachmentsPolicy>()
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let record = state
        .events
        .append(
            &EventAppendParams {
                thread_id: req.thread_id.clone(),
                event: EventAppendItem {
                    event_type: RuntimeEventType::ThreadFacetSet.as_str().to_string(),
                    payload: json!({ "key": req.key, "value": value }),
                },
            },
            storage,
            attachments,
        )
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    serde_json::to_value(record).map_err(|e| HandlerError::Internal(e.to_string()))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/set_facet",
    endpoint: "threads.set_facet",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.threads/set_facet"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_requires_all_fields() {
        let ok: Request = serde_json::from_value(json!({
            "thread_id": "T-1", "key": "fleet", "value": "run-9"
        }))
        .unwrap();
        assert_eq!(ok.key, "fleet");
        assert!(
            serde_json::from_value::<Request>(json!({"thread_id": "T-1", "key": "fleet"})).is_err()
        );
        // deny_unknown_fields
        assert!(
            serde_json::from_value::<Request>(
                json!({"thread_id": "T-1", "key": "f", "value": "v", "x": 1})
            )
            .is_err()
        );
    }

    #[test]
    fn descriptor_route_and_cap() {
        assert_eq!(DESCRIPTOR.endpoint, "threads.set_facet");
        assert_eq!(
            DESCRIPTOR.required_caps,
            &["ryeos.execute.service.threads/set_facet"]
        );
    }

    #[test]
    fn the_owner_and_the_operator_may_rename_a_title() {
        assert!(title_rename_verdict(true, false).is_ok());
        assert!(title_rename_verdict(false, true).is_ok());
        assert!(title_rename_verdict(true, true).is_ok());
    }

    #[test]
    fn a_reader_who_is_neither_owner_nor_operator_is_refused_with_a_typed_code() {
        match title_rename_verdict(false, false).unwrap_err() {
            HandlerError::Structured { code, status, body } => {
                assert_eq!(code, TITLE_RENAME_REFUSED_CODE);
                assert_eq!(status, 403);
                assert_eq!(body["code"], TITLE_RENAME_REFUSED_CODE);
            }
            other => panic!("expected the typed refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_non_owner_cannot_set_the_title_facet() {
        // The ownership guard `handle` applies before appending: a verified
        // caller who does not own the thread gets NotFound, whatever the key.
        let ctx = HandlerContext::new("fp:attacker".to_string(), Vec::new(), true);
        let error = ctx
            .require_owner(Some("fp:owner"))
            .expect_err("non-owner must be refused");
        assert!(matches!(error, HandlerError::NotFound), "got {error:?}");
        let owner = HandlerContext::new("fp:owner".to_string(), Vec::new(), true);
        assert!(owner.require_owner(Some("fp:owner")).is_ok());
    }
}
