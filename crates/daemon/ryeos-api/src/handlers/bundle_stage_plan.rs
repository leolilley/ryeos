//! `bundle.stage-plan`: the plan a staged bundle apply would make, read while
//! the node runs.
//!
//! The plan is the one `ryeos_node::offline_operation::bundle_apply_plan`
//! computes for the apply itself, so the digest it gives for the bundle set
//! is the digest a signed `node.bundle.apply-staged` request must carry. The
//! read changes nothing: it writes no refusal marker and removes no stage. The
//! stage's owner bounds it like `bundle.stage-clear`: a holder at scope own
//! reads a plan for a stage its identity staged, another's is not found, and a
//! holder at scope any reads every stage.

use std::sync::Arc;

use anyhow::Result;
use ryeos_node::offline_operation::bundle_apply::validate_bundle_name;
use ryeos_node::offline_operation::bundle_apply_plan::{
    PlannedStage, apply_command, plan_staged_apply,
};
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The bundle's name, as `bundle list` shows it for the stage.
    pub name: String,
    /// The stage's tree digest.
    pub staged_digest: String,
    /// Install over an installed bundle of that name.
    #[serde(default)]
    pub replace: bool,
}

pub async fn handle(req: Request, _ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    validate_bundle_name(&req.name).map_err(|error| HandlerError::BadRequest(error.to_string()))?;
    if !lillux::valid_hash(&req.staged_digest) {
        return Err(HandlerError::BadRequest(
            "`staged_digest` is not a lowercase SHA-256 digest".into(),
        )
        .into());
    }
    let app_root = state.config.app_root.clone();
    let node_key = state.identity.signing_key().public_key();
    let stage = PlannedStage {
        name: req.name,
        staged_digest: req.staged_digest,
        replace: req.replace,
    };
    let command = apply_command(&stage.name, &stage.staged_digest, stage.replace);
    let plan = tokio::task::spawn_blocking(move || {
        plan_staged_apply(&app_root, &node_key, std::slice::from_ref(&stage))
    })
    .await??;
    let mut answer = serde_json::to_value(&plan)?;
    answer["command"] = json!(command);
    Ok(answer)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:bundle/stage-plan",
    endpoint: "bundle.stage-plan",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};
