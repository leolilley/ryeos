//! `models.set-routing` — change the node's tier-to-model mapping. The caller
//! sends the whole new `model_routing.yaml`, already signed with the caller's
//! own key; the node never signs a change for a caller.
//!
//! The handler judges, in order: the declared size bound; the mapping the
//! caller last read (`expected_hash`, refused when another change landed
//! since); the signer (the authenticated caller, trusted for node config by
//! the one check config resolution runs); the tiers themselves. It then
//! writes the node's copy atomically and records one `routing_change` facet
//! on this call's own audit thread: the caller, the content hash before and
//! after, and the new signer. The facet is written after the file, so a failed
//! write leaves no record; a failed record after the write is reported.
//!
//! A node copy merges into the bundle's tiers key by key: a tier the bundle
//! declares and the body omits stays the bundle's, and a tier only the node
//! copy declared is removed by omitting it in the next body. A change replaces
//! a node copy written by hand, and onboarding's route setup, which refuses
//! to replace a file it did not write, leaves it alone afterwards.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use super::models_routing::{ROUTING_PATH, effective_tiers, tiers_hash};
use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::model_target::{
    validate_context_window, validate_model_name, validate_provider_id,
};

const BODY_LIMIT: &str = "max_body_bytes";

/// The limits this handler reads from its signed item.
pub const LIMITS: &[&str] = &[BODY_LIMIT];
const PROVIDER_CONFIG_DIR: &str = "ryeos-runtime/model-providers";
const DEFAULT_TIER: &str = "general";
const TEMP_PURPOSE: lillux::TempPurpose = lillux::TempPurpose::new("model-routing");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The whole new file, signed by the caller.
    pub body: String,
    /// The `content_hash` `models.routing` answered.
    pub expected_hash: String,
}

fn internal(error: impl std::fmt::Display) -> HandlerError {
    HandlerError::Internal(format!("{error:#}"))
}

fn judge_tiers(state: &AppState, tiers: &Value) -> Result<(), HandlerError> {
    let invalid = |message: String| typed_refusal("model_routing_invalid", 400, message);
    let Some(map) = tiers.as_object() else {
        return Err(invalid("`tiers` must be a mapping".to_owned()));
    };
    for (tier, config) in map {
        let field = |name: &str| config.get(name).and_then(Value::as_str);
        let (Some(provider), Some(model), Some(window)) = (
            field("provider"),
            field("model"),
            config.get("context_window").and_then(Value::as_u64),
        ) else {
            return Err(invalid(format!(
                "tier {tier} needs provider, model and context_window"
            )));
        };
        validate_provider_id(provider).map_err(|refusal| invalid(refusal.message.to_string()))?;
        validate_model_name("model", model)
            .map_err(|refusal| invalid(refusal.message.to_string()))?;
        validate_context_window(window).map_err(|refusal| invalid(refusal.message.to_string()))?;
        let known = state
            .engine
            .load_trusted_node_over_bundle_config(&format!("{PROVIDER_CONFIG_DIR}/{provider}.yaml"))
            .map_err(internal)?
            .is_some();
        if !known {
            return Err(invalid(format!(
                "tier {tier} names provider {provider}, which this node has no config for"
            )));
        }
    }
    Ok(())
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let limit = ctx.service_limit(BODY_LIMIT)?;
    if req.body.len() as u64 > limit {
        return Err(typed_refusal(
            "model_routing_too_large",
            413,
            format!("the routing file is over the {limit}-byte bound"),
        ));
    }
    // The signer must be the caller: the node never signs for a caller.
    let first_line = req.body.lines().next().unwrap_or_default();
    let header =
        lillux::signature::parse_signature_line(first_line, "#", None).ok_or_else(|| {
            typed_refusal(
                "model_routing_unsigned",
                400,
                "the routing file carries no valid signature line",
            )
        })?;
    let caller = ctx
        .fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&ctx.fingerprint);
    if header.signer_fingerprint != caller {
        return Err(typed_refusal(
            "model_routing_signer_not_caller",
            403,
            "the routing file must be signed by the key that sends it",
        ));
    }
    // The one trust check config resolution runs, for the node's layer.
    let offered = state
        .engine
        .verify_node_config_candidate(ROUTING_PATH, &req.body)
        .map_err(|_| {
            typed_refusal(
                "model_routing_signer_untrusted",
                403,
                format!(
                    "key {} is not trusted for node config",
                    header.signer_fingerprint
                ),
            )
        })?;
    let new_tiers = offered.get("tiers").cloned().unwrap_or_else(|| json!({}));
    judge_tiers(&state, &new_tiers)?;

    let app_root = state.config.app_root.clone();
    let path = app_root
        .join(ryeos_engine::AI_DIR)
        .join("config")
        .join(ROUTING_PATH);
    let parent_path = path.parent().expect("routing path has a parent");
    let parent = lillux::PinnedDirectory::open_or_create(parent_path).map_err(internal)?;
    let name = std::ffi::OsStr::new("model_routing.yaml");
    let _lock = lillux::ExclusiveFileLock::acquire_in(&parent, name).map_err(internal)?;

    // Under the lock: the mapping in force is the one the caller read.
    let before_tiers = effective_tiers(&state)?;
    let before = tiers_hash(&before_tiers)?;
    if before != req.expected_hash {
        return Err(typed_refusal(
            "model_routing_changed",
            409,
            "the mapping changed since it was read; read it again",
        ));
    }
    // The write replaces the node copy, so the result is the bundle's tiers
    // with the new body over them; it keeps the default tier.
    let bundle_tiers = state
        .engine
        .load_trusted_bundle_config(ROUTING_PATH)
        .map_err(internal)?
        .and_then(|value| value.get("tiers").cloned())
        .unwrap_or_else(|| json!({}));
    if !keeps_default_tier(bundle_tiers, new_tiers.clone()) {
        return Err(typed_refusal(
            "model_routing_invalid",
            400,
            format!("the mapping must keep the {DEFAULT_TIER} tier"),
        ));
    }
    let existing = parent.open_regular(name, false).map_err(internal)?;
    parent
        .atomic_write_if_same(
            name,
            existing.as_ref(),
            req.body.as_bytes(),
            0o600,
            TEMP_PURPOSE,
        )
        .map_err(internal)?;

    let after = tiers_hash(&effective_tiers(&state)?)?;
    let record = json!({
        "caller": caller,
        "before": before,
        "after": after,
        "signer": header.signer_fingerprint,
    })
    .to_string();
    record_change(&ctx, &state, record).map_err(|error| {
        typed_refusal(
            "model_routing_audit_failed",
            500,
            format!("the change was written, but its record was not: {error:#}"),
        )
    })?;
    Ok(json!({"before": before, "after": after, "signer": header.signer_fingerprint}))
}

/// Whether the bundle's tiers with the body over them still hold the default.
fn keeps_default_tier(bundle_tiers: Value, body_tiers: Value) -> bool {
    ryeos_engine::config_loading::deep_merge(bundle_tiers, body_tiers)
        .get(DEFAULT_TIER)
        .is_some()
}

fn record_change(ctx: &HandlerContext, state: &AppState, record: String) -> anyhow::Result<()> {
    use ryeos_app::event_store_service::{EventAppendItem, EventAppendParams};
    use ryeos_runtime::events::RuntimeEventType;

    let thread_id = ctx
        .recorded_service_root_id()
        .ok_or_else(|| anyhow::anyhow!("this call has no audit thread"))?;
    let storage = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::event_storage::EventStoragePolicy>(
    )?;
    let attachments = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::thread_attachments::ThreadAttachmentsPolicy>()?;
    for (key, value) in [
        (
            super::models_routing::AUDIT_FACET,
            super::models_routing::AUDIT_FACET_VALUE.to_owned(),
        ),
        (super::models_routing::CHANGE_FACET, record),
    ] {
        state.events.append(
            &EventAppendParams {
                thread_id: thread_id.to_owned(),
                event: EventAppendItem {
                    event_type: RuntimeEventType::ThreadFacetSet.as_str().to_string(),
                    payload: json!({"key": key, "value": value}),
                },
            },
            storage,
            attachments,
        )?;
    }
    Ok(())
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:models/set-routing",
    endpoint: "models.set-routing",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests;
