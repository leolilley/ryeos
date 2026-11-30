//! The node operator reads back a managed external-content activation: its
//! durable job, the current receipt and each component binding, by job id or
//! by activation id, without opening the object store by hand.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::{HandlerError, typed_refusal};
use ryeos_app::managed_external_content_operation::{
    MANAGED_ACTIVATION_OPERATION, ManagedActivationJobOperation,
};
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// The stable code of a job id or activation id this node holds no record of.
pub const ACTIVATION_UNKNOWN_CODE: &str = "external_content_activation_unknown";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub activation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobView {
    pub job_id: String,
    pub state: String,
    pub phase: String,
    pub attempt_count: u64,
    pub max_attempts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingView {
    pub component_id: String,
    pub binding_hash: String,
    pub manifest_kind: String,
    pub manifest_hash: String,
    pub consumer: Value,
    pub target_node_fingerprint: String,
    pub state: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptView {
    pub receipt_hash: String,
    pub activation_ref: String,
    pub activation_program_digest: String,
    pub consumer_ref: String,
    pub publisher_fingerprint: String,
    pub node_fingerprint: String,
    pub policy_digest: String,
    pub activated_by: String,
    pub recorded_at: String,
    pub bindings: Vec<BindingView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub activation_id: String,
    /// Present when the read named a job id; an activation id alone does not
    /// identify which of its jobs produced the current receipt.
    pub job: Option<JobView>,
    /// Absent while the activation has never completed on this node.
    pub receipt: Option<ReceiptView>,
}

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    // The operator check comes first, so a caller who is not the operator gets
    // the same refusal whether or not the id exists.
    ryeos_app::operator_authority::require_admitted_operator(&state, &ctx)?;
    let response = read_activation(&state.state_store, state.identity.fingerprint(), &req)?;
    Ok(serde_json::to_value(response)?)
}

/// Read an activation by exactly one of its job id or activation id. Nothing
/// is written; every value comes from the durable job record, the activation
/// head and verified objects in the node's store.
pub fn read_activation(
    state_store: &ryeos_app::state_store::StateStore,
    node_fingerprint: &str,
    req: &Request,
) -> Result<Response> {
    let (job, activation_id) = match (&req.job_id, &req.activation_id) {
        (Some(job_id), None) => {
            let job = state_store
                .with_state_db(|db| db.get_sync_job(job_id))?
                .filter(|job| job.operation_type == MANAGED_ACTIVATION_OPERATION)
                .ok_or_else(|| unknown("job", job_id))?;
            let operation = ManagedActivationJobOperation::from_value(job.operation.clone())
                .context("the activation job's retained operation does not parse")?;
            let view = JobView {
                job_id: job.job_id,
                state: job.state.as_str().to_owned(),
                phase: job.phase,
                attempt_count: job.attempt_count,
                max_attempts: job.max_attempts,
            };
            (Some(view), operation.activation_id)
        }
        (None, Some(activation_id)) => (None, activation_id.clone()),
        _ => {
            return Err(HandlerError::BadRequest(
                "name exactly one of job_id or activation_id".into(),
            )
            .into());
        }
    };
    let receipt = read_receipt(state_store, node_fingerprint, &activation_id)?;
    if job.is_none() && receipt.is_none() {
        return Err(unknown("activation", &activation_id));
    }
    Ok(Response {
        activation_id,
        job,
        receipt,
    })
}

fn unknown(kind: &str, id: &str) -> anyhow::Error {
    typed_refusal(
        ACTIVATION_UNKNOWN_CODE,
        404,
        format!("this node holds no managed activation {kind} `{id}`"),
    )
    .into()
}

/// The current receipt under the activation head, checked as activation
/// checks it: the receipt names the head's activation, its identity derives
/// from its own program, consumer and publisher, it was recorded by this
/// node, and each component binding is the exact object the receipt names.
/// Any disagreement fails closed rather than answering.
fn read_receipt(
    state_store: &ryeos_app::state_store::StateStore,
    node_fingerprint: &str,
    activation_id: &str,
) -> Result<Option<ReceiptView>> {
    let state_authority = state_store.pinned_state_authority()?;
    let guard = state_authority.acquire_shared_guard()?;
    let cas = state_authority.cas_store()?;
    let Some(head) = state_store.with_state_db(|db| {
        db.read_generic_head_ref(
            ryeos_state::objects::EXTERNAL_CONTENT_ACTIVATION_HEAD_NAMESPACE,
            activation_id,
        )
    })?
    else {
        return Ok(None);
    };
    let receipt_value = cas
        .get_object(&head.target_hash)?
        .context("the activation head names a receipt the store does not hold")?;
    let receipt =
        ryeos_state::objects::ExternalContentActivationReceipt::from_value(&receipt_value)?;
    let derived = ryeos_state::objects::ExternalContentActivationReceipt::derive_activation_id(
        &receipt.activation_program_digest,
        &receipt.consumer_ref,
        &receipt.publisher_fingerprint,
    )?;
    anyhow::ensure!(
        receipt.activation_id == activation_id && derived == activation_id,
        "the receipt under activation head `{activation_id}` is for another activation"
    );
    anyhow::ensure!(
        receipt.node_fingerprint == node_fingerprint,
        "the receipt under activation head `{activation_id}` was recorded by another node"
    );
    let mut bindings = Vec::with_capacity(receipt.components.len());
    for component in &receipt.components {
        let value = cas.get_object(&component.binding_hash)?.with_context(|| {
            format!(
                "the receipt's binding for component `{}` is not in the store",
                component.id
            )
        })?;
        let binding = ryeos_state::objects::ExternalContentBinding::from_value(&value)?;
        anyhow::ensure!(
            ryeos_state::objects::canonical_value_digest(&binding.to_value()?)?
                == component.binding_hash,
            "the binding for component `{}` does not hash to the receipt's record",
            component.id
        );
        bindings.push(BindingView {
            component_id: component.id.clone(),
            binding_hash: component.binding_hash.clone(),
            manifest_kind: binding.manifest_kind,
            manifest_hash: binding.manifest_hash,
            consumer: serde_json::to_value(&binding.consumer)?,
            target_node_fingerprint: binding.target_node_fingerprint,
            state: serde_json::to_value(&binding.state)?,
        });
    }
    state_authority.ensure_guard(&guard)?;
    Ok(Some(ReceiptView {
        receipt_hash: head.target_hash,
        activation_ref: receipt.activation_ref,
        activation_program_digest: receipt.activation_program_digest,
        consumer_ref: receipt.consumer_ref,
        publisher_fingerprint: receipt.publisher_fingerprint,
        node_fingerprint: receipt.node_fingerprint,
        policy_digest: receipt.policy_digest,
        activated_by: receipt.activated_by,
        recorded_at: receipt.recorded_at,
        bindings,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/activation",
    endpoint: "external-content.activation",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.external-content/activation"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};
