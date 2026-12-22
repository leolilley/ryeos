//! Operator-authorized promotion of an import stage to a consumer binding.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use ryeos_executor::execution::project_source::PreparedExternalProductConsumer;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

use ryeos_app::operator_external_content::{BindConsumerKind, BindRequest};
use serde::Deserialize;

/// Bind a staged manifest to one installed bundle's item.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledRequest {
    staging_id: String,
    request_digest: String,
    manifest_hash: String,
    consumer_ref: String,
}

/// Bind a staged manifest to one project identity.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectProductRequest {
    staging_id: String,
    request_digest: String,
    manifest_hash: String,
    project_identity: String,
}

/// Bind a staged manifest to a consumer whose products are selected.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedRequest {
    staging_id: String,
    request_digest: String,
    manifest_hash: String,
    consumer_ref: String,
    consumer_kind: BindConsumerKind,
    #[serde(default)]
    project_snapshot_hash: Option<String>,
    #[serde(default)]
    project_path: Option<PathBuf>,
    product_selections: Vec<ryeos_state::external_content::products::composition::ProductSelection>,
    product_owner_principal: String,
}

fn request(
    staging_id: String,
    request_digest: String,
    manifest_hash: String,
    consumer_kind: BindConsumerKind,
) -> BindRequest {
    BindRequest {
        staging_id,
        request_digest,
        manifest_hash,
        consumer_ref: None,
        consumer_kind,
        project_identity: None,
        project_snapshot_hash: None,
        project_path: None,
        product_selections: None,
        product_owner_principal: None,
    }
}

pub async fn handle_installed(
    req: InstalledRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let mut bind = request(
        req.staging_id,
        req.request_digest,
        req.manifest_hash,
        BindConsumerKind::InstalledBundle,
    );
    bind.consumer_ref = Some(req.consumer_ref);
    bind.validate_consumer_request()?;
    Ok(serde_json::to_value(
        ryeos_app::operator_external_content::bind(state, ctx, bind).await?,
    )?)
}

pub async fn handle_project_product(
    req: ProjectProductRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let mut bind = request(
        req.staging_id,
        req.request_digest,
        req.manifest_hash,
        BindConsumerKind::ProjectProduct,
    );
    bind.project_identity = Some(req.project_identity);
    bind.validate_consumer_request()?;
    Ok(serde_json::to_value(
        ryeos_app::operator_external_content::bind_project_product(state, ctx, bind).await?,
    )?)
}

pub async fn handle_selected(
    req: SelectedRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let mut bind = request(
        req.staging_id,
        req.request_digest,
        req.manifest_hash,
        req.consumer_kind,
    );
    bind.consumer_ref = Some(req.consumer_ref.clone());
    bind.project_snapshot_hash = req.project_snapshot_hash;
    bind.project_path = req.project_path;
    bind.product_selections = Some(req.product_selections);
    bind.product_owner_principal = Some(req.product_owner_principal);
    bind.validate_consumer_request()?;
    let prepared = prepare_consumer(
        &state,
        &ctx,
        ConsumerPreparation {
            consumer_ref: req.consumer_ref,
            consumer_kind: bind.consumer_kind,
            project_snapshot_hash: bind.project_snapshot_hash.clone(),
            project_path: bind.project_path.clone(),
            product_selections: bind.product_selections.clone(),
            product_owner_principal: bind.product_owner_principal.clone(),
            checkout_label: "external-content-bind",
        },
    )
    .await?;
    let response = ryeos_app::operator_external_content::bind_selected_literal_resolution(
        state,
        ctx,
        ryeos_app::operator_external_content::binding_capability::SELECTED,
        bind,
        prepared.resolution(),
    )
    .await?;
    Ok(serde_json::to_value(response)?)
}

/// The exact consumer coordinate bind, the binding inventory and rebind
/// prepare. Callers validate the coordinate first.
pub(crate) struct ConsumerPreparation {
    pub consumer_ref: String,
    pub consumer_kind: ryeos_app::operator_external_content::BindConsumerKind,
    pub project_snapshot_hash: Option<String>,
    pub project_path: Option<PathBuf>,
    pub product_selections:
        Option<Vec<ryeos_state::external_content::products::composition::ProductSelection>>,
    pub product_owner_principal: Option<String>,
    pub checkout_label: &'static str,
}

/// Prepare one consumer through the same snapshot materializer, source
/// admission and (when selected) product-selection verification that launch
/// uses. Only the configured local operator may prepare; a selected consumer
/// additionally names the exact admitted owner of every selected product.
pub(crate) async fn prepare_consumer(
    state: &Arc<AppState>,
    ctx: &HandlerContext,
    preparation: ConsumerPreparation,
) -> Result<PreparedExternalProductConsumer> {
    let product_owner_context = match preparation.product_owner_principal.as_deref() {
        Some(principal) => Some(
            ryeos_app::operator_authority::admitted_operator_authority_for_principal(
                state, principal,
            )?
            .handler_context(),
        ),
        None => None,
    };
    let selected = preparation.product_selections.is_some();
    let qualification_project_context_resolver =
        selected.then(|| super::qualification_project_context::resolver(state.as_ref()));
    let preparation_state = Arc::clone(state);
    let preparation_context = ctx.clone();
    let checkout_id = format!(
        "{}{}-{}",
        preparation.checkout_label,
        if selected { "-selected" } else { "" },
        uuid::Uuid::new_v4()
    );
    tokio::task::spawn_blocking(move || {
        let mut prepared = match preparation.consumer_kind {
            ryeos_app::operator_external_content::BindConsumerKind::InstalledBundle => {
                ryeos_executor::execution::project_source::prepare_installed_bundle_external_consumer(
                    &preparation_state,
                    &preparation.consumer_ref,
                    preparation_context.fingerprint.clone(),
                    preparation_context.scopes.clone(),
                )?
            }
            ryeos_app::operator_external_content::BindConsumerKind::PinnedProject => {
                ryeos_executor::execution::project_source::prepare_pinned_project_external_consumer(
                    &preparation_state,
                    &preparation.consumer_ref,
                    preparation
                        .project_snapshot_hash
                        .as_deref()
                        .ok_or_else(|| {
                            anyhow::Error::new(typed_refusal(
                                "consumer_snapshot_required",
                                400,
                                "pinned-project consumer requires a snapshot",
                            ))
                        })?,
                    preparation
                        .project_path
                        .ok_or_else(|| {
                            anyhow::Error::new(typed_refusal(
                                "consumer_project_path_required",
                                400,
                                "pinned-project consumer requires a project path",
                            ))
                        })?,
                    preparation_context.fingerprint.clone(),
                    preparation_context.scopes.clone(),
                    &checkout_id,
                )?
            }
            ryeos_app::operator_external_content::BindConsumerKind::ProjectProduct => {
                return Err(anyhow::Error::new(typed_refusal(
                    "consumer_preparation_not_applicable",
                    400,
                    "a project-product binding names a project, not a consumer to prepare",
                )));
            }
        };
        if let Some(selections) = preparation.product_selections.as_deref() {
            prepared.select_products_only(
                &preparation_state,
                product_owner_context
                    .as_ref()
                    .ok_or_else(|| {
                        anyhow::Error::new(typed_refusal(
                            "consumer_product_owner_required",
                            400,
                            "selected consumer requires a product owner",
                        ))
                    })?,
                selections,
                qualification_project_context_resolver,
            )?;
        }
        anyhow::Ok(prepared)
    })
    .await
    .map_err(|error| anyhow::anyhow!("external-content consumer preparation panicked: {error}"))?
}

pub const INSTALLED: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/bind-installed",
    endpoint: "external-content.bind-installed",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req = crate::handler_error::parse_request(params)?;
            handle_installed(req, ctx, state).await
        })
    },
};

pub const PROJECT_PRODUCT: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/bind-project-product",
    endpoint: "external-content.bind-project-product",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req = crate::handler_error::parse_request(params)?;
            handle_project_product(req, ctx, state).await
        })
    },
};

pub const SELECTED: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/bind-selected",
    endpoint: "external-content.bind-selected",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req = crate::handler_error::parse_request(params)?;
            handle_selected(req, ctx, state).await
        })
    },
};
