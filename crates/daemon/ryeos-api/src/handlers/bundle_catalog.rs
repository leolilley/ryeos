//! Native bundle-catalog transport, resolution, and recovery surfaces.

use std::sync::Arc;

use anyhow::{Result, bail};
use base64::Engine as _;
use ryeos_app::{
    bundle_publication::catalog::{
        BUNDLE_CATALOG_HEAD_NAMESPACE, CatalogPublicationRequest, LocalCatalogClosureStageRequest,
        inspect_catalog, publish_catalog, stage_local_catalog_closure,
    },
    handler_context::HandlerContext,
    handler_error::typed_refusal,
    state::AppState,
};
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::node_policy::sections::{
    bundle_publication::{BundlePublicationPolicy, CatalogUploaderRefusal},
    object_closure::NodeObjectClosurePolicy,
};
use serde_json::Value;

use crate::registry::ServiceDescriptor;

/// The caller's signing-key fingerprint as bare lowercase hex: the form the
/// catalog policy, the upload session owner and the publication binding all
/// use. The authenticated principal carries it `fp:`-tagged. A principal that
/// is not a key (a webhook, a browser session) is refused, not an internal
/// fault.
pub(crate) fn caller_key_hex(ctx: &HandlerContext) -> Result<String> {
    let hex = ctx
        .fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&ctx.fingerprint);
    lillux::crypto::Fingerprint::parse(hex).map_err(|_| {
        let (code, status) = CatalogUploaderRefusal::Malformed.code_and_status();
        anyhow::Error::from(typed_refusal(
            code,
            status,
            CatalogUploaderRefusal::Malformed.to_string(),
        ))
    })?;
    Ok(hex.to_owned())
}

/// Answer an uploader refusal with its typed code and status; any other error
/// is a fault of the node and stays untyped.
pub(crate) fn uploader_refusal(error: anyhow::Error) -> anyhow::Error {
    match error.downcast_ref::<CatalogUploaderRefusal>() {
        Some(refusal) => {
            let (code, status) = refusal.code_and_status();
            typed_refusal(code, status, refusal.to_string()).into()
        }
        None => error,
    }
}

const MAX_UPLOAD_ENTRIES: usize = 4096;
const MAX_INLINE_BLOB_BYTES: usize = 16 * 1024 * 1024;
const MAX_BLOB_BYTES: u64 = 512 * 1024 * 1024;
const MAX_BLOB_CHUNK_BYTES: usize = 512 * 1024;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadBlobChunk {
    pub hash: String,
    pub total_size: u64,
    pub offset: u64,
    pub data_base64: String,
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub struct ExpectedCatalogHead(Option<String>);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadRequest {
    #[serde(default)]
    pub upload_session_id: Option<String>,
    pub catalog_namespace: String,
    pub expected_catalog_head: ExpectedCatalogHead,
    #[serde(default)]
    pub objects: Vec<Value>,
    #[serde(default)]
    pub blobs_base64: Vec<String>,
    #[serde(default)]
    pub blob_chunks: Vec<UploadBlobChunk>,
}

pub async fn upload(
    req: UploadRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    ctx.require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    if req
        .objects
        .len()
        .saturating_add(req.blobs_base64.len())
        .saturating_add(req.blob_chunks.len())
        > MAX_UPLOAD_ENTRIES
    {
        return Err(typed_refusal(
            "catalog_upload_batch_too_large",
            400,
            "catalog upload batch exceeds the entry bound",
        )
        .into());
    }
    let uploader = caller_key_hex(&ctx)?;
    let policy = state.node_policy.require::<BundlePublicationPolicy>()?;
    let catalog = policy.require_catalog(&req.catalog_namespace)?;
    catalog
        .require_uploader(&uploader)
        .map_err(uploader_refusal)?;
    let policy_digest = policy.section_digest()?;
    let publication_key = ryeos_state::DurableCasPublicationKey::bundle_catalog(
        &catalog.publisher_fingerprint,
        &req.catalog_namespace,
        req.expected_catalog_head.0.as_deref(),
        &policy_digest,
        state.node_policy.generation_digest(),
    )?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| anyhow::anyhow!("cannot acquire catalog upload permit: {error:#}"))?;
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let recovery = authority.require_recovery()?;
    let mut stage = match req.upload_session_id.as_deref() {
        Some(id) => {
            let stage = recovery.open_durable_cas_upload_admitted(&guard, id, &uploader)?;
            stage.ensure_publication_contract(
                &publication_key,
                req.expected_catalog_head.0.as_deref(),
            )?;
            stage
        }
        None => recovery.begin_durable_cas_upload_admitted(
            &guard,
            &uploader,
            "bundle-catalog-upload",
            &publication_key,
            req.expected_catalog_head.0.as_deref(),
        )?,
    };
    if stage.admitted_target_hash().is_some() {
        return Err(typed_refusal(
            "catalog_upload_session_admitted",
            409,
            "catalog upload session is already admitted",
        )
        .into());
    }
    let mut object_hashes = Vec::with_capacity(req.objects.len());
    for value in &req.objects {
        object_hashes.push(stage.store_object(&guard, &cas, value)?);
    }
    let mut blob_hashes = Vec::with_capacity(req.blobs_base64.len());
    for encoded in &req.blobs_base64 {
        if encoded.len() > MAX_INLINE_BLOB_BYTES.saturating_add(2) / 3 * 4 {
            return Err(typed_refusal(
                "catalog_blob_too_large",
                400,
                "inline catalog blob exceeds the bounded upload size",
            )
            .into());
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| {
                typed_refusal(
                    "catalog_upload_invalid_base64",
                    400,
                    "catalog upload contains invalid base64",
                )
            })?;
        if bytes.len() > MAX_INLINE_BLOB_BYTES {
            return Err(typed_refusal(
                "catalog_blob_too_large",
                400,
                "inline catalog blob exceeds the bounded upload size",
            )
            .into());
        }
        blob_hashes.push(stage.store_blob(&guard, &cas, &bytes)?);
    }
    for chunk in &req.blob_chunks {
        if chunk.total_size > MAX_BLOB_BYTES {
            return Err(typed_refusal(
                "catalog_blob_too_large",
                400,
                "catalog blob exceeds the bounded transport size",
            )
            .into());
        }
        if chunk.data_base64.len() > MAX_BLOB_CHUNK_BYTES.saturating_mul(2) {
            return Err(typed_refusal(
                "catalog_blob_chunk_too_large",
                400,
                "encoded catalog blob chunk exceeds the route-safe bound",
            )
            .into());
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&chunk.data_base64)
            .map_err(|_| {
                typed_refusal(
                    "catalog_upload_invalid_base64",
                    400,
                    "catalog upload contains invalid chunk base64",
                )
            })?;
        if bytes.len() > MAX_BLOB_CHUNK_BYTES {
            return Err(typed_refusal(
                "catalog_blob_chunk_too_large",
                400,
                "catalog blob chunk exceeds the bounded upload size",
            )
            .into());
        }
        if stage.store_blob_chunk(
            &guard,
            &cas,
            &chunk.hash,
            chunk.total_size,
            chunk.offset,
            &bytes,
        )? {
            blob_hashes.push(chunk.hash.clone());
        }
    }
    Ok(serde_json::json!({
        "upload_session_id": stage.staging_id(),
        "expected_catalog_head": stage.expected_previous_hash(),
        "object_hashes": object_hashes,
        "blob_hashes": blob_hashes,
    }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageLocalRequest {
    pub catalog_namespace: String,
    pub candidate_publication_attestation_hash: String,
    pub expected_catalog_head: ExpectedCatalogHead,
}

pub async fn stage_local(
    req: StageLocalRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    ctx.require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    let uploader = caller_key_hex(&ctx)?;
    let expected_catalog_head = req.expected_catalog_head.0;
    let upload_session_id = stage_local_catalog_closure(
        &state,
        LocalCatalogClosureStageRequest {
            authenticated_principal: uploader,
            catalog_namespace: req.catalog_namespace.clone(),
            candidate_attestation_hash: req.candidate_publication_attestation_hash.clone(),
            expected_current: expected_catalog_head.clone(),
        },
    )
    .map_err(uploader_refusal)?;
    Ok(serde_json::json!({
        "catalog_namespace": req.catalog_namespace,
        "candidate_publication_attestation_hash": req.candidate_publication_attestation_hash,
        "expected_catalog_head": expected_catalog_head,
        "upload_session_id": upload_session_id,
    }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectRequest {
    pub catalog_namespace: String,
    #[serde(default)]
    pub catalog_publication_attestation_hash: Option<String>,
}

pub async fn inspect(req: InspectRequest, state: Arc<AppState>) -> Result<Value> {
    Ok(serde_json::to_value(inspect_catalog(
        &state,
        &req.catalog_namespace,
        req.catalog_publication_attestation_hash.as_deref(),
    )?)?)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveRequest {
    pub catalog_namespace: String,
    pub set_name: String,
    pub channel: String,
}

pub async fn resolve(req: ResolveRequest, state: Arc<AppState>) -> Result<Value> {
    let inspected = inspect_catalog(&state, &req.catalog_namespace, None)?;
    let coordinate = inspected
        .snapshot
        .set_channels
        .iter()
        .find(|entry| entry.set_name == req.set_name && entry.channel == req.channel)
        .ok_or_else(|| {
            typed_refusal(
                "catalog_set_channel_absent",
                404,
                "requested curated-set channel is absent from the current catalog",
            )
        })?;
    Ok(serde_json::json!({
        "catalog_namespace": req.catalog_namespace,
        "catalog_publication_attestation_hash": inspected.catalog_publication_attestation_hash,
        "catalog_snapshot_hash": inspected.publication.snapshot_hash,
        "set_name": req.set_name,
        "channel": req.channel,
        "set_attestation_hash": coordinate.set_attestation_hash,
    }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportRecoveryRequest {
    pub catalog_namespace: String,
}

pub async fn export_recovery(req: ExportRecoveryRequest, state: Arc<AppState>) -> Result<Value> {
    let inspected = inspect_catalog(&state, &req.catalog_namespace, None)?;
    let authority = state.state_store.pinned_state_authority()?;
    let _guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()?;
    let closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
        &cas,
        [inspected.catalog_publication_attestation_hash.clone()],
        limits,
    )?;
    if !closure.is_complete() {
        bail!("cannot export an incomplete catalog recovery closure");
    }
    let policy = state.node_policy.require::<BundlePublicationPolicy>()?;
    Ok(serde_json::json!({
        "schema": "ryeos.bundle-catalog-recovery.v1",
        "kind": "bundle_catalog_recovery",
        "catalog_namespace": req.catalog_namespace,
        "catalog_publication_attestation_hash": inspected.catalog_publication_attestation_hash,
        "bundle_publication_policy_section_digest": policy.section_digest()?,
        "node_policy_generation_digest": state.node_policy.generation_digest(),
        "object_hashes": closure.object_hashes,
        "blob_hashes": closure.blob_hashes,
        "large_object_hashes": closure.large_object_hashes,
    }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreGenesisRequest {
    pub catalog_namespace: String,
    pub catalog_publication_attestation_hash: String,
    pub upload_session_id: String,
    pub bundle_publication_policy_section_digest: String,
    pub node_policy_generation_digest: String,
}

pub async fn restore_genesis(
    req: RestoreGenesisRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    ctx.require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    let uploader = caller_key_hex(&ctx)?;
    let policy = state.node_policy.require::<BundlePublicationPolicy>()?;
    if req.bundle_publication_policy_section_digest != policy.section_digest()?
        || req.node_policy_generation_digest != state.node_policy.generation_digest()
    {
        return Err(typed_refusal(
            "catalog_recovery_generation_mismatch",
            409,
            "recovery manifest is bound to another node-policy generation",
        )
        .into());
    }
    let current = state.state_store.with_state_db(|db| {
        db.read_generic_head_ref(BUNDLE_CATALOG_HEAD_NAMESPACE, &req.catalog_namespace)
    })?;
    if current.is_some() {
        return Err(typed_refusal(
            "catalog_genesis_head_exists",
            409,
            "catalog genesis restore is forbidden while a head exists",
        )
        .into());
    }
    let outcome = publish_catalog(
        &state,
        CatalogPublicationRequest {
            authenticated_principal: uploader,
            catalog_namespace: req.catalog_namespace,
            candidate_attestation_hash: req.catalog_publication_attestation_hash,
            expected_current: None,
            upload_session_id: req.upload_session_id,
        },
    )
    .map_err(uploader_refusal)?;
    Ok(serde_json::to_value(outcome)?)
}

macro_rules! descriptor {
    ($name:ident, $service:literal, $endpoint:literal, $cap:literal, $request:ty, $handler:ident $(, $context:ident)?) => {
        pub const $name: ServiceDescriptor = ServiceDescriptor {
            service_ref: $service,
            endpoint: $endpoint,
            availability: ServiceAvailability::DaemonOnly,
            required_caps: &[$cap],
            handler: |params, ctx, state| Box::pin(async move {
                let request: $request = crate::handler_error::parse_request(params)?;
                descriptor!(@call $handler, request, ctx, state $(, $context)?)
            }),
        };
    };
    (@call $handler:ident, $request:ident, $ctx:ident, $state:ident, context) => { $handler($request, $ctx, $state).await };
    (@call $handler:ident, $request:ident, $ctx:ident, $state:ident) => {{ let _ = $ctx; $handler($request, $state).await }};
}

descriptor!(
    UPLOAD,
    "service:bundle-catalog/upload",
    "bundle-catalog.upload",
    "ryeos.execute.service.bundle-catalog/upload",
    UploadRequest,
    upload,
    context
);
descriptor!(
    STAGE_LOCAL,
    "service:bundle-catalog/stage-local",
    "bundle-catalog.stage-local",
    "ryeos.execute.service.bundle-catalog/stage-local",
    StageLocalRequest,
    stage_local,
    context
);
descriptor!(
    INSPECT,
    "service:bundle-catalog/inspect",
    "bundle-catalog.inspect",
    "ryeos.execute.service.bundle-catalog/inspect",
    InspectRequest,
    inspect
);
descriptor!(
    RESOLVE,
    "service:bundle-catalog/resolve",
    "bundle-catalog.resolve",
    "ryeos.execute.service.bundle-catalog/resolve",
    ResolveRequest,
    resolve
);
descriptor!(
    EXPORT_RECOVERY,
    "service:bundle-catalog/export-recovery",
    "bundle-catalog.export-recovery",
    "ryeos.execute.service.bundle-catalog/export-recovery",
    ExportRecoveryRequest,
    export_recovery
);
descriptor!(
    RESTORE_GENESIS,
    "service:bundle-catalog/restore-genesis",
    "bundle-catalog.restore-genesis",
    "ryeos.execute.service.bundle-catalog/restore-genesis",
    RestoreGenesisRequest,
    restore_genesis,
    context
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_expand_with_and_without_handler_context() {
        for (descriptor, name) in [
            (UPLOAD, "upload"),
            (STAGE_LOCAL, "stage-local"),
            (INSPECT, "inspect"),
            (RESOLVE, "resolve"),
            (EXPORT_RECOVERY, "export-recovery"),
            (RESTORE_GENESIS, "restore-genesis"),
        ] {
            assert_eq!(
                descriptor.service_ref,
                format!("service:bundle-catalog/{name}")
            );
            assert_eq!(descriptor.required_caps.len(), 1);
            assert_eq!(
                descriptor.required_caps[0],
                format!("ryeos.execute.service.bundle-catalog/{name}")
            );
        }
    }

    fn structured(error: &anyhow::Error) -> (String, u16) {
        match error.downcast_ref::<ryeos_app::handler_error::HandlerError>() {
            Some(ryeos_app::handler_error::HandlerError::Structured { code, status, .. }) => {
                (code.clone(), *status)
            }
            other => panic!("not a typed refusal: {other:?} / {error:#}"),
        }
    }

    #[test]
    fn a_malformed_caller_key_is_a_typed_400_not_an_internal_error() {
        for malformed in ["webhook:hmac:route", "fp:ABC", "fp:", ""] {
            let ctx = HandlerContext::new(malformed.to_owned(), vec![], true);
            let error = caller_key_hex(&ctx).unwrap_err();
            assert_eq!(
                structured(&error),
                ("catalog_uploader_fingerprint_malformed".to_owned(), 400),
                "{malformed:?}"
            );
        }
        let hex = "ab".repeat(32);
        for caller in [hex.clone(), format!("fp:{hex}")] {
            let ctx = HandlerContext::new(caller, vec![], true);
            assert_eq!(caller_key_hex(&ctx).unwrap(), hex);
        }
    }

    #[test]
    fn uploader_refusals_map_to_typed_statuses() {
        for (refusal, code, status) in [
            (
                CatalogUploaderRefusal::Frozen,
                "catalog_namespace_frozen",
                409,
            ),
            (
                CatalogUploaderRefusal::Malformed,
                "catalog_uploader_fingerprint_malformed",
                400,
            ),
            (
                CatalogUploaderRefusal::NotAuthorized,
                "catalog_uploader_not_authorized",
                403,
            ),
        ] {
            let error = uploader_refusal(refusal.into());
            assert_eq!(structured(&error), (code.to_owned(), status));
        }
        let fault = uploader_refusal(anyhow::anyhow!("disk failure"));
        assert!(
            fault
                .downcast_ref::<ryeos_app::handler_error::HandlerError>()
                .is_none()
        );
    }
}
