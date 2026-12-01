//! Outbound HTTP client for communicating with remote ryEOS nodes.
//!
//! Wraps `reqwest` with request signing and provides typed methods
//! for the remote API surface: CAS operations, push-head, execute,
//! public-key discovery, etc.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use base64::Engine;
use lillux::crypto::Verifier;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use crate::objects_read_scope::ReadRoot;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::remote_delegation::DelegationError;
use ryeos_state::ignore::IgnoreConfig;

const HASH_REQUEST_BODY_BUDGET_BYTES: usize = 900 * 1024;
const HASH_REQUEST_MAX_ENTRIES: usize = 1024;
pub const DISTRIBUTED_SUBSTRATE_PROTOCOL_VERSION: u64 = 2;

/// HTTP error from a remote-node call, carrying the status code and the **full
/// request URL** so callers can react to a specific failure — and so an operator
/// can see *which host* answered. A bare path hides the most common cause of a
/// confusing 404: the remote URL in config points at the wrong node, so the
/// route truly isn't there at that URL even though it exists on the real node.
#[derive(Debug)]
pub struct RemoteHttpError {
    pub method: &'static str,
    /// Full URL hit (base_url + path), e.g. `https://node.example.com/project/apply-snapshot`.
    pub url: String,
    pub status: reqwest::StatusCode,
    pub body: String,
}

impl std::fmt::Display for RemoteHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} returned {}: {}",
            self.method, self.url, self.status, self.body
        )
    }
}

impl std::error::Error for RemoteHttpError {}

/// Preserve an authenticated remote node's bounded HTTP failure at the local
/// service boundary. A remote 4xx is not a local 500, and callers need the
/// exact status to distinguish an admission refusal from an uncertain
/// transport failure. Non-HTTP failures remain internal because no remote
/// application decision was received.
pub fn map_remote_call_error(
    error: anyhow::Error,
    context: impl Into<String>,
) -> crate::handler_error::HandlerError {
    let context = context.into();
    let Some(http) = error.downcast_ref::<RemoteHttpError>() else {
        return crate::handler_error::HandlerError::Internal(format!("{context}: {error:#}"));
    };
    let status = http.status.as_u16();
    let remote_body = serde_json::from_str::<Value>(&http.body)
        .unwrap_or_else(|_| Value::String(http.body.clone()));
    // The remote's own typed refusal says whether reissuing can succeed; the
    // wrapper follows it. Only a body that does not say falls back to the
    // status class.
    let retryable = remote_body
        .get("retryable")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            http.status.is_server_error() || http.status == reqwest::StatusCode::TOO_MANY_REQUESTS
        });
    crate::handler_error::HandlerError::Structured {
        code: "remote_http_error".to_owned(),
        status,
        body: serde_json::json!({
            "code":"remote_http_error",
            "error":format!("{context}: remote node returned HTTP {status}"),
            "remote":{
                "method":http.method,
                "url":http.url,
                "status":status,
                "body":remote_body,
            },
            "retryable":retryable,
        }),
    }
}

/// Cap on the response-body excerpt carried in a [`RemoteHttpError`]. A
/// wrong-host / proxy / CDN error can return an arbitrarily large HTML page;
/// keep enough to diagnose without bloating logs and error chains.
const ERROR_BODY_EXCERPT_MAX: usize = 16 * 1024;
const DEFAULT_JSON_RESPONSE_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Product-transport service responses carry hash lists, not payload bytes.
const DEFAULT_SERVICE_RESPONSE_MAX_BYTES: usize = 8 * 1024 * 1024;

fn truncate_error_body(body: &str) -> String {
    if body.len() <= ERROR_BODY_EXCERPT_MAX {
        return body.to_string();
    }
    let mut end = ERROR_BODY_EXCERPT_MAX;
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… [truncated, {} bytes total]", &body[..end], body.len())
}

/// Read a remote response and map any non-success status to a
/// [`RemoteHttpError`] carrying the raw body excerpt. JSON is parsed only for
/// success responses: a wrong-host / proxy / CDN error commonly returns HTML
/// or plain text, and parsing that as JSON first would bury the real failure
/// under a generic "failed to parse response" error.
async fn read_json_checked(
    method: &'static str,
    url: &str,
    resp: reqwest::Response,
) -> Result<Value> {
    read_json_checked_with_limit(method, url, resp, DEFAULT_JSON_RESPONSE_MAX_BYTES).await
}

/// Stream a response into a bounded buffer. Successful JSON responses fail
/// closed at `max_response_bytes`; error responses retain only a diagnostic
/// excerpt so a remote cannot force an unbounded allocation on either path.
async fn read_json_checked_with_limit(
    method: &'static str,
    url: &str,
    mut resp: reqwest::Response,
    max_response_bytes: usize,
) -> Result<Value> {
    if max_response_bytes == 0 {
        bail!("{method} {url}: response byte limit must be greater than zero");
    }
    let status = resp.status();
    let success = status.is_success();
    let body_limit = if success {
        max_response_bytes
    } else {
        ERROR_BODY_EXCERPT_MAX
    };
    if success
        && resp
            .content_length()
            .is_some_and(|length| length > max_response_bytes as u64)
    {
        bail!(
            "{method} {url}: response Content-Length exceeds {} byte limit",
            max_response_bytes
        );
    }

    let mut body = Vec::with_capacity(
        resp.content_length()
            .and_then(|length| usize::try_from(length).ok())
            .unwrap_or(0)
            .min(body_limit),
    );
    let mut truncated = false;
    loop {
        let next_chunk = resp
            .chunk()
            .await
            .with_context(|| format!("{method} {url}: failed to read response body"))?;
        let Some(chunk) = next_chunk else {
            break;
        };
        let remaining = body_limit.saturating_sub(body.len());
        if chunk.len() > remaining {
            if success {
                bail!(
                    "{method} {url}: response body exceeds {} byte limit",
                    max_response_bytes
                );
            }
            body.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        body.extend_from_slice(&chunk);
    }

    let body_text = String::from_utf8_lossy(&body);
    if !status.is_success() {
        let body = if truncated {
            format!(
                "{}… [truncated after {} bytes]",
                body_text, ERROR_BODY_EXCERPT_MAX
            )
        } else {
            truncate_error_body(&body_text)
        };
        return Err(RemoteHttpError {
            method,
            url: url.to_string(),
            status,
            body,
        }
        .into());
    }
    serde_json::from_slice(&body)
        .with_context(|| format!("{method} {url}: failed to parse response as JSON"))
}

/// Bounded response reader for endpoints that must inspect per-entry raw JSON
/// bytes before materializing their values.
async fn read_raw_json_checked_with_limit(
    method: &'static str,
    url: &str,
    mut resp: reqwest::Response,
    maximum: usize,
) -> Result<Vec<u8>> {
    if maximum == 0 {
        bail!("{method} {url}: response byte limit must be greater than zero");
    }
    let status = resp.status();
    if status.is_success() && resp.content_length().is_some_and(|n| n > maximum as u64) {
        bail!("{method} {url}: response Content-Length exceeds {maximum} byte limit");
    }
    let cap = if status.is_success() {
        maximum
    } else {
        ERROR_BODY_EXCERPT_MAX
    };
    let mut body = Vec::with_capacity(
        resp.content_length()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
            .min(cap),
    );
    let mut truncated = false;
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("{method} {url}: failed to read response body"))?
    {
        let remaining = cap.saturating_sub(body.len());
        if chunk.len() > remaining {
            if status.is_success() {
                bail!("{method} {url}: response body exceeds {maximum} byte limit");
            }
            body.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let text = String::from_utf8_lossy(&body);
        return Err(RemoteHttpError {
            method,
            url: url.to_owned(),
            status,
            body: if truncated {
                format!("{text}… [truncated after {ERROR_BODY_EXCERPT_MAX} bytes]")
            } else {
                truncate_error_body(&text)
            },
        }
        .into());
    }
    Ok(body)
}

fn decode_raw_object_value(
    hash: &str,
    raw: &serde_json::value::RawValue,
) -> Result<(Value, Vec<u8>)> {
    let bytes = raw.get().as_bytes();
    if bytes.len() > 32 * 1024 * 1024 {
        bail!("remote CAS object {hash} exceeds the 32 MiB raw object limit");
    }
    let capsule = lillux::cas::json_object_is_capsule_kind(bytes)
        .context("object value must be a JSON object with unambiguous kind")?;
    if capsule && bytes.len() > 16 * 1024 * 1024 {
        bail!("remote capsule object {hash} exceeds the 16 MiB raw capsule limit");
    }
    if lillux::sha256_hex(bytes) != hash {
        bail!("remote CAS object {hash} does not match its raw content address");
    }
    let value: Value = serde_json::from_slice(bytes)?;
    if lillux::canonical_json_bounded(&value, bytes.len())?.as_slice() != bytes {
        bail!("remote CAS object {hash} is not canonical JSON");
    }
    Ok((value, bytes.to_vec()))
}

fn base64_json_string_max_len(max_decoded_bytes: u64) -> Result<usize> {
    let encoded = max_decoded_bytes
        .checked_add(2)
        .context("base64 byte ceiling overflow")?
        .checked_div(3)
        .context("base64 byte ceiling overflow")?
        .checked_mul(4)
        .context("base64 encoded ceiling overflow")?;
    usize::try_from(encoded)
        .context("base64 encoded ceiling exceeds this platform")?
        .checked_add(2)
        .context("base64 JSON string ceiling overflow")
}

fn decode_bounded_base64_json_string(
    raw: &serde_json::value::RawValue,
    max_decoded_bytes: u64,
) -> Result<String> {
    let encoded_max = base64_json_string_max_len(max_decoded_bytes)?;
    let raw_text = raw.get();
    if raw_text.len() > encoded_max {
        bail!("remote base64 blob exceeds its admitted encoded byte ceiling");
    }
    let data: String =
        serde_json::from_str(raw_text).context("remote blob data is not a JSON string")?;
    if data.len() > encoded_max.saturating_sub(2) || raw_text.len() != data.len().saturating_add(2)
    {
        bail!("remote blob data exceeds its admitted encoded byte ceiling");
    }
    Ok(data)
}

fn base64_json_entries_max_len(max_decoded_bytes: u64, max_entries: usize) -> Result<usize> {
    let entries = u64::try_from(max_entries).context("blob count exceeds u64")?;
    let rounded_input = max_decoded_bytes
        .checked_add(
            entries
                .checked_mul(2)
                .context("blob count ceiling overflow")?,
        )
        .context("aggregate blob byte ceiling overflow")?;
    let encoded = rounded_input
        .checked_add(2)
        .context("aggregate base64 ceiling overflow")?
        .checked_div(3)
        .context("aggregate base64 ceiling overflow")?
        .checked_mul(4)
        .context("aggregate base64 ceiling overflow")?;
    let quotes = entries
        .checked_mul(2)
        .context("aggregate quote ceiling overflow")?;
    usize::try_from(
        encoded
            .checked_add(quotes)
            .context("aggregate base64 ceiling overflow")?,
    )
    .context("aggregate base64 ceiling exceeds this platform")
}

/// Cap on establishing a TCP/TLS connection to a remote. Applies to
/// every request; without it a dead or filtered remote hangs callers
/// for the OS connect timeout (minutes).
const CONNECT_TIMEOUT: lillux::time::Duration = lillux::time::Duration::from_secs(10);

/// Total-request cap for control-plane calls (health, discovery, listings,
/// signed GETs). Deliberately not applied to generic `signed_post`: execution
/// and general CAS APIs may legitimately run longer. Bounded bundle transfers
/// use their own explicit timeout below.
const CONTROL_PLANE_TIMEOUT: lillux::time::Duration = lillux::time::Duration::from_secs(30);

/// Total wall-clock cap for one bundle export or bounded bundle-object batch.
///
/// General signed POSTs include long-running execution calls and intentionally
/// remain uncapped here. Bundle transfer calls have independently bounded
/// payloads, so they can also carry a finite liveness bound without changing
/// the execution API's semantics.
const BUNDLE_TRANSFER_REQUEST_TIMEOUT: lillux::time::Duration =
    lillux::time::Duration::from_secs(5 * 60);

/// The fingerprint of the caller a delegated outbound call acts for. Only a
/// verified local caller may delegate: a caller that itself arrived through a
/// remote node has no delegation to this node to present onward.
pub fn delegator_fingerprint(
    context: &crate::handler_context::HandlerContext,
) -> Result<String, DelegationError> {
    if context.authenticated_origin_site_id.is_some() || context.delegated_via.is_some() {
        return Err(DelegationError::NotTransitive);
    }
    context
        .require_verified()
        .map_err(|error| DelegationError::Malformed(error.to_string()))?;
    let fingerprint = context
        .fingerprint
        .strip_prefix("fp:")
        .filter(|value| lillux::valid_hash(value))
        .ok_or_else(|| {
            DelegationError::Malformed("the caller is not a fingerprinted principal".to_owned())
        })?;
    Ok(fingerprint.to_owned())
}

/// The delegation stored for `(delegator, remote)`, required to be exactly the
/// one a durable operation retained.
pub fn require_retained_delegation(
    state: &AppState,
    remote_name: &str,
    delegator_fingerprint: &str,
    delegation_digest: &str,
) -> Result<ryeos_node_runtime::remote_delegation::SignedDelegation> {
    let delegation = ryeos_node_runtime::remote_delegation::load_delegation(
        &ryeos_engine::roots::RuntimeRoot::new(state.config.app_root.clone()).delegations_dir(),
        delegator_fingerprint,
        remote_name,
        &state.identity,
    )?
    .ok_or_else(|| {
        anyhow::Error::new(DelegationError::Missing {
            delegator: format!("fp:{delegator_fingerprint}"),
            remote: remote_name.to_owned(),
        })
    })?;
    let current = delegation.digest()?;
    if current != delegation_digest {
        return Err(anyhow::Error::new(DelegationError::Replaced {
            delegator: format!("fp:{delegator_fingerprint}"),
            remote: remote_name.to_owned(),
            current,
            retained: delegation_digest.to_owned(),
        }));
    }
    Ok(delegation)
}

/// Typed client for a remote ryEOS node.
pub struct RemoteClient {
    /// Base URL (e.g. `https://ryeos.example.com`).
    base_url: String,
    /// Audience for request signing (remote's principal_id).
    audience: String,
    /// HTTP client.
    http: reqwest::Client,
    /// This node's identity for signing outbound requests.
    identity: Arc<NodeIdentity>,
    /// Local site identity used by the self-signed node admission claim.
    origin_site_id: Option<String>,
    /// Delegated forwarding requires the target to preserve this source site.
    /// Ordinary node-key clients remain compatible with existing direct grants
    /// and do not add this narrowing assertion.
    required_forwarding_origin_site_id: Option<String>,
    /// Source RyeOS node identity that co-signs delegated requests. The target
    /// admits this key independently as `remote_node`; its proof is what turns
    /// the source site into transport provenance.
    forwarding_identity: Option<Arc<NodeIdentity>>,
    /// The principal-signed delegation this client presents with every
    /// request, when it acts for a principal rather than for the node.
    delegation: Option<ryeos_node_runtime::remote_delegation::SignedDelegation>,
}

impl RemoteClient {
    pub fn new(base_url: &str, audience: &str, identity: Arc<NodeIdentity>) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            audience: audience.to_string(),
            http: ryeos_http_egress::client_builder()
                .connect_timeout(CONNECT_TIMEOUT)
                // Signed requests must never auto-follow redirects: a
                // 301/302/303 can downgrade a POST to GET, but the signature is
                // bound to method/path/body. With redirects off a 3xx surfaces
                // as an error instead. Same invariant as the CLI/terminal
                // `signed_client`.
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("failed to build remote signed HTTP client"),
            identity,
            origin_site_id: None,
            required_forwarding_origin_site_id: None,
            forwarding_identity: None,
            delegation: None,
        }
    }

    /// The base URL this client talks to.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The remote's principal id: the audience every request to it is
    /// signed for.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Build a client from a named remote config + app state.
    ///
    /// Looks up `remote_name` among the node-signed remote pins. A project
    /// never contributes remotes.
    pub fn from_named_remote(state: &AppState, remote_name: &str) -> Result<Self> {
        let remotes = super::config::load_remotes(&state.config.app_root)?;
        let remote = super::config::get_remote(&remotes, remote_name)?;
        Ok(Self::from_remote_cfg(state, &remote)?)
    }

    /// Build a client from an already-resolved `RemoteConfig`.
    /// Resolve it from [`super::config::load_remotes`] first.
    ///
    /// Refuses an inbound-only remote with `remote_inbound_only`: this node
    /// never dials it.
    pub fn from_remote_cfg(
        state: &AppState,
        remote: &super::config::RemoteConfig,
    ) -> Result<Self, super::config::RemotePinError> {
        let mut client = Self::new(
            remote.outbound_url()?,
            &remote.principal_id,
            state.identity.clone(),
        );
        client.origin_site_id = Some(state.threads.site_id().to_string());
        Ok(client)
    }

    /// Build an outbound client that acts for the authenticated caller under
    /// the delegation the caller signed for this remote.
    ///
    /// The node key signs and co-signs the request; the caller's own signed
    /// delegation rides in `x-ryeos-delegation`, and the remote admits the
    /// caller from its own grants and caps the request to the delegation. The
    /// daemon never holds the caller's key. A caller that arrived through a
    /// delegation cannot delegate onward, and the node itself has no
    /// delegation to present, so it uses [`Self::from_remote_cfg`].
    pub fn from_remote_cfg_as_delegated(
        state: &AppState,
        remote: &super::config::RemoteConfig,
        context: &crate::handler_context::HandlerContext,
    ) -> Result<Self> {
        let fingerprint = delegator_fingerprint(context)?;
        let delegation = ryeos_node_runtime::remote_delegation::load_delegation(
            &ryeos_engine::roots::RuntimeRoot::new(state.config.app_root.clone()).delegations_dir(),
            &fingerprint,
            &remote.name,
            &state.identity,
        )?
        .ok_or_else(|| {
            anyhow::Error::new(DelegationError::Missing {
                delegator: format!("fp:{fingerprint}"),
                remote: remote.name.clone(),
            })
        })?;
        Self::with_delegation(state, remote, delegation)
    }

    /// Re-open the delegated transport for one already-authorized durable
    /// operation.
    ///
    /// The operation retained the delegator and the exact delegation digest.
    /// This constructor requires the stored delegation to still be that
    /// delegation and still in force, so recovery cannot continue under a
    /// replaced, lapsed or removed delegation, and cannot act for a principal
    /// that never delegated.
    pub fn from_remote_cfg_as_retained_delegated(
        state: &AppState,
        remote: &super::config::RemoteConfig,
        delegator_fingerprint: &str,
        delegation_digest: &str,
    ) -> Result<Self> {
        let delegation = require_retained_delegation(
            state,
            &remote.name,
            delegator_fingerprint,
            delegation_digest,
        )?;
        Self::with_delegation(state, remote, delegation)
    }

    fn with_delegation(
        state: &AppState,
        remote: &super::config::RemoteConfig,
        delegation: ryeos_node_runtime::remote_delegation::SignedDelegation,
    ) -> Result<Self> {
        let site_id = state.threads.site_id().to_string();
        let node = state.identity.principal_id();
        delegation
            .validate_at(
                lillux::time::unix_secs_now(),
                ryeos_node_runtime::remote_delegation::DelegationParties {
                    delegate_site: &site_id,
                    delegate_node: &node,
                    audience_site: &remote.site_id,
                    audience_node: &remote.principal_id,
                },
            )
            .map_err(|error| match error {
                DelegationError::Expired {
                    delegator,
                    not_after,
                    ..
                } => DelegationError::Expired {
                    delegator,
                    remote: remote.name.clone(),
                    not_after,
                },
                other => other,
            })?;
        let mut client = Self::from_remote_cfg(state, remote)?;
        client.required_forwarding_origin_site_id = Some(site_id);
        client.forwarding_identity = Some(state.identity.clone());
        client.delegation = Some(delegation);
        Ok(client)
    }

    /// The digest of the delegation this client presents, when it presents one.
    pub fn delegation_digest(&self) -> Option<String> {
        self.delegation
            .as_ref()
            .and_then(|delegation| delegation.digest().ok())
    }

    /// GET /public-key (no auth required).
    pub async fn get_public_key(&self) -> Result<PublicKeyResponse> {
        let url = format!("{}/public-key", self.base_url);
        let resp = self
            .http
            .get(&url)
            .timeout(CONTROL_PLANE_TIMEOUT)
            .send()
            .await
            .with_context(|| format!("failed to connect to {}", url))?;
        let body = read_json_checked("GET", &url, resp).await?;
        Ok(PublicKeyResponse {
            principal_id: body["principal_id"]
                .as_str()
                .context("missing principal_id in /public-key response")?
                .to_string(),
            fingerprint: body["fingerprint"]
                .as_str()
                .context("missing fingerprint in /public-key response")?
                .to_string(),
            signing_key: body["signing_key"]
                .as_str()
                .context("missing signing_key in /public-key response; re-run remote configure against an updated remote daemon")?
                .to_string(),
            vault_fingerprint: body["vault_fingerprint"]
                .as_str()
                .context("missing vault_fingerprint in /public-key response")?
                .to_string(),
            site_id: body["site_id"]
                .as_str()
                .context("missing site_id in /public-key response; re-run remote configure against an updated remote daemon")?
                .to_string(),
        })
    }

    /// GET /health (no auth required).
    pub async fn get_health(&self) -> Result<Value> {
        let url = format!("{}/health", self.base_url);
        let resp = self
            .http
            .get(&url)
            .timeout(CONTROL_PLANE_TIMEOUT)
            .send()
            .await
            .with_context(|| format!("failed to connect to {}", url))?;
        read_json_checked("GET", &url, resp).await
    }

    /// GET /ingest-ignore (authenticated).
    ///
    /// Returns the remote node's ingest ignore config as a typed struct.
    pub async fn get_ingest_ignore(&self) -> Result<IgnoreConfig> {
        let body = self.signed_get("/ingest-ignore").await?;
        // Server returns the IgnoreConfig as JSON (with `patterns` field)
        let config: IgnoreConfig = serde_json::from_value(body)
            .context("failed to parse /ingest-ignore response as IgnoreConfig")?;
        Ok(config)
    }

    /// Add the owner a bound project recorded (`expected_owner`) to a request
    /// body. The remote compares it with its own resolver and refuses
    /// `remote_owner_changed`; it is never used as the owner.
    fn with_expected_owner(
        mut body: Value,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Value {
        if let Some(owner) = expected_owner {
            body["expected_owner"] = Value::String(owner.to_string());
        }
        body
    }

    /// POST /objects/has (authenticated).
    ///
    /// Object and blob digests stay typed throughout the protocol. A digest in
    /// one namespace never satisfies a request for the other namespace.
    pub async fn objects_has(
        &self,
        root: &ReadRoot,
        object_hashes: &[String],
        blob_hashes: &[String],
    ) -> Result<ObjectsHasResponse> {
        if object_hashes.len().saturating_add(blob_hashes.len()) <= HASH_REQUEST_MAX_ENTRIES
            && typed_hashes_request_body_size(object_hashes, blob_hashes)
                <= HASH_REQUEST_BODY_BUDGET_BYTES
        {
            return self
                .objects_has_once(root, object_hashes, blob_hashes)
                .await;
        }

        let mut response = ObjectsHasResponse::default();
        for chunk in
            chunk_typed_hashes_for_body_budget(object_hashes, HASH_REQUEST_BODY_BUDGET_BYTES)
        {
            let part = self.objects_has_once(root, &chunk, &[]).await?;
            response
                .found_object_hashes
                .extend(part.found_object_hashes);
            response
                .missing_object_hashes
                .extend(part.missing_object_hashes);
        }
        for chunk in chunk_typed_hashes_for_body_budget(blob_hashes, HASH_REQUEST_BODY_BUDGET_BYTES)
        {
            let part = self.objects_has_once(root, &[], &chunk).await?;
            response.found_blob_hashes.extend(part.found_blob_hashes);
            response
                .missing_blob_hashes
                .extend(part.missing_blob_hashes);
        }
        response.validate_against_request(object_hashes, blob_hashes)?;
        Ok(response)
    }

    async fn objects_has_once(
        &self,
        root: &ReadRoot,
        object_hashes: &[String],
        blob_hashes: &[String],
    ) -> Result<ObjectsHasResponse> {
        let body = serde_json::json!({
            "root": root,
            "object_hashes": object_hashes,
            "blob_hashes": blob_hashes,
        });
        let resp = self.signed_post("/objects/has", &body).await?;
        let response: ObjectsHasResponse =
            serde_json::from_value(resp).context("failed to decode typed objects/has response")?;
        response.validate_against_request(object_hashes, blob_hashes)?;
        Ok(response)
    }

    /// POST /objects/put (authenticated).
    ///
    /// Blobs are base64-encoded raw bytes. Objects must be wrapped in
    /// `{ "value": ... }` per the server's `ObjectEntry` schema.
    pub async fn objects_put(
        &self,
        staging_id: Option<&str>,
        project: &ryeos_state::project_identity::PushedProject,
        blobs: &[BlobUpload],
        objects: &[Value],
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<ObjectsPutResponse> {
        // Server expects objects as [{ "value": {...} }, ...]
        let wrapped_objects: Vec<Value> = objects
            .iter()
            .map(|obj| serde_json::json!({ "value": obj }))
            .collect();
        let body = Self::with_expected_owner(
            serde_json::json!({
                "staging_id": staging_id,
                "project": project,
                "blobs": blobs,
                "blob_chunks": [],
                "objects": wrapped_objects,
            }),
            expected_owner,
        );
        let resp = self.signed_post("/objects/put", &body).await?;
        Ok(ObjectsPutResponse {
            staging_id: resp["staging_id"]
                .as_str()
                .context("objects/put response missing staging_id")?
                .to_string(),
            expected_previous_hash: match resp.get("expected_previous_hash") {
                Some(Value::String(hash)) => Some(hash.clone()),
                Some(Value::Null) => None,
                _ => anyhow::bail!("objects/put response missing nullable expected_previous_hash"),
            },
            blob_hashes: resp["blob_hashes"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            object_hashes: resp["object_hashes"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// POST `/objects/put` while preserving already-validated canonical object
    /// JSON bytes inside the signed request body.
    pub async fn objects_put_raw(
        &self,
        staging_id: Option<&str>,
        project: &ryeos_state::project_identity::PushedProject,
        blobs: &[BlobUpload],
        objects: &[RawObjectUpload],
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<ObjectsPutResponse> {
        #[derive(serde::Serialize)]
        struct RawEntry<'a> {
            value: &'a serde_json::value::RawValue,
        }
        #[derive(serde::Serialize)]
        struct Request<'a> {
            staging_id: Option<&'a str>,
            project: &'a ryeos_state::project_identity::PushedProject,
            #[serde(skip_serializing_if = "Option::is_none")]
            expected_owner: Option<&'a ryeos_state::principal_id::PrincipalId>,
            blobs: &'a [BlobUpload],
            blob_chunks: &'static [BlobChunkUpload],
            objects: Vec<RawEntry<'a>>,
        }
        let request = Request {
            staging_id,
            project,
            expected_owner,
            blobs,
            blob_chunks: &[],
            objects: objects
                .iter()
                .map(|entry| RawEntry {
                    value: &entry.value,
                })
                .collect(),
        };
        let resp = self
            .signed_post_serializable_with_response_limit(
                "/objects/put",
                &request,
                DEFAULT_JSON_RESPONSE_MAX_BYTES,
            )
            .await?;
        Ok(ObjectsPutResponse {
            staging_id: resp["staging_id"]
                .as_str()
                .context("objects/put response missing staging_id")?
                .to_string(),
            expected_previous_hash: match resp.get("expected_previous_hash") {
                Some(Value::String(hash)) => Some(hash.clone()),
                Some(Value::Null) => None,
                _ => anyhow::bail!("objects/put response missing nullable expected_previous_hash"),
            },
            blob_hashes: resp["blob_hashes"]
                .as_array()
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            object_hashes: resp["object_hashes"]
                .as_array()
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    pub async fn objects_put_blob_chunk(
        &self,
        staging_id: &str,
        project: &ryeos_state::project_identity::PushedProject,
        chunk: &BlobChunkUpload,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<ObjectsPutResponse> {
        let body = Self::with_expected_owner(
            serde_json::json!({
                "staging_id": staging_id,
                "project": project,
                "blobs": [],
                "blob_chunks": [chunk],
                "objects": [],
            }),
            expected_owner,
        );
        let resp = self.signed_post("/objects/put", &body).await?;
        Ok(ObjectsPutResponse {
            staging_id: resp["staging_id"]
                .as_str()
                .context("objects/put response missing staging_id")?
                .to_string(),
            expected_previous_hash: match resp.get("expected_previous_hash") {
                Some(Value::String(hash)) => Some(hash.clone()),
                Some(Value::Null) => None,
                _ => anyhow::bail!("objects/put response missing nullable expected_previous_hash"),
            },
            blob_hashes: resp["blob_hashes"]
                .as_array()
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            object_hashes: resp["object_hashes"]
                .as_array()
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// POST /objects/get (authenticated).
    ///
    /// Server returns `{ "entries": [{ "hash": "...", "kind": "blob"|"object"|"missing", ... }] }`.
    pub async fn objects_get(
        &self,
        root: &ReadRoot,
        object_hashes: &[String],
        blob_hashes: &[String],
    ) -> Result<ObjectsGetResponse> {
        self.objects_get_with_response_limit(
            root,
            object_hashes,
            blob_hashes,
            DEFAULT_JSON_RESPONSE_MAX_BYTES,
        )
        .await
    }

    pub async fn objects_get_blob_chunk(
        &self,
        root: &ReadRoot,
        hash: &str,
        offset: u64,
        length: usize,
    ) -> Result<BlobChunkResponse> {
        let body = serde_json::json!({
            "root": root,
            "object_hashes": [],
            "blob_hashes": [],
            "blob_chunk": {"hash": hash, "offset": offset, "length": length},
        });
        let response = self
            .signed_post_with_response_limit(
                "/objects/get",
                &body,
                length.saturating_mul(2).saturating_add(4096),
            )
            .await?;
        let chunk: BlobChunkResponse = serde_json::from_value(
            response
                .get("blob_chunk")
                .cloned()
                .context("objects/get response missing blob_chunk")?,
        )?;
        chunk.validate(hash, offset, length)?;
        Ok(chunk)
    }

    /// Stream one typed blob through bounded authenticated responses. The
    /// caller supplies the destination; no full blob is ever represented in a
    /// JSON body or heap allocation. Returns the verified byte count.
    pub async fn stream_blob<W: std::io::Write>(
        &self,
        root: &ReadRoot,
        hash: &str,
        destination: &mut W,
    ) -> Result<u64> {
        use sha2::{Digest as _, Sha256};

        if !is_canonical_hash(hash) {
            anyhow::bail!("cannot stream an invalid blob hash");
        }
        let mut offset = 0_u64;
        let mut declared_total = None;
        let mut digest = Sha256::new();
        loop {
            let chunk = self
                .objects_get_blob_chunk(
                    root,
                    hash,
                    offset,
                    crate::handlers::objects_get::MAX_BLOB_CHUNK_BYTES,
                )
                .await?;
            if chunk.kind == "missing" {
                anyhow::bail!("remote blob {hash} is absent");
            }
            let total = chunk
                .total_size
                .context("remote blob chunk omitted total size")?;
            if declared_total
                .replace(total)
                .is_some_and(|prior| prior != total)
            {
                anyhow::bail!("remote blob changed size during transfer");
            }
            let bytes = chunk.decoded_data()?;
            destination.write_all(&bytes)?;
            digest.update(&bytes);
            offset = offset
                .checked_add(u64::try_from(bytes.len())?)
                .context("remote blob transfer size overflow")?;
            if chunk.eof == Some(true) {
                if offset != total {
                    anyhow::bail!("remote blob EOF contradicts its total size");
                }
                break;
            }
        }
        let actual = format!("{:x}", digest.finalize());
        if actual != hash {
            anyhow::bail!("remote blob hash mismatch: expected {hash}, got {actual}");
        }
        Ok(offset)
    }

    /// Read one bounded range of a large object from the remote's
    /// large-object store. The response is validated against the exact
    /// requested range before it is returned.
    pub async fn objects_get_large_object_chunk(
        &self,
        root: &ReadRoot,
        hash: &str,
        offset: u64,
        length: usize,
    ) -> Result<BlobChunkResponse> {
        let body = serde_json::json!({
            "root": root,
            "object_hashes": [],
            "blob_hashes": [],
            "large_object_chunk": {"hash": hash, "offset": offset, "length": length},
        });
        let response = self
            .signed_post_with_response_limit(
                "/objects/get",
                &body,
                length.saturating_mul(2).saturating_add(4096),
            )
            .await?;
        let chunk: BlobChunkResponse = serde_json::from_value(
            response
                .get("large_object_chunk")
                .cloned()
                .context("objects/get response missing large_object_chunk")?,
        )?;
        chunk.validate_kind("large_object_chunk", hash, offset, length)?;
        Ok(chunk)
    }

    /// Stream one large object from byte zero through bounded authenticated
    /// responses into `sink`. The sink receives each verified-in-order slice;
    /// the whole-file digest is checked once the final chunk arrives, so a
    /// sink must treat its output as provisional until this returns `Ok`.
    /// Returns the byte count.
    pub async fn stream_large_object<F>(
        &self,
        root: &ReadRoot,
        hash: &str,
        mut sink: F,
    ) -> Result<u64>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        use sha2::{Digest as _, Sha256};

        if !is_canonical_hash(hash) {
            anyhow::bail!("cannot stream an invalid large-object hash");
        }
        let mut offset = 0_u64;
        let mut declared_total = None;
        let mut digest = Sha256::new();
        loop {
            let chunk = self
                .objects_get_large_object_chunk(
                    root,
                    hash,
                    offset,
                    crate::handlers::objects_get::MAX_BLOB_CHUNK_BYTES,
                )
                .await?;
            if chunk.kind == "missing" {
                anyhow::bail!("remote large object {hash} is absent");
            }
            let total = chunk
                .total_size
                .context("remote large-object chunk omitted total size")?;
            if declared_total
                .replace(total)
                .is_some_and(|prior| prior != total)
            {
                anyhow::bail!("remote large object changed size during transfer");
            }
            let bytes = chunk.decoded_data()?;
            sink(&bytes)?;
            digest.update(&bytes);
            offset = offset
                .checked_add(u64::try_from(bytes.len())?)
                .context("remote large-object transfer size overflow")?;
            if chunk.eof == Some(true) {
                if offset != total {
                    anyhow::bail!("remote large-object EOF contradicts its total size");
                }
                break;
            }
        }
        let actual = format!("{:x}", digest.finalize());
        if actual != hash {
            anyhow::bail!("remote large-object hash mismatch: expected {hash}, got {actual}");
        }
        Ok(offset)
    }

    /// POST /objects/stage-chunk (authenticated). Appends one bounded chunk
    /// to a durable staging area on the remote, either a CAS blob or a
    /// large object described by an already-staged manifest.
    pub async fn objects_stage_chunk(
        &self,
        request: &StageChunkRequest<'_>,
    ) -> Result<StageChunkResponse> {
        if request.data.len() > crate::handlers::objects_get::MAX_BLOB_CHUNK_BYTES {
            anyhow::bail!("stage chunk exceeds the bounded chunk length");
        }
        let body = serde_json::json!({
            "staging_id": request.staging_id,
            "namespace": request.namespace.as_str(),
            "hash": request.hash,
            "total_size": request.total_size,
            "offset": request.offset,
            "data": base64::engine::general_purpose::STANDARD.encode(request.data),
            "manifest_hash": request.manifest_hash,
        });
        let response = self
            .signed_post_with_response_limit(
                "/objects/stage-chunk",
                &body,
                DEFAULT_SERVICE_RESPONSE_MAX_BYTES,
            )
            .await?;
        let parsed: StageChunkResponse = serde_json::from_value(response)
            .context("objects/stage-chunk returned an invalid response shape")?;
        parsed.validate(request)?;
        Ok(parsed)
    }

    /// POST /external-content/product-offer (authenticated). Offers one
    /// product witness closure to the remote; the response names exactly what
    /// the remote still lacks.
    pub async fn product_offer(
        &self,
        request: &ProductOfferRequest,
    ) -> Result<ProductOfferResponse> {
        let body = serde_json::to_value(request)?;
        let response = self
            .signed_post_with_response_limit(
                "/external-content/product-offer",
                &body,
                DEFAULT_SERVICE_RESPONSE_MAX_BYTES,
            )
            .await?;
        let parsed: ProductOfferResponse = serde_json::from_value(response)
            .context("product-offer returned an invalid response shape")?;
        parsed.validate(request.staging_id.as_deref())?;
        Ok(parsed)
    }

    /// POST /external-content/product-accept (authenticated). Asks the remote
    /// to verify and accept the staged product; idempotent.
    pub async fn product_accept(
        &self,
        request: &ProductAcceptRequest,
    ) -> Result<ProductAcceptResponse> {
        let body = serde_json::to_value(request)?;
        let response = self
            .signed_post_with_response_limit(
                "/external-content/product-accept",
                &body,
                DEFAULT_SERVICE_RESPONSE_MAX_BYTES,
            )
            .await?;
        let parsed: ProductAcceptResponse = serde_json::from_value(response)
            .context("product-accept returned an invalid response shape")?;
        parsed.validate(request)?;
        Ok(parsed)
    }

    /// POST /external-content/accept-qualification-testimony (authenticated).
    /// One signed request carries the whole testimony; the answer is checked
    /// against the testimony hash and coordinate the caller already holds.
    pub async fn qualification_testimony_accept(
        &self,
        request: &QualificationTestimonyAcceptRequest,
        expected_testimony_hash: &str,
        expected_coordinate_id: &str,
    ) -> Result<QualificationTestimonyAcceptResponse> {
        let body = serde_json::to_value(request)?;
        let response = self
            .signed_post_with_response_limit(
                "/external-content/accept-qualification-testimony",
                &body,
                DEFAULT_SERVICE_RESPONSE_MAX_BYTES,
            )
            .await?;
        let parsed: QualificationTestimonyAcceptResponse = serde_json::from_value(response)
            .context("accept-qualification-testimony returned an invalid response shape")?;
        parsed.validate(expected_testimony_hash, expected_coordinate_id)?;
        Ok(parsed)
    }

    /// Fetch CAS entries while bounding each HTTP response body. Callers that
    /// know the declared object sizes should batch requests and choose a limit
    /// that includes base64/JSON overhead without allowing unbounded buffering.
    pub async fn objects_get_with_response_limit(
        &self,
        root: &ReadRoot,
        object_hashes: &[String],
        blob_hashes: &[String],
        max_response_bytes: usize,
    ) -> Result<ObjectsGetResponse> {
        self.objects_get_with_response_limit_inner(
            root,
            object_hashes,
            blob_hashes,
            max_response_bytes,
            None,
        )
        .await
    }

    /// Fetch a bounded object batch under an explicit caller-owned total
    /// deadline. Exact distributed protocols use this instead of inheriting
    /// the deliberately unbounded generic CAS request behavior.
    pub async fn objects_get_with_response_limit_and_total_timeout(
        &self,
        root: &ReadRoot,
        object_hashes: &[String],
        blob_hashes: &[String],
        max_response_bytes: usize,
        total_timeout: lillux::time::Duration,
    ) -> Result<ObjectsGetResponse> {
        self.objects_get_with_response_limit_inner(
            root,
            object_hashes,
            blob_hashes,
            max_response_bytes,
            Some(total_timeout),
        )
        .await
    }

    /// Fetch ordinary inline CAS objects under the transport's established
    /// JSON response bound and an explicit caller-owned total deadline. The
    /// transport owns this limit because it must admit every valid inline
    /// object plus its response envelope; protocol handlers must not invent a
    /// smaller content limit for an already-admitted object type.
    pub async fn objects_get_with_total_timeout(
        &self,
        root: &ReadRoot,
        object_hashes: &[String],
        blob_hashes: &[String],
        total_timeout: lillux::time::Duration,
    ) -> Result<ObjectsGetResponse> {
        self.objects_get_with_response_limit_and_total_timeout(
            root,
            object_hashes,
            blob_hashes,
            DEFAULT_JSON_RESPONSE_MAX_BYTES,
            total_timeout,
        )
        .await
    }

    /// Fetch one or more bounded object batches for bundle transfer. Every
    /// underlying HTTP request has both a response-byte limit and a total
    /// wall-clock timeout; generic CAS callers retain their existing behavior.
    pub async fn objects_get_bundle_batch_with_response_limit(
        &self,
        root: &ReadRoot,
        blob_hashes: &[String],
        max_response_bytes: usize,
    ) -> Result<ObjectsGetResponse> {
        self.objects_get_with_response_limit_inner(
            root,
            &[],
            blob_hashes,
            max_response_bytes,
            Some(BUNDLE_TRANSFER_REQUEST_TIMEOUT),
        )
        .await
    }

    async fn objects_get_with_response_limit_inner(
        &self,
        root: &ReadRoot,
        object_hashes: &[String],
        blob_hashes: &[String],
        max_response_bytes: usize,
        total_timeout: Option<lillux::time::Duration>,
    ) -> Result<ObjectsGetResponse> {
        if typed_hashes_request_body_size(object_hashes, blob_hashes)
            > HASH_REQUEST_BODY_BUDGET_BYTES
        {
            let mut entries = Vec::new();
            for chunk in
                chunk_typed_hashes_for_body_budget(object_hashes, HASH_REQUEST_BODY_BUDGET_BYTES)
            {
                entries.extend(
                    self.objects_get_once(root, &chunk, &[], max_response_bytes, total_timeout)
                        .await?
                        .entries,
                );
            }
            for chunk in
                chunk_typed_hashes_for_body_budget(blob_hashes, HASH_REQUEST_BODY_BUDGET_BYTES)
            {
                entries.extend(
                    self.objects_get_once(root, &[], &chunk, max_response_bytes, total_timeout)
                        .await?
                        .entries,
                );
            }
            return Ok(ObjectsGetResponse { entries });
        }
        self.objects_get_once(
            root,
            object_hashes,
            blob_hashes,
            max_response_bytes,
            total_timeout,
        )
        .await
    }

    async fn objects_get_once(
        &self,
        root: &ReadRoot,
        object_hashes: &[String],
        blob_hashes: &[String],
        max_response_bytes: usize,
        total_timeout: Option<lillux::time::Duration>,
    ) -> Result<ObjectsGetResponse> {
        let body = serde_json::json!({
            "root": root,
            "object_hashes": object_hashes,
            "blob_hashes": blob_hashes,
        });
        let request = async {
            let path = "/objects/get";
            let url = format!("{}{}", self.base_url, path);
            let body_bytes = serde_json::to_vec(&body)?;
            let headers = self.sign_request("POST", path, &body_bytes)?;
            let mut request = self
                .http
                .post(&url)
                .header("content-type", "application/json")
                .header("x-ryeos-key-id", &headers.key_id)
                .header("x-ryeos-timestamp", &headers.timestamp)
                .header("x-ryeos-nonce", &headers.nonce)
                .header("x-ryeos-signature", &headers.signature)
                .body(body_bytes);
            request = headers.apply_forwarding(request);
            let response = request
                .send()
                .await
                .with_context(|| format!("POST {url} failed"))?;
            read_raw_json_checked_with_limit("POST", &url, response, max_response_bytes).await
        };
        let raw_body = match total_timeout {
            Some(timeout) => tokio::time::timeout(timeout, request).await.map_err(|_| {
                anyhow::anyhow!(
                    "POST {}/objects/get exceeded total timeout of {} seconds",
                    self.base_url,
                    timeout.as_secs()
                )
            })??,
            None => request.await?,
        };
        parse_raw_objects_get_response(&raw_body, object_hashes, blob_hashes)
    }

    /// POST /objects/closure/describe (authenticated).
    pub async fn objects_closure_describe(
        &self,
        root: &ReadRoot,
        roots: &[String],
        options: NodeAdmittedObjectsClosureRequestOptions,
    ) -> Result<ObjectsClosureDescribeResponse> {
        options.validate_roots(roots)?;
        let response_limit = closure_response_limit(&options)?;
        let body = closure_request_body(root, roots, &options);
        let resp = self
            .signed_post_with_response_limit("/objects/closure/describe", &body, response_limit)
            .await?;
        let response: ObjectsClosureDescribeResponse = serde_json::from_value(resp)
            .context("failed to parse objects/closure/describe response")?;
        response.validate_against_request(roots)?;
        Ok(response)
    }

    /// POST /objects/closure/get (authenticated).
    pub async fn objects_closure_get(
        &self,
        root: &ReadRoot,
        roots: &[String],
        options: NodeAdmittedObjectsClosureRequestOptions,
    ) -> Result<ObjectsClosureGetResponse> {
        options.validate_roots(roots)?;
        let response_limit = closure_response_limit(&options)?;
        let body = closure_request_body(root, roots, &options);
        let raw = self
            .signed_post_raw_with_response_limit("/objects/closure/get", &body, response_limit)
            .await?;
        let response = parse_raw_objects_closure_get(&raw, roots, &options)?;
        response.validate_against_request(roots, &options)?;
        Ok(response)
    }

    /// Fetch and validate one exact closure under a total wall-clock bound.
    /// This is opt-in so generic large transfers retain their existing API.
    pub async fn objects_closure_get_with_total_timeout(
        &self,
        root: &ReadRoot,
        roots: &[String],
        options: NodeAdmittedObjectsClosureRequestOptions,
        total_timeout: lillux::time::Duration,
    ) -> Result<ObjectsClosureGetResponse> {
        options.validate_roots(roots)?;
        let response_limit = closure_response_limit(&options)?;
        let body = closure_request_body(root, roots, &options);
        let raw = self
            .signed_post_raw_with_response_limit_and_timeout(
                "/objects/closure/get",
                &body,
                response_limit,
                total_timeout,
            )
            .await?;
        let response = parse_raw_objects_closure_get(&raw, roots, &options)?;
        response.validate_against_request(roots, &options)?;
        Ok(response)
    }

    /// POST /admission/submit (authenticated).
    pub async fn admission_submit(
        &self,
        subject_hash: &str,
        policy: &str,
        options: AdmissionSubmitOptions,
    ) -> Result<AdmissionSubmitResponse> {
        let mut body = serde_json::json!({
            "subject_hash": subject_hash,
            "policy": policy,
        });
        if let Some(claim) = options.claim {
            body["claim"] = serde_json::json!(claim);
        }
        if let Some(limit) = options.max_objects {
            body["max_objects"] = serde_json::json!(limit);
        }
        if let Some(limit) = options.max_blobs {
            body["max_blobs"] = serde_json::json!(limit);
        }
        if let Some(limit) = options.max_object_bytes {
            body["max_object_bytes"] = serde_json::json!(limit);
        }
        if let Some(limit) = options.max_total_object_bytes {
            body["max_total_object_bytes"] = serde_json::json!(limit);
        }
        if let Some(limit) = options.max_blob_bytes {
            body["max_blob_bytes"] = serde_json::json!(limit);
        }
        if let Some(limit) = options.max_total_blob_bytes {
            body["max_total_blob_bytes"] = serde_json::json!(limit);
        }
        if let Some(limit) = options.max_links_per_object {
            body["max_links_per_object"] = serde_json::json!(limit);
        }
        let resp = self.signed_post("/admission/submit", &body).await?;
        let response: AdmissionSubmitResponse =
            serde_json::from_value(resp).context("failed to parse admission/submit response")?;
        response.validate_against_request(subject_hash, policy)?;
        Ok(response)
    }

    /// POST /admission/status (authenticated).
    pub async fn admission_status(
        &self,
        subject_hash: &str,
        policy: &str,
    ) -> Result<AdmissionStatusResponse> {
        let body = serde_json::json!({
            "subject_hash": subject_hash,
            "policy": policy,
        });
        let resp = self.signed_post("/admission/status", &body).await?;
        let response: AdmissionStatusResponse =
            serde_json::from_value(resp).context("failed to parse admission/status response")?;
        response.validate_against_request(subject_hash, policy)?;
        Ok(response)
    }

    /// POST /admission/attestations-for-subject (authenticated).
    pub async fn admission_attestations_for_subject(
        &self,
        subject_hash: &str,
        policy: Option<&str>,
    ) -> Result<AdmissionAttestationsForSubjectResponse> {
        let mut body = serde_json::json!({ "subject_hash": subject_hash });
        if let Some(policy) = policy {
            body["policy"] = serde_json::json!(policy);
        }
        let resp = self
            .signed_post("/admission/attestations-for-subject", &body)
            .await?;
        let response: AdmissionAttestationsForSubjectResponse = serde_json::from_value(resp)
            .context("failed to parse admission/attestations-for-subject response")?;
        response.validate_against_request(subject_hash, policy)?;
        Ok(response)
    }

    /// POST /federation/capabilities (authenticated identity handshake).
    pub async fn federation_capabilities(&self) -> Result<FederationCapabilitiesResponse> {
        let resp = self
            .signed_post("/federation/capabilities", &serde_json::json!({}))
            .await?;
        let response: FederationCapabilitiesResponse = serde_json::from_value(resp)
            .context("failed to parse federation/capabilities response")?;
        response.validate()?;
        Ok(response)
    }

    /// POST /federation/heads/list (authenticated).
    pub async fn federation_heads_list(
        &self,
        prefix: &str,
        limit: Option<usize>,
        expected_signer: &str,
        verifying_key: &lillux::crypto::VerifyingKey,
    ) -> Result<FederationHeadsListResponse> {
        let mut body = serde_json::json!({ "prefix": prefix });
        if let Some(limit) = limit {
            body["limit"] = serde_json::json!(limit);
        }
        let resp = self.signed_post("/federation/heads/list", &body).await?;
        let response: FederationHeadsListResponse = serde_json::from_value(resp)
            .context("failed to parse federation/heads/list response")?;
        response.validate(prefix)?;
        response.verify_signed_refs(expected_signer, verifying_key)?;
        Ok(response)
    }

    /// Exact owner-scoped read of one known execution-chain head. This never
    /// exposes a `chains` prefix/listing surface: the authenticated request
    /// names the stable root and the target rechecks its authoritative owner.
    pub async fn federation_chain_head(
        &self,
        chain_root_id: &str,
        expected_signer: &str,
        verifying_key: &lillux::crypto::VerifyingKey,
    ) -> Result<FederationHeadRemoteRecord> {
        let body = serde_json::json!({ "chain_root_id": chain_root_id });
        let resp = self.signed_post("/federation/heads/list", &body).await?;
        let response: FederationHeadsListResponse = serde_json::from_value(resp)
            .context("failed to parse exact federation chain-head response")?;
        let expected_prefix = format!("chains/{chain_root_id}");
        response.validate(&expected_prefix)?;
        response.verify_signed_refs(expected_signer, verifying_key)?;
        if response.truncated || response.heads.len() != 1 {
            anyhow::bail!("exact federation chain-head response must contain one head");
        }
        let head = response.heads.into_iter().next().expect("length checked");
        if head.namespace != "chains"
            || head.name != format!("{chain_root_id}/head")
            || head.ref_path != format!("chains/{chain_root_id}/head")
        {
            anyhow::bail!("exact federation chain-head response changed its coordinate");
        }
        Ok(head)
    }

    /// POST /sync/jobs/list (authenticated).
    pub async fn sync_jobs_list(
        &self,
        state: Option<&str>,
        limit: Option<usize>,
    ) -> Result<SyncJobsListResponse> {
        let mut body = serde_json::json!({});
        if let Some(state) = state {
            body["state"] = serde_json::json!(state);
        }
        if let Some(limit) = limit {
            body["limit"] = serde_json::json!(limit);
        }
        let resp = self.signed_post("/sync/jobs/list", &body).await?;
        let response: SyncJobsListResponse =
            serde_json::from_value(resp).context("failed to parse sync/jobs/list response")?;
        response.validate(state)?;
        Ok(response)
    }

    /// POST /sync/jobs/inspect (authenticated).
    pub async fn sync_jobs_inspect(&self, job_id: &str) -> Result<SyncJobsInspectResponse> {
        let body = serde_json::json!({ "job_id": job_id });
        let resp = self.signed_post("/sync/jobs/inspect", &body).await?;
        let response: SyncJobsInspectResponse =
            serde_json::from_value(resp).context("failed to parse sync/jobs/inspect response")?;
        response.validate_against_request(job_id)?;
        Ok(response)
    }

    /// POST /project/owner (authenticated): the project owner the remote's
    /// ownership resolver gives this client's key. A remote without the
    /// endpoint, or a grant without its scope, is `remote_owner_unreported`.
    pub async fn project_owner(&self) -> Result<ryeos_state::principal_id::PrincipalId> {
        let response = self
            .signed_post("/project/owner", &serde_json::json!({}))
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "remote_owner_unreported: the remote did not report the project owner it \
                     resolves for this node ({error:#}). Upgrade the remote to a build with \
                     /project/owner and grant this principal \
                     ryeos.execute.service.project/owner"
                )
            })?;
        if response.get("schema").and_then(Value::as_u64) != Some(1) {
            anyhow::bail!(
                "remote_owner_unreported: the remote's /project/owner response has no schema 1"
            );
        }
        let owner = response
            .get("owner")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                anyhow::anyhow!("remote_owner_unreported: the remote reported no owner")
            })?;
        owner
            .parse()
            .map_err(|error| anyhow::anyhow!("remote_owner_unreported: {error:#}"))
    }

    /// POST /push-head (authenticated).
    pub async fn push_head(
        &self,
        project: &ryeos_state::project_identity::PushedProject,
        snapshot_hash: &str,
        staging_id: &str,
        expected_previous_hash: Option<&str>,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<Value> {
        let mut body = Self::with_expected_owner(
            serde_json::json!({
                "project": project,
                "snapshot_hash": snapshot_hash,
                "staging_id": staging_id,
                "expected_previous_hash": expected_previous_hash,
            }),
            expected_owner,
        );
        if let Some(origin_site_id) = self.required_forwarding_origin_site_id.as_deref() {
            body["required_origin_site_id"] = Value::String(origin_site_id.to_owned());
        }
        self.signed_post("/push-head", &body).await
    }

    /// POST /project/apply-snapshot (authenticated).
    pub async fn apply_project_snapshot(
        &self,
        project_path: &str,
        project_name: &ryeos_state::project_identity::ProjectName,
        snapshot_hash: &str,
        expected_deployed_hash: Option<&str>,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<Value> {
        let body = Self::with_expected_owner(
            serde_json::json!({
                "project_path": project_path,
                "project_name": project_name,
                "snapshot_hash": snapshot_hash,
                "expected_deployed_hash": expected_deployed_hash,
            }),
            expected_owner,
        );
        self.signed_post("/project/apply-snapshot", &body).await
    }

    /// POST /project/status (authenticated).
    pub async fn project_status(&self, project_path: &str) -> Result<Value> {
        let body = serde_json::json!({ "project_path": project_path });
        self.signed_post("/project/status", &body).await
    }

    /// Bounded project-status read for recovery decisions that hold a durable
    /// operation attempt. Bulk project transfer remains separately bounded.
    pub async fn project_status_bounded(&self, project_path: &str) -> Result<Value> {
        let body = serde_json::json!({ "project_path": project_path });
        self.signed_post_with_response_limit_and_timeout(
            "/project/status",
            &body,
            DEFAULT_JSON_RESPONSE_MAX_BYTES,
            CONTROL_PLANE_TIMEOUT,
        )
        .await
    }

    /// POST `/execute` for wait mode or `/execute/launch` for accepted mode
    /// (authenticated).
    /// Product selections name the destination's retained witnesses, not
    /// source-bound product resolutions. Only destination admission may resolve
    /// them against its current owner, project, and qualification authorities.
    pub async fn execute(
        &self,
        item_ref: &str,
        ref_bindings: &BTreeMap<String, String>,
        product_selections: &[ryeos_state::external_content::products::composition::ProductSelectionInput],
        project_path: Option<&str>,
        parameters: &Value,
        execution_policy: &ryeos_app::execution_policy::ExecutionPolicy,
        launch_id: Option<&str>,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<Value> {
        let path = remote_execute_path(&execution_policy.response, launch_id)?;
        ryeos_state::external_content::products::composition::validate_product_selection_inputs(
            product_selections,
        )?;
        let mut body = Self::with_expected_owner(
            serde_json::json!({
                "item_ref": item_ref,
                "ref_bindings": ref_bindings,
                "product_selections": product_selections,
                "project_path": project_path,
                "parameters": parameters,
                "execution_policy": execution_policy,
            }),
            expected_owner,
        );
        if let Some(origin_site_id) = self.required_forwarding_origin_site_id.as_deref() {
            body["required_origin_site_id"] = Value::String(origin_site_id.to_owned());
        }
        match (&execution_policy.response, launch_id) {
            (ryeos_app::execution_policy::ExecutionResponse::Accepted, Some(launch_id)) => {
                body["launch_id"] = Value::String(launch_id.to_owned());
            }
            (ryeos_app::execution_policy::ExecutionResponse::Wait, None) => {}
            _ => unreachable!("remote_execute_path validated the response/coordinate pair"),
        }
        let response = self.signed_post(path, &body).await?;
        validate_remote_execute_response(&response, launch_id)?;
        Ok(response)
    }

    /// Submit one accepted launch under an explicit caller-owned total
    /// deadline. Generic `/execute` remains deliberately unbounded; durable
    /// orchestration uses this narrow boundary so an admitted operation
    /// attempt cannot be held forever by a peer that stops producing bytes.
    pub async fn execute_accepted_with_total_timeout(
        &self,
        item_ref: &str,
        ref_bindings: &BTreeMap<String, String>,
        product_selections: &[ryeos_state::external_content::products::composition::ProductSelectionInput],
        project_path: Option<&str>,
        parameters: &Value,
        execution_policy: &ryeos_app::execution_policy::ExecutionPolicy,
        launch_id: &str,
        total_timeout: lillux::time::Duration,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<Value> {
        if execution_policy.response != ryeos_app::execution_policy::ExecutionResponse::Accepted {
            anyhow::bail!("bounded accepted execution requires accepted response mode");
        }
        tokio::time::timeout(
            total_timeout,
            self.execute(
                item_ref,
                ref_bindings,
                product_selections,
                project_path,
                parameters,
                execution_policy,
                Some(launch_id),
                expected_owner,
            ),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "remote accepted launch `{launch_id}` exceeded total timeout of {} seconds",
                total_timeout.as_secs()
            )
        })?
    }

    /// Execute one wait-mode service and return its typed service value rather
    /// than the surrounding `/execute` audit envelope. Internal node-to-node
    /// protocols use this boundary so callers cannot accidentally deserialize
    /// `{thread, result}` as the service contract itself.
    pub async fn execute_service_result(
        &self,
        item_ref: &str,
        ref_bindings: &BTreeMap<String, String>,
        project_path: Option<&str>,
        parameters: &Value,
        execution_policy: &ryeos_app::execution_policy::ExecutionPolicy,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<Value> {
        if execution_policy.response != ryeos_app::execution_policy::ExecutionResponse::Wait {
            anyhow::bail!("typed remote service result requires wait-mode execution");
        }
        let response = self
            .execute(
                item_ref,
                ref_bindings,
                &[],
                project_path,
                parameters,
                execution_policy,
                None,
                expected_owner,
            )
            .await?;
        extract_remote_wait_result(response)
    }

    /// Execute one typed wait-mode service under an explicit total deadline.
    /// Generic remote execution remains unbounded; exact recovery protocols
    /// opt into this liveness fence so a peer cannot retain their operation
    /// reservation forever by stalling a response body.
    pub async fn execute_service_result_with_total_timeout(
        &self,
        item_ref: &str,
        ref_bindings: &BTreeMap<String, String>,
        project_path: Option<&str>,
        parameters: &Value,
        execution_policy: &ryeos_app::execution_policy::ExecutionPolicy,
        total_timeout: lillux::time::Duration,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<Value> {
        tokio::time::timeout(
            total_timeout,
            self.execute_service_result(
                item_ref,
                ref_bindings,
                project_path,
                parameters,
                execution_policy,
                expected_owner,
            ),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "remote typed service `{item_ref}` exceeded total timeout of {} seconds",
                total_timeout.as_secs()
            )
        })?
    }

    /// POST /execute with a full method call (`call.method`, `call.args`).
    ///
    /// This is the extended variant used by remote method forwarding,
    /// which needs to forward the `call` block that the basic `execute()`
    /// method does not support.
    ///
    /// Used by the shared unary forward helper. The body is
    /// [`Self::forward_execute_body`], which never carries a target site.
    pub async fn execute_with_options(
        &self,
        item_ref: &str,
        ref_bindings: &BTreeMap<String, String>,
        project_path: Option<&str>,
        parameters: &Value,
        call: Option<&ryeos_engine::method_call::MethodCall>,
        execution_policy: &ryeos_app::execution_policy::ExecutionPolicy,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<RemoteExecuteResponse> {
        let body = Self::forward_execute_body(
            item_ref,
            ref_bindings,
            project_path,
            parameters,
            call,
            execution_policy,
            expected_owner,
        )?;
        let (body, request_digest) = self
            .signed_post_serializable_with_request_digest(
                "/execute",
                &body,
                DEFAULT_JSON_RESPONSE_MAX_BYTES,
            )
            .await?;
        Ok(RemoteExecuteResponse {
            body,
            request_digest,
        })
    }

    /// POST `/execute/launch` for the accepted execute step of a streamed
    /// forward. The body is [`Self::forward_execute_body`] with the
    /// caller-retained `launch_id`; the destination signs its accepted
    /// envelope (launch id and thread id) for this exact request, and the
    /// envelope is checked to echo `launch_id` and name a valid thread.
    pub async fn execute_accepted_attested(
        &self,
        item_ref: &str,
        ref_bindings: &BTreeMap<String, String>,
        project_path: Option<&str>,
        parameters: &Value,
        call: Option<&ryeos_engine::method_call::MethodCall>,
        execution_policy: &ryeos_app::execution_policy::ExecutionPolicy,
        launch_id: &str,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<RemoteExecuteResponse> {
        let path = remote_execute_path(&execution_policy.response, Some(launch_id))?;
        let mut body = Self::forward_execute_body(
            item_ref,
            ref_bindings,
            project_path,
            parameters,
            call,
            execution_policy,
            expected_owner,
        )?;
        body["launch_id"] = Value::String(launch_id.to_owned());
        let (body, request_digest) = self
            .signed_post_serializable_with_request_digest(
                path,
                &body,
                DEFAULT_JSON_RESPONSE_MAX_BYTES,
            )
            .await?;
        validate_remote_execute_response(&body, Some(launch_id))?;
        Ok(RemoteExecuteResponse {
            body,
            request_digest,
        })
    }

    /// The execute body a forward presents to its destination.
    ///
    /// It never carries a target site: the destination runs the item as its
    /// own local launch, so site A forwarding to site B never makes B forward
    /// again, and a native-runtime item never reaches the destination's
    /// dispatch with a foreign site. The destination signs its result for
    /// this exact request (`attest_result`).
    pub(crate) fn forward_execute_body(
        item_ref: &str,
        ref_bindings: &BTreeMap<String, String>,
        project_path: Option<&str>,
        parameters: &Value,
        call: Option<&ryeos_engine::method_call::MethodCall>,
        execution_policy: &ryeos_app::execution_policy::ExecutionPolicy,
        expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<Value> {
        let mut body = Self::with_expected_owner(
            serde_json::json!({
                "item_ref": item_ref,
                "ref_bindings": ref_bindings,
                "project_path": project_path,
                "parameters": parameters,
                "execution_policy": execution_policy,
                // The remote signs its result for this exact request; the
                // caller refuses an unsigned result.
                "attest_result": true,
            }),
            expected_owner,
        );
        // Forward the `call` block only when it carries intent.
        if let Some(call) = call.filter(|c| !c.is_empty()) {
            body["call"] = serde_json::to_value(call)
                .map_err(|e| anyhow::anyhow!("failed to serialize call block: {e}"))?;
        }
        Ok(body)
    }

    /// POST /authorize-key (authenticated).
    ///
    /// Authorize a public key on the remote node with the given
    /// capabilities. The remote validates scope restrictions and
    /// creates a node-signed authorized-key TOML.
    pub async fn authorize_key(
        &self,
        public_key: &str,
        label: &str,
        scopes: &[String],
    ) -> Result<AuthorizeKeyResponse> {
        let body = serde_json::json!({
            "public_key": public_key,
            "label": label,
            "scopes": scopes,
        });
        let resp = self.signed_post("/authorize-key", &body).await?;
        Ok(AuthorizeKeyResponse {
            fingerprint: resp["fingerprint"]
                .as_str()
                .context("missing fingerprint in authorize-key response")?
                .to_string(),
            // The label is operator-supplied free text the remote withholds
            // from a non-operator's answer, so the caller's own is reported.
            label: label.to_string(),
            scopes: resp["scopes"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            granted_by: resp["granted_by"].as_str().unwrap_or("").to_string(),
            created_at: resp["created_at"].as_str().unwrap_or("").to_string(),
        })
    }

    /// Revoke a grant on the remote node. The remote decides whether the
    /// caller may (its granter or its operator) and what live work stops;
    /// its receipt is returned as sent.
    pub async fn revoke_key(
        &self,
        fingerprint: &str,
        reason: &str,
        leave_running: bool,
        keep_delegates: bool,
    ) -> Result<Value> {
        let body = serde_json::json!({
            "fingerprint": fingerprint,
            "reason": reason,
            "leave_running": leave_running,
            "keep_delegates": keep_delegates,
        });
        self.signed_post("/revoke-key", &body).await
    }

    /// POST /admission/claim (unauthenticated route; claim is self-signed).
    pub async fn admission_claim(
        &self,
        token: &str,
        public_key: &str,
        label: Option<&str>,
        scopes: &[String],
    ) -> Result<Value> {
        let origin_site_id = self.origin_site_id.as_deref().context(
            "admission claim requires a RemoteClient created from authenticated node state",
        )?;
        let scopes = normalize_admission_scopes(scopes)?;
        let signed_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let nonce_bytes = rand::Rng::r#gen::<[u8; 16]>(&mut rand::thread_rng());
        let nonce = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);
        let token_hash = admission_token_hash(token);
        let claim = crate::handlers::admission_claim::claim_string(
            &self.audience,
            &token_hash,
            ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemoteNode,
            public_key,
            Some(origin_site_id),
            &scopes,
            signed_at,
            &nonce,
        );
        let content_hash = lillux::cas::sha256_hex(claim.as_bytes());
        let signature =
            lillux::crypto::Signer::sign(self.identity.signing_key(), content_hash.as_bytes());
        let mut body = serde_json::json!({
            "protocol_version": 3,
            "principal_class": "remote_node",
            "token": token,
            "public_key": public_key,
            "origin_site_id": origin_site_id,
            "scopes": scopes,
            "signed_at": signed_at,
            "nonce": nonce,
            "signature": base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        });
        if let Some(label) = label {
            body["label"] = Value::String(label.to_string());
        }
        self.unsigned_post("/admission/claim", &body).await
    }

    /// POST /admission/claim with a claim body another party already signed
    /// and co-signed. The caller owns every signature in the body.
    pub async fn post_admission_claim(&self, body: &Value) -> Result<Value> {
        self.unsigned_post("/admission/claim", body).await
    }

    /// POST /revoke-delegation (authenticated): ask the remote to tombstone one
    /// delegation digest.
    pub async fn revoke_delegation(
        &self,
        delegator: &str,
        delegation_digest: &str,
    ) -> Result<Value> {
        let body = serde_json::json!({
            "delegator": delegator,
            "delegation_digest": delegation_digest,
        });
        self.signed_post("/revoke-delegation", &body).await
    }

    /// POST /offline-operations (authenticated): deliver a signed
    /// offline-operation request and its inputs to the remote's inbox. `body`
    /// is the remote route's request: `{request, inputs, stop?}`.
    pub async fn offline_operations_submit(&self, body: &Value) -> Result<Value> {
        self.signed_post_with_response_limit(
            "/offline-operations",
            body,
            DEFAULT_SERVICE_RESPONSE_MAX_BYTES,
        )
        .await
    }

    /// GET /offline-operations/facts (authenticated): the facts a request for
    /// the remote is signed against.
    pub async fn offline_operations_facts(&self) -> Result<Value> {
        self.signed_get("/offline-operations/facts").await
    }

    /// GET /offline-operations (authenticated): what the remote has queued,
    /// applied and refused.
    pub async fn offline_operations_status(&self) -> Result<Value> {
        self.signed_get("/offline-operations").await
    }

    /// POST /vault/set (authenticated).
    pub async fn vault_set(&self, name: &str, value: &str) -> Result<Value> {
        let body = serde_json::json!({ "name": name, "value": value });
        self.signed_post("/vault/set", &body).await
    }

    /// GET /vault/list (authenticated).
    pub async fn vault_list(&self) -> Result<Value> {
        self.signed_get("/vault/list").await
    }

    /// POST /vault/delete (authenticated).
    pub async fn vault_delete(&self, name: &str) -> Result<Value> {
        let body = serde_json::json!({ "name": name });
        self.signed_post("/vault/delete", &body).await
    }

    /// GET /threads (authenticated) — list own threads on remote.
    pub async fn threads_list(&self, limit: usize) -> Result<Value> {
        self.signed_get(&format!("/threads?limit={}", limit)).await
    }

    /// GET /threads/{id} (authenticated) — get thread detail on remote.
    pub async fn threads_get(&self, thread_id: &str) -> Result<Value> {
        self.signed_get(&format!("/threads/{}", thread_id)).await
    }

    /// GET /threads/{id}/result (authenticated) — the body a thread finished
    /// with, for the thread's owner. Names its own digest, which a caller
    /// binds to the `result_digest` of the thread read.
    pub async fn threads_result(&self, thread_id: &str) -> Result<Value> {
        self.signed_get(&format!("/threads/{}/result", thread_id))
            .await
    }

    /// POST /bundle/export (authenticated) — export a bundle as CAS objects.
    pub async fn bundle_export(&self, bundle_name: &str) -> Result<Value> {
        let body = serde_json::json!({ "bundle_name": bundle_name });
        self.signed_post_with_response_limit_and_timeout(
            "/bundle/export",
            &body,
            DEFAULT_JSON_RESPONSE_MAX_BYTES,
            BUNDLE_TRANSFER_REQUEST_TIMEOUT,
        )
        .await
    }

    // ── Internal ──────────────────────────────────────────────────

    async fn signed_get(&self, path: &str) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        // Sign with the full path+query — sign_request sorts the query
        // params through the shared builder to match server-side.
        let headers = self.sign_request("GET", path, &[])?;

        let mut request = self
            .http
            .get(&url)
            .timeout(CONTROL_PLANE_TIMEOUT)
            .header("x-ryeos-key-id", &headers.key_id)
            .header("x-ryeos-timestamp", &headers.timestamp)
            .header("x-ryeos-nonce", &headers.nonce)
            .header("x-ryeos-signature", &headers.signature);
        request = headers.apply_forwarding(request);
        let resp = request
            .send()
            .await
            .with_context(|| format!("GET {} failed", url))?;

        read_json_checked("GET", &url, resp).await
    }

    async fn signed_post(&self, path: &str, body: &Value) -> Result<Value> {
        self.signed_post_with_response_limit(path, body, DEFAULT_JSON_RESPONSE_MAX_BYTES)
            .await
    }

    async fn signed_post_with_response_limit(
        &self,
        path: &str,
        body: &Value,
        max_response_bytes: usize,
    ) -> Result<Value> {
        self.signed_post_serializable_with_response_limit(path, body, max_response_bytes)
            .await
    }

    async fn signed_post_serializable_with_response_limit<T: serde::Serialize + ?Sized>(
        &self,
        path: &str,
        body: &T,
        max_response_bytes: usize,
    ) -> Result<Value> {
        self.signed_post_serializable_with_request_digest(path, body, max_response_bytes)
            .await
            .map(|(value, _request_digest)| value)
    }

    /// Signed POST that also returns the request digest it signed, for
    /// callers that verify a response bound to the exact request.
    async fn signed_post_serializable_with_request_digest<T: serde::Serialize + ?Sized>(
        &self,
        path: &str,
        body: &T,
        max_response_bytes: usize,
    ) -> Result<(Value, String)> {
        let url = format!("{}{}", self.base_url, path);
        let body_bytes = serde_json::to_vec(body)?;
        let headers = self.sign_request("POST", path, &body_bytes)?;

        let mut request = self
            .http
            .post(&url)
            .header("content-type", "application/json")
            .header("x-ryeos-key-id", &headers.key_id)
            .header("x-ryeos-timestamp", &headers.timestamp)
            .header("x-ryeos-nonce", &headers.nonce)
            .header("x-ryeos-signature", &headers.signature)
            .body(body_bytes);
        request = headers.apply_forwarding(request);
        let resp = request
            .send()
            .await
            .with_context(|| format!("POST {} failed", url))?;

        let value = read_json_checked_with_limit("POST", &url, resp, max_response_bytes).await?;
        Ok((value, headers.request_digest))
    }

    async fn signed_post_raw_with_response_limit(
        &self,
        path: &str,
        body: &Value,
        maximum: usize,
    ) -> Result<Vec<u8>> {
        let url = format!("{}{}", self.base_url, path);
        let body_bytes = serde_json::to_vec(body)?;
        let headers = self.sign_request("POST", path, &body_bytes)?;
        let mut request = self
            .http
            .post(&url)
            .header("content-type", "application/json")
            .header("x-ryeos-key-id", &headers.key_id)
            .header("x-ryeos-timestamp", &headers.timestamp)
            .header("x-ryeos-nonce", &headers.nonce)
            .header("x-ryeos-signature", &headers.signature)
            .body(body_bytes);
        request = headers.apply_forwarding(request);
        let response = request
            .send()
            .await
            .with_context(|| format!("POST {url} failed"))?;
        read_raw_json_checked_with_limit("POST", &url, response, maximum).await
    }

    async fn signed_post_raw_with_response_limit_and_timeout(
        &self,
        path: &str,
        body: &Value,
        maximum: usize,
        timeout: lillux::time::Duration,
    ) -> Result<Vec<u8>> {
        tokio::time::timeout(
            timeout,
            self.signed_post_raw_with_response_limit(path, body, maximum),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "POST {}{} exceeded total timeout of {} seconds",
                self.base_url,
                path,
                timeout.as_secs()
            )
        })?
    }

    /// Apply a total timeout around request signing, connect/send, and the
    /// complete bounded response-body read. This is deliberately opt-in so
    /// long-running signed POST endpoints such as `/execute` are unchanged.
    async fn signed_post_with_response_limit_and_timeout(
        &self,
        path: &str,
        body: &Value,
        max_response_bytes: usize,
        total_timeout: lillux::time::Duration,
    ) -> Result<Value> {
        tokio::time::timeout(
            total_timeout,
            self.signed_post_with_response_limit(path, body, max_response_bytes),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "POST {}{} exceeded total timeout of {} seconds",
                self.base_url,
                path,
                total_timeout.as_secs()
            )
        })?
    }

    async fn unsigned_post(&self, path: &str, body: &Value) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let body_bytes = serde_json::to_vec(body)?;

        let resp = self
            .http
            .post(&url)
            .timeout(CONTROL_PLANE_TIMEOUT)
            .header("content-type", "application/json")
            .body(body_bytes)
            .send()
            .await
            .with_context(|| format!("POST {} failed", url))?;

        read_json_checked("POST", &url, resp).await
    }

    /// Build canonical request and produce the four `x-ryeos-*` headers.
    ///
    /// Canonical string:
    ///   "ryeos-request-v1\n{METHOD}\n{canonical_path}\n{sha256(body)}\n{timestamp}\n{nonce}\n{audience}"
    ///
    /// Signature = Ed25519(sk, sha256(canonical_string).as_bytes())
    fn sign_request(
        &self,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> Result<SignedHeaders> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let nonce_bytes = rand::Rng::r#gen::<[u8; 16]>(&mut rand::thread_rng());
        let nonce = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);

        let body_hash = lillux::cas::sha256_hex(body);
        let canon_path = ryeos_request_signing::canonical_path_and_query(path_and_query);

        let content_hash = crate::auth::request_content_hash(
            method,
            &canon_path,
            &body_hash,
            &timestamp.to_string(),
            &nonce,
            &self.audience,
        );
        let sig =
            lillux::crypto::Signer::sign(self.identity.signing_key(), content_hash.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());

        let key_id = self.identity.principal_id();
        let forwarding = match (
            self.forwarding_identity.as_ref(),
            self.required_forwarding_origin_site_id.as_deref(),
        ) {
            (Some(forwarding_identity), Some(forwarding_site_id)) => {
                let forwarding_key_id = forwarding_identity.principal_id();
                let forwarding_content_hash = crate::auth::forwarding_request_content_hash(
                    method,
                    &canon_path,
                    &body_hash,
                    &timestamp.to_string(),
                    &nonce,
                    &self.audience,
                    &key_id,
                    &sig_b64,
                    &forwarding_key_id,
                    forwarding_site_id,
                );
                let signature = lillux::crypto::Signer::sign(
                    forwarding_identity.signing_key(),
                    forwarding_content_hash.as_bytes(),
                );
                Some(ForwardingHeaders {
                    key_id: forwarding_key_id,
                    site_id: forwarding_site_id.to_string(),
                    signature: base64::engine::general_purpose::STANDARD
                        .encode(signature.to_bytes()),
                })
            }
            (None, None) => None,
            _ => anyhow::bail!("forwarding requires both a source-node identity and site"),
        };
        let delegation = self
            .delegation
            .as_ref()
            .map(ryeos_node_runtime::remote_delegation::SignedDelegation::to_header_value)
            .transpose()?;
        if delegation.is_some() && forwarding.is_none() {
            anyhow::bail!("a delegated request requires the source-node forwarding proof");
        }

        Ok(SignedHeaders {
            key_id,
            timestamp: timestamp.to_string(),
            nonce,
            signature: sig_b64,
            forwarding,
            delegation,
            request_digest: content_hash,
        })
    }
}

fn remote_execute_path(
    response: &ryeos_app::execution_policy::ExecutionResponse,
    launch_id: Option<&str>,
) -> Result<&'static str> {
    match (response, launch_id) {
        (ryeos_app::execution_policy::ExecutionResponse::Accepted, Some(launch_id))
            if ryeos_app::state_store::is_canonical_launch_id(launch_id) =>
        {
            Ok("/execute/launch")
        }
        (ryeos_app::execution_policy::ExecutionResponse::Accepted, _) => anyhow::bail!(
            "accepted remote execution requires a canonical caller-retained launch_id"
        ),
        (ryeos_app::execution_policy::ExecutionResponse::Wait, Some(_)) => {
            anyhow::bail!("wait-mode remote execution cannot carry launch_id")
        }
        (ryeos_app::execution_policy::ExecutionResponse::Wait, None) => Ok("/execute"),
    }
}

fn validate_remote_execute_response(response: &Value, launch_id: Option<&str>) -> Result<()> {
    let Some(launch_id) = launch_id else {
        return Ok(());
    };
    if response.get("status").and_then(Value::as_str) != Some("accepted") {
        anyhow::bail!("accepted remote launch response did not report accepted status");
    }
    if response.get("launch_id").and_then(Value::as_str) != Some(launch_id) {
        anyhow::bail!(
            "accepted remote launch response did not echo caller-retained coordinate {launch_id}"
        );
    }
    let thread_id = response
        .get("thread_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("accepted remote launch response omitted thread_id"))?;
    ryeos_runtime::validate_runtime_thread_id(thread_id)
        .map_err(|error| anyhow::anyhow!("accepted remote launch response: {error}"))?;
    Ok(())
}

fn extract_remote_wait_result(response: Value) -> Result<Value> {
    let mut envelope = response
        .as_object()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("remote wait response is not an object"))?;
    let thread = envelope
        .remove("thread")
        .ok_or_else(|| anyhow::anyhow!("remote wait response omitted thread evidence"))?;
    let result = envelope
        .remove("result")
        .ok_or_else(|| anyhow::anyhow!("remote wait response omitted its service result"))?;
    if !envelope.is_empty() {
        anyhow::bail!(
            "remote wait response has unknown top-level fields: {}",
            envelope.keys().cloned().collect::<Vec<_>>().join(", ")
        );
    }
    let thread = thread
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("remote wait thread evidence is not an object"))?;
    if thread.get("status").and_then(Value::as_str) != Some("completed") {
        anyhow::bail!("remote wait response did not report a completed execution");
    }
    let thread_id = thread
        .get("thread_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("remote wait thread evidence omitted thread_id"))?;
    ryeos_executor::executor::validate_service_invocation_id(thread_id)
        .map_err(|error| anyhow::anyhow!("remote wait service evidence: {error:#}"))?;
    Ok(result)
}

fn typed_hashes_request_body_size(object_hashes: &[String], blob_hashes: &[String]) -> usize {
    serde_json::json!({
        "object_hashes": object_hashes,
        "blob_hashes": blob_hashes,
    })
    .to_string()
    .len()
}

fn chunk_typed_hashes_for_body_budget(hashes: &[String], budget_bytes: usize) -> Vec<Vec<String>> {
    if hashes.is_empty() {
        return Vec::new();
    }

    let empty_body_size = typed_hashes_request_body_size(&[], &[]);
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut current_size = empty_body_size;
    for hash in hashes {
        let encoded_hash_size = serde_json::to_string(hash)
            .expect("serializing a string as JSON cannot fail")
            .len();
        let separator_size = usize::from(!current.is_empty());
        if !current.is_empty()
            && (current.len() == HASH_REQUEST_MAX_ENTRIES
                || current_size
                    .saturating_add(separator_size)
                    .saturating_add(encoded_hash_size)
                    > budget_bytes)
        {
            chunks.push(std::mem::take(&mut current));
            current_size = empty_body_size;
        }
        current_size = current_size
            .saturating_add(usize::from(!current.is_empty()))
            .saturating_add(encoded_hash_size);
        current.push(hash.clone());
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

fn admission_token_hash(token: &str) -> String {
    lillux::cas::sha256_hex(token.as_bytes())
}

pub(crate) fn normalize_admission_scopes(scopes: &[String]) -> Result<Vec<String>> {
    let mut normalized: Vec<String> = scopes
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();

    if normalized.is_empty() {
        anyhow::bail!("scopes must not be empty");
    }
    if normalized.len() != scopes.len() {
        anyhow::bail!("duplicate or empty scopes after normalization");
    }
    for scope in &normalized {
        ryeos_runtime::authorizer::validate_scope_pattern(scope).map_err(anyhow::Error::msg)?;
    }
    if normalized.iter().any(|s| s.contains('*')) {
        anyhow::bail!("wildcard scopes are forbidden for admission claim requests");
    }

    Ok(normalized)
}

/// A remote `/execute` response with the digest of the request that asked
/// for it.
pub struct RemoteExecuteResponse {
    /// The remote's JSON response, including its `result_attestation`.
    pub body: Value,
    /// `ryeos-request-v1` content hash of the request this node signed.
    pub request_digest: String,
}

struct SignedHeaders {
    key_id: String,
    timestamp: String,
    nonce: String,
    signature: String,
    forwarding: Option<ForwardingHeaders>,
    /// Base64 signed delegation, present when the request acts for a principal.
    delegation: Option<String>,
    /// `ryeos-request-v1` content hash of this exact request; a remote
    /// result attestation binds it.
    request_digest: String,
}

struct ForwardingHeaders {
    key_id: String,
    site_id: String,
    signature: String,
}

impl SignedHeaders {
    /// Attach the forwarding co-signature and the delegation, when present.
    fn apply_forwarding(&self, mut request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(forwarding) = self.forwarding.as_ref() {
            request = request
                .header("x-ryeos-forwarding-key-id", &forwarding.key_id)
                .header("x-ryeos-forwarding-site-id", &forwarding.site_id)
                .header("x-ryeos-forwarding-signature", &forwarding.signature);
        }
        if let Some(delegation) = self.delegation.as_ref() {
            request = request.header(
                ryeos_node_runtime::remote_delegation::DELEGATION_HEADER,
                delegation,
            );
        }
        request
    }
}

// ── Response types ────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct PublicKeyResponse {
    pub principal_id: String,
    pub fingerprint: String,
    /// Remote daemon Ed25519 verifying key in `ed25519:<base64>` form.
    pub signing_key: String,
    pub vault_fingerprint: String,
    /// Daemon site identity (e.g. `"site:my-hostname"`).
    /// Discovered from the remote's `/public-key` response.
    pub site_id: String,
}

impl PublicKeyResponse {
    pub fn validate_identity_binding(&self) -> Result<lillux::crypto::VerifyingKey> {
        let key = super::config::decode_signing_key(&self.signing_key)
            .context("invalid remote signing_key from /public-key")?;
        let actual_fingerprint = lillux::crypto::fingerprint(&key);
        if self.fingerprint != actual_fingerprint {
            anyhow::bail!(
                "remote /public-key fingerprint mismatch: response fingerprint {}, signing_key fingerprint {}",
                self.fingerprint,
                actual_fingerprint,
            );
        }
        let expected_principal = format!("fp:{actual_fingerprint}");
        if self.principal_id != expected_principal {
            anyhow::bail!(
                "remote /public-key principal_id mismatch: expected {}, got {}",
                expected_principal,
                self.principal_id,
            );
        }
        ryeos_node_runtime::identity::validate_canonical_site_id(&self.site_id)
            .context("remote /public-key site_id is not canonical")?;
        if self.vault_fingerprint.trim().is_empty() {
            anyhow::bail!("remote /public-key vault_fingerprint must not be empty");
        }
        Ok(key)
    }

    /// Prove that this live discovery response is the complete identity pinned
    /// by one configured remote before releasing credentials or making signed
    /// requests through that endpoint.
    pub fn validate_configured_identity(
        &self,
        configured: &super::config::RemoteConfig,
    ) -> Result<lillux::crypto::VerifyingKey> {
        let live_key = self.validate_identity_binding()?;
        let pinned_key = configured
            .pinned_signing_key()
            .context("invalid configured remote identity")?;
        let pinned_fingerprint = lillux::crypto::fingerprint(&pinned_key);
        let mut mismatches = Vec::new();
        if self.principal_id != configured.principal_id {
            mismatches.push("principal_id");
        }
        if live_key != pinned_key || self.signing_key != configured.signing_key {
            mismatches.push("signing_key");
        }
        if self.fingerprint != pinned_fingerprint {
            mismatches.push("fingerprint");
        }
        if self.site_id != configured.site_id {
            mismatches.push("site_id");
        }
        if self.vault_fingerprint != configured.vault_fingerprint {
            mismatches.push("vault_fingerprint");
        }
        if !mismatches.is_empty() {
            anyhow::bail!(
                "live identity for configured remote '{}' differs in {}; refusing authenticated contact",
                configured.name,
                mismatches.join(", "),
            );
        }
        Ok(live_key)
    }
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectsHasResponse {
    pub found_object_hashes: Vec<String>,
    pub missing_object_hashes: Vec<String>,
    pub found_blob_hashes: Vec<String>,
    pub missing_blob_hashes: Vec<String>,
}

impl ObjectsHasResponse {
    pub fn validate_against_request(
        &self,
        requested_objects: &[String],
        requested_blobs: &[String],
    ) -> Result<()> {
        validate_hash_partition(
            requested_objects,
            &self.found_object_hashes,
            &self.missing_object_hashes,
            "object",
        )?;
        validate_hash_partition(
            requested_blobs,
            &self.found_blob_hashes,
            &self.missing_blob_hashes,
            "blob",
        )
    }
}

fn validate_hash_partition(
    requested: &[String],
    found: &[String],
    missing: &[String],
    namespace: &str,
) -> Result<()> {
    let requested_set: BTreeSet<&str> = requested.iter().map(String::as_str).collect();
    if requested_set.len() != requested.len() {
        anyhow::bail!("objects/has request contains duplicate {namespace} hashes");
    }

    let mut seen = BTreeSet::new();
    for hash in found.iter().chain(missing.iter()) {
        if !is_canonical_hash(hash) {
            anyhow::bail!("objects/has returned invalid {namespace} hash: {hash}");
        }
        if !requested_set.contains(hash.as_str()) {
            anyhow::bail!("objects/has returned unexpected {namespace} hash: {hash}");
        }
        if !seen.insert(hash.as_str()) {
            anyhow::bail!("objects/has returned duplicate {namespace} hash: {hash}");
        }
    }

    for hash in requested_set {
        if !seen.contains(hash) {
            anyhow::bail!("objects/has omitted requested {namespace} hash: {hash}");
        }
    }

    Ok(())
}

#[derive(Debug, Clone)]
pub struct ObjectsPutResponse {
    pub staging_id: String,
    pub expected_previous_hash: Option<String>,
    pub blob_hashes: Vec<String>,
    pub object_hashes: Vec<String>,
}

/// A single entry from the `objects/get` response.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CasEntry {
    pub hash: String,
    /// "blob", "object", or "missing".
    pub kind: String,
    /// Base64-encoded data (present when kind == "blob").
    pub data: Option<String>,
    /// JSON value (present when kind == "object").
    pub value: Option<Value>,
    /// Exact canonical JSON bytes as received, retained for byte-preserving
    /// transfer import and persistence.
    #[serde(skip)]
    pub value_bytes: Option<Vec<u8>>,
}

/// Response from `objects/get`.
#[derive(Debug, Clone)]
pub struct ObjectsGetResponse {
    pub entries: Vec<CasEntry>,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobChunkResponse {
    pub hash: String,
    pub kind: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub total_size: Option<u64>,
    #[serde(default)]
    pub eof: Option<bool>,
    #[serde(default)]
    pub data: Option<String>,
}

impl BlobChunkResponse {
    fn validate(&self, expected_hash: &str, expected_offset: u64, max_length: usize) -> Result<()> {
        self.validate_kind("blob_chunk", expected_hash, expected_offset, max_length)
    }

    /// Validate one chunk response whose present-data kind is `data_kind`
    /// (`blob_chunk` or `large_object_chunk`). A `missing` answer carries no
    /// range metadata; a data answer must match the requested range exactly.
    fn validate_kind(
        &self,
        data_kind: &str,
        expected_hash: &str,
        expected_offset: u64,
        max_length: usize,
    ) -> Result<()> {
        if self.hash != expected_hash {
            anyhow::bail!("objects/get {data_kind} changed the requested hash");
        }
        if self.kind == "missing" {
            if self.offset.is_none()
                && self.total_size.is_none()
                && self.eof.is_none()
                && self.data.is_none()
            {
                return Ok(());
            }
            anyhow::bail!("objects/get returned an invalid {data_kind} shape");
        }
        if self.kind != data_kind {
            anyhow::bail!("objects/get returned an invalid {data_kind} shape");
        }
        if self.offset != Some(expected_offset) || self.total_size.is_none() || self.eof.is_none() {
            anyhow::bail!("objects/get returned incomplete {data_kind} metadata");
        }
        let encoded = self
            .data
            .as_deref()
            .with_context(|| format!("objects/get {data_kind} has no data"))?;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .with_context(|| format!("objects/get {data_kind} is not valid base64"))?;
        if decoded.len() > max_length {
            anyhow::bail!("objects/get {data_kind} exceeds requested length");
        }
        let total_size = self.total_size.expect("checked above");
        if decoded.is_empty()
            && !(expected_offset == 0 && total_size == 0 && self.eof == Some(true))
        {
            anyhow::bail!("objects/get {data_kind} made no progress");
        }
        let end = expected_offset
            .checked_add(u64::try_from(decoded.len())?)
            .with_context(|| format!("objects/get {data_kind} range overflow"))?;
        if end > total_size || self.eof != Some(end == total_size) {
            anyhow::bail!("objects/get {data_kind} has contradictory range/EOF metadata");
        }
        Ok(())
    }

    pub fn decoded_data(&self) -> Result<Vec<u8>> {
        let encoded = self.data.as_deref().context("blob chunk is missing")?;
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .context("blob chunk is not valid base64")
    }
}

/// Which durable staging namespace a `objects/stage-chunk` chunk targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageNamespace {
    Blob,
    LargeObject,
}

impl StageNamespace {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::LargeObject => "large_object",
        }
    }
}

/// One bounded sequential chunk for `objects/stage-chunk`. A large-object
/// chunk names the staged manifest that declares its sidecar commitments.
#[derive(Debug, Clone)]
pub struct StageChunkRequest<'a> {
    pub staging_id: &'a str,
    pub namespace: StageNamespace,
    pub hash: &'a str,
    pub total_size: u64,
    pub offset: u64,
    pub data: &'a [u8],
    pub manifest_hash: Option<&'a str>,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageChunkResponse {
    pub staging_id: String,
    pub namespace: String,
    pub hash: String,
    pub staged_bytes: u64,
    pub complete: bool,
}

impl StageChunkResponse {
    fn validate(&self, request: &StageChunkRequest<'_>) -> Result<()> {
        if self.staging_id != request.staging_id
            || self.namespace != request.namespace.as_str()
            || self.hash != request.hash
        {
            anyhow::bail!("objects/stage-chunk answered for a different staged object");
        }
        let accepted_through = request
            .offset
            .checked_add(u64::try_from(request.data.len())?)
            .context("objects/stage-chunk range overflow")?;
        if self.staged_bytes > request.total_size || self.staged_bytes < accepted_through {
            anyhow::bail!(
                "objects/stage-chunk reported {} staged bytes for a chunk ending at {accepted_through} of {}",
                self.staged_bytes,
                request.total_size
            );
        }
        if self.complete != (self.staged_bytes == request.total_size) {
            anyhow::bail!("objects/stage-chunk completion contradicts its staged byte count");
        }
        Ok(())
    }
}

/// `external-content/product-offer` request. `origin_admission` is the
/// origin node's complete admission attestation record for the witness, as
/// served by its admission-attestations route.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProductOfferRequest {
    pub witness_hash: String,
    pub origin_admission_hash: String,
    pub maximum_bytes: u64,
    pub origin_admission: Value,
    pub objects: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staging_id: Option<String>,
}

/// One large object the offered closure depends on, with the receiver's
/// current residency and resumable staging progress.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductLargeObjectOffer {
    pub file_sha256: String,
    pub size: u64,
    pub chunk_size: u64,
    pub staged_bytes: u64,
    pub resident: bool,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductOfferResponse {
    pub staging_id: String,
    pub missing_objects: Vec<String>,
    pub missing_blobs: Vec<String>,
    pub large_objects: Vec<ProductLargeObjectOffer>,
    pub ready: bool,
}

impl ProductOfferResponse {
    fn validate(&self, requested_staging_id: Option<&str>) -> Result<()> {
        if self.staging_id.is_empty()
            || requested_staging_id.is_some_and(|requested| requested != self.staging_id)
        {
            anyhow::bail!("product-offer answered with a different staging capability");
        }
        for hash in self.missing_objects.iter().chain(&self.missing_blobs) {
            if !is_canonical_hash(hash) {
                anyhow::bail!("product-offer listed an invalid missing hash");
            }
        }
        let mut pending_large = false;
        for large in &self.large_objects {
            if !is_canonical_hash(&large.file_sha256)
                || large.size == 0
                || large.chunk_size == 0
                || large.staged_bytes > large.size
            {
                anyhow::bail!("product-offer listed an invalid large-object entry");
            }
            pending_large |= !large.resident;
        }
        let complete =
            self.missing_objects.is_empty() && self.missing_blobs.is_empty() && !pending_large;
        if self.ready != complete {
            anyhow::bail!("product-offer readiness contradicts its missing lists");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProductAcceptRequest {
    pub staging_id: String,
    pub witness_hash: String,
    pub origin_admission_hash: String,
    pub maximum_bytes: u64,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductAcceptResponse {
    pub witness_hash: String,
    pub origin_admission_hash: String,
    pub acceptance_hash: String,
    pub reused_existing: bool,
    pub manifest_hash: String,
}

impl ProductAcceptResponse {
    fn validate(&self, request: &ProductAcceptRequest) -> Result<()> {
        if self.witness_hash != request.witness_hash
            || self.origin_admission_hash != request.origin_admission_hash
        {
            anyhow::bail!("product-accept answered for a different product");
        }
        for hash in [&self.acceptance_hash, &self.manifest_hash] {
            if !is_canonical_hash(hash) {
                anyhow::bail!("product-accept returned an invalid hash");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct QualificationTestimonyAcceptRequest {
    pub testimony: Value,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualificationTestimonyAcceptResponse {
    pub testimony_hash: String,
    pub acceptance_hash: String,
    pub coordinate_id: String,
    pub reused_existing: bool,
}

impl QualificationTestimonyAcceptResponse {
    pub fn validate(
        &self,
        expected_testimony_hash: &str,
        expected_coordinate_id: &str,
    ) -> Result<()> {
        if self.testimony_hash != expected_testimony_hash {
            anyhow::bail!("accept-qualification-testimony answered for a different testimony");
        }
        if self.coordinate_id != expected_coordinate_id {
            anyhow::bail!("accept-qualification-testimony answered for a different coordinate");
        }
        for hash in [
            &self.testimony_hash,
            &self.acceptance_hash,
            &self.coordinate_id,
        ] {
            if !is_canonical_hash(hash) {
                anyhow::bail!("accept-qualification-testimony returned an invalid hash");
            }
        }
        Ok(())
    }
}

impl ObjectsGetResponse {
    pub fn validate_against_request(
        &self,
        requested_objects: &[String],
        requested_blobs: &[String],
    ) -> Result<()> {
        let requested_objects: std::collections::BTreeSet<&str> =
            requested_objects.iter().map(String::as_str).collect();
        let requested_blobs: std::collections::BTreeSet<&str> =
            requested_blobs.iter().map(String::as_str).collect();
        let mut seen_objects = std::collections::BTreeSet::new();
        let mut seen_blobs = std::collections::BTreeSet::new();
        for entry in &self.entries {
            if !is_canonical_hash(&entry.hash) {
                anyhow::bail!("invalid objects/get entry hash {}", entry.hash);
            }
            match entry.kind.as_str() {
                "object" if entry.value.is_some() && entry.data.is_none() => {
                    if !requested_objects.contains(entry.hash.as_str())
                        || !seen_objects.insert(entry.hash.as_str())
                    {
                        anyhow::bail!(
                            "objects/get returned unexpected or duplicate object {}",
                            entry.hash
                        );
                    }
                    let canonical =
                        lillux::canonical_json(entry.value.as_ref().expect("value checked above"))?;
                    let actual = lillux::sha256_hex(canonical.as_bytes());
                    if actual != entry.hash {
                        anyhow::bail!(
                            "objects/get object hash mismatch: expected {}, got {}",
                            entry.hash,
                            actual
                        );
                    }
                }
                "blob" if entry.data.is_some() && entry.value.is_none() => {
                    if !requested_blobs.contains(entry.hash.as_str())
                        || !seen_blobs.insert(entry.hash.as_str())
                    {
                        anyhow::bail!(
                            "objects/get returned unexpected or duplicate blob {}",
                            entry.hash
                        );
                    }
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(entry.data.as_ref().expect("data checked above"))
                        .context("invalid base64 in objects/get blob entry")?;
                    let actual = lillux::sha256_hex(&bytes);
                    if actual != entry.hash {
                        anyhow::bail!(
                            "objects/get blob hash mismatch: expected {}, got {}",
                            entry.hash,
                            actual
                        );
                    }
                }
                "missing_object" if entry.value.is_none() && entry.data.is_none() => {
                    if !requested_objects.contains(entry.hash.as_str())
                        || !seen_objects.insert(entry.hash.as_str())
                    {
                        anyhow::bail!(
                            "objects/get returned unexpected or duplicate missing object {}",
                            entry.hash
                        );
                    }
                }
                "missing_blob" if entry.value.is_none() && entry.data.is_none() => {
                    if !requested_blobs.contains(entry.hash.as_str())
                        || !seen_blobs.insert(entry.hash.as_str())
                    {
                        anyhow::bail!(
                            "objects/get returned unexpected or duplicate missing blob {}",
                            entry.hash
                        );
                    }
                }
                other => anyhow::bail!("invalid objects/get entry kind/shape: {other}"),
            }
        }
        for hash in requested_objects {
            if !seen_objects.contains(hash) {
                anyhow::bail!("objects/get response missing requested object hash {hash}");
            }
        }
        for hash in requested_blobs {
            if !seen_blobs.contains(hash) {
                anyhow::bail!("objects/get response missing requested blob hash {hash}");
            }
        }
        Ok(())
    }

    /// Find an entry by hash, returning its value (for objects) or
    /// decoded blob data.
    pub fn find_object(&self, hash: &str) -> Option<Value> {
        self.entries
            .iter()
            .find(|e| e.hash == hash && e.kind == "object")
            .and_then(|e| e.value.clone())
    }

    /// Borrow the exact canonical bytes received for an object entry.
    pub fn find_object_bytes(&self, hash: &str) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|entry| entry.hash == hash && entry.kind == "object")
            .and_then(|entry| entry.value_bytes.as_deref())
    }

    /// Find a blob entry by hash, returning decoded bytes.
    pub fn find_blob(&self, hash: &str) -> Option<Vec<u8>> {
        use base64::Engine;
        self.entries
            .iter()
            .find(|e| e.hash == hash && e.kind == "blob")
            .and_then(|e| e.data.as_ref())
            .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ObjectsClosureDescribeResponse {
    #[serde(flatten)]
    pub closure: ObjectsClosureSummary,
}

impl ObjectsClosureDescribeResponse {
    pub fn validate_against_request(&self, requested_roots: &[String]) -> Result<()> {
        validate_closure_summary_against_request(&self.closure, requested_roots)
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ObjectsClosureGetResponse {
    pub closure: ObjectsClosureSummary,
    pub object_bytes: u64,
    pub blob_bytes: u64,
    pub entries: Vec<CasEntry>,
}

fn parse_raw_objects_get_response(
    bytes: &[u8],
    object_hashes: &[String],
    blob_hashes: &[String],
) -> Result<ObjectsGetResponse> {
    #[derive(serde::Deserialize)]
    struct RawEntry {
        hash: String,
        kind: String,
        data: Option<Box<serde_json::value::RawValue>>,
        value: Option<Box<serde_json::value::RawValue>>,
    }
    #[derive(serde::Deserialize)]
    struct RawResponse {
        #[serde(default)]
        entries: Vec<RawEntry>,
    }
    let raw: RawResponse =
        serde_json::from_slice(bytes).context("failed to parse objects/get response envelope")?;
    let requested_objects = unique_hashes(object_hashes, "objects/get requested objects")?;
    let requested_blobs = unique_hashes(blob_hashes, "objects/get requested blobs")?;
    let maximum_entries = object_hashes
        .len()
        .checked_add(blob_hashes.len())
        .context("objects/get requested entry count overflow")?;
    if raw.entries.len() > maximum_entries {
        bail!("objects/get returned more entries than requested");
    }
    let mut raw_object_bytes = 0usize;
    let mut seen_objects = BTreeSet::new();
    let mut seen_blobs = BTreeSet::new();
    for entry in &raw.entries {
        if !is_canonical_hash(&entry.hash) {
            bail!("objects/get returned an invalid hash");
        }
        match entry.kind.as_str() {
            "object" | "missing_object" => {
                if !requested_objects.contains(entry.hash.as_str())
                    || !seen_objects.insert(entry.hash.as_str())
                {
                    bail!("objects/get returned an unexpected or duplicate object entry");
                }
                if (entry.kind == "object") != entry.value.is_some() || entry.data.is_some() {
                    bail!("objects/get returned an invalid object entry shape");
                }
            }
            "blob" | "missing_blob" => {
                if !requested_blobs.contains(entry.hash.as_str())
                    || !seen_blobs.insert(entry.hash.as_str())
                {
                    bail!("objects/get returned an unexpected or duplicate blob entry");
                }
                if (entry.kind == "blob") != entry.data.is_some() || entry.value.is_some() {
                    bail!("objects/get returned an invalid blob entry shape");
                }
                if let Some(data) = &entry.data
                    && data.get().len()
                        > base64_json_string_max_len(
                            crate::handlers::objects_get::MAX_INLINE_BLOB_BYTES,
                        )?
                {
                    bail!("remote inline blob exceeds the endpoint byte ceiling");
                }
            }
            _ => bail!("objects/get returned an unsupported entry kind"),
        }
        if let Some(value) = &entry.value {
            let size = value.get().len();
            if size > 32 * 1024 * 1024 {
                bail!(
                    "remote CAS object {} exceeds the 32 MiB raw object limit",
                    entry.hash
                );
            }
            raw_object_bytes = raw_object_bytes
                .checked_add(size)
                .context("remote raw object aggregate size overflow")?;
            if raw_object_bytes > 512 * 1024 * 1024 {
                bail!("remote CAS response exceeds the 512 MiB raw object aggregate limit");
            }
        }
    }
    let entries = raw
        .entries
        .into_iter()
        .map(|entry| -> Result<CasEntry> {
            let data = entry
                .data
                .map(|raw_data| {
                    decode_bounded_base64_json_string(
                        &raw_data,
                        crate::handlers::objects_get::MAX_INLINE_BLOB_BYTES,
                    )
                })
                .transpose()?;
            let (value, value_bytes) = if let Some(raw_value) = entry.value {
                let (value, bytes) = decode_raw_object_value(&entry.hash, &raw_value)?;
                (Some(value), Some(bytes))
            } else {
                (None, None)
            };
            Ok(CasEntry {
                hash: entry.hash,
                kind: entry.kind,
                data,
                value,
                value_bytes,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let response = ObjectsGetResponse { entries };
    response.validate_against_request(object_hashes, blob_hashes)?;
    Ok(response)
}

fn parse_raw_objects_closure_get(
    bytes: &[u8],
    requested_roots: &[String],
    options: &NodeAdmittedObjectsClosureRequestOptions,
) -> Result<ObjectsClosureGetResponse> {
    #[derive(serde::Deserialize)]
    struct RawEntry {
        hash: String,
        kind: String,
        data: Option<Box<serde_json::value::RawValue>>,
        value: Option<Box<serde_json::value::RawValue>>,
    }
    #[derive(serde::Deserialize)]
    struct RawResponse {
        closure: ObjectsClosureSummary,
        object_bytes: u64,
        blob_bytes: u64,
        entries: Vec<RawEntry>,
    }
    let raw: RawResponse =
        serde_json::from_slice(bytes).context("failed to parse object closure envelope")?;
    validate_closure_summary_against_request(&raw.closure, requested_roots)?;
    let limits = options.limits();
    if raw.closure.object_hashes.len() > limits.max_objects {
        bail!("remote object closure exceeds admitted object count");
    }
    if raw.closure.blob_hashes.len() > limits.max_blobs {
        bail!("remote object closure exceeds admitted blob count");
    }
    let object_hashes = unique_hashes(&raw.closure.object_hashes, "object closure")?;
    let blob_hashes = unique_hashes(&raw.closure.blob_hashes, "blob closure")?;
    let maximum_entries = raw
        .closure
        .object_hashes
        .len()
        .checked_add(raw.closure.blob_hashes.len())
        .context("remote closure entry count overflow")?;
    if raw.entries.len() > maximum_entries {
        bail!("remote closure returned more entries than advertised");
    }
    let mut aggregate_objects = 0usize;
    let mut aggregate_blob_json_bytes = 0usize;
    let mut returned_objects = BTreeSet::new();
    let mut returned_blobs = BTreeSet::new();
    for entry in &raw.entries {
        if !is_canonical_hash(&entry.hash) {
            bail!("remote closure returned an invalid entry hash");
        }
        match entry.kind.as_str() {
            "object" => {
                if !object_hashes.contains(entry.hash.as_str())
                    || !returned_objects.insert(entry.hash.as_str())
                    || entry.value.is_none()
                    || entry.data.is_some()
                {
                    bail!(
                        "remote closure returned an unexpected, duplicate, or malformed object entry"
                    );
                }
                let size = entry.value.as_ref().expect("checked above").get().len();
                if u64::try_from(size).context("closure object size exceeds u64")?
                    > limits.max_object_bytes
                {
                    bail!("closure object exceeds admitted per-object byte limit");
                }
                aggregate_objects = aggregate_objects
                    .checked_add(size)
                    .context("closure raw object aggregate overflow")?;
                if u64::try_from(aggregate_objects)
                    .context("closure object aggregate exceeds u64")?
                    > limits.max_total_object_bytes
                {
                    bail!("closure objects exceed admitted aggregate byte limit");
                }
            }
            "blob" => {
                if !blob_hashes.contains(entry.hash.as_str())
                    || !returned_blobs.insert(entry.hash.as_str())
                    || entry.data.is_none()
                    || entry.value.is_some()
                {
                    bail!(
                        "remote closure returned an unexpected, duplicate, or malformed blob entry"
                    );
                }
                let data = entry.data.as_ref().expect("checked above");
                if data.get().len() > base64_json_string_max_len(limits.max_blob_bytes)? {
                    bail!("closure blob exceeds admitted per-blob byte limit");
                }
                aggregate_blob_json_bytes = aggregate_blob_json_bytes
                    .checked_add(data.get().len())
                    .context("closure raw blob aggregate size overflow")?;
                let aggregate_limit =
                    base64_json_entries_max_len(limits.max_total_blob_bytes, limits.max_blobs)?;
                if aggregate_blob_json_bytes > aggregate_limit {
                    bail!("closure blobs exceed admitted aggregate byte limit");
                }
            }
            "missing" if entry.value.is_none() && entry.data.is_none() => {
                bail!("complete remote closure returned a missing entry");
            }
            _ => bail!("remote closure returned an invalid entry kind or shape"),
        }
    }
    let entries = raw
        .entries
        .into_iter()
        .map(|entry| -> Result<CasEntry> {
            let data = entry
                .data
                .map(|raw_data| decode_bounded_base64_json_string(&raw_data, limits.max_blob_bytes))
                .transpose()?;
            let (value, value_bytes) = match entry.value {
                Some(raw_value) => {
                    let (value, bytes) = decode_raw_object_value(&entry.hash, &raw_value)?;
                    (Some(value), Some(bytes))
                }
                None => (None, None),
            };
            Ok(CasEntry {
                hash: entry.hash,
                kind: entry.kind,
                data,
                value,
                value_bytes,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ObjectsClosureGetResponse {
        closure: raw.closure,
        object_bytes: raw.object_bytes,
        blob_bytes: raw.blob_bytes,
        entries,
    })
}

impl ObjectsClosureGetResponse {
    pub fn validate_against_request(
        &self,
        requested_roots: &[String],
        options: &NodeAdmittedObjectsClosureRequestOptions,
    ) -> Result<()> {
        validate_closure_summary_against_request(&self.closure, requested_roots)?;
        let limits = options.limits();
        if !self.closure.complete {
            anyhow::bail!("remote returned incomplete object closure");
        }
        if !self.closure.missing_objects.is_empty()
            || !self.closure.missing_blobs.is_empty()
            || !self.closure.malformed_objects.is_empty()
            || !self.closure.unsupported_objects.is_empty()
        {
            anyhow::bail!(
                "remote returned complete closure with missing/malformed/unsupported entries"
            );
        }
        if !self.closure.large_object_hashes.is_empty()
            && !options.allow_untransported_large_objects()
        {
            anyhow::bail!(
                "remote CAS closure contains large-object edges that this transport cannot fetch"
            );
        }
        if self.closure.object_hashes.len() > limits.max_objects {
            anyhow::bail!("remote object closure exceeds admitted object count");
        }
        if self.closure.blob_hashes.len() > limits.max_blobs {
            anyhow::bail!("remote object closure exceeds admitted blob count");
        }
        let object_hashes = unique_hashes(&self.closure.object_hashes, "object closure")?;
        let blob_hashes = unique_hashes(&self.closure.blob_hashes, "blob closure")?;
        unique_hashes(&self.closure.large_object_hashes, "large-object closure")?;
        for hash in self
            .closure
            .object_hashes
            .iter()
            .chain(self.closure.blob_hashes.iter())
        {
            if !is_canonical_hash(hash) {
                anyhow::bail!("invalid closure hash {hash}");
            }
        }
        let mut returned_objects = BTreeSet::new();
        let mut returned_blobs = BTreeSet::new();
        let mut transport_objects = BTreeMap::new();
        let mut transport_blobs = BTreeMap::new();
        let mut object_bytes = 0_u64;
        let mut blob_bytes = 0_u64;
        for entry in &self.entries {
            if !is_canonical_hash(&entry.hash) {
                anyhow::bail!("invalid closure entry hash {}", entry.hash);
            }
            match entry.kind.as_str() {
                "object" if entry.value.is_some() && entry.data.is_none() => {
                    if !object_hashes.contains(entry.hash.as_str()) {
                        anyhow::bail!("object entry {} is not in advertised closure", entry.hash);
                    }
                    if !returned_objects.insert(entry.hash.as_str()) {
                        anyhow::bail!("duplicate object entry for closure hash {}", entry.hash);
                    }
                    let canonical =
                        lillux::canonical_json(entry.value.as_ref().expect("value checked above"))?;
                    let canonical_bytes = u64::try_from(canonical.len())
                        .context("canonical object byte count exceeds u64")?;
                    if canonical_bytes > limits.max_object_bytes {
                        anyhow::bail!("remote closure object exceeds admitted per-object bytes");
                    }
                    object_bytes = object_bytes
                        .checked_add(canonical_bytes)
                        .context("remote closure object byte count overflow")?;
                    if object_bytes > limits.max_total_object_bytes {
                        anyhow::bail!("remote closure exceeds admitted total object bytes");
                    }
                    let actual = lillux::sha256_hex(canonical.as_bytes());
                    if actual != entry.hash {
                        anyhow::bail!(
                            "object closure entry hash mismatch: expected {}, got {}",
                            entry.hash,
                            actual
                        );
                    }
                    transport_objects.insert(entry.hash.clone(), canonical.into_bytes());
                }
                "blob" if entry.data.is_some() && entry.value.is_none() => {
                    if !blob_hashes.contains(entry.hash.as_str()) {
                        anyhow::bail!("blob entry {} is not in advertised closure", entry.hash);
                    }
                    if !returned_blobs.insert(entry.hash.as_str()) {
                        anyhow::bail!("duplicate blob entry for closure hash {}", entry.hash);
                    }
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(entry.data.as_ref().expect("data checked above"))
                        .context("invalid base64 in closure blob entry")?;
                    let decoded_bytes = u64::try_from(decoded.len())
                        .context("decoded closure blob byte count exceeds u64")?;
                    if decoded_bytes > limits.max_blob_bytes {
                        anyhow::bail!("remote closure blob exceeds admitted per-blob bytes");
                    }
                    blob_bytes = blob_bytes
                        .checked_add(decoded_bytes)
                        .context("remote closure blob byte count overflow")?;
                    if blob_bytes > limits.max_total_blob_bytes {
                        anyhow::bail!("remote closure exceeds admitted total blob bytes");
                    }
                    let actual = lillux::sha256_hex(&decoded);
                    if actual != entry.hash {
                        anyhow::bail!(
                            "blob closure entry hash mismatch: expected {}, got {}",
                            entry.hash,
                            actual
                        );
                    }
                    transport_blobs.insert(entry.hash.clone(), decoded);
                }
                "missing" if entry.value.is_none() && entry.data.is_none() => {
                    anyhow::bail!("complete remote closure returned a missing entry")
                }
                other => anyhow::bail!("invalid closure entry kind/shape: {other}"),
            }
        }
        for hash in &object_hashes {
            if !returned_objects.contains(hash) {
                anyhow::bail!("missing object entry for advertised closure hash {hash}");
            }
        }
        for hash in &blob_hashes {
            if !returned_blobs.contains(hash) {
                anyhow::bail!("missing blob entry for advertised closure hash {hash}");
            }
        }
        if object_bytes != self.object_bytes {
            anyhow::bail!(
                "remote closure object byte testimony mismatch: reported {}, computed {object_bytes}",
                self.object_bytes
            );
        }
        if blob_bytes != self.blob_bytes {
            anyhow::bail!(
                "remote closure blob byte testimony mismatch: reported {}, computed {blob_bytes}",
                self.blob_bytes
            );
        }
        let report = ryeos_state::object_closure::collect_object_closure_from_memory(
            &transport_objects,
            &transport_blobs,
            requested_roots.iter().cloned(),
            ryeos_state::object_closure::ObjectClosureLimits {
                max_objects: limits.max_objects,
                max_blobs: limits.max_blobs,
                max_object_bytes: limits.max_object_bytes,
                max_total_object_bytes: limits.max_total_object_bytes,
                max_blob_bytes: limits.max_blob_bytes,
                max_total_blob_bytes: limits.max_total_blob_bytes,
                max_links_per_object: limits.max_links_per_object,
            },
        )
        .context("validate remote response as exact typed object closure")?;
        if !report.is_complete() {
            anyhow::bail!("remote response does not contain a complete typed object closure");
        }
        let advertised_objects = self.closure.object_hashes.iter().cloned().collect();
        let advertised_blobs = self.closure.blob_hashes.iter().cloned().collect();
        let advertised_large_objects = self.closure.large_object_hashes.iter().cloned().collect();
        if report.object_hashes != advertised_objects {
            anyhow::bail!("advertised object set is not the exact reachable closure");
        }
        if report.blob_hashes != advertised_blobs {
            anyhow::bail!("advertised blob set is not the exact reachable closure");
        }
        if report.large_object_hashes != advertised_large_objects {
            anyhow::bail!("advertised large-object set is not the exact reachable closure");
        }
        if !report.large_object_hashes.is_empty() && !options.allow_untransported_large_objects() {
            anyhow::bail!(
                "remote CAS closure contains large-object edges that this transport cannot fetch"
            );
        }
        Ok(())
    }
}

fn unique_hashes<'a>(hashes: &'a [String], label: &str) -> Result<BTreeSet<&'a str>> {
    let unique = hashes.iter().map(String::as_str).collect::<BTreeSet<_>>();
    if unique.len() != hashes.len() {
        anyhow::bail!("{label} contains duplicate hashes");
    }
    Ok(unique)
}

fn validate_closure_summary_against_request(
    closure: &ObjectsClosureSummary,
    requested_roots: &[String],
) -> Result<()> {
    let requested: std::collections::BTreeSet<&str> =
        requested_roots.iter().map(String::as_str).collect();
    let returned: std::collections::BTreeSet<&str> =
        closure.roots.iter().map(String::as_str).collect();
    if requested != returned {
        anyhow::bail!("closure response roots do not match request");
    }
    for hash in closure
        .roots
        .iter()
        .chain(closure.object_hashes.iter())
        .chain(closure.blob_hashes.iter())
        .chain(closure.large_object_hashes.iter())
        .chain(closure.missing_objects.iter().map(|item| &item.hash))
        .chain(closure.missing_blobs.iter().map(|item| &item.hash))
        .chain(closure.malformed_objects.iter().map(|item| &item.hash))
        .chain(closure.unsupported_objects.iter().map(|item| &item.hash))
    {
        if !is_canonical_hash(hash) {
            anyhow::bail!("invalid closure summary hash {hash}");
        }
    }
    for root in requested_roots {
        let accounted = closure.object_hashes.iter().any(|hash| hash == root)
            || closure
                .missing_objects
                .iter()
                .any(|item| item.hash == *root)
            || closure
                .malformed_objects
                .iter()
                .any(|item| item.hash == *root)
            || closure
                .unsupported_objects
                .iter()
                .any(|item| item.hash == *root);
        if !accounted {
            anyhow::bail!("closure response did not account for requested root {root}");
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct ObjectsClosureSummary {
    pub roots: Vec<String>,
    pub complete: bool,
    pub object_hashes: Vec<String>,
    pub blob_hashes: Vec<String>,
    #[serde(default)]
    pub large_object_hashes: Vec<String>,
    pub missing_objects: Vec<ClosureMissingObject>,
    #[serde(default)]
    pub missing_blobs: Vec<ClosureMissingObject>,
    pub malformed_objects: Vec<ClosureMalformedObject>,
    pub unsupported_objects: Vec<ClosureUnsupportedObject>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ClosureMissingObject {
    pub hash: String,
    pub referenced_by: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ClosureMalformedObject {
    pub hash: String,
    /// Free text the remote shows only its operator.
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ClosureUnsupportedObject {
    pub hash: String,
    pub kind: String,
}

#[derive(Debug, Clone, Default)]
pub struct ObjectsClosureRequestOptions {
    pub max_objects: Option<usize>,
    pub max_blobs: Option<usize>,
    pub max_object_bytes: Option<u64>,
    pub max_total_object_bytes: Option<u64>,
    pub max_blob_bytes: Option<u64>,
    pub max_total_blob_bytes: Option<u64>,
    pub max_response_bytes: Option<u64>,
    pub max_links_per_object: Option<usize>,
    pub allow_incomplete: bool,
    pub allow_untransported_large_objects: bool,
}

/// A remote closure request proven not to exceed this node's receive policy.
/// Remote closure clients accept only this type so a new workflow cannot
/// accidentally bypass node admission by constructing raw limits directly.
#[derive(Debug, Clone)]
pub struct NodeAdmittedObjectsClosureRequestOptions {
    limits: ryeos_node_runtime::node_policy::sections::object_closure::AdmittedObjectTransferLimits,
    allow_incomplete: bool,
    allow_untransported_large_objects: bool,
}

impl NodeAdmittedObjectsClosureRequestOptions {
    pub fn for_node(
        state: &ryeos_app::state::AppState,
        requested: ObjectsClosureRequestOptions,
    ) -> Result<Self> {
        use ryeos_node_runtime::node_policy::TypedNodePolicy as _;

        let policy = state
            .node_policy
            .require::<ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy>(
        )?;
        Self::for_policy(policy, requested).with_context(|| {
            format!(
                "admit remote closure operation against `{}` node policy",
                ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy::SECTION_NAME
            )
        })
    }

    /// Admit an offline remote closure fetch against one already verified
    /// node-policy section. Stopped-node CLI operations use this instead of
    /// constructing an online `AppState` solely to reach identical policy.
    pub fn for_policy(
        policy: &ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy,
        requested: ObjectsClosureRequestOptions,
    ) -> Result<Self> {
        Self::admit(requested, policy)
    }

    pub fn admit(
        requested: ObjectsClosureRequestOptions,
        policy: &ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy,
    ) -> Result<Self> {
        let limits = policy.admit(
            ryeos_node_runtime::node_policy::sections::object_closure::RequestedObjectTransferLimits {
                max_objects: requested.max_objects,
                max_blobs: requested.max_blobs,
                max_object_bytes: requested.max_object_bytes,
                max_total_object_bytes: requested.max_total_object_bytes,
                max_blob_bytes: requested.max_blob_bytes,
                max_total_blob_bytes: requested.max_total_blob_bytes,
                max_response_bytes: requested.max_response_bytes,
                max_links_per_object: requested.max_links_per_object,
            },
        )?;
        Ok(Self {
            limits,
            allow_incomplete: requested.allow_incomplete,
            allow_untransported_large_objects: requested.allow_untransported_large_objects,
        })
    }

    pub fn limits(
        &self,
    ) -> &ryeos_node_runtime::node_policy::sections::object_closure::AdmittedObjectTransferLimits
    {
        &self.limits
    }

    pub fn allow_untransported_large_objects(&self) -> bool {
        self.allow_untransported_large_objects
    }

    /// Narrow the remote fetch so a caller can append one locally held entry
    /// while the complete staged payload remains inside this operation's one
    /// node-admitted budget. The original options remain the authority used to
    /// validate the final combined payload.
    pub fn reserving_supplemental_entry(
        &self,
        entry: &ryeos_state::sync::SyncEntry,
    ) -> Result<Self> {
        if !lillux::valid_hash(&entry.hash)
            || entry.hash.bytes().any(|byte| byte.is_ascii_uppercase())
            || lillux::sha256_hex(&entry.data) != entry.hash
        {
            bail!("supplemental closure entry has an invalid content identity");
        }
        let entry_bytes =
            u64::try_from(entry.data.len()).context("supplemental entry size exceeds u64")?;
        let mut limits = self.limits;
        if entry.is_blob {
            if entry_bytes > limits.max_blob_bytes {
                bail!("supplemental blob exceeds admitted per-entry bytes");
            }
            limits.max_blobs = limits
                .max_blobs
                .checked_sub(1)
                .context("node policy leaves no closure blob slot for supplemental entry")?;
            limits.max_total_blob_bytes = limits
                .max_total_blob_bytes
                .checked_sub(entry_bytes)
                .context("node policy leaves no closure blob bytes for supplemental entry")?;
            if limits.max_blobs == 0 || limits.max_total_blob_bytes == 0 {
                bail!("supplemental blob consumes the complete remote closure blob budget");
            }
        } else {
            if entry_bytes > limits.max_object_bytes {
                bail!("supplemental object exceeds admitted per-entry bytes");
            }
            let value: Value = serde_json::from_slice(&entry.data)
                .context("supplemental closure object is not JSON")?;
            if lillux::canonical_json(&value)?.as_bytes() != entry.data.as_slice() {
                bail!("supplemental closure object is not canonical JSON");
            }
            let Some(link_count) = ryeos_state::object_closure::object_link_count(&value)
                .map_err(|error| anyhow::anyhow!("invalid supplemental object: {error}"))?
            else {
                bail!("supplemental closure object has an unsupported kind");
            };
            if link_count > limits.max_links_per_object {
                bail!("supplemental object exceeds admitted link count");
            }
            limits.max_objects = limits
                .max_objects
                .checked_sub(1)
                .context("node policy leaves no closure object slot for supplemental entry")?;
            limits.max_total_object_bytes = limits
                .max_total_object_bytes
                .checked_sub(entry_bytes)
                .context("node policy leaves no closure object bytes for supplemental entry")?;
            if limits.max_objects == 0 || limits.max_total_object_bytes == 0 {
                bail!("supplemental object consumes the complete remote closure object budget");
            }
        }
        Ok(Self {
            limits,
            allow_incomplete: self.allow_incomplete,
            allow_untransported_large_objects: self.allow_untransported_large_objects,
        })
    }

    fn validate_roots(&self, roots: &[String]) -> Result<()> {
        if roots.len() > self.limits.max_roots {
            anyhow::bail!(
                "object-closure root count exceeds node policy: {} > {}",
                roots.len(),
                self.limits.max_roots
            );
        }
        Ok(())
    }
}

fn closure_response_limit(options: &NodeAdmittedObjectsClosureRequestOptions) -> Result<usize> {
    let requested = options.limits.max_response_bytes;
    if requested == 0 || requested > ryeos_state::object_closure::REMOTE_CLOSURE_MAX_RESPONSE_BYTES
    {
        anyhow::bail!(
            "objects/closure/get response limit must be between 1 and {} bytes",
            ryeos_state::object_closure::REMOTE_CLOSURE_MAX_RESPONSE_BYTES
        );
    }
    usize::try_from(requested)
        .context("objects/closure/get response limit does not fit this platform")
}

fn closure_request_body(
    root: &ReadRoot,
    roots: &[String],
    options: &NodeAdmittedObjectsClosureRequestOptions,
) -> Value {
    let limits = options.limits();
    let mut body = serde_json::json!({
        "root": root,
        "roots": roots,
        "max_objects": limits.max_objects,
        "max_blobs": limits.max_blobs,
        "max_object_bytes": limits.max_object_bytes,
        "max_total_object_bytes": limits.max_total_object_bytes,
        "max_blob_bytes": limits.max_blob_bytes,
        "max_total_blob_bytes": limits.max_total_blob_bytes,
        "max_response_bytes": limits.max_response_bytes,
        "max_links_per_object": limits.max_links_per_object,
    });
    if options.allow_incomplete {
        body["allow_incomplete"] = serde_json::json!(true);
    }
    if options.allow_untransported_large_objects {
        body["allow_untransported_large_objects"] = serde_json::json!(true);
    }
    body
}

#[derive(Debug, Clone, Default)]
pub struct AdmissionSubmitOptions {
    pub claim: Option<String>,
    pub max_objects: Option<usize>,
    pub max_blobs: Option<usize>,
    pub max_object_bytes: Option<u64>,
    pub max_total_object_bytes: Option<u64>,
    pub max_blob_bytes: Option<u64>,
    pub max_total_blob_bytes: Option<u64>,
    pub max_links_per_object: Option<usize>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct AdmissionSubmitResponse {
    pub subject_hash: String,
    pub policy: String,
    pub claim: String,
    pub attestation_hash: String,
    pub reused_existing: bool,
}

impl AdmissionSubmitResponse {
    pub fn validate_against_request(&self, subject_hash: &str, policy: &str) -> Result<()> {
        if self.subject_hash != subject_hash {
            anyhow::bail!(
                "admission submit subject mismatch: expected {}, got {}",
                subject_hash,
                self.subject_hash
            );
        }
        if self.policy != policy {
            anyhow::bail!(
                "admission submit policy mismatch: expected {}, got {}",
                policy,
                self.policy
            );
        }
        if !is_canonical_hash(&self.attestation_hash) {
            anyhow::bail!(
                "invalid admission attestation hash: {}",
                self.attestation_hash
            );
        }
        if self.claim != "accepted" {
            anyhow::bail!("unsupported admission claim in response: {}", self.claim);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct AdmissionStatusResponse {
    pub subject_hash: String,
    pub policy: String,
    pub status: String,
    pub attestation_hash: Option<String>,
    pub head: Option<Value>,
    pub attestation: Option<Value>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct AdmissionAttestationsForSubjectResponse {
    pub subject_hash: String,
    pub policy: Option<String>,
    #[serde(default)]
    pub attestations: Vec<AdmissionAttestationRemoteRecord>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct AdmissionAttestationRemoteRecord {
    pub attestation_hash: String,
    pub subject_hash: String,
    pub policy: String,
    pub claim: String,
    pub issuer: String,
    pub issued_at: String,
    pub expires_at: Option<String>,
    pub head_ref_path: Option<String>,
    pub indexed_at: String,
    pub state: String,
    pub attestation: Value,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct SyncJobsListResponse {
    #[serde(default)]
    pub jobs: Vec<SyncJobRemoteRecord>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct FederationCapabilitiesResponse {
    pub protocol: Value,
    pub identity: Value,
    #[serde(default)]
    pub object_kinds: Vec<String>,
    pub services: Value,
    pub limits: Value,
}

impl FederationCapabilitiesResponse {
    pub fn validate(&self) -> Result<()> {
        let protocol_name = self
            .protocol
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("federation capabilities missing protocol.name"))?;
        if protocol_name != "ryeos-distributed-substrate" {
            anyhow::bail!("unsupported federation protocol: {protocol_name}");
        }
        let versions = self
            .protocol
            .get("versions")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("federation capabilities missing protocol.versions"))?;
        if !versions
            .iter()
            .any(|version| version.as_u64() == Some(DISTRIBUTED_SUBSTRATE_PROTOCOL_VERSION))
        {
            anyhow::bail!(
                "federation capabilities missing supported protocol version {}",
                DISTRIBUTED_SUBSTRATE_PROTOCOL_VERSION
            );
        }
        if self
            .protocol
            .get("preferred_version")
            .and_then(Value::as_u64)
            != Some(DISTRIBUTED_SUBSTRATE_PROTOCOL_VERSION)
        {
            anyhow::bail!(
                "federation capabilities preferred protocol version is not {}",
                DISTRIBUTED_SUBSTRATE_PROTOCOL_VERSION
            );
        }
        for field in ["principal_id", "fingerprint", "site_id"] {
            if self.identity.get(field).and_then(Value::as_str).is_none() {
                anyhow::bail!("federation capabilities missing identity.{field}");
            }
        }
        if !self.object_kinds.iter().any(|kind| kind == "attestation") {
            anyhow::bail!("federation capabilities missing attestation object support");
        }
        if self.services.get("objects").is_none() || self.services.get("admission").is_none() {
            anyhow::bail!("federation capabilities missing core services");
        }
        if self.limits.get("max_objects_per_closure").is_none() {
            anyhow::bail!("federation capabilities missing closure limits");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct FederationHeadsListResponse {
    pub prefix: String,
    pub limit: usize,
    pub truncated: bool,
    #[serde(default)]
    pub heads: Vec<FederationHeadRemoteRecord>,
}

impl FederationHeadsListResponse {
    pub fn validate(&self, requested_prefix: &str) -> Result<()> {
        if self.prefix != requested_prefix {
            anyhow::bail!(
                "federation heads prefix mismatch: expected {}, got {}",
                requested_prefix,
                self.prefix
            );
        }
        if self.limit > 500 {
            anyhow::bail!("federation heads response limit exceeds protocol maximum");
        }
        if self.heads.len() > self.limit {
            anyhow::bail!("federation heads response exceeds declared limit");
        }
        for head in &self.heads {
            head.validate()?;
            if !requested_prefix.is_empty()
                && !head.ref_path.starts_with(&format!("{requested_prefix}/"))
            {
                anyhow::bail!(
                    "federation head {} escaped requested prefix {}",
                    head.ref_path,
                    requested_prefix
                );
            }
        }
        Ok(())
    }

    pub fn verify_signed_refs(
        &self,
        expected_signer: &str,
        verifying_key: &lillux::crypto::VerifyingKey,
    ) -> Result<()> {
        for head in &self.heads {
            head.signed_ref
                .verify_with_key(expected_signer, verifying_key)
                .with_context(|| format!("failed to verify federated head {}", head.ref_path))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct FederationHeadRemoteRecord {
    pub namespace: String,
    pub name: String,
    pub ref_path: String,
    pub target_hash: String,
    pub signer: String,
    pub updated_at: String,
    pub signed_ref: RemoteSignedRef,
}

impl FederationHeadRemoteRecord {
    fn validate(&self) -> Result<()> {
        if self.namespace.is_empty()
            || self.name.is_empty()
            || self.ref_path.is_empty()
            || self.signer.is_empty()
            || self.updated_at.is_empty()
        {
            anyhow::bail!("federation head response contains empty required field");
        }
        if !self.ref_path.ends_with("/head") {
            anyhow::bail!("federation head response ref_path missing /head suffix");
        }
        if self.ref_path.contains("..") || self.ref_path.starts_with('/') {
            anyhow::bail!("federation head response has unsafe ref_path");
        }
        if !is_canonical_hash(&self.target_hash) {
            anyhow::bail!("invalid federation head target hash: {}", self.target_hash);
        }
        self.signed_ref.validate()?;
        if self.signed_ref.ref_path != self.ref_path
            || self.signed_ref.target_hash != self.target_hash
            || self.signed_ref.signer != self.signer
            || self.signed_ref.updated_at != self.updated_at
        {
            anyhow::bail!("federation head signed_ref does not match response metadata");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct RemoteSignedRef {
    pub schema: u32,
    pub kind: String,
    pub ref_path: String,
    pub target_hash: String,
    pub updated_at: String,
    pub signer: String,
    pub signature: String,
}

impl RemoteSignedRef {
    pub fn validate(&self) -> Result<()> {
        if self.schema != 1 {
            anyhow::bail!("unsupported signed ref schema: {}", self.schema);
        }
        if self.kind != "signed_ref" {
            anyhow::bail!("unexpected signed ref kind: {}", self.kind);
        }
        if self.ref_path.is_empty()
            || self.updated_at.is_empty()
            || self.signer.is_empty()
            || self.signature.is_empty()
        {
            anyhow::bail!("signed ref contains empty required field");
        }
        if !self.ref_path.ends_with("/head")
            || self.ref_path.contains("..")
            || self.ref_path.starts_with('/')
        {
            anyhow::bail!("signed ref has unsafe ref_path");
        }
        if !is_canonical_hash(&self.target_hash) {
            anyhow::bail!("invalid signed ref target hash: {}", self.target_hash);
        }
        ryeos_state::parse_canonical_timestamp(&self.updated_at)
            .map_err(|error| anyhow::anyhow!("invalid signed ref updated_at: {error:#}"))?;
        if !is_canonical_hash(&self.signer) {
            anyhow::bail!("invalid signed ref signer fingerprint: {}", self.signer);
        }
        Ok(())
    }

    /// Verify this remote signed ref against an expected signer key.
    ///
    /// Structural validation alone is only discovery; callers must use this
    /// before importing or treating a federated head as authoritative.
    pub fn verify_with_key(
        &self,
        expected_signer: &str,
        verifying_key: &lillux::crypto::VerifyingKey,
    ) -> Result<()> {
        self.validate()?;
        if self.signer != expected_signer {
            anyhow::bail!(
                "signed ref signer mismatch: expected {}, got {}",
                expected_signer,
                self.signer
            );
        }
        let unsigned = serde_json::json!({
            "schema": self.schema,
            "kind": self.kind,
            "ref_path": self.ref_path,
            "target_hash": self.target_hash,
            "updated_at": self.updated_at,
            "signer": self.signer,
        });
        let canonical = lillux::canonical_json(&unsigned)?;
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&self.signature)
            .context("failed to decode signed ref signature")?;
        let signature = lillux::crypto::Signature::from_slice(&sig_bytes)
            .map_err(|e| anyhow::anyhow!("failed to parse signed ref signature: {e}"))?;
        verifying_key
            .verify(canonical.as_bytes(), &signature)
            .map_err(|e| anyhow::anyhow!("signed ref signature verification failed: {e}"))
    }
}

impl SyncJobsListResponse {
    pub fn validate(&self, requested_state: Option<&str>) -> Result<()> {
        if let Some(state) = requested_state {
            parse_remote_sync_job_state(state)?;
            for job in &self.jobs {
                if job.state != state {
                    anyhow::bail!(
                        "sync jobs list state mismatch: expected {}, got {} for {}",
                        state,
                        job.state,
                        job.job_id
                    );
                }
            }
        }
        for job in &self.jobs {
            job.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct SyncJobsInspectResponse {
    pub status: String,
    pub job_id: Option<String>,
    pub job: Option<SyncJobRemoteRecord>,
    #[serde(default)]
    pub attempt_retention: Option<SyncJobAttemptRetentionRemote>,
    #[serde(default)]
    pub attempts: Vec<SyncJobAttemptRemoteRecord>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct SyncJobAttemptRetentionRemote {
    pub mode: String,
    pub cumulative_count: u64,
    pub retained_count: u64,
    pub terminal_row_limit: Option<u64>,
}

impl SyncJobsInspectResponse {
    pub fn validate_against_request(&self, job_id: &str) -> Result<()> {
        match self.status.as_str() {
            "missing" => {
                if self.job.is_some() {
                    anyhow::bail!("missing sync job response must not include job data");
                }
                if self.attempt_retention.is_some() {
                    anyhow::bail!("missing sync job response must not include attempt retention");
                }
                if !self.attempts.is_empty() {
                    anyhow::bail!("missing sync job response must not include attempts");
                }
                if self.job_id.as_deref() != Some(job_id) {
                    anyhow::bail!("sync job inspect missing response id mismatch");
                }
            }
            "found" => {
                let Some(job) = self.job.as_ref() else {
                    anyhow::bail!("found sync job response missing job data");
                };
                job.validate()?;
                if job.job_id != job_id {
                    anyhow::bail!(
                        "sync job inspect id mismatch: expected {}, got {}",
                        job_id,
                        job.job_id
                    );
                }
                let retention = self.attempt_retention.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("found sync job response missing attempt retention")
                })?;
                let retained_count = u64::try_from(self.attempts.len())?;
                if retention.cumulative_count != job.attempt_count
                    || retention.retained_count != retained_count
                {
                    anyhow::bail!(
                        "sync job attempt retention count mismatch for {}",
                        job.job_id
                    );
                }
                for attempt in &self.attempts {
                    attempt.validate()?;
                    if attempt.job_id != job_id {
                        anyhow::bail!(
                            "sync job inspect attempt id mismatch: expected {}, got {} for {}",
                            job_id,
                            attempt.job_id,
                            attempt.attempt_id
                        );
                    }
                }
                let mut attempt_numbers = self
                    .attempts
                    .iter()
                    .map(|attempt| attempt.attempt_number)
                    .collect::<Vec<_>>();
                attempt_numbers.sort_unstable();
                if job.max_attempts == ryeos_state::SYNC_JOB_UNBOUNDED_ATTEMPTS {
                    let expected_limit = ryeos_state::SYNC_JOB_UNBOUNDED_RETAINED_TERMINAL_ATTEMPTS;
                    let running_attempts = self
                        .attempts
                        .iter()
                        .filter(|attempt| attempt.state == "running")
                        .collect::<Vec<_>>();
                    let running_count = u64::try_from(running_attempts.len())?;
                    let terminal_count = retained_count
                        .checked_sub(running_count)
                        .ok_or_else(|| anyhow::anyhow!("invalid retained attempt counts"))?;
                    let cumulative_terminal_count = job
                        .attempt_count
                        .checked_sub(running_count)
                        .ok_or_else(|| anyhow::anyhow!("invalid cumulative attempt counts"))?;
                    let expected_terminal_count = cumulative_terminal_count.min(expected_limit);
                    if retention.mode != "bounded_terminal_suffix"
                        || retention.terminal_row_limit != Some(expected_limit)
                        || terminal_count != expected_terminal_count
                        || running_count > 1
                        || retained_count != expected_terminal_count + running_count
                        || running_attempts
                            .first()
                            .is_some_and(|attempt| attempt.attempt_number != job.attempt_count)
                    {
                        anyhow::bail!(
                            "unbounded sync job response has invalid attempt retention for {}",
                            job.job_id
                        );
                    }
                    if let Some((&first, &last)) =
                        attempt_numbers.first().zip(attempt_numbers.last())
                    {
                        let expected_first = job
                            .attempt_count
                            .checked_sub(retained_count)
                            .and_then(|value| value.checked_add(1));
                        if expected_first != Some(first)
                            || last != job.attempt_count
                            || !attempt_numbers
                                .windows(2)
                                .all(|pair| pair[1] == pair[0] + 1)
                        {
                            anyhow::bail!(
                                "unbounded sync job response does not retain the newest attempt suffix for {}",
                                job.job_id
                            );
                        }
                    } else if job.attempt_count != 0 {
                        anyhow::bail!(
                            "unbounded sync job response lost every attempt diagnostic for {}",
                            job.job_id
                        );
                    }
                } else if retention.mode != "complete"
                    || retention.terminal_row_limit.is_some()
                    || retained_count != job.attempt_count
                    || !attempt_numbers.iter().copied().eq(1..=job.attempt_count)
                {
                    anyhow::bail!(
                        "bounded sync job response does not contain its complete attempt ledger for {}",
                        job.job_id
                    );
                }
            }
            other => anyhow::bail!("unknown sync job inspect status: {other}"),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct SyncJobRemoteRecord {
    pub job_id: String,
    pub operation_type: String,
    pub peer: Option<String>,
    pub state: String,
    pub phase: String,
    #[serde(default)]
    pub roots: Vec<String>,
    #[serde(default)]
    pub heads: Vec<String>,
    #[serde(default)]
    pub uploaded_hashes: Vec<String>,
    #[serde(default)]
    pub fetched_hashes: Vec<String>,
    pub attempt_count: u64,
    pub max_attempts: u64,
    pub last_error: Option<String>,
    pub result: Option<Value>,
    pub created_at: String,
    pub updated_at: String,
    pub finished_at: Option<String>,
}

impl SyncJobRemoteRecord {
    pub fn validate(&self) -> Result<()> {
        if self.job_id.is_empty() {
            anyhow::bail!("sync job response missing job_id");
        }
        if self.operation_type.is_empty() {
            anyhow::bail!("sync job response missing operation_type");
        }
        parse_remote_sync_job_state(&self.state)?;
        if self.phase.is_empty() {
            anyhow::bail!("sync job response missing phase");
        }
        for hash in self
            .roots
            .iter()
            .chain(self.heads.iter())
            .chain(self.uploaded_hashes.iter())
            .chain(self.fetched_hashes.iter())
        {
            if !is_canonical_hash(hash) {
                anyhow::bail!("invalid sync job response hash: {hash}");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct SyncJobAttemptRemoteRecord {
    pub attempt_id: String,
    pub job_id: String,
    pub attempt_number: u64,
    pub worker_id: Option<String>,
    pub state: String,
    pub phase: String,
    pub started_at: String,
    pub updated_at: String,
    pub finished_at: Option<String>,
    pub error: Option<String>,
    pub result: Option<Value>,
}

impl SyncJobAttemptRemoteRecord {
    pub fn validate(&self) -> Result<()> {
        if self.attempt_id.is_empty() {
            anyhow::bail!("sync job attempt response missing attempt_id");
        }
        if self.job_id.is_empty() {
            anyhow::bail!("sync job attempt response missing job_id");
        }
        if self.attempt_number == 0 {
            anyhow::bail!("sync job attempt response has zero attempt_number");
        }
        parse_remote_sync_job_attempt_state(&self.state)?;
        if self.phase.is_empty() {
            anyhow::bail!("sync job attempt response missing phase");
        }
        if self.started_at.is_empty() || self.updated_at.is_empty() {
            anyhow::bail!("sync job attempt response missing timestamps");
        }
        Ok(())
    }
}

fn parse_remote_sync_job_state(value: &str) -> Result<()> {
    match value {
        "planned" | "running" | "completed" | "failed" | "retryable" | "cancelled" => Ok(()),
        other => anyhow::bail!("unknown sync job state: {other}"),
    }
}

fn parse_remote_sync_job_attempt_state(value: &str) -> Result<()> {
    match value {
        "running" | "completed" | "failed" | "cancelled" => Ok(()),
        other => anyhow::bail!("unknown sync job attempt state: {other}"),
    }
}

impl AdmissionStatusResponse {
    pub fn validate_against_request(&self, subject_hash: &str, policy: &str) -> Result<()> {
        if self.subject_hash != subject_hash {
            anyhow::bail!(
                "admission status subject mismatch: expected {}, got {}",
                subject_hash,
                self.subject_hash
            );
        }
        if self.policy != policy {
            anyhow::bail!(
                "admission status policy mismatch: expected {}, got {}",
                policy,
                self.policy
            );
        }
        match self.status.as_str() {
            "missing" => {
                if self.attestation_hash.is_some()
                    || self.head.is_some()
                    || self.attestation.is_some()
                {
                    anyhow::bail!("missing admission status must not include attestation data");
                }
            }
            "accepted" => {
                let Some(head) = self.head.as_ref() else {
                    anyhow::bail!("accepted admission status missing head");
                };
                let Some(hash) = self.attestation_hash.as_deref() else {
                    anyhow::bail!("accepted admission status missing attestation_hash");
                };
                if !is_canonical_hash(hash) {
                    anyhow::bail!("invalid admission attestation hash: {hash}");
                }
                if let Some(signed_ref_value) = head.get("signed_ref") {
                    let signed_ref: RemoteSignedRef =
                        serde_json::from_value(signed_ref_value.clone())
                            .context("failed to parse admission head signed_ref")?;
                    signed_ref.validate()?;
                    if signed_ref.target_hash != hash {
                        anyhow::bail!("admission head signed_ref does not point at attestation");
                    }
                }
                let Some(attestation) = self.attestation.as_ref() else {
                    anyhow::bail!("accepted admission status missing attestation object");
                };
                let canonical = lillux::canonical_json(attestation)?;
                let actual = lillux::sha256_hex(canonical.as_bytes());
                if actual != hash {
                    anyhow::bail!(
                        "admission status attestation hash mismatch: expected {}, got {}",
                        hash,
                        actual
                    );
                }
                let attestation = ryeos_state::Attestation::from_value(attestation)?;
                if attestation.subject_hash != subject_hash
                    || attestation.policy != policy
                    || attestation.claim != "accepted"
                {
                    anyhow::bail!("accepted admission attestation does not match request");
                }
            }
            "invalid" | "missing_attestation" => {}
            other => anyhow::bail!("unknown admission status: {other}"),
        }
        Ok(())
    }
}

impl AdmissionAttestationsForSubjectResponse {
    pub fn validate_against_request(&self, subject_hash: &str, policy: Option<&str>) -> Result<()> {
        if self.subject_hash != subject_hash {
            anyhow::bail!(
                "admission attestations subject mismatch: expected {}, got {}",
                subject_hash,
                self.subject_hash
            );
        }
        if self.policy.as_deref() != policy {
            anyhow::bail!("admission attestations policy mismatch");
        }
        for attestation in &self.attestations {
            attestation.validate()?;
            if attestation.subject_hash != subject_hash {
                anyhow::bail!(
                    "admission attestation subject mismatch: expected {}, got {}",
                    subject_hash,
                    attestation.subject_hash
                );
            }
            if let Some(policy) = policy
                && attestation.policy != policy
            {
                anyhow::bail!(
                    "admission attestation policy mismatch: expected {}, got {}",
                    policy,
                    attestation.policy
                );
            }
        }
        Ok(())
    }
}

impl AdmissionAttestationRemoteRecord {
    fn validate(&self) -> Result<()> {
        if !is_canonical_hash(&self.attestation_hash) {
            anyhow::bail!(
                "invalid admission attestation hash: {}",
                self.attestation_hash
            );
        }
        if !is_canonical_hash(&self.subject_hash) {
            anyhow::bail!("invalid admission subject hash: {}", self.subject_hash);
        }
        if self.policy.is_empty()
            || self.claim.is_empty()
            || self.issuer.is_empty()
            || self.issued_at.is_empty()
            || self.indexed_at.is_empty()
        {
            anyhow::bail!("admission attestation response contains empty required field");
        }
        if !matches!(self.state.as_str(), "accepted" | "rejected") {
            anyhow::bail!("unknown admission attestation state: {}", self.state);
        }
        let canonical = lillux::canonical_json(&self.attestation)?;
        let actual = lillux::sha256_hex(canonical.as_bytes());
        if actual != self.attestation_hash {
            anyhow::bail!(
                "admission attestation object hash mismatch: expected {}, got {}",
                self.attestation_hash,
                actual
            );
        }
        let attestation = ryeos_state::Attestation::from_value(&self.attestation)?;
        if attestation.subject_hash != self.subject_hash
            || attestation.policy != self.policy
            || attestation.claim != self.claim
            || attestation.issuer != self.issuer
            || attestation.issued_at != self.issued_at
            || attestation.expires_at != self.expires_at
        {
            anyhow::bail!("admission attestation object does not match index row");
        }
        Ok(())
    }
}

fn is_canonical_hash(hash: &str) -> bool {
    lillux::valid_hash(hash) && !hash.bytes().any(|b| b.is_ascii_uppercase())
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuthorizeKeyResponse {
    pub fingerprint: String,
    pub label: String,
    pub scopes: Vec<String>,
    pub granted_by: String,
    pub created_at: String,
}

/// A blob to upload, with base64-encoded data.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BlobUpload {
    pub data: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BlobChunkUpload {
    pub hash: String,
    pub total_size: u64,
    pub offset: u64,
    pub data: String,
}

#[derive(Debug)]
pub struct RawObjectUpload {
    pub hash: String,
    pub value: Box<serde_json::value::RawValue>,
}

impl RawObjectUpload {
    pub fn from_canonical_bytes(hash: String, bytes: Vec<u8>) -> Result<Self> {
        let json = String::from_utf8(bytes).context("canonical CAS object is not UTF-8")?;
        let value = serde_json::value::RawValue::from_string(json)
            .context("canonical CAS object is not one JSON value")?;
        Ok(Self { hash, value })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk_response(
        kind: &str,
        offset: u64,
        total: u64,
        eof: bool,
        bytes: &[u8],
    ) -> BlobChunkResponse {
        BlobChunkResponse {
            hash: "ab".repeat(32),
            kind: kind.to_owned(),
            offset: Some(offset),
            total_size: Some(total),
            eof: Some(eof),
            data: Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
        }
    }

    #[test]
    fn large_object_chunk_validates_only_its_own_kind() {
        let hash = "ab".repeat(32);
        let ok = chunk_response("large_object_chunk", 4, 8, true, b"wxyz");
        ok.validate_kind("large_object_chunk", &hash, 4, 16)
            .unwrap();
        assert!(ok.validate_kind("blob_chunk", &hash, 4, 16).is_err());
        let blob = chunk_response("blob_chunk", 4, 8, true, b"wxyz");
        assert!(
            blob.validate_kind("large_object_chunk", &hash, 4, 16)
                .is_err()
        );
        blob.validate(&hash, 4, 16).unwrap();
    }

    #[test]
    fn large_object_chunk_refuses_contradictory_ranges() {
        let hash = "ab".repeat(32);
        let wrong_offset = chunk_response("large_object_chunk", 0, 8, true, b"wxyz");
        assert!(
            wrong_offset
                .validate_kind("large_object_chunk", &hash, 4, 16)
                .is_err()
        );
        let false_eof = chunk_response("large_object_chunk", 4, 8, false, b"wxyz");
        assert!(
            false_eof
                .validate_kind("large_object_chunk", &hash, 4, 16)
                .is_err()
        );
        let past_total = chunk_response("large_object_chunk", 4, 6, true, b"wxyz");
        assert!(
            past_total
                .validate_kind("large_object_chunk", &hash, 4, 16)
                .is_err()
        );
        let oversized = chunk_response("large_object_chunk", 4, 8, true, b"wxyz");
        assert!(
            oversized
                .validate_kind("large_object_chunk", &hash, 4, 3)
                .is_err()
        );
        let no_progress = chunk_response("large_object_chunk", 4, 8, false, b"");
        assert!(
            no_progress
                .validate_kind("large_object_chunk", &hash, 4, 16)
                .is_err()
        );
        let mut other_hash = chunk_response("large_object_chunk", 4, 8, true, b"wxyz");
        other_hash.hash = "cd".repeat(32);
        assert!(
            other_hash
                .validate_kind("large_object_chunk", &hash, 4, 16)
                .is_err()
        );
    }

    #[test]
    fn large_object_missing_answer_carries_no_range() {
        let hash = "ab".repeat(32);
        let missing = BlobChunkResponse {
            hash: hash.clone(),
            kind: "missing".to_owned(),
            offset: None,
            total_size: None,
            eof: None,
            data: None,
        };
        missing
            .validate_kind("large_object_chunk", &hash, 0, 16)
            .unwrap();
        let mut with_data = missing.clone();
        with_data.data = Some(String::new());
        assert!(
            with_data
                .validate_kind("large_object_chunk", &hash, 0, 16)
                .is_err()
        );
    }

    fn stage_request<'a>(data: &'a [u8], hash: &'a str) -> StageChunkRequest<'a> {
        StageChunkRequest {
            staging_id: "upload-1",
            namespace: StageNamespace::LargeObject,
            hash,
            total_size: 10,
            offset: 4,
            data,
            manifest_hash: Some(hash),
        }
    }

    #[test]
    fn stage_chunk_response_must_match_the_request_and_progress() {
        let hash = "ab".repeat(32);
        let request = stage_request(b"wxyz", &hash);
        let response = |staged: u64, complete: bool, namespace: &str| StageChunkResponse {
            staging_id: "upload-1".to_owned(),
            namespace: namespace.to_owned(),
            hash: hash.clone(),
            staged_bytes: staged,
            complete,
        };
        response(8, false, "large_object")
            .validate(&request)
            .unwrap();
        response(10, true, "large_object")
            .validate(&request)
            .unwrap();
        assert!(response(8, false, "blob").validate(&request).is_err());
        assert!(
            response(7, false, "large_object")
                .validate(&request)
                .is_err()
        );
        assert!(
            response(11, false, "large_object")
                .validate(&request)
                .is_err()
        );
        assert!(
            response(8, true, "large_object")
                .validate(&request)
                .is_err()
        );
        assert!(
            response(10, false, "large_object")
                .validate(&request)
                .is_err()
        );
        assert!(
            serde_json::from_value::<StageChunkResponse>(serde_json::json!({
                "staging_id": "upload-1", "namespace": "blob", "hash": hash,
                "staged_bytes": 1, "complete": false, "extra": true
            }))
            .is_err()
        );
    }

    fn offer(ready: bool, missing: Vec<String>, resident: bool) -> ProductOfferResponse {
        ProductOfferResponse {
            staging_id: "upload-1".to_owned(),
            missing_objects: missing,
            missing_blobs: Vec::new(),
            large_objects: vec![ProductLargeObjectOffer {
                file_sha256: "cd".repeat(32),
                size: 100,
                chunk_size: 32,
                staged_bytes: if resident { 100 } else { 64 },
                resident,
            }],
            ready,
        }
    }

    #[test]
    fn product_offer_response_readiness_follows_the_missing_lists() {
        offer(true, Vec::new(), true)
            .validate(Some("upload-1"))
            .unwrap();
        offer(false, Vec::new(), false).validate(None).unwrap();
        offer(false, vec!["ab".repeat(32)], true)
            .validate(None)
            .unwrap();
        assert!(offer(true, Vec::new(), false).validate(None).is_err());
        assert!(
            offer(true, vec!["ab".repeat(32)], true)
                .validate(None)
                .is_err()
        );
        assert!(offer(false, Vec::new(), true).validate(None).is_err());
        assert!(
            offer(true, Vec::new(), true)
                .validate(Some("upload-2"))
                .is_err()
        );
        assert!(
            offer(false, vec!["BAD".to_owned()], true)
                .validate(None)
                .is_err()
        );
        let mut oversized = offer(false, Vec::new(), false);
        oversized.large_objects[0].staged_bytes = 101;
        assert!(oversized.validate(None).is_err());
    }

    #[test]
    fn product_accept_response_must_echo_the_requested_product() {
        let request = ProductAcceptRequest {
            staging_id: "upload-1".to_owned(),
            witness_hash: "ab".repeat(32),
            origin_admission_hash: "cd".repeat(32),
            maximum_bytes: 1024,
        };
        let response = ProductAcceptResponse {
            witness_hash: request.witness_hash.clone(),
            origin_admission_hash: request.origin_admission_hash.clone(),
            acceptance_hash: "ef".repeat(32),
            reused_existing: false,
            manifest_hash: "12".repeat(32),
        };
        response.validate(&request).unwrap();
        let mut other = response.clone();
        other.witness_hash = "00".repeat(32);
        assert!(other.validate(&request).is_err());
        let mut bad_hash = response;
        bad_hash.acceptance_hash = "nope".to_owned();
        assert!(bad_hash.validate(&request).is_err());
    }

    #[test]
    fn testimony_accept_response_must_echo_the_exported_testimony() {
        let testimony_hash = "ab".repeat(32);
        let coordinate_id = "cd".repeat(32);
        let response = QualificationTestimonyAcceptResponse {
            testimony_hash: testimony_hash.clone(),
            acceptance_hash: "ef".repeat(32),
            coordinate_id: coordinate_id.clone(),
            reused_existing: false,
        };
        response.validate(&testimony_hash, &coordinate_id).unwrap();
        assert!(response.validate(&"00".repeat(32), &coordinate_id).is_err());
        assert!(
            response
                .validate(&testimony_hash, &"00".repeat(32))
                .is_err()
        );
        let mut bad_acceptance = response.clone();
        bad_acceptance.acceptance_hash = "nope".to_owned();
        assert!(
            bad_acceptance
                .validate(&testimony_hash, &coordinate_id)
                .is_err()
        );
        let extra = serde_json::json!({
            "testimony_hash": testimony_hash,
            "acceptance_hash": "ef".repeat(32),
            "coordinate_id": coordinate_id,
            "reused_existing": false,
            "unexpected": 1,
        });
        assert!(serde_json::from_value::<QualificationTestimonyAcceptResponse>(extra).is_err());
    }

    #[tokio::test]
    async fn destination_product_selectors_reach_both_execute_wire_modes() {
        use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
        use ryeos_state::external_content::products::composition::ProductSelectionInputs;

        async fn echo(axum::Json(body): axum::Json<Value>) -> axum::Json<Value> {
            axum::Json(serde_json::json!({
                "status": "accepted",
                "launch_id": body.get("launch_id"),
                "thread_id": "T-12345678-1234-1234-1234-123456789abc",
                "request": body,
            }))
        }
        let app = axum::Router::new()
            .route("/execute", axum::routing::post(echo))
            .route("/execute/launch", axum::routing::post(echo));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let directory = tempfile::tempdir().unwrap();
        let identity =
            Arc::new(NodeIdentity::create(&directory.path().join("operator.pem")).unwrap());
        let forwarding =
            Arc::new(NodeIdentity::create(&directory.path().join("node.pem")).unwrap());
        let mut client = RemoteClient::new(&format!("http://{address}"), "fp:peer", identity);
        client.required_forwarding_origin_site_id = Some("site:source".to_owned());
        client.forwarding_identity = Some(forwarding);
        let selectors: ProductSelectionInputs = serde_json::from_value(serde_json::json!([
            {
                "target": {"kind": "root"},
                "selection": {
                    "declaration_id": "authoring-runtime",
                    "witness_hash": "ab".repeat(32),
                    "witness_source": {"kind": "local_capture"},
                    "qualification_hash": null, "remote_testimony": null
                }
            },
            {
                "target": {"kind": "content_dependency", "binding": "environment"},
                "selection": {
                    "declaration_id": "authoring-tools",
                    "witness_hash": "cd".repeat(32),
                    "witness_source": {"kind": "local_capture"},
                    "qualification_hash": "ef".repeat(32), "remote_testimony": null
                }
            }
        ]))
        .unwrap();
        let bound_owner: ryeos_state::principal_id::PrincipalId =
            format!("pid:v1:{}", "e".repeat(64)).parse().unwrap();
        for (response, launch_id) in [
            (ExecutionResponse::Wait, None),
            (
                ExecutionResponse::Accepted,
                Some("L-0123456789abcdef0123456789abcdef"),
            ),
        ] {
            let policy = ExecutionPolicy::projectless(response);
            let result = client
                .execute(
                    "tool:fixture/verify",
                    &BTreeMap::new(),
                    &selectors,
                    None,
                    &serde_json::json!({}),
                    &policy,
                    launch_id,
                    Some(&bound_owner),
                )
                .await
                .unwrap();
            // Decode the real signed request using the destination's existing
            // contract, not a second test-only selector transport model.
            let request: crate::routes::response_modes::execute_mode::ExecuteRequest =
                serde_json::from_value(result["request"].clone()).unwrap();
            assert_eq!(request.product_selections, selectors);
            assert_eq!(
                request.required_origin_site_id.as_deref(),
                Some("site:source")
            );
            assert_eq!(request.launch_id.as_deref(), launch_id);
            assert_eq!(request.execution_policy, policy);
            assert_eq!(request.expected_owner.as_ref(), Some(&bound_owner));
        }
        server.abort();
    }

    #[tokio::test]
    async fn exact_remote_call_timeouts_cancel_a_never_finishing_peer() {
        async fn never_finishes() -> axum::Json<Value> {
            std::future::pending::<axum::Json<Value>>().await
        }

        let app = axum::Router::new()
            .route("/execute", axum::routing::post(never_finishes))
            .route("/execute/launch", axum::routing::post(never_finishes))
            .route("/objects/get", axum::routing::post(never_finishes))
            .route("/objects/closure/get", axum::routing::post(never_finishes));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let directory = tempfile::tempdir().unwrap();
        let identity =
            Arc::new(NodeIdentity::create(&directory.path().join("remote-timeout.pem")).unwrap());
        let client = RemoteClient::new(&format!("http://{address}"), "fp:peer", identity);
        let timeout = lillux::time::Duration::from_millis(50);

        let execute_error = client
            .execute_service_result_with_total_timeout(
                "service:test/never-finishes",
                &BTreeMap::new(),
                None,
                &serde_json::json!({}),
                &ryeos_app::execution_policy::ExecutionPolicy::projectless(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                ),
                timeout,
                None,
            )
            .await
            .unwrap_err();
        assert!(execute_error.to_string().contains("exceeded total timeout"));

        let accepted_error = client
            .execute_accepted_with_total_timeout(
                "graph:test/never-finishes",
                &BTreeMap::new(),
                &[],
                Some("/target"),
                &serde_json::json!({}),
                &ryeos_app::execution_policy::ExecutionPolicy::projectless(
                    ryeos_app::execution_policy::ExecutionResponse::Accepted,
                ),
                "L-0123456789abcdef0123456789abcdef",
                timeout,
                None,
            )
            .await
            .unwrap_err();
        assert!(
            accepted_error
                .to_string()
                .contains("exceeded total timeout")
        );

        let object_error = client
            .objects_get_with_total_timeout(&test_read_root(), &["b".repeat(64)], &[], timeout)
            .await
            .unwrap_err();
        assert!(object_error.to_string().contains("exceeded total timeout"));

        let closure_error = client
            .objects_closure_get_with_total_timeout(
                &test_read_root(),
                &["a".repeat(64)],
                NodeAdmittedObjectsClosureRequestOptions::admit(
                    ObjectsClosureRequestOptions::default(),
                    &test_object_closure_policy(),
                )
                .unwrap(),
                timeout,
            )
            .await
            .unwrap_err();
        assert!(closure_error.to_string().contains("exceeded total timeout"));
        server.abort();
    }

    fn test_read_root() -> ReadRoot {
        ReadRoot::ProjectHead {
            project: ryeos_state::project_identity::PushedProject::NoProject,
            expected_owner: None,
        }
    }

    #[test]
    fn default_json_bound_admits_a_maximum_inline_object_and_envelope() {
        let inline = usize::try_from(crate::handlers::objects_get::MAX_INLINE_OBJECT_BYTES)
            .expect("inline object limit fits usize");
        assert!(DEFAULT_JSON_RESPONSE_MAX_BYTES >= inline.saturating_mul(2));
    }

    fn public_key_response(seed: u8) -> PublicKeyResponse {
        let signing_key = lillux::crypto::SigningKey::from_bytes(&[seed; 32]);
        let verifying_key = signing_key.verifying_key();
        let fingerprint = lillux::crypto::fingerprint(&verifying_key);
        PublicKeyResponse {
            principal_id: format!("fp:{fingerprint}"),
            fingerprint,
            signing_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(verifying_key.as_bytes())
            ),
            vault_fingerprint: "sha256:vault".into(),
            site_id: "site:test".into(),
        }
    }

    #[test]
    fn public_key_response_validates_identity_binding() {
        let response = public_key_response(7);
        let key = response.validate_identity_binding().unwrap();
        assert_eq!(lillux::crypto::fingerprint(&key), response.fingerprint);
    }

    #[test]
    fn public_key_response_rejects_mismatched_fingerprint() {
        let mut response = public_key_response(7);
        response.fingerprint = "00".repeat(32);
        assert!(response.validate_identity_binding().is_err());
    }

    #[test]
    fn public_key_response_rejects_mismatched_principal() {
        let mut response = public_key_response(7);
        response.principal_id = format!("fp:{}", "00".repeat(32));
        assert!(response.validate_identity_binding().is_err());
    }

    #[test]
    fn forwarded_request_is_cosigned_by_source_node() {
        let directory = tempfile::tempdir().unwrap();
        let operator =
            Arc::new(NodeIdentity::create(&directory.path().join("operator.pem")).unwrap());
        let forwarding =
            Arc::new(NodeIdentity::create(&directory.path().join("forwarding-node.pem")).unwrap());
        let mut client = RemoteClient::new("https://target.invalid", "fp:target", operator);
        client.required_forwarding_origin_site_id = Some("site:source".to_string());
        client.forwarding_identity = Some(forwarding.clone());

        let headers = client
            .sign_request("POST", "/execute", br#"{"item_ref":"test"}"#)
            .unwrap();
        let proof = headers
            .forwarding
            .as_ref()
            .expect("forwarded request must carry forwarding proof");
        assert_eq!(proof.key_id, forwarding.principal_id());
        assert_eq!(proof.site_id, "site:source");
        let content_hash = crate::auth::forwarding_request_content_hash(
            "POST",
            "/execute",
            &lillux::cas::sha256_hex(br#"{"item_ref":"test"}"#),
            &headers.timestamp,
            &headers.nonce,
            "fp:target",
            &headers.key_id,
            &headers.signature,
            &proof.key_id,
            &proof.site_id,
        );
        let signature_bytes = base64::engine::general_purpose::STANDARD
            .decode(&proof.signature)
            .unwrap();
        let signature = lillux::crypto::Signature::from_slice(&signature_bytes).unwrap();
        lillux::crypto::Verifier::verify(
            forwarding.verifying_key(),
            content_hash.as_bytes(),
            &signature,
        )
        .expect("source-node proof must cover the exact primary request authorization");
    }

    #[test]
    fn accepted_remote_execution_uses_retained_launch_endpoint_only() {
        use ryeos_app::execution_policy::ExecutionResponse;

        let launch_id = format!("L-{}", "ab".repeat(16));
        assert_eq!(
            remote_execute_path(&ExecutionResponse::Accepted, Some(&launch_id)).unwrap(),
            "/execute/launch"
        );
        assert!(remote_execute_path(&ExecutionResponse::Accepted, None).is_err());
        assert!(
            remote_execute_path(&ExecutionResponse::Accepted, Some("L-not-canonical")).is_err()
        );
        assert!(remote_execute_path(&ExecutionResponse::Wait, Some(&launch_id)).is_err());
        assert_eq!(
            remote_execute_path(&ExecutionResponse::Wait, None).unwrap(),
            "/execute"
        );
    }

    #[test]
    fn accepted_remote_response_binds_status_coordinate_and_thread() {
        let launch_id = format!("L-{}", "ab".repeat(16));
        let valid = serde_json::json!({
            "status": "accepted",
            "launch_id": launch_id,
            "thread_id": "T-remote-session"
        });
        validate_remote_execute_response(&valid, Some(&launch_id)).unwrap();

        for invalid in [
            serde_json::json!({
                "status": "completed",
                "launch_id": launch_id,
                "thread_id": "T-remote-session"
            }),
            serde_json::json!({
                "status": "accepted",
                "launch_id": format!("L-{}", "cd".repeat(16)),
                "thread_id": "T-remote-session"
            }),
            serde_json::json!({
                "status": "accepted",
                "launch_id": launch_id,
                "thread_id": "not-canonical"
            }),
        ] {
            assert!(validate_remote_execute_response(&invalid, Some(&launch_id)).is_err());
        }
    }

    #[test]
    fn wait_service_result_unwraps_only_a_completed_execution_envelope() {
        let result = serde_json::json!({"receipt": "ok"});
        let envelope = serde_json::json!({
            "thread": {
                "thread_id": "svc-1787790000000-deadbeef",
                "status": "completed"
            },
            "result": result
        });
        assert_eq!(extract_remote_wait_result(envelope).unwrap(), result);

        for invalid in [
            serde_json::json!({
                "thread": {"thread_id": "svc-1787790000000-deadbeef", "status": "running"},
                "result": {}
            }),
            serde_json::json!({
                "thread": {"thread_id": "not-canonical", "status": "completed"},
                "result": {}
            }),
            serde_json::json!({
                "thread": {"thread_id": "svc-1787790000000-deadbeef", "status": "completed"},
                "result": {},
                "unexpected": true
            }),
        ] {
            assert!(extract_remote_wait_result(invalid).is_err());
        }
    }

    #[test]
    fn chunk_typed_hashes_respects_body_budget() {
        let hashes: Vec<String> = (0..100).map(|i| format!("{:064x}", i)).collect();
        let chunks = chunk_typed_hashes_for_body_budget(&hashes, 512);

        assert!(chunks.len() > 1);
        assert_eq!(chunks.iter().map(Vec::len).sum::<usize>(), hashes.len());
        for chunk in chunks {
            assert!(typed_hashes_request_body_size(&chunk, &[]) <= 512);
        }
    }

    #[test]
    fn chunk_typed_hashes_caps_entry_count() {
        let hashes: Vec<String> = (0..(HASH_REQUEST_MAX_ENTRIES + 1))
            .map(|i| format!("{:064x}", i))
            .collect();
        let chunks = chunk_typed_hashes_for_body_budget(&hashes, usize::MAX);

        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), HASH_REQUEST_MAX_ENTRIES);
        assert_eq!(chunks[1].len(), 1);
    }

    #[test]
    fn objects_has_response_must_partition_request() {
        let a = "11".repeat(32);
        let b = "22".repeat(32);
        ObjectsHasResponse {
            found_object_hashes: vec![a.clone()],
            missing_object_hashes: vec![b.clone()],
            ..Default::default()
        }
        .validate_against_request(&[a.clone(), b.clone()], &[])
        .unwrap();

        assert!(
            ObjectsHasResponse {
                found_object_hashes: vec![a.clone()],
                ..Default::default()
            }
            .validate_against_request(&[a.clone(), b.clone()], &[])
            .is_err()
        );

        assert!(
            ObjectsHasResponse {
                found_blob_hashes: vec![a.clone()],
                missing_blob_hashes: vec![a.clone()],
                ..Default::default()
            }
            .validate_against_request(&[], &[a, b])
            .is_err()
        );
    }

    #[test]
    fn closure_describe_response_validates_requested_roots() {
        let root = "11".repeat(32);
        let other = "22".repeat(32);
        let response: ObjectsClosureDescribeResponse = serde_json::from_value(serde_json::json!({
            "roots": [root.clone()],
            "complete": true,
            "object_hashes": [root.clone()],
            "blob_hashes": [],
            "missing_objects": [],
            "missing_blobs": [],
            "malformed_objects": [],
            "unsupported_objects": []
        }))
        .unwrap();
        response
            .validate_against_request(std::slice::from_ref(&root))
            .unwrap();
        assert!(response.validate_against_request(&[other]).is_err());

        let response: ObjectsClosureDescribeResponse = serde_json::from_value(serde_json::json!({
            "roots": [root.clone()],
            "complete": true,
            "object_hashes": [],
            "blob_hashes": [],
            "missing_objects": [],
            "missing_blobs": [],
            "malformed_objects": [],
            "unsupported_objects": []
        }))
        .unwrap();
        assert!(response.validate_against_request(&[root]).is_err());
    }

    #[test]
    fn admission_attestations_response_validates_subject_and_policy() {
        let subject = "11".repeat(32);
        let signature = base64::engine::general_purpose::STANDARD.encode([0_u8; 64]);
        let attestation_value = serde_json::json!({
            "schema": 1,
            "kind": "attestation",
            "subject_hash": subject,
            "policy": "local-node-v1",
            "claim": "accepted",
            "issuer": format!("fp:{}", "44".repeat(32)),
            "issued_at": "2026-05-30T00:00:00Z",
            "expires_at": null,
            "evidence": {},
            "signature": signature,
        });
        let attestation = lillux::sha256_hex(
            lillux::canonical_json(&attestation_value)
                .unwrap()
                .as_bytes(),
        );
        let response: AdmissionAttestationsForSubjectResponse =
            serde_json::from_value(serde_json::json!({
                "subject_hash": subject,
                "policy": "local-node-v1",
                "attestations": [{
                    "attestation_hash": attestation,
                    "subject_hash": "11".repeat(32),
                    "policy": "local-node-v1",
                    "claim": "accepted",
                    "issuer": format!("fp:{}", "44".repeat(32)),
                    "issued_at": "2026-05-30T00:00:00Z",
                    "expires_at": null,
                    "head_ref_path": "admissions/local-node-v1/subject/head",
                    "indexed_at": "2026-05-30T00:00:01Z",
                    "state": "accepted",
                    "attestation": attestation_value,
                }]
            }))
            .unwrap();
        response
            .validate_against_request(&"11".repeat(32), Some("local-node-v1"))
            .unwrap();
        assert!(
            response
                .validate_against_request(&"33".repeat(32), Some("local-node-v1"))
                .is_err()
        );
        assert!(
            response
                .validate_against_request(&"11".repeat(32), Some("other"))
                .is_err()
        );
    }

    #[test]
    fn sync_jobs_list_response_validates_state_filter() {
        let response: SyncJobsListResponse = serde_json::from_value(serde_json::json!({
            "jobs": [{
                "job_id": "job-a",
                "operation_type": "mirror_pull",
                "peer": "node-a",
                "state": "running",
                "phase": "fetching",
                "roots": ["11".repeat(32)],
                "heads": [],
                "uploaded_hashes": [],
                "fetched_hashes": ["22".repeat(32)],
                "attempt_count": 1,
                "max_attempts": 3,
                "last_error": null,
                "result": null,
                "created_at": "2026-05-30T00:00:00Z",
                "updated_at": "2026-05-30T00:00:01Z",
                "finished_at": null
            }]
        }))
        .unwrap();

        response.validate(Some("running")).unwrap();
        assert!(response.validate(Some("completed")).is_err());
    }

    #[test]
    fn federation_capabilities_response_validates_core_contract() {
        let response: FederationCapabilitiesResponse = serde_json::from_value(serde_json::json!({
            "protocol": {
                "name": "ryeos-distributed-substrate",
                "versions": [2],
                "preferred_version": 2
            },
            "identity": {
                "principal_id": "principal:node",
                "fingerprint": "fp:node",
                "site_id": "site:node"
            },
            "object_kinds": ["chain_state", "attestation"],
            "services": {
                "objects": {"closure_describe": true},
                "admission": {"submit": true}
            },
            "limits": {
                "max_objects_per_closure": 4096
            }
        }))
        .unwrap();
        response.validate().unwrap();

        let response: FederationCapabilitiesResponse = serde_json::from_value(serde_json::json!({
            "protocol": {
                "name": "ryeos-distributed-substrate",
                "versions": [1],
                "preferred_version": 1
            },
            "identity": {
                "principal_id": "principal:node",
                "fingerprint": "fp:node",
                "site_id": "site:node"
            },
            "object_kinds": ["attestation"],
            "services": {"objects": {}, "admission": {}},
            "limits": {"max_objects_per_closure": 4096}
        }))
        .unwrap();
        assert!(response.validate().is_err());
    }

    #[test]
    fn federation_heads_list_response_validates_prefix_and_hashes() {
        let response: FederationHeadsListResponse = serde_json::from_value(serde_json::json!({
            "prefix": "admissions",
            "limit": 10,
            "truncated": false,
            "heads": [{
                "namespace": "admissions/policy-a",
                "name": "subject-a",
                "ref_path": "admissions/policy-a/subject-a/head",
                "target_hash": "11".repeat(32),
                "signer": "aa".repeat(32),
                "updated_at": "2026-05-30T00:00:01Z",
                "signed_ref": {
                    "schema": 1,
                    "kind": "signed_ref",
                    "ref_path": "admissions/policy-a/subject-a/head",
                    "target_hash": "11".repeat(32),
                    "updated_at": "2026-05-30T00:00:01Z",
                    "signer": "aa".repeat(32),
                    "signature": "sig"
                }
            }]
        }))
        .unwrap();
        response.validate("admissions").unwrap();
        assert!(response.validate("collections").is_err());

        let response: FederationHeadsListResponse = serde_json::from_value(serde_json::json!({
            "prefix": "admissions",
            "limit": 10,
            "truncated": false,
            "heads": [{
                "namespace": "admissions/policy-a",
                "name": "subject-a",
                "ref_path": "admissions/policy-a/subject-a/head",
                "target_hash": "AA".repeat(32),
                "signer": "aa".repeat(32),
                "updated_at": "2026-05-30T00:00:01Z",
                "signed_ref": {
                    "schema": 1,
                    "kind": "signed_ref",
                    "ref_path": "admissions/policy-a/subject-a/head",
                    "target_hash": "AA".repeat(32),
                    "updated_at": "2026-05-30T00:00:01Z",
                    "signer": "aa".repeat(32),
                    "signature": "sig"
                }
            }]
        }))
        .unwrap();
        assert!(response.validate("admissions").is_err());
    }

    #[test]
    fn sync_jobs_inspect_response_validates_requested_id() {
        let response: SyncJobsInspectResponse = serde_json::from_value(serde_json::json!({
            "status": "found",
            "job": {
                "job_id": "job-a",
                "operation_type": "mirror_pull",
                "peer": null,
                "state": "completed",
                "phase": "done",
                "roots": [],
                "heads": ["33".repeat(32)],
                "uploaded_hashes": [],
                "fetched_hashes": [],
                "attempt_count": 1,
                "max_attempts": 3,
                "last_error": null,
                "result": {"ok": true},
                "created_at": "2026-05-30T00:00:00Z",
                "updated_at": "2026-05-30T00:00:01Z",
                "finished_at": "2026-05-30T00:00:01Z"
            },
            "attempt_retention": {
                "mode": "complete",
                "cumulative_count": 1,
                "retained_count": 1,
                "terminal_row_limit": null
            },
            "attempts": [{
                "attempt_id": "attempt-a",
                "job_id": "job-a",
                "attempt_number": 1,
                "worker_id": "worker-a",
                "state": "completed",
                "phase": "done",
                "started_at": "2026-05-30T00:00:00Z",
                "updated_at": "2026-05-30T00:00:01Z",
                "finished_at": "2026-05-30T00:00:01Z",
                "error": null,
                "result": {"ok": true}
            }]
        }))
        .unwrap();

        response.validate_against_request("job-a").unwrap();
        assert!(response.validate_against_request("job-b").is_err());

        let mismatched_attempt: SyncJobsInspectResponse =
            serde_json::from_value(serde_json::json!({
                "status": "found",
                "job": {
                    "job_id": "job-a",
                    "operation_type": "mirror_pull",
                    "peer": null,
                    "state": "completed",
                    "phase": "done",
                    "roots": [],
                    "heads": [],
                    "uploaded_hashes": [],
                    "fetched_hashes": [],
                    "attempt_count": 1,
                    "max_attempts": 3,
                    "last_error": null,
                    "result": null,
                    "created_at": "2026-05-30T00:00:00Z",
                    "updated_at": "2026-05-30T00:00:01Z",
                    "finished_at": "2026-05-30T00:00:01Z"
                },
                "attempt_retention": {
                    "mode": "complete",
                    "cumulative_count": 1,
                    "retained_count": 1,
                    "terminal_row_limit": null
                },
                "attempts": [{
                    "attempt_id": "attempt-b",
                    "job_id": "job-b",
                    "attempt_number": 1,
                    "worker_id": null,
                    "state": "completed",
                    "phase": "done",
                    "started_at": "2026-05-30T00:00:00Z",
                    "updated_at": "2026-05-30T00:00:01Z",
                    "finished_at": "2026-05-30T00:00:01Z",
                    "error": null,
                    "result": null
                }]
            }))
            .unwrap();
        assert!(
            mismatched_attempt
                .validate_against_request("job-a")
                .is_err()
        );
    }

    #[test]
    fn sync_jobs_inspect_response_validates_unbounded_retained_suffix() {
        let attempts = (37_u64..=100)
            .map(|attempt_number| {
                serde_json::json!({
                    "attempt_id": format!("attempt-{attempt_number}"),
                    "job_id": "job-unbounded",
                    "attempt_number": attempt_number,
                    "worker_id": null,
                    "state": "failed",
                    "phase": "peer_contact",
                    "started_at": "2026-05-30T00:00:00Z",
                    "updated_at": "2026-05-30T00:00:01Z",
                    "finished_at": "2026-05-30T00:00:01Z",
                    "error": "peer unavailable",
                    "result": null
                })
            })
            .collect::<Vec<_>>();
        let mut value = serde_json::json!({
            "status": "found",
            "job": {
                "job_id": "job-unbounded",
                "operation_type": "worker_session_handoff",
                "peer": "target",
                "state": "retryable",
                "phase": "peer_contact",
                "roots": [],
                "heads": [],
                "uploaded_hashes": [],
                "fetched_hashes": [],
                "attempt_count": 100,
                "max_attempts": 0,
                "last_error": "peer unavailable",
                "result": null,
                "created_at": "2026-05-30T00:00:00Z",
                "updated_at": "2026-05-30T00:00:01Z",
                "finished_at": null
            },
            "attempt_retention": {
                "mode": "bounded_terminal_suffix",
                "cumulative_count": 100,
                "retained_count": 64,
                "terminal_row_limit": 64
            },
            "attempts": attempts
        });
        let response: SyncJobsInspectResponse = serde_json::from_value(value.clone()).unwrap();
        response.validate_against_request("job-unbounded").unwrap();

        let mut with_running_reservation = value.clone();
        with_running_reservation["job"]["attempt_count"] = serde_json::json!(101);
        with_running_reservation["attempt_retention"]["cumulative_count"] = serde_json::json!(101);
        with_running_reservation["attempt_retention"]["retained_count"] = serde_json::json!(65);
        with_running_reservation["attempts"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "attempt_id": "attempt-101",
                "job_id": "job-unbounded",
                "attempt_number": 101,
                "worker_id": "recovery-worker",
                "state": "running",
                "phase": "peer_contact",
                "started_at": "2026-05-30T00:00:02Z",
                "updated_at": "2026-05-30T00:00:02Z",
                "finished_at": null,
                "error": null,
                "result": null
            }));
        let response: SyncJobsInspectResponse =
            serde_json::from_value(with_running_reservation).unwrap();
        response.validate_against_request("job-unbounded").unwrap();

        let mut too_short = value.clone();
        too_short["attempts"].as_array_mut().unwrap().remove(0);
        too_short["attempt_retention"]["retained_count"] = serde_json::json!(63);
        let invalid: SyncJobsInspectResponse = serde_json::from_value(too_short).unwrap();
        assert!(invalid.validate_against_request("job-unbounded").is_err());

        let mut too_many_terminal_rows = value.clone();
        let mut extra = too_many_terminal_rows["attempts"][0].clone();
        extra["attempt_id"] = serde_json::json!("attempt-36");
        extra["attempt_number"] = serde_json::json!(36);
        too_many_terminal_rows["attempts"]
            .as_array_mut()
            .unwrap()
            .insert(0, extra);
        too_many_terminal_rows["attempt_retention"]["retained_count"] = serde_json::json!(65);
        let invalid: SyncJobsInspectResponse =
            serde_json::from_value(too_many_terminal_rows).unwrap();
        assert!(invalid.validate_against_request("job-unbounded").is_err());

        value["attempts"][0]["attempt_number"] = serde_json::json!(36);
        let invalid: SyncJobsInspectResponse = serde_json::from_value(value).unwrap();
        assert!(invalid.validate_against_request("job-unbounded").is_err());
    }

    #[test]
    fn sync_job_remote_record_rejects_uppercase_hashes() {
        let response: SyncJobsListResponse = serde_json::from_value(serde_json::json!({
            "jobs": [{
                "job_id": "job-a",
                "operation_type": "mirror_pull",
                "peer": null,
                "state": "running",
                "phase": "fetching",
                "roots": ["AA".repeat(32)],
                "heads": [],
                "uploaded_hashes": [],
                "fetched_hashes": [],
                "attempt_count": 1,
                "max_attempts": 3,
                "last_error": null,
                "result": null,
                "created_at": "2026-05-30T00:00:00Z",
                "updated_at": "2026-05-30T00:00:01Z",
                "finished_at": null
            }]
        }))
        .unwrap();

        assert!(response.validate(Some("running")).is_err());
    }

    #[test]
    fn authenticated_remote_http_status_is_preserved_at_handler_boundary() {
        let error = anyhow::Error::new(RemoteHttpError {
            method: "POST",
            url: "https://target.invalid/execute".to_owned(),
            status: reqwest::StatusCode::BAD_REQUEST,
            body: serde_json::json!({
                "code":"bad_request",
                "error":"target admission refused",
                "retryable":false,
            })
            .to_string(),
        });
        match map_remote_call_error(error, "target preflight") {
            crate::handler_error::HandlerError::Structured { code, status, body } => {
                assert_eq!(code, "remote_http_error");
                assert_eq!(status, 400);
                assert_eq!(body["remote"]["status"], 400);
                assert_eq!(body["remote"]["body"]["code"], "bad_request");
                assert_eq!(body["retryable"], false);
            }
            other => panic!("unexpected mapped error: {other:?}"),
        }
    }

    fn wrapped_retryable(status: reqwest::StatusCode, body: serde_json::Value) -> Value {
        let error = anyhow::Error::new(RemoteHttpError {
            method: "POST",
            url: "https://target.invalid/execute/launch".to_owned(),
            status,
            body: body.to_string(),
        });
        match map_remote_call_error(error, "target launch") {
            crate::handler_error::HandlerError::Structured { body, .. } => {
                body["retryable"].clone()
            }
            other => panic!("unexpected mapped error: {other:?}"),
        }
    }

    #[test]
    fn wrapper_retryable_follows_the_remote_body_when_it_says() {
        let server = reqwest::StatusCode::INTERNAL_SERVER_ERROR;
        let client = reqwest::StatusCode::CONFLICT;
        assert_eq!(
            wrapped_retryable(server, serde_json::json!({"code":"x","retryable":false})),
            false
        );
        assert_eq!(
            wrapped_retryable(client, serde_json::json!({"code":"x","retryable":true})),
            true
        );
        assert_eq!(
            wrapped_retryable(
                reqwest::StatusCode::FORBIDDEN,
                serde_json::json!({"code":"qualification_policy_denied","retryable":false})
            ),
            false
        );
        // A body that does not say falls back to the status class.
        assert_eq!(
            wrapped_retryable(server, serde_json::json!({"code":"x"})),
            true
        );
        assert_eq!(
            wrapped_retryable(client, serde_json::json!({"code":"x"})),
            false
        );
    }

    #[test]
    fn closure_transport_enforces_the_exact_signed_response_budget() {
        let policy = test_object_closure_policy();
        let default = NodeAdmittedObjectsClosureRequestOptions::admit(
            ObjectsClosureRequestOptions::default(),
            &policy,
        )
        .unwrap();
        assert_eq!(
            closure_response_limit(&default).unwrap(),
            usize::try_from(policy.max_response_bytes).unwrap()
        );

        let explicit = NodeAdmittedObjectsClosureRequestOptions::admit(
            ObjectsClosureRequestOptions {
                max_response_bytes: Some(192 * 1024 * 1024),
                ..ObjectsClosureRequestOptions::default()
            },
            &policy,
        )
        .unwrap();
        assert_eq!(
            closure_response_limit(&explicit).unwrap(),
            192 * 1024 * 1024
        );

        let excessive = ObjectsClosureRequestOptions {
            max_response_bytes: Some(
                ryeos_state::object_closure::REMOTE_CLOSURE_MAX_RESPONSE_BYTES + 1,
            ),
            ..ObjectsClosureRequestOptions::default()
        };
        assert!(NodeAdmittedObjectsClosureRequestOptions::admit(excessive, &policy).is_err());
    }

    fn test_object_closure_policy()
    -> ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy {
        ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy {
            schema: 1,
            max_roots: 256,
            max_objects: 32_768,
            max_blobs: 32_768,
            max_object_bytes: 32 * 1024 * 1024,
            max_total_object_bytes: 64 * 1024 * 1024,
            max_blob_bytes: 128 * 1024 * 1024,
            max_total_blob_bytes: 128 * 1024 * 1024,
            max_response_bytes: 256 * 1024 * 1024,
            max_links_per_object: 100_000,
            local_verification: None,
        }
    }

    fn closure_test_object(payload: Value) -> (String, Value, String) {
        let value = serde_json::json!({
            "schema": 1,
            "kind": "thread_event",
            "chain_root_id": "T-closure-test",
            "chain_seq": 1,
            "thread_id": "T-closure-test",
            "thread_seq": 1,
            "event_type": "test",
            "durability": "durable",
            "ts": "2026-09-03T00:00:00Z",
            "prev_chain_event_hash": null,
            "prev_thread_event_hash": null,
            "payload": payload,
        });
        let canonical = lillux::canonical_json(&value).unwrap();
        let hash = lillux::sha256_hex(canonical.as_bytes());
        (hash, value, canonical)
    }

    #[test]
    fn supplemental_object_reservation_is_exact_and_preserves_original_limits() {
        let (_, _, canonical) = closure_test_object(serde_json::json!({}));
        let entry = ryeos_state::sync::SyncEntry {
            hash: lillux::sha256_hex(canonical.as_bytes()),
            is_blob: false,
            data: canonical.into_bytes(),
        };
        let mut policy = test_object_closure_policy();
        policy.max_objects = 2;
        policy.max_object_bytes = u64::try_from(entry.data.len()).unwrap();
        policy.max_total_object_bytes = u64::try_from(entry.data.len()).unwrap() + 7;
        let admitted = NodeAdmittedObjectsClosureRequestOptions::admit(
            ObjectsClosureRequestOptions::default(),
            &policy,
        )
        .unwrap();
        let reserved = admitted.reserving_supplemental_entry(&entry).unwrap();
        assert_eq!(reserved.limits.max_objects, 1);
        assert_eq!(reserved.limits.max_total_object_bytes, 7);
        assert_eq!(admitted.limits.max_objects, 2);
        assert_eq!(
            admitted.limits.max_total_object_bytes,
            u64::try_from(entry.data.len()).unwrap() + 7
        );
    }

    #[test]
    fn supplemental_reservation_refuses_invalid_or_exhausting_entries() {
        let (_, _, canonical) = closure_test_object(serde_json::json!({}));
        let valid = ryeos_state::sync::SyncEntry {
            hash: lillux::sha256_hex(canonical.as_bytes()),
            is_blob: false,
            data: canonical.into_bytes(),
        };
        let mut policy = test_object_closure_policy();
        policy.max_objects = 1;
        policy.max_object_bytes = u64::try_from(valid.data.len()).unwrap();
        policy.max_total_object_bytes = u64::try_from(valid.data.len()).unwrap();
        let admitted = NodeAdmittedObjectsClosureRequestOptions::admit(
            ObjectsClosureRequestOptions::default(),
            &policy,
        )
        .unwrap();
        assert!(admitted.reserving_supplemental_entry(&valid).is_err());

        let unsupported = lillux::canonical_json(&serde_json::json!({
            "kind": "not_a_registered_object",
        }))
        .unwrap();
        let unsupported = ryeos_state::sync::SyncEntry {
            hash: lillux::sha256_hex(unsupported.as_bytes()),
            is_blob: false,
            data: unsupported.into_bytes(),
        };
        assert!(admitted.reserving_supplemental_entry(&unsupported).is_err());

        let mut invalid_identity = valid;
        invalid_identity.hash.make_ascii_uppercase();
        assert!(
            NodeAdmittedObjectsClosureRequestOptions::admit(
                ObjectsClosureRequestOptions::default(),
                &test_object_closure_policy(),
            )
            .unwrap()
            .reserving_supplemental_entry(&invalid_identity)
            .is_err()
        );
    }

    #[test]
    fn closure_response_rejects_duplicate_entries_before_import() {
        let options = NodeAdmittedObjectsClosureRequestOptions::admit(
            ObjectsClosureRequestOptions::default(),
            &test_object_closure_policy(),
        )
        .unwrap();
        let (hash, value, canonical) = closure_test_object(serde_json::json!({}));
        let canonical_len = canonical.len();
        let entry = CasEntry {
            hash: hash.clone(),
            kind: "object".to_string(),
            data: None,
            value: Some(value),
            value_bytes: Some(canonical.into_bytes()),
        };
        let response = ObjectsClosureGetResponse {
            closure: ObjectsClosureSummary {
                roots: vec![hash.clone()],
                complete: true,
                object_hashes: vec![hash.clone()],
                ..ObjectsClosureSummary::default()
            },
            object_bytes: u64::try_from(canonical_len * 2).unwrap(),
            blob_bytes: 0,
            entries: vec![entry.clone(), entry],
        };
        assert!(
            response
                .validate_against_request(&[hash], &options)
                .is_err()
        );
    }

    #[test]
    fn raw_object_decode_rejects_duplicate_kind_before_capsule_materialization() {
        let raw = serde_json::value::RawValue::from_string(
            r#"{"kind":"example","kind":"admitted_launch_capsule"}"#.to_owned(),
        )
        .unwrap();
        let error = decode_raw_object_value(&"00".repeat(32), &raw).unwrap_err();
        assert!(error.to_string().contains("unambiguous kind"));
    }

    #[test]
    fn objects_get_raw_envelope_rejects_duplicate_before_object_decode() {
        let hash = "11".repeat(32);
        let body = serde_json::json!({
            "entries": [
                {"hash": hash, "kind": "object", "value": {"kind":"not-addressed"}},
                {"hash": hash, "kind": "object", "value": {"kind":"not-addressed"}}
            ]
        });
        let requested = vec![hash.clone(), "22".repeat(32)];
        let error =
            parse_raw_objects_get_response(&serde_json::to_vec(&body).unwrap(), &requested, &[])
                .unwrap_err();
        assert!(error.to_string().contains("unexpected or duplicate object"));
        assert!(!error.to_string().contains("content address"));
    }

    #[test]
    fn objects_get_raw_envelope_rejects_unrequested_value_before_decode() {
        let requested = "11".repeat(32);
        let returned = "22".repeat(32);
        let body = serde_json::json!({
            "entries": [{
                "hash": returned,
                "kind": "object",
                "value": {"kind":"not-addressed", "padding":"x".repeat(4096)}
            }]
        });
        let error =
            parse_raw_objects_get_response(&serde_json::to_vec(&body).unwrap(), &[requested], &[])
                .unwrap_err();
        assert!(error.to_string().contains("unexpected or duplicate object"));
        assert!(!error.to_string().contains("content address"));
    }

    #[test]
    fn objects_get_raw_envelope_rejects_excess_count_before_object_decode() {
        let first = "11".repeat(32);
        let second = "22".repeat(32);
        let body = serde_json::json!({
            "entries": [
                {"hash": first, "kind":"object", "value":{"kind":"wrong-hash"}},
                {"hash": second, "kind":"object", "value":{"kind":"wrong-hash"}}
            ]
        });
        let error = parse_raw_objects_get_response(
            &serde_json::to_vec(&body).unwrap(),
            &["33".repeat(32)],
            &[],
        )
        .unwrap_err();
        assert!(error.to_string().contains("more entries than requested"));
        assert!(!error.to_string().contains("content address"));
    }

    #[test]
    fn closure_raw_envelope_rejects_duplicate_before_object_decode() {
        let hash = "33".repeat(32);
        let options = NodeAdmittedObjectsClosureRequestOptions::admit(
            ObjectsClosureRequestOptions::default(),
            &test_object_closure_policy(),
        )
        .unwrap();
        let body = serde_json::json!({
            "closure": {
                "roots": [hash],
                "complete": true,
                "object_hashes": [hash, "44".repeat(32)],
                "blob_hashes": [],
                "large_object_hashes": [],
                "missing_objects": [],
                "missing_blobs": [],
                "malformed_objects": [],
                "unsupported_objects": []
            },
            "object_bytes": 0,
            "blob_bytes": 0,
            "entries": [
                {"hash": hash, "kind":"object", "value":{"kind":"wrong-hash"}},
                {"hash": hash, "kind":"object", "value":{"kind":"wrong-hash"}}
            ]
        });
        let requested_roots = vec![hash];
        let error = parse_raw_objects_closure_get(
            &serde_json::to_vec(&body).unwrap(),
            &requested_roots,
            &options,
        )
        .unwrap_err();
        assert!(error.to_string().contains("duplicate"));
        assert!(!error.to_string().contains("content address"));
    }

    #[test]
    fn closure_raw_envelope_rejects_oversized_blob_before_string_decode() {
        // Closure roots are objects; the oversized blob is one of the root's
        // dependencies, advertised but not returned as an object entry.
        let root = "55".repeat(32);
        let blob = "66".repeat(32);
        let mut policy = test_object_closure_policy();
        policy.max_blobs = 1;
        policy.max_blob_bytes = 3;
        policy.max_total_blob_bytes = 3;
        let options = NodeAdmittedObjectsClosureRequestOptions::admit(
            ObjectsClosureRequestOptions::default(),
            &policy,
        )
        .unwrap();
        let body = serde_json::json!({
            "closure": {
                "roots": [root],
                "complete": true,
                "object_hashes": [root],
                "blob_hashes": [blob],
                "large_object_hashes": [],
                "missing_objects": [],
                "missing_blobs": [],
                "malformed_objects": [],
                "unsupported_objects": []
            },
            "object_bytes": 0,
            "blob_bytes": 4,
            "entries": [{"hash":blob, "kind":"blob", "data":"YWJjZA=="}]
        });
        let requested_roots = vec![root];
        let error = parse_raw_objects_closure_get(
            &serde_json::to_vec(&body).unwrap(),
            &requested_roots,
            &options,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("per-blob byte limit"),
            "unexpected refusal: {error:#}"
        );
        assert!(!error.to_string().contains("invalid base64"));
    }

    #[test]
    fn closure_response_requires_current_byte_testimony() {
        let response = serde_json::json!({
            "closure": {
                "roots": [],
                "complete": true,
                "object_hashes": [],
                "blob_hashes": [],
                "large_object_hashes": [],
                "missing_objects": [],
                "missing_blobs": [],
                "malformed_objects": [],
                "unsupported_objects": []
            },
            "entries": []
        });
        assert!(serde_json::from_value::<ObjectsClosureGetResponse>(response).is_err());
    }

    #[test]
    fn closure_response_rejects_valid_hash_above_admitted_object_size() {
        let mut policy = test_object_closure_policy();
        policy.max_object_bytes = 1024;
        policy.max_total_object_bytes = 4096;
        let options = NodeAdmittedObjectsClosureRequestOptions::admit(
            ObjectsClosureRequestOptions::default(),
            &policy,
        )
        .unwrap();
        let (hash, value, canonical) =
            closure_test_object(serde_json::json!({"padding": "x".repeat(2048)}));
        let response = ObjectsClosureGetResponse {
            closure: ObjectsClosureSummary {
                roots: vec![hash.clone()],
                complete: true,
                object_hashes: vec![hash.clone()],
                ..ObjectsClosureSummary::default()
            },
            object_bytes: u64::try_from(canonical.len()).unwrap(),
            blob_bytes: 0,
            entries: vec![CasEntry {
                hash: hash.clone(),
                kind: "object".to_string(),
                data: None,
                value: Some(value),
                value_bytes: Some(canonical.clone().into_bytes()),
            }],
        };
        assert!(
            response
                .validate_against_request(&[hash], &options)
                .is_err()
        );
    }

    fn delegation_fixture() -> (
        tempfile::TempDir,
        ryeos_app::test_support::TestStateStore,
        AppState,
        super::super::config::RemoteConfig,
        lillux::crypto::SigningKey,
        crate::handler_context::HandlerContext,
    ) {
        let (tmp, store_owner, state) = crate::test_support::build_test_state();
        let user_key = lillux::crypto::SigningKey::from_bytes(&[61u8; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&user_key.verifying_key());
        let remote = super::super::config::RemoteConfig {
            name: "hosted".into(),
            url: Some("https://hosted.invalid".into()),
            reachability: super::super::config::Reachability::Outbound,
            principal_id: format!("fp:{}", "ab".repeat(32)),
            signing_key: "ed25519:unused".into(),
            site_id: "site:hosted".into(),
            vault_fingerprint: "vault".into(),
            ingest_ignore: None,
            project_bindings: std::collections::HashMap::new(),
        };
        let context = crate::handler_context::HandlerContext::new(
            format!("fp:{fingerprint}"),
            vec!["*".to_owned()],
            true,
        );
        (tmp, store_owner, state, remote, user_key, context)
    }

    fn store_delegation(
        state: &AppState,
        remote: &super::super::config::RemoteConfig,
        user_key: &lillux::crypto::SigningKey,
        not_after: u64,
    ) -> ryeos_node_runtime::remote_delegation::SignedDelegation {
        use ryeos_node_runtime::remote_delegation::{DelegationBody, DelegationParties};
        let fingerprint = lillux::signature::compute_fingerprint(&user_key.verifying_key());
        let body = DelegationBody::new(
            &format!("fp:{fingerprint}"),
            DelegationParties {
                delegate_site: state.threads.site_id(),
                delegate_node: &state.identity.principal_id(),
                audience_site: &remote.site_id,
                audience_node: &remote.principal_id,
            },
            &["ryeos.execute.service.remote/run".to_owned()],
            not_after,
        );
        let signed =
            ryeos_node_runtime::remote_delegation::SignedDelegation::sign(body, user_key).unwrap();
        ryeos_node_runtime::remote_delegation::store_delegation(
            &ryeos_engine::roots::RuntimeRoot::new(state.config.app_root.clone()).delegations_dir(),
            &remote.name,
            &signed,
            &state.identity,
            lillux::time::unix_secs_now(),
        )
        .unwrap();
        signed
    }

    fn refusal(error: anyhow::Error) -> DelegationError {
        error
            .downcast::<DelegationError>()
            .expect("typed delegation refusal")
    }

    #[test]
    fn outbound_without_delegation_is_refused_with_fix() {
        let (_tmp, _store, state, remote, _key, context) = delegation_fixture();
        let error = refusal(
            RemoteClient::from_remote_cfg_as_delegated(&state, &remote, &context)
                .err()
                .expect("no stored delegation"),
        );
        assert_eq!(error.code(), "remote_delegation_missing");
        assert!(
            error
                .to_string()
                .contains("ryeos remote delegate --remote hosted"),
            "{error}"
        );
    }

    #[test]
    fn outbound_with_expired_delegation_is_refused() {
        let (_tmp, _store, state, remote, key, context) = delegation_fixture();
        store_delegation(&state, &remote, &key, 1_000);
        let error = refusal(
            RemoteClient::from_remote_cfg_as_delegated(&state, &remote, &context)
                .err()
                .expect("expired delegation"),
        );
        assert_eq!(error.code(), "remote_delegation_expired");
        assert!(
            error
                .to_string()
                .contains("ryeos remote delegate --remote hosted"),
            "{error}"
        );
    }

    #[test]
    fn delegated_client_presents_the_delegation_and_the_cosignature() {
        let (_tmp, _store, state, remote, key, context) = delegation_fixture();
        let stored = store_delegation(&state, &remote, &key, lillux::time::unix_secs_now() + 600);
        let client = RemoteClient::from_remote_cfg_as_delegated(&state, &remote, &context).unwrap();
        assert_eq!(client.delegation_digest(), Some(stored.digest().unwrap()));
        let headers = client.sign_request("POST", "/execute", b"{}").unwrap();
        assert_eq!(headers.key_id, state.identity.principal_id());
        let proof = headers.forwarding.as_ref().expect("co-signature");
        assert_eq!(proof.key_id, headers.key_id);
        let parsed = ryeos_node_runtime::remote_delegation::SignedDelegation::from_header_value(
            headers.delegation.as_deref().expect("delegation header"),
        )
        .unwrap();
        assert_eq!(parsed, stored);
    }

    #[test]
    fn a_delegated_caller_cannot_delegate_onward() {
        let (_tmp, _store, state, remote, key, mut context) = delegation_fixture();
        store_delegation(&state, &remote, &key, lillux::time::unix_secs_now() + 600);
        context.authenticated_origin_site_id = Some("site:somewhere".to_owned());
        let error = refusal(
            RemoteClient::from_remote_cfg_as_delegated(&state, &remote, &context)
                .err()
                .expect("a forwarded caller has no delegation to this node"),
        );
        assert_eq!(error.code(), "remote_delegation_not_transitive");
    }

    #[test]
    fn a_retained_operation_refuses_a_replaced_delegation() {
        let (_tmp, _store, state, remote, key, context) = delegation_fixture();
        let first = store_delegation(&state, &remote, &key, lillux::time::unix_secs_now() + 600);
        let fingerprint = context.fingerprint.strip_prefix("fp:").unwrap().to_owned();
        RemoteClient::from_remote_cfg_as_retained_delegated(
            &state,
            &remote,
            &fingerprint,
            &first.digest().unwrap(),
        )
        .unwrap();
        store_delegation(&state, &remote, &key, lillux::time::unix_secs_now() + 900);
        let error = refusal(
            RemoteClient::from_remote_cfg_as_retained_delegated(
                &state,
                &remote,
                &fingerprint,
                &first.digest().unwrap(),
            )
            .err()
            .expect("replaced delegation"),
        );
        assert_eq!(error.code(), "remote_delegation_replaced");
    }
}
