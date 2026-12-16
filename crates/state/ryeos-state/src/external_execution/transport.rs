//! Closed JSON wire contract for occurrence bootstrap and frame exchange.
//!
//! Transport completion is not application evidence. These types only prevent
//! the daemon route and protected guest client from interpreting different
//! request/response shapes.

use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use super::admission::AdmittedExternalExecutionProgram;
use super::{
    ExecutionChannelBinding, MAX_CHUNK_BYTES, MAX_FRAME_BYTES, hash, validate_channel_public_key,
};

pub const EXTERNAL_CHANNEL_TRANSPORT_SCHEMA: u32 = 1;
pub const MAX_PLACEMENT_ID_BYTES: usize = 256;
pub const MAX_OCCURRENCE_ID_BYTES: usize = 512;
pub const EXTERNAL_CHANNEL_ROUTE_CONTRACT: &str = "ryeos.external-channel.http-json.v1";
pub const EXTERNAL_CHANNEL_RELAY_CONTRACT: &str = "ryeos.external-channel.controller-file-relay.v1";
pub const EXTERNAL_RELAY_RESPONSE_ENVELOPE_SCHEMA: u32 = 1;
pub const EXTERNAL_SUPERVISOR_HTTP_BOOTSTRAP_SCHEMA: u32 = 11;
pub const EXTERNAL_SUPERVISOR_RELAY_BOOTSTRAP_SCHEMA: u32 = 12;
pub const EXTERNAL_SUPERVISOR_ORDINARY_RELAY_BOOTSTRAP_SCHEMA: u32 = 13;
/// Bootstrap schemas that predate the required `report_capabilities` field.
/// They are refused by name rather than read: their bytes carry no answer to
/// whether the supervisor reports host capabilities after Ready.
pub const RETIRED_EXTERNAL_SUPERVISOR_BOOTSTRAP_SCHEMAS: [u32; 3] = [8, 9, 10];
pub const EXTERNAL_CHANNEL_ATTACH_PATH: &str = "/external-execution/channel/attach";
pub const EXTERNAL_CHANNEL_EXCHANGE_PATH: &str = "/external-execution/channel/exchange";
/// Schema of the occurrence channel stream: one long-lived, bidirectional,
/// message-framed connection per occurrence that carries the same exchange as
/// the request/response route. Each inbound message is exactly one canonical
/// `SignedExecutionFrame`; each outbound message is the canonical JSON of the
/// `ExternalChannelExchangeResponse` that exchanging that frame returns. A
/// guest's existing exchange driver therefore runs unchanged over the stream.
pub const EXTERNAL_CHANNEL_STREAM_SCHEMA: u32 = 1;
pub const EXTERNAL_CHANNEL_STREAM_CONTRACT: &str = "ryeos.external-channel.stream.v1";
/// Bound on one inbound stream message: exactly one signed frame, so the
/// frame bound of the request/response route. The stream carries what the
/// exchange carries; a message is never split.
pub const MAX_EXTERNAL_CHANNEL_STREAM_INBOUND_BYTES: usize = super::MAX_FRAME_BYTES;
/// Bound on one outbound stream message: one canonical exchange response,
/// whose frames travel base64-encoded, so the route's response ceiling.
/// This is only the transport ceiling. The negotiated bound is the
/// controller transport contract's `maximum_response_bytes`: the controller
/// refuses to send a stream message above it and the guest refuses to read
/// one, exactly as each response of the request/response route is bounded.
pub const MAX_EXTERNAL_CHANNEL_STREAM_OUTBOUND_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TLS_ROOT_CERTIFICATES: usize = 8;
pub const MAX_TLS_ROOT_CERTIFICATE_BYTES: usize = 64 * 1024;
pub const MAX_TLS_ROOT_BUNDLE_BYTES: usize = 256 * 1024;
pub const MAX_EXTERNAL_NETWORK_INPUT_BYTES: u64 = 64 * 1024;
/// Two maximally sized base64 inputs plus fixed schema/digest keys and values.
/// The 1024-byte metadata allowance exceeds the canonical fixed overhead.
pub const MAX_EXTERNAL_NETWORK_CAPTURE_JSON_BYTES: usize =
    2 * (MAX_EXTERNAL_NETWORK_INPUT_BYTES as usize).div_ceil(3) * 4 + 1024;

/// Explicit target-local source selection; never ambient discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalNetworkInputSelection {
    pub source: String,
    pub max_bytes: u64,
    /// Whether the file must exist on the target. A required input that is
    /// missing refuses the capture; an optional one is recorded as absent and
    /// consumed as empty bytes.
    pub required: bool,
}

impl ExternalNetworkInputSelection {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.source.starts_with('/')
                && self.source.len() <= 4096
                && !self.source.contains('\0')
                && self.source[1..]
                    .split('/')
                    .all(|part| !part.is_empty() && part != "." && part != ".."),
            "external network input source is not a lexical absolute file path"
        );
        ensure!(
            (1..=MAX_EXTERNAL_NETWORK_INPUT_BYTES).contains(&self.max_bytes),
            "external network input byte bound is invalid"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalNetworkInputPolicy {
    pub resolver: ExternalNetworkInputSelection,
    pub hosts: ExternalNetworkInputSelection,
}

impl ExternalNetworkInputPolicy {
    pub fn validate(&self) -> Result<()> {
        self.resolver.validate()?;
        self.hosts.validate()
    }

    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        crate::objects::canonical_value_digest(&serde_json::json!({
            "domain": "ryeos.external-network-input-policy.v2",
            "policy": self,
        }))
    }
}

/// Protected occurrence-local bytes. State validates but never reads host files.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalCapturedNetworkInputs {
    pub schema: u32,
    pub policy_digest: String,
    pub resolver_base64: String,
    pub hosts_base64: String,
    pub resolver_digest: String,
    pub hosts_digest: String,
    /// False when the resolver file did not exist on the target. An absent
    /// input carries no bytes and the digest of empty bytes so the digest type
    /// stays valid, but it is a different state from a present empty file.
    pub resolver_present: bool,
    /// As `resolver_present`, for the hosts file.
    pub hosts_present: bool,
}

/// Current schema of [`ExternalCapturedNetworkInputs`].
pub const EXTERNAL_CAPTURED_NETWORK_INPUTS_SCHEMA: u32 = 2;
/// Current schema of [`ExternalControllerTransportContract`].
pub const EXTERNAL_CONTROLLER_TRANSPORT_CONTRACT_SCHEMA: u32 = 3;

impl std::fmt::Debug for ExternalCapturedNetworkInputs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExternalCapturedNetworkInputs")
            .field("schema", &self.schema)
            .field("policy_digest", &self.policy_digest)
            .field("resolver_digest", &self.resolver_digest)
            .field("hosts_digest", &self.hosts_digest)
            .field("resolver_present", &self.resolver_present)
            .field("hosts_present", &self.hosts_present)
            .finish_non_exhaustive()
    }
}

impl ExternalCapturedNetworkInputs {
    /// A capture in which both inputs were present (possibly empty).
    pub fn from_bytes(
        policy: &ExternalNetworkInputPolicy,
        resolver: &[u8],
        hosts: &[u8],
    ) -> Result<Self> {
        Self::from_captures(policy, Some(resolver), Some(hosts))
    }

    /// A capture where `None` records an input absent on the target. Absence
    /// is accepted only for an input whose policy selection is not required.
    pub fn from_captures(
        policy: &ExternalNetworkInputPolicy,
        resolver: Option<&[u8]>,
        hosts: Option<&[u8]>,
    ) -> Result<Self> {
        policy.validate()?;
        let (resolver_bytes, hosts_bytes) =
            (resolver.unwrap_or_default(), hosts.unwrap_or_default());
        ensure!(
            resolver_bytes.len() as u64 <= policy.resolver.max_bytes
                && hosts_bytes.len() as u64 <= policy.hosts.max_bytes,
            "external captured network inputs exceed policy bounds"
        );
        let capture = Self {
            schema: EXTERNAL_CAPTURED_NETWORK_INPUTS_SCHEMA,
            policy_digest: policy.digest()?,
            resolver_base64: STANDARD.encode(resolver_bytes),
            hosts_base64: STANDARD.encode(hosts_bytes),
            resolver_digest: lillux::sha256_hex(resolver_bytes),
            hosts_digest: lillux::sha256_hex(hosts_bytes),
            resolver_present: resolver.is_some(),
            hosts_present: hosts.is_some(),
        };
        capture.validate_for(policy)?;
        Ok(capture)
    }

    pub fn validate_for(&self, policy: &ExternalNetworkInputPolicy) -> Result<()> {
        ensure!(
            self.policy_digest == policy.digest()?,
            "external network capture changed its policy"
        );
        ensure!(
            self.resolver_bytes()?.len() as u64 <= policy.resolver.max_bytes
                && self.hosts_bytes()?.len() as u64 <= policy.hosts.max_bytes,
            "external captured network inputs exceed policy bounds"
        );
        ensure!(
            self.resolver_present || !policy.resolver.required,
            "required external network resolver input is absent"
        );
        ensure!(
            self.hosts_present || !policy.hosts.required,
            "required external network hosts input is absent"
        );
        Ok(())
    }

    fn decode(&self, encoded: &str, digest: &str, present: bool) -> Result<Vec<u8>> {
        ensure!(
            self.schema == EXTERNAL_CAPTURED_NETWORK_INPUTS_SCHEMA,
            "unsupported external network capture schema"
        );
        ensure!(
            present || encoded.is_empty(),
            "absent external network capture carries bytes"
        );
        hash(&self.policy_digest)?;
        hash(digest)?;
        ensure!(
            encoded.len() <= (MAX_EXTERNAL_NETWORK_INPUT_BYTES as usize).div_ceil(3) * 4,
            "external network capture encoding exceeds bounds"
        );
        let bytes = STANDARD
            .decode(encoded)
            .context("external network capture is invalid base64")?;
        ensure!(
            bytes.len() as u64 <= MAX_EXTERNAL_NETWORK_INPUT_BYTES
                && STANDARD.encode(&bytes) == encoded
                && lillux::sha256_hex(&bytes) == digest,
            "external network capture changed its canonical bytes"
        );
        Ok(bytes)
    }

    /// The resolver bytes; empty for an absent input.
    pub fn resolver_bytes(&self) -> Result<Vec<u8>> {
        self.decode(
            &self.resolver_base64,
            &self.resolver_digest,
            self.resolver_present,
        )
    }

    /// The hosts bytes; empty for an absent input.
    pub fn hosts_bytes(&self) -> Result<Vec<u8>> {
        self.decode(&self.hosts_base64, &self.hosts_digest, self.hosts_present)
    }

    pub fn digest(&self) -> Result<String> {
        self.resolver_bytes()?;
        self.hosts_bytes()?;
        crate::objects::canonical_value_digest(&serde_json::json!({
            "domain": "ryeos.external-captured-network-inputs.v2",
            "capture": self,
        }))
    }
}
/// Complete secret bootstrap ceiling at the protected supervisor boundary.
/// This includes the base64-expanded TLS roots and the admitted runtime recipe,
/// so a bootstrap accepted by the controller is representable by the fixed
/// sealed-descriptor launch contract.
pub const MAX_EXTERNAL_SUPERVISOR_BOOTSTRAP_BYTES: usize = 512 * 1024;

/// Node-signed, non-secret authority for the controller transport. The actual
/// root certificates are delivered only through the protected supervisor
/// bootstrap and must reproduce `tls_root_bundle_digest` exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalControllerTransportContract {
    pub schema: u32,
    pub network_inputs: ExternalNetworkInputPolicy,
    pub https_origin: String,
    pub route_contract: String,
    pub tls_root_bundle_digest: String,
    pub connect_timeout_ms: u32,
    pub request_timeout_ms: u32,
    pub maximum_response_bytes: u64,
    /// How far a guest's wall clock may stand past a controller-written
    /// deadline when the guest checks it for freshness. Absent leaves the
    /// bytes of a contract composed before the field existed unchanged; the
    /// guest then applies the contract crate's fallback tolerance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clock_skew_ms: Option<u32>,
}

impl ExternalControllerTransportContract {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == EXTERNAL_CONTROLLER_TRANSPORT_CONTRACT_SCHEMA,
            "unsupported external controller transport schema"
        );
        self.network_inputs.validate()?;
        let origin =
            Url::parse(&self.https_origin).context("external controller origin is not a URL")?;
        ensure!(
            origin.scheme() == "https"
                && origin.host_str().is_some()
                && origin.username().is_empty()
                && origin.password().is_none()
                && origin.path() == "/"
                && origin.query().is_none()
                && origin.fragment().is_none()
                && origin.origin().ascii_serialization() == self.https_origin,
            "external controller origin is not a canonical HTTPS origin"
        );
        ensure!(
            self.route_contract == EXTERNAL_CHANNEL_ROUTE_CONTRACT
                || self.route_contract == EXTERNAL_CHANNEL_STREAM_CONTRACT,
            "unsupported external controller route contract"
        );
        hash(&self.tls_root_bundle_digest)?;
        ensure!(
            (1..=10_000).contains(&self.connect_timeout_ms)
                && (1..=30_000).contains(&self.request_timeout_ms),
            "external controller transport timeouts exceed bounds"
        );
        ensure!(
            (4_096..=2 * 1024 * 1024).contains(&self.maximum_response_bytes),
            "external controller response bound is invalid"
        );
        ryeos_external_execution_contract::clock_skew::validate_declared_max_clock_skew_ms(
            self.max_clock_skew_ms,
        )?;
        Ok(())
    }

    /// Whether the signed route contract carries the exchange on the
    /// occurrence channel stream rather than the request/response route.
    /// Attachment uses the request/response route under either contract.
    pub fn exchanges_on_stream(&self) -> bool {
        self.route_contract == EXTERNAL_CHANNEL_STREAM_CONTRACT
    }

    pub fn attach_url(&self) -> Result<Url> {
        self.validate()?;
        Url::parse(&format!(
            "{}{}",
            self.https_origin, EXTERNAL_CHANNEL_ATTACH_PATH
        ))
        .context("compose external attachment URL")
    }

    pub fn exchange_url(&self) -> Result<Url> {
        self.validate()?;
        Url::parse(&format!(
            "{}{}",
            self.https_origin, EXTERNAL_CHANNEL_EXCHANGE_PATH
        ))
        .context("compose external exchange URL")
    }
}

/// Signed policy for a controller-initiated, occurrence-private file relay.
/// The exact mailbox child is derived from the sealed bootstrap coordinates;
/// this policy carries no HTTPS origin, TLS roots or guest network authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalControllerFileRelayContract {
    pub schema: u32,
    pub route_contract: String,
    pub owner_workspace_id: String,
    pub private_mailbox_parent: String,
    pub maximum_file_bytes: u64,
    pub maximum_frames: u32,
    pub poll_interval_ms: u32,
    pub poll_deadline_ms: u32,
    /// As for the request/response transport: the freshness tolerance a guest
    /// applies to controller-written deadlines, absent when undeclared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clock_skew_ms: Option<u32>,
}

impl ExternalControllerFileRelayContract {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == 3 && self.route_contract == EXTERNAL_CHANNEL_RELAY_CONTRACT,
            "unsupported external controller file relay contract"
        );
        ensure!(
            !self.owner_workspace_id.is_empty()
                && self.owner_workspace_id.len() <= 256
                && self
                    .owner_workspace_id
                    .bytes()
                    .all(|byte| { byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') }),
            "external relay owner workspace is invalid"
        );
        let path = &self.private_mailbox_parent;
        ensure!(
            path.starts_with('/')
                && !path.starts_with("//")
                && path.len() <= 2048
                && !path.chars().any(char::is_control)
                && path[1..]
                    .split('/')
                    .all(|part| !part.is_empty() && part != "." && part != ".."),
            "external relay mailbox parent is not a lexical absolute path"
        );
        ensure!(
            (((MAX_FRAME_BYTES.div_ceil(3) * 4 + 4_096) as u64)..=2 * 1024 * 1024)
                .contains(&self.maximum_file_bytes)
                && (64..=65_536).contains(&self.maximum_frames)
                && (250..=10_000).contains(&self.poll_interval_ms)
                && (1_000..=300_000).contains(&self.poll_deadline_ms)
                && self.poll_interval_ms <= self.poll_deadline_ms,
            "external relay transfer or polling bound is invalid"
        );
        ryeos_external_execution_contract::clock_skew::validate_declared_max_clock_skew_ms(
            self.max_clock_skew_ms,
        )?;
        Ok(())
    }
}

/// The legacy HTTP object remains canonical on the wire. The relay is
/// distinguished by its disjoint schema and fields; both reject unknown
/// fields, so neither can silently interpret the other's authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExternalControllerTransportSelection {
    HttpJson(ExternalControllerTransportContract),
    ControllerFileRelay(ExternalControllerFileRelayContract),
}

impl From<ExternalControllerTransportContract> for ExternalControllerTransportSelection {
    fn from(value: ExternalControllerTransportContract) -> Self {
        Self::HttpJson(value)
    }
}

impl ExternalControllerTransportSelection {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::HttpJson(http) => http.validate(),
            Self::ControllerFileRelay(relay) => relay.validate(),
        }
    }

    /// The freshness tolerance this contract declares, if it declares one.
    pub fn declared_max_clock_skew_ms(&self) -> Option<u32> {
        match self {
            Self::HttpJson(http) => http.max_clock_skew_ms,
            Self::ControllerFileRelay(relay) => relay.max_clock_skew_ms,
        }
    }

    pub fn http(&self) -> Result<&ExternalControllerTransportContract> {
        match self {
            Self::HttpJson(http) => Ok(http),
            Self::ControllerFileRelay(_) => {
                anyhow::bail!("controller file relay cannot use guest-originated HTTP transport")
            }
        }
    }

    pub fn http_mut(&mut self) -> Result<&mut ExternalControllerTransportContract> {
        match self {
            Self::HttpJson(http) => Ok(http),
            Self::ControllerFileRelay(_) => {
                anyhow::bail!("controller file relay cannot use guest-originated HTTP transport")
            }
        }
    }

    pub fn relay(&self) -> Result<&ExternalControllerFileRelayContract> {
        match self {
            Self::ControllerFileRelay(relay) => Ok(relay),
            Self::HttpJson(_) => anyhow::bail!("HTTP controller transport has no file relay"),
        }
    }
}

pub fn external_tls_root_bundle_digest(certificates_der_base64: &[String]) -> Result<String> {
    ensure!(
        !certificates_der_base64.is_empty()
            && certificates_der_base64.len() <= MAX_TLS_ROOT_CERTIFICATES,
        "external TLS root bundle count exceeds bounds"
    );
    let mut total = 0_usize;
    let mut prior: Option<&str> = None;
    for certificate in certificates_der_base64 {
        ensure!(
            prior.is_none_or(|value| value < certificate.as_str()),
            "external TLS root bundle is not uniquely ordered"
        );
        prior = Some(certificate);
        let decoded = STANDARD
            .decode(certificate)
            .map_err(|_| anyhow::anyhow!("external TLS root certificate is invalid base64"))?;
        ensure!(
            !decoded.is_empty()
                && decoded.len() <= MAX_TLS_ROOT_CERTIFICATE_BYTES
                && STANDARD.encode(&decoded) == *certificate,
            "external TLS root certificate is not canonical"
        );
        total = total
            .checked_add(decoded.len())
            .context("external TLS root bundle byte overflow")?;
    }
    ensure!(
        total <= MAX_TLS_ROOT_BUNDLE_BYTES,
        "external TLS root bundle exceeds its byte bound"
    );
    crate::objects::canonical_value_digest(&serde_json::json!({
        "domain":"ryeos.external-controller-tls-roots.v1",
        "certificates_der_base64":certificates_der_base64,
    }))
}

/// Secret-bearing, occurrence-specific input consumed only by the protected
/// guest supervisor. It is intentionally not `Debug` and must never enter
/// project CAS, candidate mounts, argv, logs, or public receipts.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSupervisorBootstrap {
    pub schema: u32,
    pub controller: ExternalControllerTransportSelection,
    pub tls_root_certificates_der_base64: Vec<String>,
    pub placement_thread_id: String,
    pub occurrence_id: String,
    pub allocation_request_digest: String,
    pub admitted_capsule_hash: String,
    pub base_snapshot_hash: String,
    pub execution_binding_hash: String,
    pub supervisor_runtime_hash: String,
    /// Exact installed launcher executable selected by the signed placement
    /// generation. Observing a launcher digest after launch is not admission.
    pub launcher_artifact_hash: String,
    pub candidate_program: AdmittedExternalExecutionProgram,
    pub guest_input_identity: String,
    pub guest_inputs: ryeos_external_execution_contract::ExternalGuestInputProjection,
    pub owner_public_key: String,
    pub bootstrap_capability: String,
    pub attachment_deadline_ms: i64,
    pub execution_timeout_seconds: u32,
    pub post_execution_timeout_seconds: u32,
    /// Raw candidate-content ceiling. Qualification sessions and direct
    /// commands require zero. The separate channel ceiling includes
    /// authenticated framing and transfer encoding overhead.
    pub candidate_export_max_bytes: u64,
    pub channel_max_bytes: u64,
    /// The signed `external-supervisor-journal` envelope that funds the
    /// supervisor's in-process native host for its journal.
    pub native_journal: ExternalSupervisorNativeEnvelope,
    /// Whether the supervisor authors a host capability report as the frame
    /// immediately after Ready, before any other channel traffic. The
    /// controller decides this when it seals the bootstrap; the guest never
    /// infers it. It is required and part of the canonical bytes, so the
    /// bootstrap digest binds the choice.
    pub report_capabilities: bool,
}

/// Native envelope of the protected supervisor's journal host, copied from
/// the node's signed maintenance policy class `external-supervisor-journal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSupervisorNativeEnvelope {
    pub storage_bytes: u64,
    pub allocator_steps: u64,
    pub connections: u32,
    pub operation_millis: u64,
    pub cleanup_millis: u64,
    pub cleanup_steps: u64,
}

impl ExternalSupervisorNativeEnvelope {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.storage_bytes > 0
                && self.allocator_steps > 0
                && self.connections > 0
                && self.operation_millis > 0
                && self.cleanup_millis > 0
                && self.cleanup_steps > 0,
            "external supervisor native journal envelope has a zero bound"
        );
        ensure!(
            self.cleanup_steps < self.allocator_steps,
            "external supervisor native journal cleanup steps must be below its allocator steps"
        );
        Ok(())
    }
}

impl ExternalSupervisorBootstrap {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !RETIRED_EXTERNAL_SUPERVISOR_BOOTSTRAP_SCHEMAS.contains(&self.schema),
            "retired external supervisor bootstrap schema {}: it predates report_capabilities",
            self.schema
        );
        ensure!(
            self.schema
                == match &self.controller {
                    ExternalControllerTransportSelection::HttpJson(_) => EXTERNAL_SUPERVISOR_HTTP_BOOTSTRAP_SCHEMA,
                    ExternalControllerTransportSelection::ControllerFileRelay(_) => match self
                        .candidate_program
                        .execution_mode()
                    {
                        ryeos_external_execution_contract::ExternalExecutionMode::QualificationStructuredSession {} => EXTERNAL_SUPERVISOR_RELAY_BOOTSTRAP_SCHEMA,
                        ryeos_external_execution_contract::ExternalExecutionMode::StructuredSession {} => EXTERNAL_SUPERVISOR_ORDINARY_RELAY_BOOTSTRAP_SCHEMA,
                        ryeos_external_execution_contract::ExternalExecutionMode::DirectCommand { .. } => 0,
                    },
                },
            "unsupported external supervisor bootstrap schema for selected transport"
        );
        self.native_journal.validate()?;
        self.controller.validate()?;
        match &self.controller {
            ExternalControllerTransportSelection::HttpJson(http) => ensure!(
                external_tls_root_bundle_digest(&self.tls_root_certificates_der_base64)?
                    == http.tls_root_bundle_digest,
                "external supervisor TLS roots changed their signed identity"
            ),
            ExternalControllerTransportSelection::ControllerFileRelay(_) => ensure!(
                self.tls_root_certificates_der_base64.is_empty()
                    && matches!(
                        self.candidate_program.execution_mode(),
                        ryeos_external_execution_contract::ExternalExecutionMode::QualificationStructuredSession {}
                            | ryeos_external_execution_contract::ExternalExecutionMode::StructuredSession {}
                    ),
                "external controller file relay requires a structured-session guest without TLS roots"
            ),
        }
        // A leased guest's report is judged by an adapter the controller asks
        // on the guest's own channel exchange; a file relay carries no such
        // exchange, so the combination is refused when the bootstrap is
        // sealed rather than discovered by the guest.
        ensure!(
            !(self.report_capabilities && self.controller.relay().is_ok()),
            "a leased guest reports capabilities only over the HTTP or stream carrier, \
             never over a controller file relay"
        );
        bounded_text(
            &self.placement_thread_id,
            MAX_PLACEMENT_ID_BYTES,
            "external supervisor placement",
        )?;
        bounded_text(
            &self.occurrence_id,
            MAX_OCCURRENCE_ID_BYTES,
            "external supervisor occurrence",
        )?;
        for digest in [
            &self.allocation_request_digest,
            &self.admitted_capsule_hash,
            &self.base_snapshot_hash,
            &self.execution_binding_hash,
            &self.supervisor_runtime_hash,
            &self.launcher_artifact_hash,
            &self.guest_input_identity,
        ] {
            hash(digest)?;
        }
        self.candidate_program
            .validate_guest_inputs(&self.guest_inputs)?;
        ensure!(
            self.candidate_program.runtime_manifest_hash()? == self.supervisor_runtime_hash,
            "external supervisor program changed its runtime manifest"
        );
        if let AdmittedExternalExecutionProgram::DirectCommand(program) = &self.candidate_program {
            ensure!(
                program.projection().endpoint_binding_digest == self.execution_binding_hash
                    && u64::from(self.execution_timeout_seconds)
                        <= program.projection().timeout_seconds,
                "external supervisor changed its direct endpoint or widened its tool timeout"
            );
        }
        ensure!(
            self.guest_inputs.base_snapshot.snapshot_hash == self.base_snapshot_hash
                && self.guest_inputs.identity_digest()? == self.guest_input_identity,
            "external supervisor guest inputs changed their retained identity"
        );
        validate_channel_public_key(&self.owner_public_key)?;
        let capability = STANDARD
            .decode(&self.bootstrap_capability)
            .map_err(|_| anyhow::anyhow!("external supervisor capability is invalid"))?;
        ensure!(
            capability.len() == 32 && STANDARD.encode(capability) == self.bootstrap_capability,
            "external supervisor capability is not canonical"
        );
        ensure!(
            self.attachment_deadline_ms > 0
                && (1..=3_600).contains(&self.execution_timeout_seconds)
                && (1..=900).contains(&self.post_execution_timeout_seconds),
            "external supervisor lifecycle deadlines exceed bounds"
        );
        ensure!(
            (1..=64 * 1024 * 1024).contains(&self.channel_max_bytes),
            "external supervisor channel byte bound is invalid"
        );
        // Do not call binding_max_frames here: it validates this bootstrap.
        super::validate_channel_journal_limits(
            self.candidate_program.execution_mode(),
            u32::try_from(
                self.channel_max_bytes
                    .div_ceil(MAX_CHUNK_BYTES as u64)
                    .saturating_mul(4)
                    .clamp(64, 65_536),
            )?,
            self.channel_max_bytes,
        )?;
        if let ExternalControllerTransportSelection::ControllerFileRelay(relay) = &self.controller {
            let required_frames = self
                .channel_max_bytes
                .div_ceil(MAX_CHUNK_BYTES as u64)
                .saturating_mul(4)
                .clamp(64, 65_536);
            ensure!(
                u64::from(relay.maximum_frames) >= required_frames,
                "external relay frame budget is smaller than its signed channel"
            );
        }
        match self.candidate_program.execution_mode() {
            ryeos_external_execution_contract::ExternalExecutionMode::StructuredSession {} => {
                ensure!(
                    (1..=self.channel_max_bytes).contains(&self.candidate_export_max_bytes),
                    "external session supervisor export bound is invalid"
                );
            }
            ryeos_external_execution_contract::ExternalExecutionMode::QualificationStructuredSession {}
            | ryeos_external_execution_contract::ExternalExecutionMode::DirectCommand { .. } => {
                ensure!(
                    self.candidate_export_max_bytes == 0,
                    "external supervisor mode has no candidate export authority"
                );
            }
        }
        Ok(())
    }

    /// Freshness judged on the clock of the node that wrote the deadline.
    pub fn validate_at(&self, now_ms: i64) -> Result<()> {
        self.validate()?;
        ensure!(
            now_ms > 0 && now_ms < self.attachment_deadline_ms,
            "external supervisor attachment deadline has expired"
        );
        Ok(())
    }

    /// Freshness judged by a guest whose wall clock may disagree with the
    /// controller's by up to the contract's declared tolerance. The refusal
    /// names the observed difference, the tolerance and the guest's own
    /// account of its clock.
    pub fn validate_fresh_on_guest(
        &self,
        guest_now_ms: i64,
        guest_clock_trust: &dyn std::fmt::Display,
    ) -> Result<()> {
        self.validate()?;
        ryeos_external_execution_contract::clock_skew::require_fresh_before(
            "attachment deadline",
            self.attachment_deadline_ms,
            guest_now_ms,
            ryeos_external_execution_contract::clock_skew::effective_max_clock_skew_ms(
                self.controller.declared_max_clock_skew_ms(),
            ),
            guest_clock_trust,
        )
    }

    /// Lexical occurrence coordinate only: the signed mailbox parent holds one
    /// directory per occurrence, named by the occurrence, and the mailbox is a
    /// child of that occurrence directory. The guest owner proves the
    /// occurrence directory is its own before any provider transfer; the
    /// controller addresses the same path on the provider.
    pub fn relay_mailbox_root(&self) -> Result<String> {
        self.validate()?;
        let relay = self.controller.relay()?;
        let child = crate::objects::canonical_value_digest(&serde_json::json!({
            "domain": "ryeos.external-controller-relay-mailbox.v1",
            "owner_workspace_id": relay.owner_workspace_id,
            "placement_thread_id": self.placement_thread_id,
            "occurrence_id": self.occurrence_id,
            "execution_binding_hash": self.execution_binding_hash,
        }))?;
        Ok(format!(
            "{}/{}/{}",
            relay.private_mailbox_parent, self.occurrence_id, child
        ))
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = lillux::canonical_json(&serde_json::to_value(self)?)?.into_bytes();
        ensure!(
            bytes.len() <= MAX_EXTERNAL_SUPERVISOR_BOOTSTRAP_BYTES,
            "external supervisor bootstrap exceeds its sealed descriptor bound"
        );
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<String> {
        Ok(lillux::sha256_hex(&self.canonical_bytes()?))
    }

    pub fn attachment_request(
        &self,
        supervisor_signing_key: &lillux::crypto::Ed25519SigningKey,
    ) -> Result<ExternalChannelAttachRequest> {
        self.validate()?;
        let request = ExternalChannelAttachRequest {
            schema: EXTERNAL_CHANNEL_TRANSPORT_SCHEMA,
            placement_thread_id: self.placement_thread_id.clone(),
            occurrence_id: self.occurrence_id.clone(),
            bootstrap_capability: self.bootstrap_capability.clone(),
            supervisor_public_key: super::encode_channel_public_key(
                &supervisor_signing_key.verifying_key(),
            )?,
        };
        request.validate_for_bootstrap(self)?;
        Ok(request)
    }

    pub fn binding_max_frames(&self) -> Result<u32> {
        self.validate()?;
        Ok(u32::try_from(
            self.channel_max_bytes
                .div_ceil(MAX_CHUNK_BYTES as u64)
                .saturating_mul(4)
                .clamp(64, 65_536),
        )?)
    }

    pub fn validate_attached_binding(
        &self,
        binding: &ExecutionChannelBinding,
        supervisor_public_key: &str,
    ) -> Result<()> {
        self.validate()?;
        binding.validate()?;
        ensure!(
            binding.placement_thread_id == self.placement_thread_id
                && binding.occurrence_id == self.occurrence_id
                && binding.allocation_request_digest == self.allocation_request_digest
                && binding.admitted_capsule_hash == self.admitted_capsule_hash
                && binding.base_snapshot_hash == self.base_snapshot_hash
                && binding.execution_binding_hash == self.execution_binding_hash
                && binding.supervisor_runtime_hash == self.supervisor_runtime_hash
                && binding.candidate_program_digest == self.candidate_program.digest()?
                && binding.execution_mode == self.candidate_program.execution_mode()
                && binding.owner_public_key == self.owner_public_key
                && binding.supervisor_public_key == supervisor_public_key,
            "external attachment response changed its precommitted identity"
        );
        let execution_ms = i64::from(self.execution_timeout_seconds)
            .checked_mul(1_000)
            .context("external execution deadline overflow")?;
        let post_ms = i64::from(self.post_execution_timeout_seconds)
            .checked_mul(1_000)
            .context("external post-execution deadline overflow")?;
        ensure!(
            binding
                .execution_deadline_ms
                .checked_sub(binding.issued_at_ms)
                == Some(execution_ms)
                && binding
                    .expires_at_ms
                    .checked_sub(binding.execution_deadline_ms)
                    == Some(post_ms)
                && binding.max_bytes == self.channel_max_bytes
                && binding.candidate_export_max_bytes == self.candidate_export_max_bytes
                && binding.max_frames == self.binding_max_frames()?,
            "external attachment response changed its signed lifecycle bounds"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalChannelAttachRequest {
    pub schema: u32,
    pub placement_thread_id: String,
    pub occurrence_id: String,
    pub bootstrap_capability: String,
    pub supervisor_public_key: String,
}

impl ExternalChannelAttachRequest {
    pub fn validate_shape(&self) -> Result<()> {
        ensure!(
            self.schema == EXTERNAL_CHANNEL_TRANSPORT_SCHEMA,
            "unsupported external attachment schema"
        );
        bounded_text(
            &self.placement_thread_id,
            MAX_PLACEMENT_ID_BYTES,
            "external attachment placement",
        )?;
        bounded_text(
            &self.occurrence_id,
            MAX_OCCURRENCE_ID_BYTES,
            "external attachment occurrence",
        )?;
        ensure!(
            self.bootstrap_capability.len() == 44,
            "external attachment capability has the wrong length"
        );
        let capability = STANDARD
            .decode(&self.bootstrap_capability)
            .map_err(|_| anyhow::anyhow!("external attachment capability is invalid"))?;
        ensure!(
            capability.len() == 32 && STANDARD.encode(capability) == self.bootstrap_capability,
            "external attachment capability is not canonical"
        );
        validate_channel_public_key(&self.supervisor_public_key)?;
        Ok(())
    }

    pub fn principal_id(&self) -> String {
        format!("external-occurrence:{}", self.occurrence_id)
    }

    pub fn validate_for_bootstrap(&self, bootstrap: &ExternalSupervisorBootstrap) -> Result<()> {
        self.validate_shape()?;
        bootstrap.validate()?;
        ensure!(
            self.placement_thread_id == bootstrap.placement_thread_id
                && self.occurrence_id == bootstrap.occurrence_id
                && self.bootstrap_capability == bootstrap.bootstrap_capability,
            "external attachment request changed its sealed bootstrap"
        );
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate_shape()?;
        Ok(lillux::canonical_json(&serde_json::to_value(self)?)?.into_bytes())
    }

    pub fn digest(&self) -> Result<String> {
        Ok(lillux::sha256_hex(&self.canonical_bytes()?))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalChannelAttachResponse {
    pub schema: u32,
    pub binding: ExecutionChannelBinding,
    pub binding_digest: String,
}

impl ExternalChannelAttachResponse {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == EXTERNAL_CHANNEL_TRANSPORT_SCHEMA,
            "unsupported external attachment response schema"
        );
        self.binding.validate()?;
        ensure!(
            self.binding.digest()? == self.binding_digest,
            "external attachment response changed its binding digest"
        );
        Ok(())
    }

    pub fn validate_for_bootstrap(
        &self,
        bootstrap: &ExternalSupervisorBootstrap,
        supervisor_public_key: &str,
    ) -> Result<()> {
        self.validate()?;
        bootstrap.validate_attached_binding(&self.binding, supervisor_public_key)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalChannelExchangeRequest {
    pub schema: u32,
    pub placement_thread_id: String,
    pub occurrence_id: String,
    pub frame_base64: String,
}

impl ExternalChannelExchangeRequest {
    pub fn from_frame(
        placement_thread_id: impl Into<String>,
        occurrence_id: impl Into<String>,
        canonical_frame: &[u8],
    ) -> Result<Self> {
        ensure!(
            !canonical_frame.is_empty() && canonical_frame.len() <= MAX_FRAME_BYTES,
            "external exchange frame exceeds its wire bound"
        );
        let request = Self {
            schema: EXTERNAL_CHANNEL_TRANSPORT_SCHEMA,
            placement_thread_id: placement_thread_id.into(),
            occurrence_id: occurrence_id.into(),
            frame_base64: STANDARD.encode(canonical_frame),
        };
        request.validate_shape()?;
        Ok(request)
    }

    pub fn validate_shape(&self) -> Result<()> {
        ensure!(
            self.schema == EXTERNAL_CHANNEL_TRANSPORT_SCHEMA,
            "unsupported external exchange schema"
        );
        bounded_text(
            &self.placement_thread_id,
            MAX_PLACEMENT_ID_BYTES,
            "external exchange placement",
        )?;
        bounded_text(
            &self.occurrence_id,
            MAX_OCCURRENCE_ID_BYTES,
            "external exchange occurrence",
        )?;
        self.decode_frame().map(|_| ())
    }

    pub fn decode_frame(&self) -> Result<Vec<u8>> {
        ensure!(
            !self.frame_base64.is_empty()
                && self.frame_base64.len() <= MAX_FRAME_BYTES.div_ceil(3) * 4,
            "external exchange frame exceeds its encoded bound"
        );
        let wire = STANDARD
            .decode(&self.frame_base64)
            .map_err(|_| anyhow::anyhow!("external exchange frame is invalid base64"))?;
        ensure!(
            wire.len() <= MAX_FRAME_BYTES && STANDARD.encode(&wire) == self.frame_base64,
            "external exchange frame is not canonical"
        );
        Ok(wire)
    }

    pub fn principal_id(&self) -> String {
        format!("external-occurrence:{}", self.occurrence_id)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalChannelResponseFrame {
    pub sequence: u64,
    pub frame_digest: String,
    pub frame_base64: String,
}

impl ExternalChannelResponseFrame {
    pub fn new(sequence: u64, frame_digest: String, canonical_frame: &[u8]) -> Result<Self> {
        ensure!(
            !canonical_frame.is_empty() && canonical_frame.len() <= MAX_FRAME_BYTES,
            "external response frame exceeds its wire bound"
        );
        let frame = Self {
            sequence,
            frame_digest,
            frame_base64: STANDARD.encode(canonical_frame),
        };
        frame.decode_frame()?;
        Ok(frame)
    }

    pub fn decode_frame(&self) -> Result<Vec<u8>> {
        ensure!(
            self.sequence > 0,
            "external response frame sequence is zero"
        );
        super::hash(&self.frame_digest)?;
        ensure!(
            !self.frame_base64.is_empty()
                && self.frame_base64.len() <= MAX_FRAME_BYTES.div_ceil(3) * 4,
            "external response frame exceeds its encoded bound"
        );
        let wire = STANDARD
            .decode(&self.frame_base64)
            .map_err(|_| anyhow::anyhow!("external response frame is invalid base64"))?;
        ensure!(
            !wire.is_empty()
                && wire.len() <= MAX_FRAME_BYTES
                && STANDARD.encode(&wire) == self.frame_base64,
            "external response frame is not canonical"
        );
        Ok(wire)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalChannelExchangeResponse {
    pub schema: u32,
    pub incoming_new: bool,
    pub incoming_sequence: u64,
    pub incoming_frame_digest: String,
    pub acknowledgement_frame_digest: Option<String>,
    pub outbound_frames: Vec<ExternalChannelResponseFrame>,
    pub urgent_revocation_frame: Option<ExternalChannelResponseFrame>,
}

impl ExternalChannelExchangeResponse {
    pub fn validate_shape(&self) -> Result<()> {
        ensure!(
            self.schema == EXTERNAL_CHANNEL_TRANSPORT_SCHEMA,
            "unsupported external exchange response schema"
        );
        ensure!(
            self.incoming_sequence > 0,
            "external exchange response incoming sequence is zero"
        );
        super::hash(&self.incoming_frame_digest)?;
        if let Some(digest) = self.acknowledgement_frame_digest.as_deref() {
            super::hash(digest)?;
        }
        ensure!(
            self.outbound_frames.len() <= 16,
            "external exchange response exceeds its route frame bound"
        );
        let mut bytes = 0_usize;
        for frame in &self.outbound_frames {
            bytes = bytes
                .checked_add(frame.decode_frame()?.len())
                .ok_or_else(|| anyhow::anyhow!("external response byte count overflow"))?;
        }
        ensure!(
            bytes <= 1024 * 1024,
            "external exchange response exceeds its route byte bound"
        );
        if let Some(frame) = self.urgent_revocation_frame.as_ref() {
            ensure!(
                frame.decode_frame()?.len() <= super::TERMINAL_CONTROL_BYTES as usize,
                "external urgent response exceeds its terminal-control bound"
            );
        }
        Ok(())
    }
}

/// The frame one inbound stream message carries, bounded but not yet
/// authenticated: the caller verifies it against the occurrence binding
/// exactly as the request/response exchange does.
pub fn external_channel_stream_inbound_frame(message: &[u8]) -> Result<&[u8]> {
    ensure!(
        !message.is_empty() && message.len() <= MAX_EXTERNAL_CHANNEL_STREAM_INBOUND_BYTES,
        "external channel stream message is empty or exceeds its bound"
    );
    Ok(message)
}

/// Encode one exchange response as one outbound stream message.
pub fn encode_external_channel_stream_response(
    response: &ExternalChannelExchangeResponse,
) -> Result<Vec<u8>> {
    response.validate_shape()?;
    let bytes = lillux::canonical_json(&serde_json::to_value(response)?)?.into_bytes();
    ensure!(
        bytes.len() <= MAX_EXTERNAL_CHANNEL_STREAM_OUTBOUND_BYTES,
        "external channel stream response exceeds its message bound"
    );
    Ok(bytes)
}

/// Decode one outbound stream message back into the exchange response it
/// carries. Only the canonical encoding is accepted.
pub fn decode_external_channel_stream_response(
    message: &[u8],
) -> Result<ExternalChannelExchangeResponse> {
    ensure!(
        !message.is_empty() && message.len() <= MAX_EXTERNAL_CHANNEL_STREAM_OUTBOUND_BYTES,
        "external channel stream message is empty or exceeds its bound"
    );
    let response: ExternalChannelExchangeResponse =
        serde_json::from_slice(message).context("decode external channel stream response")?;
    response.validate_shape()?;
    ensure!(
        lillux::canonical_json(&serde_json::to_value(&response)?)?.as_bytes() == message,
        "external channel stream response is not canonical"
    );
    Ok(response)
}

/// The controller signs the complete file-relay response, including transport
/// metadata that is not covered by the signed channel frames. This envelope
/// is distinct from the HTTP response: an uploaded file has no TLS peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalRelayResponseKind {
    Attach,
    Exchange,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalRelayResponsePayload {
    pub schema: u32,
    pub kind: ExternalRelayResponseKind,
    pub bootstrap_digest: String,
    pub placement_thread_id: String,
    pub occurrence_id: String,
    pub request_digest: String,
    pub binding_digest: Option<String>,
    pub response: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalRelayResponseEnvelope {
    pub payload: ExternalRelayResponsePayload,
    pub signature: String,
}

impl ExternalRelayResponseEnvelope {
    fn signing_bytes(payload: &ExternalRelayResponsePayload) -> Result<Vec<u8>> {
        Ok(lillux::canonical_json(&serde_json::json!({
            "domain": "ryeos.external-controller-file-relay-response.v1",
            "payload": payload,
        }))?
        .into_bytes())
    }

    /// Controller-side constructor for an exact authenticated response file.
    /// It grants no channel state; the consumer still validates the typed
    /// attachment or exchange response against the active binding.
    pub fn sign(
        bootstrap: &ExternalSupervisorBootstrap,
        kind: ExternalRelayResponseKind,
        request_digest: &str,
        binding_digest: Option<&str>,
        response: &impl Serialize,
        owner_signing_key: &lillux::crypto::Ed25519SigningKey,
    ) -> Result<Self> {
        use lillux::crypto::Signer as _;

        bootstrap.controller.relay()?;
        ensure!(
            super::encode_channel_public_key(&owner_signing_key.verifying_key())?
                == bootstrap.owner_public_key,
            "external relay response signer differs from sealed owner"
        );
        hash(request_digest)?;
        ensure!(
            matches!(kind, ExternalRelayResponseKind::Attach) == binding_digest.is_none(),
            "external relay response kind has the wrong binding coordinate"
        );
        if let Some(digest) = binding_digest {
            hash(digest)?;
        }
        let payload = ExternalRelayResponsePayload {
            schema: EXTERNAL_RELAY_RESPONSE_ENVELOPE_SCHEMA,
            kind,
            bootstrap_digest: bootstrap.digest()?,
            placement_thread_id: bootstrap.placement_thread_id.clone(),
            occurrence_id: bootstrap.occurrence_id.clone(),
            request_digest: request_digest.to_owned(),
            binding_digest: binding_digest.map(str::to_owned),
            response: serde_json::to_value(response)?,
        };
        let signature = STANDARD.encode(
            owner_signing_key
                .sign(&Self::signing_bytes(&payload)?)
                .to_bytes(),
        );
        let envelope = Self { payload, signature };
        ensure!(
            u64::try_from(envelope.canonical_bytes()?.len())?
                <= bootstrap.controller.relay()?.maximum_file_bytes,
            "external relay response exceeds its signed file bound"
        );
        Ok(envelope)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(lillux::canonical_json(&serde_json::to_value(self)?)?.into_bytes())
    }

    /// Reject noncanonical, replayed, mismatched, and unsigned uploaded files
    /// before interpreting any response field as controller output.
    pub fn decode_verified<T: serde::de::DeserializeOwned>(
        bytes: &[u8],
        bootstrap: &ExternalSupervisorBootstrap,
        expected_kind: ExternalRelayResponseKind,
        request_digest: &str,
        binding_digest: Option<&str>,
    ) -> Result<T> {
        bootstrap.controller.relay()?;
        ensure!(
            u64::try_from(bytes.len())? <= bootstrap.controller.relay()?.maximum_file_bytes,
            "external relay response exceeds its signed file bound"
        );
        hash(request_digest)?;
        if let Some(digest) = binding_digest {
            hash(digest)?;
        }
        let envelope: Self =
            serde_json::from_slice(bytes).context("decode external relay response envelope")?;
        ensure!(
            envelope.canonical_bytes()? == bytes,
            "external relay response envelope is not canonical"
        );
        let payload = &envelope.payload;
        ensure!(
            payload.schema == EXTERNAL_RELAY_RESPONSE_ENVELOPE_SCHEMA
                && payload.kind == expected_kind
                && payload.bootstrap_digest == bootstrap.digest()?
                && payload.placement_thread_id == bootstrap.placement_thread_id
                && payload.occurrence_id == bootstrap.occurrence_id
                && payload.request_digest == request_digest
                && payload.binding_digest.as_deref() == binding_digest
                && (matches!(expected_kind, ExternalRelayResponseKind::Attach)
                    == binding_digest.is_none()),
            "external relay response changed its sealed request coordinate"
        );
        let signature_bytes = STANDARD
            .decode(&envelope.signature)
            .context("external relay response signature is invalid base64")?;
        ensure!(
            STANDARD.encode(&signature_bytes) == envelope.signature,
            "external relay response signature is not canonical"
        );
        crate::keys::verify_bytes(
            &super::public_key(&bootstrap.owner_public_key)?,
            &Self::signing_bytes(payload)?,
            &signature_bytes,
            "external relay response signature does not verify",
        )?;
        serde_json::from_value(payload.response.clone())
            .context("decode authenticated external relay response")
    }
}

fn bounded_text(value: &str, maximum: usize, label: &str) -> Result<()> {
    ensure!(
        !value.is_empty() && value.len() <= maximum,
        "{label} is invalid"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::external_content::products::qualification::ProductQualificationConsumerRuntimeMemberIdentity;
    use crate::external_execution::admission::{
        AdmittedExternalCandidateProgram, AdmittedExternalExecutionProgram,
        ExternalCandidateProcFilesystem, ExternalCandidateRequirement,
        ExternalCandidateRuntimeRecipe, PROTOCOL,
    };
    use crate::external_execution::qualification_session::AdmittedExternalQualificationSessionProgram;
    use crate::objects::ExternalContentKind;

    fn controller(roots: &[String]) -> ExternalControllerTransportContract {
        ExternalControllerTransportContract {
            schema: 3,
            network_inputs: network_policy(),
            https_origin: "https://controller.example:7443".into(),
            route_contract: EXTERNAL_CHANNEL_ROUTE_CONTRACT.into(),
            tls_root_bundle_digest: external_tls_root_bundle_digest(roots).unwrap(),
            connect_timeout_ms: 5_000,
            request_timeout_ms: 10_000,
            maximum_response_bytes: 1024 * 1024,
            max_clock_skew_ms: None,
        }
    }

    #[test]
    fn the_signed_route_contract_selects_the_exchange_carrier() {
        let roots = vec![STANDARD.encode(b"fixture DER root")];
        let request_response = controller(&roots);
        request_response.validate().unwrap();
        assert!(!request_response.exchanges_on_stream());
        let mut stream = controller(&roots);
        stream.route_contract = EXTERNAL_CHANNEL_STREAM_CONTRACT.into();
        stream.validate().unwrap();
        assert!(stream.exchanges_on_stream());
        assert_eq!(
            stream.attach_url().unwrap(),
            request_response.attach_url().unwrap()
        );
        let mut unknown = controller(&roots);
        unknown.route_contract = "ryeos.external-channel.other.v1".into();
        assert!(unknown.validate().is_err());
    }

    fn bootstrap() -> ExternalSupervisorBootstrap {
        let roots = vec![STANDARD.encode(b"fixture DER root")];
        let runtime_recipe = ExternalCandidateRuntimeRecipe {
            schema: 2,
            runtime_mount_destination: "/runtime".into(),
            executable_relative_path: "bin/codex".into(),
            argv0: "codex".into(),
            arguments: vec!["exec-server".into(), "--listen".into(), "stdio".into()],
            cwd: "/workspace".into(),
            environment: BTreeMap::new(),
            max_stdout_bytes: 1024 * 1024,
            max_stderr_bytes: 1024 * 1024,
            proc_filesystem: ExternalCandidateProcFilesystem::PidNamespaceNested,
            contain_process_group: false,
            nested_sandbox: true,
        };
        let runtime_recipe_digest = runtime_recipe.digest().unwrap();
        let guest_inputs = ryeos_external_execution_contract::ExternalGuestInputProjection {
            workspace_view: ryeos_external_execution_contract::GuestWorkspaceView::FullSnapshot,
            schema: ryeos_external_execution_contract::EXTERNAL_GUEST_INPUT_PROJECTION_SCHEMA,
            base_snapshot: ryeos_external_execution_contract::GuestBaseSnapshotInput {
                descriptor: 55,
                snapshot_hash: "c".repeat(64),
                closure_digest: "5".repeat(64),
                object_count: 3,
                blob_count: 1,
                total_bytes: 1,
            },
            workspace_outputs: None,
            inputs: vec![ryeos_external_execution_contract::GuestMountInput {
                role: ryeos_external_execution_contract::GuestMountRole::Product,
                authority_id: "runtime".into(),
                descriptor: 64,
                destination: "/runtime".into(),
                kind: ryeos_external_execution_contract::GuestMountKind::Directory,
                access: ryeos_external_execution_contract::GuestMountAccess::ReadOnly,
                normalized_mode: None,
                content_authority:
                    ryeos_external_execution_contract::GuestMountContentAuthority::ProductManifest {
                        manifest_kind:
                            ryeos_external_execution_contract::GuestProductManifestKind::Content,
                        manifest_hash: "e".repeat(64),
                        manifest_descriptor: 65,
                        manifest_bytes: 256,
                    },
                bytes: 1,
            }],
            executable_search: vec!["/runtime/bin".into()],
            environment: BTreeMap::new(),
        };
        let guest_input_identity = guest_inputs.identity_digest().unwrap();
        let requirement = ExternalCandidateRequirement {
            schema: 7,
            protocol: PROTOCOL.into(),
            connector_protocol: crate::external_execution::admission::CONNECTOR_PROTOCOL.into(),
            execution_route:
                crate::external_execution::admission::ExternalCandidateExecutionRoute::ConnectorOnly,
            required_lifecycle_capabilities: std::collections::BTreeSet::new(),
            provider_declaration_id: "codex-hosted".into(),
            provider_configuration_destination: "environments.toml".into(),
            runtime_product_declaration_id: "runtime".into(),
            runtime_authority: crate::external_execution::admission::ExternalCandidateRuntimeAuthority::CapturedProduct,
            runtime_recipe,
        };
        let qualification_use =
            crate::external_execution::admission::test_support::fixture_qualification_use(
                &requirement,
            )
            .unwrap();
        ExternalSupervisorBootstrap {
            schema: EXTERNAL_SUPERVISOR_HTTP_BOOTSTRAP_SCHEMA,
            controller: controller(&roots).into(),
            tls_root_certificates_der_base64: roots,
            placement_thread_id: "T-placement".into(),
            occurrence_id: "occurrence-one".into(),
            allocation_request_digest: "a".repeat(64),
            admitted_capsule_hash: "b".repeat(64),
            base_snapshot_hash: "c".repeat(64),
            execution_binding_hash: "d".repeat(64),
            supervisor_runtime_hash: "e".repeat(64),
            launcher_artifact_hash: "4".repeat(64),
            candidate_program: AdmittedExternalCandidateProgram {
                requirement,
                qualification_use,
                runtime_manifest_kind: crate::objects::EXTERNAL_CONTENT_MANIFEST_KIND.into(),
                runtime_manifest_hash: "e".repeat(64),
                runtime_source: crate::external_execution::admission::ExternalCandidateRuntimeSource::CapturedProduct { witness_hash: "1".repeat(64) },
                qualification_attestation_hash: "2".repeat(64),
                selection_identity_digest: "3".repeat(64),
                runtime_recipe_digest,
                placement: crate::external_execution::admission::ExternalProgramPlacement {
                    workload_class: "fixture.workload".into(),
                    lease: Vec::new(),
                    guest: Vec::new(),
                    ready_timeout_ms: 60_000,
                },
            }
            .into(),
            guest_input_identity,
            guest_inputs,
            owner_public_key: super::super::encode_channel_public_key(
                &lillux::crypto::Ed25519SigningKey::from_seed(&[41; 32]).verifying_key(),
            )
            .unwrap(),
            bootstrap_capability: STANDARD.encode([42_u8; 32]),
            attachment_deadline_ms: 2_000_000,
            execution_timeout_seconds: 60,
            post_execution_timeout_seconds: 120,
            candidate_export_max_bytes: 512 * 1024,
            channel_max_bytes: 1024 * 1024,
            native_journal: crate::external_execution::transport::ExternalSupervisorNativeEnvelope {
                storage_bytes: 16 * 1024 * 1024,
                allocator_steps: 1_000_000_000,
                connections: 8,
                operation_millis: 60_000,
                cleanup_millis: 60_000,
                cleanup_steps: 400_000,
            },
            report_capabilities: false,
        }
    }

    fn network_policy() -> ExternalNetworkInputPolicy {
        ExternalNetworkInputPolicy {
            resolver: ExternalNetworkInputSelection {
                source: "/etc/resolv.conf".into(),
                max_bytes: 65536,
                required: true,
            },
            hosts: ExternalNetworkInputSelection {
                source: "/etc/hosts".into(),
                max_bytes: 65536,
                required: true,
            },
        }
    }

    fn relay_bootstrap() -> ExternalSupervisorBootstrap {
        let mut value = bootstrap();
        let ordinary = match value.candidate_program {
            AdmittedExternalExecutionProgram::StructuredSession(program) => program,
            _ => unreachable!(),
        };
        let member = ProductQualificationConsumerRuntimeMemberIdentity {
            product_declaration_id: ordinary.requirement.runtime_product_declaration_id.clone(),
            relative_path: ordinary
                .requirement
                .runtime_recipe
                .executable_relative_path
                .clone(),
            executable_sha256: "6".repeat(64),
        };
        value.candidate_program = AdmittedExternalExecutionProgram::QualificationStructuredSession(
            AdmittedExternalQualificationSessionProgram {
                schema: crate::external_execution::qualification_session::QUALIFICATION_SESSION_PROGRAM_SCHEMA,
                qualification_purpose_digest: "7".repeat(64),
                consumer_content_digest: "8".repeat(64),
                requirement: ordinary.requirement.clone(),
                qualification_use: ordinary.qualification_use,
                runtime_manifest_kind: ordinary.runtime_manifest_kind,
                runtime_content_kind: ExternalContentKind::Tree,
                runtime_manifest_hash: ordinary.runtime_manifest_hash,
                runtime_member: member,
                runtime_recipe_digest: ordinary.runtime_recipe_digest,
                fixture: None,
            },
        );
        value.schema = EXTERNAL_SUPERVISOR_RELAY_BOOTSTRAP_SCHEMA;
        value.controller = ExternalControllerTransportSelection::ControllerFileRelay(
            ExternalControllerFileRelayContract {
                schema: 3,
                route_contract: EXTERNAL_CHANNEL_RELAY_CONTRACT.into(),
                owner_workspace_id: "test-owner".into(),
                private_mailbox_parent: "/run/ryeos/private-relay".into(),
                maximum_file_bytes: 1024 * 1024,
                maximum_frames: 1024,
                poll_interval_ms: 1000,
                poll_deadline_ms: 30_000,
                max_clock_skew_ms: None,
            },
        );
        value.tls_root_certificates_der_base64.clear();
        value.candidate_export_max_bytes = 0;
        value.validate().unwrap();
        value
    }

    fn ordinary_relay_bootstrap() -> ExternalSupervisorBootstrap {
        let mut value = bootstrap();
        value.schema = EXTERNAL_SUPERVISOR_ORDINARY_RELAY_BOOTSTRAP_SCHEMA;
        value.controller = ExternalControllerTransportSelection::ControllerFileRelay(
            ExternalControllerFileRelayContract {
                schema: 3,
                route_contract: EXTERNAL_CHANNEL_RELAY_CONTRACT.into(),
                owner_workspace_id: "test-owner".into(),
                private_mailbox_parent: "/run/ryeos/private-relay".into(),
                maximum_file_bytes: 1024 * 1024,
                maximum_frames: 1024,
                poll_interval_ms: 1000,
                poll_deadline_ms: 30_000,
                max_clock_skew_ms: None,
            },
        );
        value.tls_root_certificates_der_base64.clear();
        value.validate().unwrap();
        value
    }

    #[test]
    fn q_bootstrap_refuses_channel_without_reserved_settlement_capacity() {
        let mut bootstrap = relay_bootstrap();
        bootstrap.channel_max_bytes = super::super::Q_FINISH_BYTES;
        assert!(bootstrap.validate().is_err());
        bootstrap.channel_max_bytes += 1;
        bootstrap.validate().unwrap();
        assert_eq!(bootstrap.binding_max_frames().unwrap(), 64);
    }

    #[test]
    fn q_program_fixture_is_required_nullable_and_changes_program_identity() {
        use ryeos_external_execution_contract::qualification_fixture::{
            Q_FIXTURE_MOUNT_DESTINATION, QFixtureContract,
        };
        let bootstrap = relay_bootstrap();
        let AdmittedExternalExecutionProgram::QualificationStructuredSession(mut program) =
            bootstrap.candidate_program
        else {
            unreachable!()
        };
        let before = program.digest().unwrap();
        let wire = serde_json::to_value(&program).unwrap();
        assert!(wire["fixture"].is_null());
        let mut missing = wire.clone();
        missing.as_object_mut().unwrap().remove("fixture");
        assert!(
            serde_json::from_value::<AdmittedExternalQualificationSessionProgram>(missing).is_err()
        );
        let mut old = wire;
        old["schema"] = serde_json::json!(1);
        assert!(
            serde_json::from_value::<AdmittedExternalQualificationSessionProgram>(old)
                .unwrap()
                .validate()
                .is_err()
        );
        program.fixture = Some(QFixtureContract {
            schema: 1,
            mount_destination: Q_FIXTURE_MOUNT_DESTINATION.into(),
            leaf: "candidate.txt".into(),
            initial_content_b64: String::new(),
            initial_blob_hash: lillux::sha256_hex(b""),
            max_bytes: 65536,
        });
        program.validate().unwrap();
        assert_ne!(before, program.digest().unwrap());
        assert_eq!(program.fixture(), program.fixture.as_ref());
        program.fixture.as_mut().unwrap().leaf = "../escape".into();
        assert!(program.validate().is_err());
    }

    #[test]
    fn relay_response_envelope_authenticates_exact_request_and_full_response() {
        let bootstrap = relay_bootstrap();
        let owner = lillux::crypto::Ed25519SigningKey::from_seed(&[41; 32]);
        let request_digest = lillux::sha256_hex(b"canonical attach request");
        let envelope = ExternalRelayResponseEnvelope::sign(
            &bootstrap,
            ExternalRelayResponseKind::Attach,
            &request_digest,
            None,
            &serde_json::json!({"binding":"fixture"}),
            &owner,
        )
        .unwrap();
        let bytes = envelope.canonical_bytes().unwrap();
        let accepted: Value = ExternalRelayResponseEnvelope::decode_verified(
            &bytes,
            &bootstrap,
            ExternalRelayResponseKind::Attach,
            &request_digest,
            None,
        )
        .unwrap();
        assert_eq!(accepted, serde_json::json!({"binding":"fixture"}));
        assert!(
            ExternalRelayResponseEnvelope::decode_verified::<Value>(
                &bytes,
                &bootstrap,
                ExternalRelayResponseKind::Attach,
                &lillux::sha256_hex(b"different request"),
                None,
            )
            .is_err()
        );
        assert!(
            ExternalRelayResponseEnvelope::decode_verified::<Value>(
                &bytes,
                &bootstrap,
                ExternalRelayResponseKind::Exchange,
                &request_digest,
                Some(&"9".repeat(64)),
            )
            .is_err()
        );
        let mut wrong_owner: ExternalSupervisorBootstrap =
            serde_json::from_slice(&bootstrap.canonical_bytes().unwrap()).unwrap();
        wrong_owner.owner_public_key = super::super::encode_channel_public_key(
            &lillux::crypto::Ed25519SigningKey::from_seed(&[43; 32]).verifying_key(),
        )
        .unwrap();
        assert!(
            ExternalRelayResponseEnvelope::decode_verified::<Value>(
                &bytes,
                &wrong_owner,
                ExternalRelayResponseKind::Attach,
                &request_digest,
                None,
            )
            .is_err()
        );
        let binding_digest = "9".repeat(64);
        let exchange = ExternalRelayResponseEnvelope::sign(
            &bootstrap,
            ExternalRelayResponseKind::Exchange,
            &request_digest,
            Some(&binding_digest),
            &serde_json::json!({"incoming_new":false}),
            &owner,
        )
        .unwrap();
        let exchange_bytes = exchange.canonical_bytes().unwrap();
        assert!(
            ExternalRelayResponseEnvelope::decode_verified::<Value>(
                &exchange_bytes,
                &bootstrap,
                ExternalRelayResponseKind::Exchange,
                &request_digest,
                Some(&binding_digest),
            )
            .is_ok()
        );
        assert!(
            ExternalRelayResponseEnvelope::decode_verified::<Value>(
                &exchange_bytes,
                &bootstrap,
                ExternalRelayResponseKind::Exchange,
                &request_digest,
                Some(&"0".repeat(64)),
            )
            .is_err()
        );
        let mut changed: Value = serde_json::from_slice(&bytes).unwrap();
        changed["payload"]["response"]["binding"] = serde_json::json!("substituted");
        let changed = lillux::canonical_json(&changed).unwrap();
        assert!(
            ExternalRelayResponseEnvelope::decode_verified::<Value>(
                changed.as_bytes(),
                &bootstrap,
                ExternalRelayResponseKind::Attach,
                &request_digest,
                None,
            )
            .is_err()
        );
        let mut noncanonical = bytes.clone();
        noncanonical.push(b' ');
        assert!(
            ExternalRelayResponseEnvelope::decode_verified::<Value>(
                &noncanonical,
                &bootstrap,
                ExternalRelayResponseKind::Attach,
                &request_digest,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn file_relay_is_a_distinct_bounded_signed_transport_selection() {
        let http = controller(&[STANDARD.encode(b"fixture DER root")]);
        let selected = ExternalControllerTransportSelection::HttpJson(http.clone());
        assert_eq!(
            serde_json::to_value(&selected).unwrap(),
            serde_json::to_value(http).unwrap()
        );
        let relay = ExternalControllerFileRelayContract {
            schema: 3,
            route_contract: EXTERNAL_CHANNEL_RELAY_CONTRACT.into(),
            owner_workspace_id: "test-owner".into(),
            private_mailbox_parent: "/run/ryeos/private-relay".into(),
            maximum_file_bytes: 1024 * 1024,
            maximum_frames: 1024,
            poll_interval_ms: 1000,
            poll_deadline_ms: 30_000,
            max_clock_skew_ms: None,
        };
        relay.validate().unwrap();
        let wire = serde_json::to_value(ExternalControllerTransportSelection::ControllerFileRelay(
            relay.clone(),
        ))
        .unwrap();
        let decoded: ExternalControllerTransportSelection =
            serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(
            decoded,
            ExternalControllerTransportSelection::ControllerFileRelay(relay)
        );
        assert!(decoded.http().is_err());
        let mut hybrid = wire;
        hybrid["https_origin"] = serde_json::json!("https://controller.example");
        assert!(serde_json::from_value::<ExternalControllerTransportSelection>(hybrid).is_err());
        let mut ordinary = bootstrap();
        ordinary.controller = decoded;
        ordinary.schema = EXTERNAL_SUPERVISOR_RELAY_BOOTSTRAP_SCHEMA;
        ordinary.tls_root_certificates_der_base64.clear();
        assert!(
            ordinary.validate().is_err(),
            "ordinary guest cannot select Q file relay"
        );
    }

    #[test]
    fn capability_reporting_is_a_required_digest_bound_choice() {
        let silent = bootstrap();
        silent.validate().unwrap();
        let mut reporting = bootstrap();
        reporting.report_capabilities = true;
        reporting.validate().unwrap();
        assert_ne!(silent.digest().unwrap(), reporting.digest().unwrap());
        let canonical: Value =
            serde_json::from_slice(&reporting.canonical_bytes().unwrap()).unwrap();
        assert_eq!(canonical["report_capabilities"], Value::Bool(true));

        let mut missing = serde_json::to_value(&silent).unwrap();
        missing
            .as_object_mut()
            .unwrap()
            .remove("report_capabilities");
        let refusal = serde_json::from_value::<ExternalSupervisorBootstrap>(missing)
            .err()
            .unwrap()
            .to_string();
        assert!(refusal.contains("report_capabilities"), "{refusal}");
        let mut untyped = serde_json::to_value(&silent).unwrap();
        untyped["report_capabilities"] = serde_json::json!("true");
        assert!(serde_json::from_value::<ExternalSupervisorBootstrap>(untyped).is_err());
    }

    #[test]
    fn a_capability_report_over_a_file_relay_is_refused_at_sealing() {
        let mut relay = relay_bootstrap();
        relay.validate().unwrap();
        relay.report_capabilities = true;
        let refusal = relay.validate().unwrap_err().to_string();
        assert!(
            refusal.contains("never over a controller file relay"),
            "{refusal}"
        );
        let mut ordinary = ordinary_relay_bootstrap();
        ordinary.report_capabilities = true;
        assert!(ordinary.validate().is_err());
    }

    #[test]
    fn retired_bootstrap_schemas_are_refused_by_name() {
        for (retired, current) in RETIRED_EXTERNAL_SUPERVISOR_BOOTSTRAP_SCHEMAS
            .into_iter()
            .zip([bootstrap(), relay_bootstrap(), ordinary_relay_bootstrap()])
        {
            let mut value = current;
            value.schema = retired;
            let refusal = value.validate().err().unwrap().to_string();
            assert!(
                refusal.contains(&format!(
                    "retired external supervisor bootstrap schema {retired}"
                )),
                "{refusal}"
            );
        }
    }

    #[test]
    fn relay_bootstrap_schema_is_paired_to_the_execution_mode() {
        let q = relay_bootstrap();
        assert_eq!(q.schema, EXTERNAL_SUPERVISOR_RELAY_BOOTSTRAP_SCHEMA);
        q.validate().unwrap();

        let ordinary = ordinary_relay_bootstrap();
        assert!(matches!(
            ordinary.candidate_program.execution_mode(),
            ryeos_external_execution_contract::ExternalExecutionMode::StructuredSession {}
        ));
        ordinary.validate().unwrap();

        let mut q_with_ordinary_schema = relay_bootstrap();
        q_with_ordinary_schema.schema = EXTERNAL_SUPERVISOR_ORDINARY_RELAY_BOOTSTRAP_SCHEMA;
        assert!(q_with_ordinary_schema.validate().is_err());

        let mut ordinary_with_q_schema = ordinary;
        ordinary_with_q_schema.schema = EXTERNAL_SUPERVISOR_RELAY_BOOTSTRAP_SCHEMA;
        assert!(ordinary_with_q_schema.validate().is_err());
    }

    #[test]
    fn network_policy_is_required_closed_and_bounded() {
        let controller = controller(&[STANDARD.encode(b"fixture root")]);
        let mut value = serde_json::to_value(&controller).unwrap();
        value.as_object_mut().unwrap().remove("network_inputs");
        assert!(serde_json::from_value::<ExternalControllerTransportContract>(value).is_err());
        let mut value = serde_json::to_value(network_policy()).unwrap();
        value["ambient"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ExternalNetworkInputPolicy>(value).is_err());
        for field in ["resolver", "hosts"] {
            let mut value = serde_json::to_value(network_policy()).unwrap();
            value.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<ExternalNetworkInputPolicy>(value).is_err());
            let mut value = serde_json::to_value(network_policy()).unwrap();
            value[field]["ambient"] = serde_json::json!(true);
            assert!(serde_json::from_value::<ExternalNetworkInputPolicy>(value).is_err());
        }
        for path in [
            "",
            "/",
            "etc/hosts",
            "/etc/../hosts",
            "/etc/./hosts",
            "/etc//hosts",
            "/etc/hosts/",
            "/etc/hosts\0",
        ] {
            let mut policy = network_policy();
            policy.resolver.source = path.into();
            assert!(policy.validate().is_err(), "accepted {path:?}");
        }
        for max_bytes in [0, 65537, u64::MAX] {
            let mut policy = network_policy();
            policy.hosts.max_bytes = max_bytes;
            assert!(policy.validate().is_err());
        }
        let mut predecessor = controller;
        predecessor.schema = 1;
        assert!(predecessor.validate().is_err());
        let mut predecessor = bootstrap();
        predecessor.schema = 5;
        assert!(predecessor.validate().is_err());
    }

    #[test]
    fn network_capture_binds_exact_policy_and_canonical_bounded_bytes() {
        let policy = network_policy();
        let maximum =
            ExternalCapturedNetworkInputs::from_bytes(&policy, &vec![0; 65536], &vec![0; 65536])
                .unwrap();
        assert!(
            lillux::canonical_json(&serde_json::to_value(maximum).unwrap())
                .unwrap()
                .len()
                <= MAX_EXTERNAL_NETWORK_CAPTURE_JSON_BYTES
        );
        let capture = ExternalCapturedNetworkInputs::from_bytes(
            &policy,
            b"nameserver 127.0.0.1\n",
            b"127.0.0.1 localhost\n",
        )
        .unwrap();
        capture.validate_for(&policy).unwrap();
        assert_eq!(capture.resolver_bytes().unwrap(), b"nameserver 127.0.0.1\n");
        assert_eq!(capture.hosts_bytes().unwrap(), b"127.0.0.1 localhost\n");
        let mut changed_policy = policy.clone();
        changed_policy.resolver.source = "/selected/resolv.conf".into();
        assert!(capture.validate_for(&changed_policy).is_err());
        changed_policy = policy.clone();
        changed_policy.hosts.max_bytes -= 1;
        assert!(capture.validate_for(&changed_policy).is_err());
        let mut changed = capture.clone();
        changed.schema = 1;
        assert!(changed.digest().is_err());
        for encoded in [
            "eA".to_owned(),
            "eB==".to_owned(),
            "!".repeat(100_000),
            STANDARD.encode(b"changed"),
        ] {
            let mut changed = capture.clone();
            changed.resolver_base64 = encoded;
            assert!(changed.validate_for(&policy).is_err());
        }
        let mut value = serde_json::to_value(&capture).unwrap();
        value["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ExternalCapturedNetworkInputs>(value).is_err());
        assert!(ExternalCapturedNetworkInputs::from_bytes(&policy, &vec![0; 65537], b"").is_err());
        assert!(ExternalCapturedNetworkInputs::from_bytes(&policy, b"", &vec![0; 65537]).is_err());
        ExternalCapturedNetworkInputs::from_bytes(&policy, &vec![0; 65536], b"").unwrap();
        let mut small = policy.clone();
        small.hosts.max_bytes = 1;
        assert!(ExternalCapturedNetworkInputs::from_bytes(&small, b"", b"ab").is_err());
        assert_ne!(
            capture.digest().unwrap(),
            ExternalCapturedNetworkInputs::from_bytes(&policy, b"other", b"")
                .unwrap()
                .digest()
                .unwrap()
        );
    }

    #[test]
    fn absent_network_input_is_accepted_only_when_not_required() {
        let mut policy = network_policy();
        // Both required: an absent input of either kind is refused.
        assert!(ExternalCapturedNetworkInputs::from_captures(&policy, None, Some(b"x")).is_err());
        assert!(ExternalCapturedNetworkInputs::from_captures(&policy, Some(b"x"), None).is_err());
        policy.hosts.required = false;
        let capture = ExternalCapturedNetworkInputs::from_captures(
            &policy,
            Some(b"nameserver 1.1.1.1\n"),
            None,
        )
        .unwrap();
        capture.validate_for(&policy).unwrap();
        assert!(capture.resolver_present);
        assert!(!capture.hosts_present);
        assert!(capture.hosts_bytes().unwrap().is_empty());
        assert_eq!(capture.hosts_digest, lillux::sha256_hex(b""));
        // The resolver is still required.
        assert!(ExternalCapturedNetworkInputs::from_captures(&policy, None, None).is_err());
        // The same capture under the policy that now requires hosts is refused.
        let mut stricter = policy.clone();
        stricter.hosts.required = true;
        assert!(capture.validate_for(&stricter).is_err());
        // An absent input carries no bytes.
        let mut smuggled = capture.clone();
        smuggled.hosts_base64 = STANDARD.encode(b"x");
        smuggled.hosts_digest = lillux::sha256_hex(b"x");
        assert!(smuggled.validate_for(&policy).is_err());
    }

    #[test]
    fn empty_file_is_not_mistaken_for_absent() {
        let mut policy = network_policy();
        policy.hosts.required = false;
        let empty =
            ExternalCapturedNetworkInputs::from_captures(&policy, Some(b"r"), Some(b"")).unwrap();
        let absent =
            ExternalCapturedNetworkInputs::from_captures(&policy, Some(b"r"), None).unwrap();
        assert_eq!(empty.hosts_base64, absent.hosts_base64);
        assert_eq!(empty.hosts_digest, absent.hosts_digest);
        assert!(empty.hosts_present && !absent.hosts_present);
        assert_ne!(empty, absent);
        assert_ne!(empty.digest().unwrap(), absent.digest().unwrap());
        // Flipping the flag on a stored capture changes its identity.
        let mut flipped = empty.clone();
        flipped.hosts_present = false;
        assert_ne!(flipped.digest().unwrap(), empty.digest().unwrap());
        let mut value = serde_json::to_value(&empty).unwrap();
        value.as_object_mut().unwrap().remove("hosts_present");
        assert!(serde_json::from_value::<ExternalCapturedNetworkInputs>(value).is_err());
    }

    #[test]
    fn required_is_mandatory_and_part_of_the_policy_digest() {
        let mut value = serde_json::to_value(network_policy()).unwrap();
        value["hosts"].as_object_mut().unwrap().remove("required");
        assert!(serde_json::from_value::<ExternalNetworkInputPolicy>(value).is_err());
        let mut optional = network_policy();
        optional.hosts.required = false;
        assert_ne!(
            optional.digest().unwrap(),
            network_policy().digest().unwrap()
        );
    }

    #[test]
    fn wire_contract_is_closed_canonical_and_bounded() {
        let request = ExternalChannelExchangeRequest::from_frame(
            "T-placement",
            "occurrence-one",
            b"signed-frame",
        )
        .unwrap();
        assert_eq!(request.decode_frame().unwrap(), b"signed-frame");
        let mut value = serde_json::to_value(&request).unwrap();
        value["ambient_url"] = serde_json::json!("https://wrong.invalid");
        assert!(serde_json::from_value::<ExternalChannelExchangeRequest>(value).is_err());

        let frame = ExternalChannelResponseFrame::new(
            1,
            lillux::sha256_hex(b"signed-frame"),
            b"signed-frame",
        )
        .unwrap();
        assert_eq!(frame.decode_frame().unwrap(), b"signed-frame");
        let invalid = ExternalChannelResponseFrame {
            frame_base64: "not canonical".into(),
            ..frame
        };
        assert!(invalid.decode_frame().is_err());
    }

    #[test]
    fn direct_bootstrap_requires_zero_export_and_exact_mode_endpoint_and_timeout() {
        use crate::external_execution::admission::ExternalDirectSealedInput;
        use ryeos_external_execution_contract::ExternalExecutionMode;

        let mut direct = bootstrap();
        direct.candidate_export_max_bytes = 0;
        direct.guest_inputs.inputs[0].destination = "/ryeos/realizations/runtime".into();
        direct.guest_inputs.executable_search.clear();
        direct.guest_input_identity = direct.guest_inputs.identity_digest().unwrap();
        // This is a transport-wire fixture, not evidence of app compilation or
        // allocation admission. Identity joins are all this test claims.
        direct.candidate_program = serde_json::from_value(serde_json::json!({
            "kind":"direct_command", "program": {
                "execution_plan_hash":"1".repeat(64), "execution_closure_digest":"2".repeat(64),
                "command":{"authority":"realization_member","executable_blob_hash":"3".repeat(64),
                    "realization_id":"runtime","realization_manifest_hash":direct.supervisor_runtime_hash,
                    "realization_mount_root":"execution_runtime","realization_mount":"runtime","relative_path":"bin/evaluate",
                    "execution_path":"/ryeos/realizations/runtime/bin/evaluate"},
                "projection":{"workspace_view":"full_snapshot","argv0":"/ryeos/realizations/runtime/bin/evaluate","arguments":[],"cwd":"/workspace",
                    "environment":direct.guest_inputs.environment,"stdin":ExternalDirectSealedInput::from_bytes(b"").unwrap(),
                    "endpoint_binding_id":"farm-direct","endpoint_binding_digest":direct.execution_binding_hash,
                    "execution_mode":{"kind":"direct_command","stdout_max_bytes":1024,"stderr_max_bytes":2048},
                    "timeout_seconds":60,"target_limits":null,"native":{"kind":"linux_isolated_read_only","required_arch":"x86_64"}},
                "guest_input_identity":direct.guest_input_identity
            }
        })).unwrap();
        direct.validate().unwrap();
        let supervisor_key = super::super::encode_channel_public_key(
            &lillux::crypto::Ed25519SigningKey::from_seed(&[43; 32]).verifying_key(),
        )
        .unwrap();
        let binding = ExecutionChannelBinding {
            schema: crate::external_execution::EXECUTION_CHANNEL_BINDING_SCHEMA,
            execution_mode: direct.candidate_program.execution_mode(),
            placement_thread_id: direct.placement_thread_id.clone(),
            allocation_request_digest: direct.allocation_request_digest.clone(),
            occurrence_id: direct.occurrence_id.clone(),
            admitted_capsule_hash: direct.admitted_capsule_hash.clone(),
            base_snapshot_hash: direct.base_snapshot_hash.clone(),
            execution_binding_hash: direct.execution_binding_hash.clone(),
            supervisor_runtime_hash: direct.supervisor_runtime_hash.clone(),
            candidate_program_digest: direct.candidate_program.digest().unwrap(),
            channel_nonce: "f".repeat(64),
            owner_public_key: direct.owner_public_key.clone(),
            supervisor_public_key: supervisor_key.clone(),
            issued_at_ms: 1_000_000,
            execution_deadline_ms: 1_060_000,
            expires_at_ms: 1_180_000,
            candidate_export_max_bytes: 0,
            max_frames: direct.binding_max_frames().unwrap(),
            max_bytes: direct.channel_max_bytes,
        };
        direct
            .validate_attached_binding(&binding, &supervisor_key)
            .unwrap();
        for mutation in ["mode", "stdout", "stderr", "endpoint", "timeout", "export"] {
            let mut changed = binding.clone();
            match mutation {
                "mode" => {
                    changed.execution_mode = ExternalExecutionMode::StructuredSession {};
                    changed.candidate_export_max_bytes = 1;
                }
                "stdout" => {
                    changed.execution_mode = ExternalExecutionMode::DirectCommand {
                        stdout_max_bytes: 1025,
                        stderr_max_bytes: 2048,
                    }
                }
                "stderr" => {
                    changed.execution_mode = ExternalExecutionMode::DirectCommand {
                        stdout_max_bytes: 1024,
                        stderr_max_bytes: 2049,
                    }
                }
                "endpoint" => changed.execution_binding_hash = "0".repeat(64),
                "timeout" => changed.execution_deadline_ms += 1,
                "export" => changed.candidate_export_max_bytes = 1,
                _ => unreachable!(),
            }
            assert!(
                direct
                    .validate_attached_binding(&changed, &supervisor_key)
                    .is_err(),
                "accepted binding {mutation}"
            );
        }
        let wire = serde_json::to_value(&direct).unwrap();
        for mutation in ["export", "channel", "endpoint", "timeout", "predecessor"] {
            let mut changed: ExternalSupervisorBootstrap =
                serde_json::from_value(wire.clone()).unwrap();
            match mutation {
                "export" => changed.candidate_export_max_bytes = 1,
                "channel" => changed.channel_max_bytes = 0,
                "endpoint" => changed.execution_binding_hash = "0".repeat(64),
                "timeout" => changed.execution_timeout_seconds = 61,
                "predecessor" => changed.schema = 6,
                _ => unreachable!(),
            }
            assert!(changed.validate().is_err(), "accepted bootstrap {mutation}");
        }
        let mut shorter: ExternalSupervisorBootstrap =
            serde_json::from_value(wire.clone()).unwrap();
        shorter.execution_timeout_seconds = 59;
        shorter.validate().unwrap();
        assert!(
            shorter
                .validate_attached_binding(&binding, &supervisor_key)
                .is_err()
        );
        let mut missing_tag = wire.clone();
        missing_tag["candidate_program"]
            .as_object_mut()
            .unwrap()
            .remove("kind");
        assert!(serde_json::from_value::<ExternalSupervisorBootstrap>(missing_tag).is_err());
        let mut untagged = wire;
        untagged["candidate_program"] = untagged["candidate_program"]["program"].clone();
        assert!(serde_json::from_value::<ExternalSupervisorBootstrap>(untagged).is_err());
        let mut session = bootstrap();
        session.validate().unwrap();
        session.candidate_export_max_bytes = 0;
        assert!(session.validate().is_err());
    }

    #[test]
    fn guest_freshness_tolerates_declared_skew_in_both_directions_and_names_the_cause() {
        const DEADLINE: i64 = 2_000_000;
        for mut bootstrap in [bootstrap(), relay_bootstrap()] {
            assert_eq!(bootstrap.attachment_deadline_ms, DEADLINE);
            let trust = "unsynchronized";
            // Guest clock behind the controller's by far more than the
            // tolerance: still fresh, since only a late guest can be stale.
            bootstrap
                .validate_fresh_on_guest(DEADLINE - 1_500_000, &trust)
                .unwrap();
            // Guest clock ahead, inside the 60 s fallback applied when the
            // contract declares none.
            assert_eq!(bootstrap.controller.declared_max_clock_skew_ms(), None);
            bootstrap
                .validate_fresh_on_guest(DEADLINE + 59_999, &trust)
                .unwrap();
            let refusal = bootstrap
                .validate_fresh_on_guest(DEADLINE + 94_000, &trust)
                .unwrap_err();
            assert_eq!(
                refusal.to_string(),
                "guest clock is 94 s past the controller's attachment deadline; \
                 declared skew tolerance 60 s; guest clock trust: unsynchronized"
            );
            // The contract's own declaration replaces the fallback.
            match &mut bootstrap.controller {
                ExternalControllerTransportSelection::HttpJson(http) => {
                    http.max_clock_skew_ms = Some(120_000)
                }
                ExternalControllerTransportSelection::ControllerFileRelay(relay) => {
                    relay.max_clock_skew_ms = Some(120_000)
                }
            }
            bootstrap
                .validate_fresh_on_guest(DEADLINE + 94_000, &trust)
                .unwrap();
            let refusal = bootstrap
                .validate_fresh_on_guest(DEADLINE + 3_600_000, &"synchronized (maximum error 9 us)")
                .unwrap_err();
            assert!(
                refusal
                    .to_string()
                    .ends_with("declared skew tolerance 120 s; guest clock trust: synchronized (maximum error 9 us)"),
                "{refusal}"
            );
            // The controller's own freshness check keeps wall-clock meaning.
            assert!(bootstrap.validate_at(DEADLINE + 1).is_err());
        }
    }

    #[test]
    fn declared_clock_skew_is_bounded_and_absent_by_default_in_canonical_bytes() {
        let mut http = controller(&["root".to_owned()]);
        assert!(
            !serde_json::to_string(&http)
                .unwrap()
                .contains("max_clock_skew_ms")
        );
        http.max_clock_skew_ms = Some(60_000);
        assert!(
            serde_json::to_string(&http)
                .unwrap()
                .contains("\"max_clock_skew_ms\":60000")
        );
        http.max_clock_skew_ms = Some(600_001);
        assert!(http.validate().is_err());
    }

    #[test]
    fn controller_transport_is_canonical_and_bootstrap_pins_every_binding_coordinate() {
        let bootstrap = bootstrap();
        bootstrap.validate_at(1_000_000).unwrap();
        assert_eq!(
            bootstrap
                .controller
                .http()
                .unwrap()
                .attach_url()
                .unwrap()
                .as_str(),
            "https://controller.example:7443/external-execution/channel/attach"
        );
        assert_eq!(
            bootstrap
                .controller
                .http()
                .unwrap()
                .exchange_url()
                .unwrap()
                .as_str(),
            "https://controller.example:7443/external-execution/channel/exchange"
        );
        let supervisor_public_key = super::super::encode_channel_public_key(
            &lillux::crypto::Ed25519SigningKey::from_seed(&[43; 32]).verifying_key(),
        )
        .unwrap();
        let binding = ExecutionChannelBinding {
            schema: crate::external_execution::EXECUTION_CHANNEL_BINDING_SCHEMA,
            execution_mode:
                ryeos_external_execution_contract::ExternalExecutionMode::StructuredSession {},
            placement_thread_id: bootstrap.placement_thread_id.clone(),
            allocation_request_digest: bootstrap.allocation_request_digest.clone(),
            occurrence_id: bootstrap.occurrence_id.clone(),
            admitted_capsule_hash: bootstrap.admitted_capsule_hash.clone(),
            base_snapshot_hash: bootstrap.base_snapshot_hash.clone(),
            execution_binding_hash: bootstrap.execution_binding_hash.clone(),
            supervisor_runtime_hash: bootstrap.supervisor_runtime_hash.clone(),
            candidate_program_digest: bootstrap.candidate_program.digest().unwrap(),
            channel_nonce: "f".repeat(64),
            owner_public_key: bootstrap.owner_public_key.clone(),
            supervisor_public_key: supervisor_public_key.clone(),
            issued_at_ms: 1_000_000,
            execution_deadline_ms: 1_060_000,
            expires_at_ms: 1_180_000,
            candidate_export_max_bytes: bootstrap.candidate_export_max_bytes,
            max_frames: bootstrap.binding_max_frames().unwrap(),
            max_bytes: bootstrap.channel_max_bytes,
        };
        let response = ExternalChannelAttachResponse {
            schema: EXTERNAL_CHANNEL_TRANSPORT_SCHEMA,
            binding_digest: binding.digest().unwrap(),
            binding,
        };
        response
            .validate_for_bootstrap(&bootstrap, &supervisor_public_key)
            .unwrap();

        let mut changed: ExternalSupervisorBootstrap =
            serde_json::from_value(serde_json::to_value(&bootstrap).unwrap()).unwrap();
        changed.controller.http_mut().unwrap().https_origin =
            "https://controller.example:443".into();
        assert!(changed.validate().is_err());
        let mut changed: ExternalSupervisorBootstrap =
            serde_json::from_value(serde_json::to_value(&bootstrap).unwrap()).unwrap();
        changed.tls_root_certificates_der_base64 = vec![STANDARD.encode(b"other root")];
        assert!(changed.validate().is_err());
        let mut changed: ExternalSupervisorBootstrap =
            serde_json::from_value(serde_json::to_value(&bootstrap).unwrap()).unwrap();
        changed
            .candidate_program
            .worker_mut()
            .unwrap()
            .requirement
            .runtime_recipe
            .arguments
            .push("--changed".into());
        assert!(changed.validate().is_err());
        let mut changed_binding = response.binding.clone();
        changed_binding.owner_public_key = super::super::encode_channel_public_key(
            &lillux::crypto::Ed25519SigningKey::from_seed(&[44; 32]).verifying_key(),
        )
        .unwrap();
        assert!(
            bootstrap
                .validate_attached_binding(&changed_binding, &supervisor_public_key)
                .is_err()
        );
        let mut changed_binding = response.binding.clone();
        changed_binding.candidate_program_digest = "0".repeat(64);
        assert!(
            bootstrap
                .validate_attached_binding(&changed_binding, &supervisor_public_key)
                .is_err()
        );
    }

    fn stream_response(frame_bytes: usize) -> ExternalChannelExchangeResponse {
        let frame = vec![b'f'; frame_bytes];
        ExternalChannelExchangeResponse {
            schema: EXTERNAL_CHANNEL_TRANSPORT_SCHEMA,
            incoming_new: true,
            incoming_sequence: 1,
            incoming_frame_digest: "1".repeat(64),
            acknowledgement_frame_digest: Some("2".repeat(64)),
            outbound_frames: vec![
                ExternalChannelResponseFrame::new(1, lillux::sha256_hex(&frame), &frame).unwrap(),
            ],
            urgent_revocation_frame: None,
        }
    }

    #[test]
    fn stream_inbound_message_is_one_bounded_nonempty_frame() {
        let full = vec![b'{'; MAX_EXTERNAL_CHANNEL_STREAM_INBOUND_BYTES];
        assert_eq!(
            external_channel_stream_inbound_frame(&full).unwrap().len(),
            MAX_EXTERNAL_CHANNEL_STREAM_INBOUND_BYTES
        );
        assert_eq!(
            MAX_EXTERNAL_CHANNEL_STREAM_INBOUND_BYTES,
            super::super::MAX_FRAME_BYTES
        );
        assert!(external_channel_stream_inbound_frame(&[]).is_err());
        let over = vec![b'{'; MAX_EXTERNAL_CHANNEL_STREAM_INBOUND_BYTES + 1];
        assert!(external_channel_stream_inbound_frame(&over).is_err());
    }

    #[test]
    fn stream_response_round_trips_canonically_within_its_message_bound() {
        let response = stream_response(1024);
        let message = encode_external_channel_stream_response(&response).unwrap();
        let decoded = decode_external_channel_stream_response(&message).unwrap();
        assert_eq!(
            encode_external_channel_stream_response(&decoded).unwrap(),
            message
        );
        assert_eq!(
            decoded.outbound_frames[0].decode_frame().unwrap().len(),
            1024
        );

        let pretty = serde_json::to_vec_pretty(&response).unwrap();
        assert!(decode_external_channel_stream_response(&pretty).is_err());
        let mut unknown = serde_json::to_value(&response).unwrap();
        unknown["extra"] = serde_json::json!(true);
        let unknown = lillux::canonical_json(&unknown).unwrap().into_bytes();
        assert!(decode_external_channel_stream_response(&unknown).is_err());
        assert!(decode_external_channel_stream_response(&[]).is_err());
    }

    #[test]
    fn stream_carries_large_route_responses_and_refuses_beyond_its_bound() {
        // A response far above the old per-message cap still fits in one
        // stream message: the stream does not narrow the exchange.
        let response = stream_response(256 * 1024);
        response.validate_shape().unwrap();
        let message = encode_external_channel_stream_response(&response).unwrap();
        assert!(message.len() <= MAX_EXTERNAL_CHANNEL_STREAM_OUTBOUND_BYTES);
        let decoded = decode_external_channel_stream_response(&message).unwrap();
        assert_eq!(
            encode_external_channel_stream_response(&decoded).unwrap(),
            message
        );
        let over = vec![b'{'; MAX_EXTERNAL_CHANNEL_STREAM_OUTBOUND_BYTES + 1];
        assert!(decode_external_channel_stream_response(&over).is_err());
    }
}
