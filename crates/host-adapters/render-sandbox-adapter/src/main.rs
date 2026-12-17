//! Fail-closed controller-side adapter for the pinned early-access Render CLI
//! Sandbox schema. The Sandbox proxy is deliberately not invoked: its URL
//! validation contract and RyeOS bootstrap mapping are not established.

mod activation_contact;
mod contact_failure;
mod fail_class;
mod inventory;
mod lease;
mod provider_spec;
mod proxy_route;
mod relay_contact;
mod relay_file;
mod restored_verifier_contact;
mod snapshot_bootstrap;
mod snapshot_production;
mod snapshot_provider_spec;
mod snapshot_qualification;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::thread::JoinHandle;

use anyhow::{Context as _, Result, ensure};
use base64::Engine as _;
use lillux::network::{NetworkCancellation, NetworkContext};
use lillux::time::{Duration, MonotonicDeadline};
use provider_spec::{PlanValue, ProviderSpec, RouteName, RouteTarget};
use ryeos_effect_contract::rfc3339;
use ryeos_external_execution_contract::{
    LIFECYCLE_ADAPTER_EXECUTABLE_FD_ENV, LIFECYCLE_ADAPTER_PROTOCOL, LIFECYCLE_BOOTSTRAP_FD_ENV,
    LIFECYCLE_HOSTS_FD_ENV, LIFECYCLE_HOSTS_PRESENT_ENV, LIFECYCLE_HOSTS_SHA256_ENV,
    LIFECYCLE_NETWORK_POLICY_SHA256_ENV, LIFECYCLE_PROVIDER_SPEC_FD_ENV,
    LIFECYCLE_PROVIDER_SPEC_SHA256_ENV, LIFECYCLE_REQUEST_FD_ENV, LIFECYCLE_RESOLVER_FD_ENV,
    LIFECYCLE_RESOLVER_PRESENT_ENV, LIFECYCLE_RESOLVER_SHA256_ENV, LIFECYCLE_SETTINGS_FD_ENV,
    LIFECYCLE_SIGNED_ASSIGNMENT_FD_ENV, LIFECYCLE_SIGNED_IMPORT_FD_ENV,
    LifecycleAdapterInspectionRequest, LifecycleAdapterInspectionResponse, LifecycleAdapterRequest,
    LifecycleAdapterResponse, LifecycleArtifactInspection, LifecycleArtifactRole,
    MAX_LIFECYCLE_PROVIDER_SPEC_BYTES, MAX_LIFECYCLE_REQUEST_BYTES, TerminalBasis, canonical_json,
    from_json_slice_strict,
};
use ryeos_http_transport::{
    ContactState, Deadlines, Header, HttpClient, HttpError, HttpRequest, HttpResponse, Limits,
    RequestBodySource,
};
use ryeos_remote_lease_core::{
    operation_deadline, read_sealed_env, request_deadline, write_response, write_response_bounded,
};
use serde::{Deserialize, Serialize};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::{Handle as SignalHandle, Signals};
use zeroize::Zeroizing;

const ADAPTER_ID: &str = "render-sandbox-early-access";
const ADAPTER_BUILD: &str = "ryeos-render-sandbox-lifecycle-adapter.0.1.0";
const MAX_SETTINGS_BYTES: usize = 256 * 1024;
const MAX_API_RESPONSE_BYTES: u64 = 256 * 1024;
const MAX_ROOTS: usize = 8;
const MAX_ROOT_TOTAL_BYTES: usize = 256 * 1024;
const MAX_ROOT_BYTES: usize = 64 * 1024;
const MAX_NETWORK_INPUT_BYTES: usize = 64 * 1024;
// A slow link or a busy provider is not a failure. Each call's absolute deadline
// is the real bound; these only catch a connection that has stopped entirely.
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Fixed part of the wait for a `/files/upload` reply, covering request
/// handling that does not depend on the upload size.
const UPLOAD_RESPONSE_WAIT_BASE: Duration = Duration::from_secs(15);
/// Per-MiB part of the wait for a `/files/upload` reply.
const UPLOAD_RESPONSE_WAIT_PER_MIB: Duration = Duration::from_secs(2);

/// How long to wait for the first response byte after a file upload body has
/// been fully sent. Render receives and extracts the whole tar before it
/// answers, so the silence after transmission is server processing time that
/// grows with the upload size, not a stalled line. The idle bound still
/// governs transmission and every later read, and the operation's absolute
/// deadline caps this wait.
fn upload_response_wait(upload_bytes: u64) -> Duration {
    const MIB: u64 = 1024 * 1024;
    let mebibytes = u32::try_from(upload_bytes.div_ceil(MIB)).unwrap_or(u32::MAX);
    UPLOAD_RESPONSE_WAIT_BASE.saturating_add(UPLOAD_RESPONSE_WAIT_PER_MIB.saturating_mul(mebibytes))
}
const GUEST_OWNER_EXECUTABLE: &str =
    "/ryeos/guest-runtime/bin/ryeos-external-guest-occurrence-owner";
const SIGNED_IMPORT_REMOTE_PATH: &str = "/ryeos/activation/signed-import.json";
const GUEST_PACKAGE_REMOTE_PATH: &str = "/ryeos/activation/guest-package";

/// Exact, pre-contact inputs for the eventual one-shot upload and launch.
/// This is not provider authority: the current signed Render spec still
/// refuses activation until the installed snapshot and lost-stream behavior
/// are qualified. It prevents that later transport from choosing paths or a
/// command independently of the verified handoff.
struct ActivationDeliveryPlan {
    signed_import_remote_path: &'static str,
    signed_import_sha256: String,
    signed_import_bytes: u64,
    guest_package_remote_path: &'static str,
    guest_package_sha256: String,
    guest_package_bytes: u64,
    owner_command: String,
}

struct PreparedActivationInput {
    signed_import: Vec<u8>,
    package: lillux::InheritedDescriptorAuthority,
    delivery: ActivationDeliveryPlan,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    schema: u32,
    owner_id: String,
    plan: RenderPlan,
    region: String,
    snapshot_id: String,
    tls_roots_der_base64: Vec<String>,
}

trait RenderApiSettings {
    fn owner_id(&self) -> &str;
    fn tls_roots_der_base64(&self) -> &[String];
}

impl RenderApiSettings for Settings {
    fn owner_id(&self) -> &str {
        &self.owner_id
    }
    fn tls_roots_der_base64(&self) -> &[String] {
        &self.tls_roots_der_base64
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum RenderPlan {
    Starter,
    Standard,
    Pro,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CreateSandboxBody {
    #[serde(rename = "ownerId")]
    owner_id: String,
    plan: RenderPlan,
    region: String,
    #[serde(rename = "timeoutSeconds")]
    timeout_seconds: u32,
    #[serde(rename = "networkPolicy")]
    network_policy: NetworkPolicy,
    #[serde(rename = "snapshotId", skip_serializing_if = "Option::is_none")]
    snapshot_id: Option<String>,
}

/// The `networkPolicy` of a Render create request. It names `type` only and
/// never the deprecated `default` alias; `rules` is present exactly for
/// `allow-list`.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NetworkPolicy {
    #[serde(rename = "type")]
    policy_type: provider_spec::NetworkPolicyType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rules: Option<Vec<provider_spec::EgressRule>>,
}

impl NetworkPolicy {
    fn requested(policy: &provider_spec::EgressPolicy) -> Self {
        Self {
            policy_type: policy.policy_type,
            rules: match policy.policy_type {
                provider_spec::NetworkPolicyType::DenyAll => None,
                provider_spec::NetworkPolicyType::AllowList => Some(policy.rules.clone()),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RenderSandboxStatus {
    Creating,
    Errored,
    Resuming,
    Running,
    Suspended,
    Suspending,
    Terminated,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum RenderSandboxPlan {
    Starter,
    Standard,
    Pro,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum RenderNetworkPolicyType {
    AllowAll,
    AllowList,
    DenyAll,
}

/// One echoed egress rule, kept as Render wrote it so a changed protocol is a
/// mismatch rather than a parse coercion.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RenderEchoedEgressRule {
    domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
}

/// The `networkPolicy` Render echoes on create and on every read. `default`
/// is a deprecated alias of `type`; `rules` is present for `allow-list`.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RenderNetworkPolicy {
    #[serde(rename = "type")]
    policy_type: RenderNetworkPolicyType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default: Option<RenderNetworkPolicyType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rules: Option<Vec<RenderEchoedEgressRule>>,
}

impl RenderNetworkPolicy {
    /// Whether this echo is exactly `expected`. Workload: every Render
    /// Sandbox this adapter binds or observes, above all a remote Codex lease
    /// whose guest may reach only its controller. The echoed `type` must
    /// equal the requested one, `default` when present must equal `type`, and
    /// the echoed rules must equal the requested rules byte for byte as
    /// canonical JSON, in the requested order. Any difference leaves the
    /// Sandbox unbound or unobserved, never trusted.
    ///
    /// The allow-list comparison is order-exact over canonical JSON. If the
    /// provider reorders or normalises the hosts it echoes (case, trailing
    /// dot, wildcard form), termination never settles and stays
    /// TerminationPending rather than being trusted. This fail-closed
    /// behaviour is deliberate.
    fn matches(&self, expected: &provider_spec::EgressPolicy) -> bool {
        let expected_type = match expected.policy_type {
            provider_spec::NetworkPolicyType::DenyAll => RenderNetworkPolicyType::DenyAll,
            provider_spec::NetworkPolicyType::AllowList => RenderNetworkPolicyType::AllowList,
        };
        if self.policy_type != expected_type
            || self.default.is_some_and(|alias| alias != self.policy_type)
        {
            return false;
        }
        match (expected.policy_type, &self.rules) {
            (provider_spec::NetworkPolicyType::DenyAll, None) => expected.rules.is_empty(),
            (provider_spec::NetworkPolicyType::AllowList, Some(echoed)) => {
                !expected.rules.is_empty()
                    && match (canonical_json(echoed), canonical_json(&expected.rules)) {
                        (Ok(echoed), Ok(expected)) => echoed == expected,
                        _ => false,
                    }
            }
            _ => false,
        }
    }
}

/// Exact fields emitted by the pinned CLI's generated Sandbox model.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RenderSandbox {
    #[serde(rename = "createdAt")]
    created_at: String,
    id: String,
    #[serde(rename = "idleTimeoutSeconds")]
    idle_timeout_seconds: u32,
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "networkPolicy")]
    network_policy: RenderNetworkPolicy,
    plan: RenderSandboxPlan,
    region: String,
    #[serde(rename = "sandboxGroupId")]
    sandbox_group_id: String,
    status: RenderSandboxStatus,
    #[serde(rename = "terminatedAt", default)]
    terminated_at: Option<String>,
    #[serde(rename = "timeoutSeconds")]
    timeout_seconds: u32,
}

/// The longest idle timeout the adapter accepts from the provider: one day.
const MAX_IDLE_TIMEOUT_SECONDS: u32 = 86_400;

impl RenderSandbox {
    /// The provider-assigned attributes that no request field pins: a positive
    /// idle timeout within one day, a well-formed sandbox group id and, when
    /// present, a bounded printable name. The
    /// idle timeout is independent of `timeoutSeconds` (the live service
    /// reports 900 for a 600 second lifetime).
    fn provider_attributes_valid(&self) -> bool {
        (1..=MAX_IDLE_TIMEOUT_SECONDS).contains(&self.idle_timeout_seconds)
            && valid_sandbox_group_id(&self.sandbox_group_id)
            && self.name.as_deref().is_none_or(valid_sandbox_name)
    }
}

fn valid_sandbox_name(value: &str) -> bool {
    value.len() <= 1024 && !value.chars().any(char::is_control)
}

fn valid_sandbox_group_id(value: &str) -> bool {
    value.starts_with("sbg-")
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct AllocationEvidence<'a> {
    schema: u32,
    provider: &'static str,
    operation_id: &'a str,
    binding_hash: &'a str,
    request_digest: &'a str,
    snapshot_id: &'a str,
    guest_base_snapshot_hash: &'a str,
    sandbox_id: &'a str,
    network_policy: &'a provider_spec::EgressPolicy,
    response_sha256: &'a str,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct TerminalEvidence<'a> {
    schema: u32,
    provider: &'static str,
    terminal_state: &'static str,
    /// Why this observation is terminal; hashed into the provider observation
    /// digest.
    basis: TerminalBasis,
    operation_id: &'a str,
    binding_hash: &'a str,
    request_digest: &'a str,
    occurrence_id: &'a str,
    termination_request_digest: &'a str,
    terminated_at: Option<&'a str>,
    sandbox_response_sha256: &'a str,
}

/// How a termination GET's status reads. Only an exact 200 body or a
/// definitive 404 under one of two proofs can settle: this operation's own
/// accepted terminate request, or the lease having run past its stated latest
/// end plus the adapter's grace. Every other status (5xx, auth, rate limit)
/// is left pending, however late.
#[derive(Debug, PartialEq, Eq)]
enum TerminationGetStatus {
    ReadBody,
    NotFound(TerminalBasis),
    Pending,
}

fn classify_termination_get(
    status: u16,
    accepted_terminate: bool,
    past_latest_lease_end: bool,
) -> TerminationGetStatus {
    match status {
        200 => TerminationGetStatus::ReadBody,
        404 if accepted_terminate => {
            TerminationGetStatus::NotFound(TerminalBasis::AcceptedTerminateThenNotFound)
        }
        404 if past_latest_lease_end => {
            TerminationGetStatus::NotFound(TerminalBasis::PastLatestLeaseEndNotFound)
        }
        _ => TerminationGetStatus::Pending,
    }
}

fn terminate_request_accepted(status: u16) -> bool {
    (200..300).contains(&status)
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct NoOccurrenceEvidence<'a> {
    schema: u32,
    provider: &'static str,
    operation_id: &'a str,
    binding_hash: &'a str,
    request_digest: &'a str,
    snapshot_id: &'a str,
    guest_base_snapshot_hash: &'a str,
    basis: &'a str,
    reason: &'a str,
}

struct SignalCancellation {
    handle: SignalHandle,
    listener: Option<JoinHandle<()>>,
}

impl SignalCancellation {
    fn install(cancellation: NetworkCancellation) -> Result<Self> {
        let mut signals = Signals::new([SIGINT, SIGTERM])?;
        let handle = signals.handle();
        let listener = std::thread::Builder::new()
            .name("render-adapter-cancel".into())
            .spawn(move || {
                if signals.forever().next().is_some() {
                    cancellation.cancel();
                }
            })?;
        Ok(Self {
            handle,
            listener: Some(listener),
        })
    }
}

impl Drop for SignalCancellation {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(listener) = self.listener.take() {
            let _ = listener.join();
        }
    }
}

fn main() {
    if let Err(error) = run() {
        // Never forward provider text, credentials, URLs, or settings to stderr:
        // only the compile-time class word and its stable exit code leave.
        let class = fail_class::FailClass::of(&error);
        let _ = writeln!(
            std::io::stderr(),
            "render lifecycle adapter failed closed: {}",
            class.word()
        );
        std::process::exit(match class {
            // An error no step classified still names the invocation that
            // failed, by a stable exit code and no text.
            fail_class::FailClass::Other => {
                fail_class::unclassified_exit_code(std::env::args().nth(1).as_deref())
            }
            _ => class.exit_code(),
        });
    }
}

fn run() -> Result<()> {
    use fail_class::{Classify as _, FailClass};
    let adapter = unsafe {
        lillux::take_inherited_descriptor_authority_from_env(LIFECYCLE_ADAPTER_EXECUTABLE_FD_ENV)
    }
    .map_err(anyhow::Error::msg)
    .classed(FailClass::ExecutableAuthority)?;
    match std::env::args().nth(1).as_deref() {
        Some("inspect") => inspect(&adapter),
        Some("operate") => operate(),
        Some("admit-lease") => ryeos_remote_lease_core::admit_lease(ADAPTER_ID, parse_lease_spec),
        Some("await-lease-ready") => {
            ryeos_remote_lease_core::await_lease_ready(ADAPTER_ID, parse_lease_spec)
        }
        Some("relay-file") => relay_file::operate(),
        Some("produce-snapshot") => snapshot_production::operate(&adapter),
        Some("produce-snapshot-upload") => snapshot_production::operate_upload(&adapter),
        Some("produce-snapshot-create") => snapshot_production::operate_create(&adapter),
        Some("bootstrap-source-create") => snapshot_bootstrap::create_source_sandbox(&adapter),
        Some("bootstrap-source-readiness") => {
            snapshot_bootstrap::observe_source_readiness(&adapter)
        }
        Some("bootstrap-source-terminate") => {
            snapshot_bootstrap::terminate_source_sandbox(&adapter, true)
        }
        Some("bootstrap-source-observe-termination") => {
            snapshot_bootstrap::terminate_source_sandbox(&adapter, false)
        }
        Some("observe-snapshot-readiness") => snapshot_production::observe_readiness(&adapter),
        Some("qualify-snapshot-create") => {
            snapshot_qualification::create_restored_sandbox(&adapter)
        }
        Some("qualify-snapshot-verify") => snapshot_qualification::run_restored_verifier(&adapter),
        Some("qualify-snapshot-observe") => {
            snapshot_qualification::observe_restored_sandbox(&adapter)
        }
        Some("qualify-snapshot-terminate") => {
            snapshot_qualification::terminate_restored_sandbox(&adapter, true)
        }
        Some("observe-snapshot-termination") => {
            snapshot_qualification::terminate_restored_sandbox(&adapter, false)
        }
        Some("list-provider-resources") => inventory::list_provider_resources(&adapter),
        _ => anyhow::bail!("unsupported lifecycle invocation"),
    }
}

/// Parse the captured provider spec a lease operation reads, under its
/// captured digest and this adapter's settings schema.
fn parse_lease_spec(provider_spec_bytes: &[u8], captured_sha256: &str) -> Result<ProviderSpec> {
    let schema_digest = lillux::sha256_hex(include_bytes!("../fixtures/settings.schema.json"));
    let (provider_spec, _observed_sha256) =
        parse_provider_spec_bytes(provider_spec_bytes, captured_sha256, &schema_digest)?;
    Ok(provider_spec)
}

fn inspect(adapter: &lillux::InheritedDescriptorAuthority) -> Result<()> {
    let request_bytes = read_sealed_env(LIFECYCLE_REQUEST_FD_ENV, MAX_LIFECYCLE_REQUEST_BYTES)?;
    let request: LifecycleAdapterInspectionRequest =
        from_json_slice_strict(&request_bytes, MAX_LIFECYCLE_REQUEST_BYTES)?;
    request.validate()?;
    ensure!(
        canonical_json(&request)? == request_bytes,
        "inspection request is noncanonical"
    );
    ensure!(
        request.adapter_id == ADAPTER_ID
            && request.protocol == LIFECYCLE_ADAPTER_PROTOCOL
            && request.target == lillux::platform::current_binary_target()?,
        "inspection does not match this adapter's narrow declaration"
    );
    let schema_digest = lillux::sha256_hex(include_bytes!("../fixtures/settings.schema.json"));
    ensure!(
        request.settings_schema_digest == schema_digest,
        "settings schema digest does not match this adapter"
    );
    let provider_spec_authority =
        unsafe { lillux::take_inherited_descriptor_authority(request.provider_spec.descriptor) }
            .map_err(anyhow::Error::msg)?;
    let provider_spec_descriptor = provider_spec_authority
        .inherited_descriptor()
        .map_err(anyhow::Error::msg)?;
    let provider_spec_bytes = lillux::read_sealed_inherited_descriptor(
        provider_spec_descriptor,
        usize::try_from(MAX_LIFECYCLE_PROVIDER_SPEC_BYTES)?,
    )
    .map_err(anyhow::Error::msg)?;
    ensure!(
        u64::try_from(provider_spec_bytes.len())? == request.provider_spec.bytes,
        "provider spec size differs from the inspection declaration"
    );
    let (provider_spec, provider_spec_sha256) = parse_provider_spec_bytes(
        &provider_spec_bytes,
        &request.provider_spec.digest,
        &schema_digest,
    )?;
    let observed_snapshot_production_spec_sha256 = request
        .snapshot_production_spec
        .as_ref()
        .map(|inspection| -> Result<String> {
            // SAFETY: the trusted runner transferred this exact descriptor once
            // into this single-threaded inspection process.
            let authority =
                unsafe { lillux::take_inherited_descriptor_authority(inspection.descriptor) }
                    .map_err(anyhow::Error::msg)?;
            let bytes = lillux::read_sealed_inherited_descriptor(
                authority
                    .inherited_descriptor()
                    .map_err(anyhow::Error::msg)?,
                snapshot_provider_spec::MAX_SPEC_BYTES,
            )
            .map_err(anyhow::Error::msg)?;
            ensure!(
                u64::try_from(bytes.len())? == inspection.bytes
                    && lillux::sha256_hex(&bytes) == inspection.digest,
                "snapshot production spec differs from its signed inspection identity"
            );
            snapshot_provider_spec::SnapshotProductionSpec::parse(&bytes)?;
            Ok(inspection.digest.clone())
        })
        .transpose()?;
    let effective_capabilities = provider_spec.effective_capabilities();
    ensure!(
        !effective_capabilities.is_empty()
            && effective_capabilities.is_subset(&request.declared_capabilities),
        "provider spec proof profiles exceed the signed capability ceiling"
    );
    verify_artifact(adapter, &request.adapter_artifact_hash, None)?;

    let mut artifacts = BTreeMap::new();
    for (role, inspection) in &request.artifacts {
        // SAFETY: the trusted runner transferred each exact artifact descriptor
        // once for this single-threaded inspection process.
        let authority =
            unsafe { lillux::take_inherited_descriptor_authority(inspection.descriptor) }
                .map_err(anyhow::Error::msg)?;
        verify_artifact(&authority, &inspection.digest, Some(inspection.bytes))?;
        artifacts.insert(
            *role,
            LifecycleArtifactInspection {
                descriptor: inspection.descriptor,
                digest: inspection.digest.clone(),
                bytes: inspection.bytes,
            },
        );
    }
    ensure!(
        (2..=3).contains(&artifacts.len())
            && artifacts.contains_key(&LifecycleArtifactRole::Supervisor)
            && artifacts.contains_key(&LifecycleArtifactRole::Launcher),
        "inspection requires exact bootstrap artifacts"
    );
    let response = LifecycleAdapterInspectionResponse {
        schema: 1,
        protocol: LIFECYCLE_ADAPTER_PROTOCOL.into(),
        adapter_id: ADAPTER_ID.into(),
        adapter_build: ADAPTER_BUILD.into(),
        observed_adapter_artifact_hash: request.adapter_artifact_hash.clone(),
        observed_settings_schema_digest: schema_digest,
        target: request.target.clone(),
        effective_capabilities,
        observed_provider_spec_sha256: provider_spec_sha256,
        observed_snapshot_production_spec_sha256,
        observed_bootstrap_profile_digest: Some(provider_spec.bootstrap_profile_digest().into()),
        artifacts,
    };
    response.validate_for(&request)?;
    write_response(&response)
}

fn operate() -> Result<()> {
    use fail_class::{Classify as _, FailClass, ensure_class};
    // Start the one operation deadline before reading any request/configuration
    // descriptor. The signed parent budget is never renewed by local work.
    let mut deadline = operation_deadline().classed(FailClass::Deadline)?;
    let cancellation = NetworkCancellation::default();
    let _signal_cancellation = SignalCancellation::install(cancellation.clone())
        .classed(FailClass::CancellationInstall)?;
    let request_bytes = read_sealed_env(LIFECYCLE_REQUEST_FD_ENV, MAX_LIFECYCLE_REQUEST_BYTES)
        .classed(FailClass::RequestParse)?;
    let request: LifecycleAdapterRequest =
        from_json_slice_strict(&request_bytes, MAX_LIFECYCLE_REQUEST_BYTES)
            .classed(FailClass::RequestParse)?;
    request.validate().classed(FailClass::RequestParse)?;
    ensure!(
        request.canonical_bytes().classed(FailClass::RequestParse)? == request_bytes,
        "operation request is noncanonical"
    );
    let maximum_provider_spec_bytes = usize::try_from(MAX_LIFECYCLE_PROVIDER_SPEC_BYTES)?;
    let provider_spec_bytes =
        read_sealed_env(LIFECYCLE_PROVIDER_SPEC_FD_ENV, maximum_provider_spec_bytes)
            .classed(FailClass::SpecDigest)?;
    let provider_spec_sha256 = std::env::var(LIFECYCLE_PROVIDER_SPEC_SHA256_ENV)
        .context("missing captured provider spec digest")
        .classed(FailClass::SpecDigest)?;
    let schema_digest = lillux::sha256_hex(include_bytes!("../fixtures/settings.schema.json"));
    let (provider_spec, _provider_spec_sha256) =
        parse_provider_spec_bytes(&provider_spec_bytes, &provider_spec_sha256, &schema_digest)
            .classed(FailClass::SpecDigest)?;
    // A remote Codex lease's admitted request names its guest egress. It
    // selects the exact policy the create requests and every read of the
    // Sandbox must echo. A policy the signed spec cannot create fails closed
    // here, before any credential or network input is read.
    let lease_egress = match ryeos_remote_lease_core::read_lease_admission()
        .classed(FailClass::LeaseAdmissionInput)?
    {
        Some(admission) => {
            if admission.adapter_id != ADAPTER_ID
                || admission.provider_spec_sha256 != provider_spec_sha256
            {
                return Err(anyhow::anyhow!(
                    "lease admission names a different adapter or provider spec"
                )
                .context(FailClass::LeaseAdmissionInput));
            }
            admission.guest_network_allow
        }
        None => BTreeSet::new(),
    };
    let egress_policy = provider_spec
        .egress_policy(&lease_egress)
        .classed(FailClass::EgressPolicy)?;
    // A disabled signed profile cannot turn an already claimed activation
    // into a silent pending observation. Reject before reading guest inputs,
    // network inputs, or credentials. Reconciliation remains observation-only
    // for an earlier, possibly contacted attempt.
    if matches!(&request, LifecycleAdapterRequest::ActivateSupervisor { .. }) {
        ensure!(
            provider_spec.one_shot_activation_enabled(),
            "signed Render provider spec does not authorize supervisor activation contact"
        );
    }
    let activation_input = if let LifecycleAdapterRequest::ActivateSupervisor {
        guest_package,
        ..
    } = &request
    {
        let signed_bytes = read_sealed_env(
            LIFECYCLE_SIGNED_IMPORT_FD_ENV,
            ryeos_external_execution_contract::guest_import_authorization::MAX_GUEST_IMPORT_AUTHORIZATION_BYTES
                + 256,
        )?;
        let signed_import = verify_signed_import_handoff(&signed_bytes, &request)?;
        let assignment_bytes = read_sealed_env(
            LIFECYCLE_SIGNED_ASSIGNMENT_FD_ENV,
            ryeos_external_execution_contract::guest_import_authorization::MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES,
        )?;
        verify_signed_assignment_handoff(&assignment_bytes, &signed_import)?;
        // SAFETY: the trusted runner transferred this exact package descriptor
        // once into the adapter before any provider contact. It is distinct
        // from the controller's original descriptor coordinate.
        let package =
            unsafe { lillux::take_inherited_descriptor_authority(guest_package.descriptor) }
                .map_err(anyhow::Error::msg)?;
        verify_guest_package_handoff(&package, guest_package)?;
        // Render's run command is passed through `bash -c`. Retain one fixed
        // delivery mapping derived only from verified sealed inputs. The
        // signed provider spec still refuses contact until qualification.
        let delivery = activation_delivery_plan(&signed_bytes, &assignment_bytes, guest_package)?;
        Some(PreparedActivationInput {
            signed_import: signed_bytes,
            package,
            delivery,
        })
    } else {
        ensure!(
            std::env::var_os(LIFECYCLE_SIGNED_IMPORT_FD_ENV).is_none()
                && std::env::var_os(LIFECYCLE_SIGNED_ASSIGNMENT_FD_ENV).is_none(),
            "signed guest import or assignment was supplied outside first activation"
        );
        None
    };
    if let LifecycleAdapterRequest::Allocate { reservation, .. } = &request {
        deadline = request_deadline(reservation.contact_deadline_ms, deadline)
            .classed(FailClass::Deadline)?;
    }
    if let LifecycleAdapterRequest::ActivateSupervisor { activation, .. } = &request {
        deadline = request_deadline(activation.attachment_deadline_ms, deadline)
            .classed(FailClass::Deadline)?;
    }
    let settings_bytes = read_sealed_env(LIFECYCLE_SETTINGS_FD_ENV, MAX_SETTINGS_BYTES)
        .classed(FailClass::SettingsDigest)?;
    ensure_class!(
        FailClass::SettingsDigest,
        lillux::sha256_hex(&settings_bytes) == request.common().settings_digest,
        "settings digest changed"
    );
    let settings_value: serde_json::Value =
        from_json_slice_strict(&settings_bytes, MAX_SETTINGS_BYTES)
            .classed(FailClass::SettingsShape)?;
    ensure_class!(
        FailClass::SettingsShape,
        lillux::canonical_json(&settings_value)
            .map_err(anyhow::Error::from)
            .classed(FailClass::SettingsShape)?
            .as_bytes()
            == settings_bytes,
        "settings are noncanonical"
    );
    let settings: Settings = serde_json::from_value(settings_value)
        .map_err(anyhow::Error::from)
        .classed(FailClass::SettingsShape)?;
    validate_settings(&settings).classed(FailClass::SettingsShape)?;
    let network = network_context_from_captured_inputs()?;

    let response = match &request {
        LifecycleAdapterRequest::Allocate {
            common,
            reservation,
        } => allocate(
            common,
            reservation,
            &settings,
            &provider_spec,
            &lease_egress,
            &network,
            deadline,
            &cancellation,
        ),
        LifecycleAdapterRequest::ReconcileAllocation {
            common,
            reservation,
        } => LifecycleAdapterResponse::AllocationPending {
            operation_id: common.operation_id.clone(),
            request_digest: reservation.request_digest.clone(),
            reason: "no_exact_reconciliation".to_owned(),
        },
        LifecycleAdapterRequest::ActivateSupervisor {
            common,
            occurrence,
            activation,
            ..
        } => {
            let input = activation_input
                .as_ref()
                .context("first Render activation lost its verified sealed inputs")?;
            // Once this call begins, any stage may have reached Render.
            // Even a complete run response is not authenticated Ready;
            // every transport outcome remains Pending for the original
            // supervisor channel to settle. The guest owner's closed report
            // rides along as testimony for the controller to record; a
            // contact that failed before the run stream carries none.
            // Reconciliation never calls this one-shot sequence again.
            let (guest_owner, contact_failure) = match activation_contact::first_activation_contact(
                &network,
                &provider_spec,
                &settings,
                &occurrence.occurrence_id,
                &input.delivery,
                &input.signed_import,
                &input.package,
                deadline,
                &cancellation,
            ) {
                Ok(report) => (Some(report), None),
                Err(error) => (
                    None,
                    Some(activation_contact::contact_failure_reason(&error, deadline)),
                ),
            };
            LifecycleAdapterResponse::SupervisorPending {
                operation_id: common.operation_id.clone(),
                activation_request_digest: activation.activation_request_digest.clone(),
                guest_owner,
                contact_failure,
            }
        }
        LifecycleAdapterRequest::ReconcileSupervisorActivation {
            common, activation, ..
        } => LifecycleAdapterResponse::SupervisorPending {
            operation_id: common.operation_id.clone(),
            activation_request_digest: activation.activation_request_digest.clone(),
            guest_owner: None,
            contact_failure: None,
        },
        LifecycleAdapterRequest::Terminate {
            common,
            occurrence,
            termination,
        } => terminate(
            common,
            occurrence,
            termination,
            &settings,
            &provider_spec,
            &egress_policy,
            &network,
            deadline,
            &cancellation,
        ),
        LifecycleAdapterRequest::ReconcileTermination {
            common,
            occurrence,
            termination,
        } => observe_termination(
            common,
            occurrence,
            termination,
            &settings,
            &provider_spec,
            &egress_policy,
            &network,
            deadline,
            &cancellation,
        ),
    };
    response.validate_for(&request)?;
    write_response(&response)
}

/// Transport check only. The disposable guest must validate this signature
/// against its independently installed controller key and occurrence assignment.
fn verify_signed_import_handoff(
    bytes: &[u8],
    request: &LifecycleAdapterRequest,
) -> Result<
    ryeos_external_execution_contract::guest_import_authorization::SignedGuestImportAuthorization,
> {
    use ryeos_external_execution_contract::guest_import_authorization::{
        MAX_GUEST_IMPORT_AUTHORIZATION_BYTES, SignedGuestImportAuthorization,
    };
    let LifecycleAdapterRequest::ActivateSupervisor {
        common,
        occurrence,
        activation,
        guest_input_identity,
        guest_input_projection,
        guest_package,
        import_ticket,
    } = request
    else {
        anyhow::bail!("signed guest import requires first activation");
    };
    let signed: SignedGuestImportAuthorization =
        from_json_slice_strict(bytes, MAX_GUEST_IMPORT_AUTHORIZATION_BYTES + 256)?;
    signed.validate_shape()?;
    ensure!(
        canonical_json(&signed)? == bytes,
        "signed guest import handoff is noncanonical"
    );
    let authorization = &signed.authorization;
    ensure!(
        authorization.execution_binding_hash == common.binding_hash
            && authorization.allocation_request_digest == occurrence.request_digest
            && authorization.occurrence_id == occurrence.occurrence_id
            && authorization.activation_request_digest == activation.activation_request_digest
            && authorization.supervisor_runtime_hash == activation.supervisor_runtime_hash
            && authorization.attachment_deadline_ms == activation.attachment_deadline_ms
            && authorization.base_snapshot_hash
                == guest_input_projection.base_snapshot.snapshot_hash
            && authorization.guest_inputs == **guest_input_projection
            && authorization.ticket == **import_ticket
            && authorization.ticket.guest_input_identity == *guest_input_identity
            && authorization.ticket.payload_sha256 == guest_package.payload_sha256
            && authorization.ticket.manifest_sha256 == guest_package.manifest_sha256
            && authorization.ticket.regular_bytes == guest_package.regular_bytes
            && authorization.ticket.framed_bytes == guest_package.framed_bytes,
        "sealed signed import changed the exact activation or package"
    );
    authorization.require_fresh_admission_at(lillux::time::timestamp_millis())?;
    Ok(signed)
}

/// Correlation plus the controller signature: the assignment must verify
/// under the controller key it names, which the guest uses in turn before
/// checking its own installed runtime identity and trusting the delegated key.
fn verify_signed_assignment_handoff(
    bytes: &[u8],
    import: &ryeos_external_execution_contract::guest_import_authorization::SignedGuestImportAuthorization,
) -> Result<()> {
    use ryeos_external_execution_contract::guest_import_authorization::{
        MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES, SignedGuestOccurrenceAssignment,
    };
    let signed: SignedGuestOccurrenceAssignment =
        from_json_slice_strict(bytes, MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES)?;
    signed.validate_shape()?;
    ensure!(
        canonical_json(&signed)? == bytes,
        "signed guest assignment handoff is noncanonical"
    );
    signed.verify_controller_signature()?;
    let assignment = &signed.assignment;
    let authorization = &import.authorization;
    ensure!(
        assignment.placement_thread_id == authorization.placement_thread_id
            && assignment.admitted_capsule_hash == authorization.admitted_capsule_hash
            && assignment.base_snapshot_hash == authorization.base_snapshot_hash
            && assignment.execution_binding_hash == authorization.execution_binding_hash
            && assignment.allocation_request_digest == authorization.allocation_request_digest
            && assignment.occurrence_id == authorization.occurrence_id
            && assignment.activation_request_digest == authorization.activation_request_digest
            && assignment.supervisor_runtime_hash == authorization.supervisor_runtime_hash
            && assignment.guest_runtime_manifest_hash == authorization.guest_runtime_manifest_hash
            && assignment.attachment_deadline_ms == authorization.attachment_deadline_ms,
        "signed guest assignment changed the exact import coordinates"
    );
    use lillux::crypto::{PublicKey, Signature};
    let owner_bytes: [u8; 32] = hex::decode(&assignment.owner_public_key_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("signed guest assignment owner key changed length"))?;
    let owner_key = PublicKey::from_raw(lillux::crypto::KeyAlgorithm::Ed25519, &owner_bytes)?;
    ensure!(
        !owner_key.is_weak(),
        "signed guest assignment owner key is weak"
    );
    let signature_bytes: [u8; 64] = hex::decode(&import.signature_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("signed guest import signature changed length"))?;
    owner_key
        .verify(
            &authorization.signing_bytes()?,
            &Signature::from_bytes(&signature_bytes),
        )
        .context("signed guest import differs from the assigned occurrence owner")?;
    Ok(())
}

/// Construct only the fixed guest-owner invocation. The signed assignment is
/// a public-key delegation, not a credential, and canonical base64url has no
/// shell metacharacters. Never substitute a caller-provided executable/path.
fn guest_owner_run_command(signed_assignment_bytes: &[u8]) -> Result<String> {
    use ryeos_external_execution_contract::guest_import_authorization::MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES;
    ensure!(
        !signed_assignment_bytes.is_empty()
            && signed_assignment_bytes.len() <= MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES,
        "signed guest assignment exceeds run-command bound"
    );
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signed_assignment_bytes);
    Ok(format!(
        "exec {GUEST_OWNER_EXECUTABLE} --assignment-b64 {encoded}"
    ))
}

fn activation_delivery_plan(
    signed_import_bytes: &[u8],
    signed_assignment_bytes: &[u8],
    guest_package: &ryeos_external_execution_contract::LifecycleGuestPackageDelivery,
) -> Result<ActivationDeliveryPlan> {
    use ryeos_external_execution_contract::guest_import_authorization::MAX_GUEST_IMPORT_AUTHORIZATION_BYTES;
    ensure!(
        !signed_import_bytes.is_empty()
            && signed_import_bytes.len() <= MAX_GUEST_IMPORT_AUTHORIZATION_BYTES + 256,
        "signed guest import exceeds upload bound"
    );
    guest_package.validate()?;
    Ok(ActivationDeliveryPlan {
        signed_import_remote_path: SIGNED_IMPORT_REMOTE_PATH,
        signed_import_sha256: lillux::sha256_hex(signed_import_bytes),
        signed_import_bytes: u64::try_from(signed_import_bytes.len())?,
        guest_package_remote_path: GUEST_PACKAGE_REMOTE_PATH,
        guest_package_sha256: guest_package.payload_sha256.clone(),
        guest_package_bytes: guest_package.framed_bytes,
        owner_command: guest_owner_run_command(signed_assignment_bytes)?,
    })
}

fn verify_guest_package_handoff(
    package: &lillux::InheritedDescriptorAuthority,
    delivery: &ryeos_external_execution_contract::LifecycleGuestPackageDelivery,
) -> Result<()> {
    // This is a pre-contact point check, not writer exclusion. A future
    // upload must stream this same registered inode with Lillux's stable
    // reader and retain the producer's private-generation custody.
    delivery.validate()?;
    activation_contact::verify_package_before_contact(
        package,
        delivery.framed_bytes,
        &delivery.payload_sha256,
    )
}

fn parse_provider_spec_bytes(
    bytes: &[u8],
    declared_digest: &str,
    settings_schema_digest: &str,
) -> Result<(ProviderSpec, String)> {
    let maximum = usize::try_from(MAX_LIFECYCLE_PROVIDER_SPEC_BYTES)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= maximum,
        "provider spec is empty or exceeds its byte bound"
    );
    let observed_digest = lillux::sha256_hex(bytes);
    ensure!(
        lillux::valid_hash(declared_digest) && observed_digest == declared_digest,
        "provider spec differs from its signed digest"
    );
    let spec = ProviderSpec::parse(bytes, settings_schema_digest)?;
    Ok((spec, observed_digest))
}

fn allocate(
    common: &ryeos_external_execution_contract::LifecycleOperationCommon,
    reservation: &ryeos_external_execution_contract::AllocationReservation,
    settings: &Settings,
    provider_spec: &ProviderSpec,
    lease_egress: &BTreeSet<String>,
    network: &NetworkContext,
    deadline: MonotonicDeadline,
    cancellation: &NetworkCancellation,
) -> LifecycleAdapterResponse {
    let pending = |reason: String| LifecycleAdapterResponse::AllocationPending {
        operation_id: common.operation_id.clone(),
        request_digest: reservation.request_digest.clone(),
        reason,
    };
    // Nothing has left this process, so no occurrence can come of this request.
    let not_sent = |reason: &str| {
        if provider_spec.allocation_no_occurrence_proof_enabled() {
            allocation_no_occurrence(
                common,
                reservation,
                settings,
                "local_before_request",
                reason,
            )
        } else {
            pending(reason.to_owned())
        }
    };
    let projection = match project_allocation(provider_spec, settings, reservation, lease_egress) {
        Ok(value) => value,
        Err(_) => return not_sent("local_projection"),
    };
    let Some(route) = provider_spec.allocation_route() else {
        return not_sent("local_route");
    };
    let Ok((url, route_target)) = api_url(provider_spec, route, None, settings, None) else {
        return not_sent("local_route");
    };
    if validate_api_url(
        &url,
        &route_target.path_segments,
        route_target.owner_id_query.as_deref(),
        route_target.file_path_query.as_deref(),
    )
    .is_err()
    {
        return not_sent("local_route");
    }
    if !provider_spec.allocation_bind_proof_enabled() {
        return not_sent("local_bind_proof_disabled");
    }
    let body = CreateSandboxBody {
        owner_id: projection.owner_id.clone(),
        plan: match projection.plan {
            PlanValue::Starter => RenderPlan::Starter,
            PlanValue::Standard => RenderPlan::Standard,
            PlanValue::Pro => RenderPlan::Pro,
        },
        region: projection.region.clone(),
        timeout_seconds: projection.timeout_seconds,
        network_policy: NetworkPolicy::requested(&projection.network_policy),
        snapshot_id: Some(projection.snapshot_id.clone()),
    };
    let Ok(body) = canonical_json(&body) else {
        return not_sent("local_body");
    };
    let Ok(credential) = read_credential() else {
        return not_sent("local_credential");
    };
    let response = match send_api_request(
        network,
        &url,
        "POST",
        Some(body),
        &credential,
        deadline,
        settings,
        cancellation,
    ) {
        Ok(response) => response,
        Err(error) => {
            if error
                .downcast_ref::<HttpError>()
                .is_some_and(|error| error.contact_state() == ContactState::NoRequestSent)
                && provider_spec.allocation_no_occurrence_proof_enabled()
            {
                return allocation_no_occurrence(
                    common,
                    reservation,
                    settings,
                    "transport_no_request_sent",
                    "not_sent",
                );
            }
            // The POST may have committed. Do not retry or search the broad list.
            return pending("create_no_response".to_owned());
        }
    };
    // The provider's answer to this exact request, whatever its body format.
    // This is unlike a 404 from a later lookup, which says nothing about a
    // create that may have committed.
    let status = response.status;
    if create_status_refuses(status) && provider_spec.allocation_direct_refusal_proof_enabled() {
        return allocation_no_occurrence(
            common,
            reservation,
            settings,
            "provider_refused_create",
            &format!("create_refused:{status}"),
        );
    }
    if status != 201 {
        return pending(format!("create_status:{status}"));
    }
    let (status, response_body) = match read_response(response) {
        Ok(value) => value,
        Err(()) => return pending("create_response_unreadable".to_owned()),
    };
    let Some(sandbox) = accepted_create_response(status, &response_body, &projection) else {
        return pending("create_response_rejected".to_owned());
    };
    let response_sha256 = lillux::sha256_hex(&response_body);
    let evidence = AllocationEvidence {
        schema: 3,
        provider: "render-sandbox-early-access",
        operation_id: &common.operation_id,
        binding_hash: &common.binding_hash,
        request_digest: &reservation.request_digest,
        snapshot_id: &projection.snapshot_id,
        guest_base_snapshot_hash: &reservation.base_snapshot_hash,
        sandbox_id: &sandbox.id,
        network_policy: &projection.network_policy,
        response_sha256: &response_sha256,
    };
    let Ok(evidence_bytes) = canonical_json(&evidence) else {
        return pending("evidence_unencodable".to_owned());
    };
    LifecycleAdapterResponse::AllocationBound {
        operation_id: common.operation_id.clone(),
        request_digest: reservation.request_digest.clone(),
        occurrence_id: sandbox.id,
        provider_observation_digest: lillux::sha256_hex(&evidence_bytes),
    }
}

/// Render's configured runtime snapshot is a reusable importer image. The
/// reservation's changing guest base snapshot is transported and verified at
/// activation, not compared with this provider image selection.
fn project_allocation(
    provider_spec: &ProviderSpec,
    settings: &Settings,
    reservation: &ryeos_external_execution_contract::AllocationReservation,
    lease_egress: &BTreeSet<String>,
) -> Result<provider_spec::CreateProjection> {
    ensure!(
        provider_spec.allocation_requires_configured_runtime_snapshot(),
        "provider spec does not select a configured runtime snapshot"
    );
    let settings_plan = match settings.plan {
        RenderPlan::Starter => PlanValue::Starter,
        RenderPlan::Standard => PlanValue::Standard,
        RenderPlan::Pro => PlanValue::Pro,
    };
    provider_spec.create_projection(
        &settings.owner_id,
        settings_plan,
        &settings.region,
        &settings.snapshot_id,
        reservation.maximum_lifetime_seconds,
        lease_egress,
    )
}

/// A refusal the provider gives this create request means it made no sandbox.
/// Statuses that can mean "try again, it may have landed" are left out, and so
/// is every 5xx: those stay an unknown outcome.
fn create_status_refuses(status: u16) -> bool {
    matches!(
        status,
        400 | 401 | 402 | 403 | 404 | 405 | 409 | 410 | 413 | 415 | 422 | 429
    )
}

fn allocation_no_occurrence(
    common: &ryeos_external_execution_contract::LifecycleOperationCommon,
    reservation: &ryeos_external_execution_contract::AllocationReservation,
    settings: &Settings,
    basis: &str,
    reason: &str,
) -> LifecycleAdapterResponse {
    let evidence = NoOccurrenceEvidence {
        schema: 2,
        provider: "render-sandbox-early-access",
        operation_id: &common.operation_id,
        binding_hash: &common.binding_hash,
        request_digest: &reservation.request_digest,
        snapshot_id: &settings.snapshot_id,
        guest_base_snapshot_hash: &reservation.base_snapshot_hash,
        basis,
        reason,
    };
    let Ok(evidence_bytes) = canonical_json(&evidence) else {
        return LifecycleAdapterResponse::AllocationPending {
            operation_id: common.operation_id.clone(),
            request_digest: reservation.request_digest.clone(),
            reason: "evidence_unencodable".to_owned(),
        };
    };
    LifecycleAdapterResponse::AllocationNoOccurrence {
        operation_id: common.operation_id.clone(),
        request_digest: reservation.request_digest.clone(),
        provider_observation_digest: lillux::sha256_hex(&evidence_bytes),
        reason: reason.to_owned(),
    }
}

fn accepted_create_response(
    status: u16,
    response_body: &[u8],
    projection: &provider_spec::CreateProjection,
) -> Option<RenderSandbox> {
    if status != 201 {
        return None;
    }
    let sandbox: RenderSandbox = from_json_slice_strict(
        response_body,
        usize::try_from(MAX_API_RESPONSE_BYTES).unwrap_or(usize::MAX),
    )
    .ok()?;
    create_response_matches(&sandbox, projection).then_some(sandbox)
}

fn create_response_matches(
    sandbox: &RenderSandbox,
    projection: &provider_spec::CreateProjection,
) -> bool {
    let expected_plan = match projection.plan {
        PlanValue::Starter => RenderSandboxPlan::Starter,
        PlanValue::Standard => RenderSandboxPlan::Standard,
        PlanValue::Pro => RenderSandboxPlan::Pro,
    };
    valid_sandbox_id(&sandbox.id)
        && rfc3339::parse_unix_nanos(&sandbox.created_at).is_ok()
        && sandbox.plan == expected_plan
        && sandbox.network_policy.matches(&projection.network_policy)
        && sandbox.timeout_seconds == projection.timeout_seconds
        && sandbox.region == projection.region
        && sandbox.provider_attributes_valid()
}

fn exact_terminal_timestamp<'a>(
    sandbox: &'a RenderSandbox,
    occurrence_id: &str,
    settings: &Settings,
    expected_policy: &provider_spec::EgressPolicy,
) -> Option<&'a str> {
    let expected_plan = match settings.plan {
        RenderPlan::Starter => RenderSandboxPlan::Starter,
        RenderPlan::Standard => RenderSandboxPlan::Standard,
        RenderPlan::Pro => RenderSandboxPlan::Pro,
    };
    if sandbox.id != occurrence_id
        || sandbox.status != RenderSandboxStatus::Terminated
        || rfc3339::parse_unix_nanos(&sandbox.created_at).is_err()
        || sandbox.plan != expected_plan
        || sandbox.region != settings.region
        || !sandbox.network_policy.matches(expected_policy)
        || !sandbox.provider_attributes_valid()
    {
        return None;
    }
    let terminated_at = sandbox.terminated_at.as_deref()?;
    rfc3339::parse_unix_nanos(terminated_at).ok()?;
    Some(terminated_at)
}

fn has_json_content_type(headers: &[Header]) -> bool {
    has_media_type(headers, "application/json")
}

/// A run stream's response type. Render sends `text/event-stream;
/// charset=utf-8`; the same single-header, single-charset rule as JSON.
fn has_event_stream_content_type(headers: &[Header]) -> bool {
    has_media_type(headers, "text/event-stream")
}

/// Exactly one Content-Type header of visible ASCII naming `media_type`,
/// optionally with the single parameter `charset=utf-8`.
fn has_media_type(headers: &[Header], media_type: &str) -> bool {
    let mut values = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-type"));
    let Some(header) = values.next() else {
        return false;
    };
    if values.next().is_some()
        || !header
            .value()
            .iter()
            .all(|byte| *byte == b'\t' || (0x20..=0x7e).contains(byte))
    {
        return false;
    }
    std::str::from_utf8(header.value()).is_ok_and(|value| is_media_type_value(value, media_type))
}

fn is_media_type_value(value: &str, expected: &str) -> bool {
    let mut parts = value.split(';');
    if !parts
        .next()
        .is_some_and(|media_type| trim_http_ows(media_type).eq_ignore_ascii_case(expected))
    {
        return false;
    }
    let Some(parameter) = parts.next() else {
        return true;
    };
    if parts.next().is_some() {
        return false;
    }
    let Some((name, value)) = trim_http_ows(parameter).split_once('=') else {
        return false;
    };
    let value = trim_http_ows(value);
    trim_http_ows(name).eq_ignore_ascii_case("charset")
        && (value.eq_ignore_ascii_case("utf-8") || value.eq_ignore_ascii_case("\"utf-8\""))
}

fn trim_http_ows(value: &str) -> &str {
    value.trim_matches(|character| matches!(character, ' ' | '\t'))
}

fn terminate(
    common: &ryeos_external_execution_contract::LifecycleOperationCommon,
    occurrence: &ryeos_external_execution_contract::BoundOccurrence,
    termination: &ryeos_external_execution_contract::TerminationIntent,
    settings: &Settings,
    provider_spec: &ProviderSpec,
    egress_policy: &provider_spec::EgressPolicy,
    network: &NetworkContext,
    deadline: MonotonicDeadline,
    cancellation: &NetworkCancellation,
) -> LifecycleAdapterResponse {
    let pending = || LifecycleAdapterResponse::TerminationPending {
        operation_id: common.operation_id.clone(),
        termination_request_digest: termination.termination_request_digest.clone(),
    };
    if !provider_spec.termination_terminal_proof_enabled() {
        return pending();
    }
    let Some(route) = provider_spec.termination_mutation_route() else {
        return pending();
    };
    let Ok((url, route_target)) = api_url(
        provider_spec,
        route,
        Some(&occurrence.occurrence_id),
        settings,
        None,
    ) else {
        return pending();
    };
    if validate_api_url(
        &url,
        &route_target.path_segments,
        route_target.owner_id_query.as_deref(),
        route_target.file_path_query.as_deref(),
    )
    .is_err()
    {
        return pending();
    }
    let Ok(credential) = read_credential() else {
        return pending();
    };
    // The POST acknowledgement alone is never terminal evidence. Whether it
    // succeeds, fails, or times out, only an exact subsequent GET may settle.
    let accepted_terminate = send_api_request(
        network,
        &url,
        "POST",
        None,
        &credential,
        deadline,
        settings,
        cancellation,
    )
    .is_ok_and(|response| terminate_request_accepted(response.status));
    observe_termination_with_network(
        common,
        occurrence,
        termination,
        settings,
        provider_spec,
        egress_policy,
        provider_spec.termination_observation_route(),
        accepted_terminate,
        network,
        &credential,
        deadline,
        cancellation,
    )
}

fn observe_termination(
    common: &ryeos_external_execution_contract::LifecycleOperationCommon,
    occurrence: &ryeos_external_execution_contract::BoundOccurrence,
    termination: &ryeos_external_execution_contract::TerminationIntent,
    settings: &Settings,
    provider_spec: &ProviderSpec,
    egress_policy: &provider_spec::EgressPolicy,
    network: &NetworkContext,
    deadline: MonotonicDeadline,
    cancellation: &NetworkCancellation,
) -> LifecycleAdapterResponse {
    let pending = || LifecycleAdapterResponse::TerminationPending {
        operation_id: common.operation_id.clone(),
        termination_request_digest: termination.termination_request_digest.clone(),
    };
    let Ok(credential) = read_credential() else {
        return pending();
    };
    if !provider_spec.reconciliation_terminal_proof_enabled() {
        return pending();
    }
    observe_termination_with_network(
        common,
        occurrence,
        termination,
        settings,
        provider_spec,
        egress_policy,
        provider_spec.reconciliation_route(),
        false,
        network,
        &credential,
        deadline,
        cancellation,
    )
}

fn observe_termination_with_network(
    common: &ryeos_external_execution_contract::LifecycleOperationCommon,
    occurrence: &ryeos_external_execution_contract::BoundOccurrence,
    termination: &ryeos_external_execution_contract::TerminationIntent,
    settings: &Settings,
    provider_spec: &ProviderSpec,
    egress_policy: &provider_spec::EgressPolicy,
    route: Option<RouteName>,
    accepted_terminate: bool,
    network: &NetworkContext,
    credential: &Zeroizing<String>,
    deadline: MonotonicDeadline,
    cancellation: &NetworkCancellation,
) -> LifecycleAdapterResponse {
    let pending = || LifecycleAdapterResponse::TerminationPending {
        operation_id: common.operation_id.clone(),
        termination_request_digest: termination.termination_request_digest.clone(),
    };
    let Some(route) = route else {
        return pending();
    };
    let Ok((url, route_target)) = api_url(
        provider_spec,
        route,
        Some(&occurrence.occurrence_id),
        settings,
        None,
    ) else {
        return pending();
    };
    if validate_api_url(
        &url,
        &route_target.path_segments,
        route_target.owner_id_query.as_deref(),
        route_target.file_path_query.as_deref(),
    )
    .is_err()
    {
        return pending();
    }
    let Ok(response) = send_api_request(
        network,
        &url,
        "GET",
        None,
        credential,
        deadline,
        settings,
        cancellation,
    ) else {
        return pending();
    };
    let status = response.status;
    let verdict = classify_termination_get(
        status,
        accepted_terminate,
        ryeos_remote_lease_core::lease_end_passed(&termination.latest_lease_end),
    );
    if verdict == TerminationGetStatus::Pending {
        return pending();
    }
    let bytes = match read_response(response) {
        Ok((_, bytes)) => bytes,
        Err(()) if matches!(verdict, TerminationGetStatus::NotFound(_)) => Vec::new(),
        Err(()) => return pending(),
    };
    if let TerminationGetStatus::NotFound(basis) = verdict {
        let response_sha256 = lillux::sha256_hex(&bytes);
        let evidence = TerminalEvidence {
            schema: 1,
            provider: "render-sandbox-early-access",
            terminal_state: "terminated",
            basis,
            operation_id: &common.operation_id,
            binding_hash: &common.binding_hash,
            request_digest: &occurrence.request_digest,
            occurrence_id: &occurrence.occurrence_id,
            termination_request_digest: &termination.termination_request_digest,
            terminated_at: None,
            sandbox_response_sha256: &response_sha256,
        };
        let Ok(evidence_bytes) = canonical_json(&evidence) else {
            return pending();
        };
        return LifecycleAdapterResponse::OccurrenceTerminal {
            operation_id: common.operation_id.clone(),
            termination_request_digest: termination.termination_request_digest.clone(),
            provider_observation_digest: lillux::sha256_hex(&evidence_bytes),
            basis,
        };
    }
    let sandbox: RenderSandbox = match from_json_slice_strict(
        &bytes,
        usize::try_from(MAX_API_RESPONSE_BYTES).unwrap_or(usize::MAX),
    ) {
        Ok(value) => value,
        Err(_) => return pending(),
    };
    let Some(terminated_at) =
        exact_terminal_timestamp(&sandbox, &occurrence.occurrence_id, settings, egress_policy)
    else {
        return pending();
    };
    let response_sha256 = lillux::sha256_hex(&bytes);
    let evidence = TerminalEvidence {
        schema: 1,
        provider: "render-sandbox-early-access",
        terminal_state: "terminated",
        basis: TerminalBasis::ObservedTerminated,
        operation_id: &common.operation_id,
        binding_hash: &common.binding_hash,
        request_digest: &occurrence.request_digest,
        occurrence_id: &occurrence.occurrence_id,
        termination_request_digest: &termination.termination_request_digest,
        terminated_at: Some(terminated_at),
        sandbox_response_sha256: &response_sha256,
    };
    let Ok(evidence_bytes) = canonical_json(&evidence) else {
        return pending();
    };
    LifecycleAdapterResponse::OccurrenceTerminal {
        operation_id: common.operation_id.clone(),
        termination_request_digest: termination.termination_request_digest.clone(),
        provider_observation_digest: lillux::sha256_hex(&evidence_bytes),
        basis: TerminalBasis::ObservedTerminated,
    }
}

fn network_context_from_captured_inputs() -> Result<NetworkContext> {
    use fail_class::{Classify as _, FailClass};
    network_context_from_captured_inputs_inner().classed(FailClass::NetInputs)
}

fn network_context_from_captured_inputs_inner() -> Result<NetworkContext> {
    let resolver = read_sealed_env(LIFECYCLE_RESOLVER_FD_ENV, MAX_NETWORK_INPUT_BYTES)?;
    let hosts = read_sealed_env(LIFECYCLE_HOSTS_FD_ENV, MAX_NETWORK_INPUT_BYTES)?;
    let resolver_digest =
        std::env::var(LIFECYCLE_RESOLVER_SHA256_ENV).context("missing captured resolver digest")?;
    let hosts_digest =
        std::env::var(LIFECYCLE_HOSTS_SHA256_ENV).context("missing captured hosts digest")?;
    let network_policy_digest = std::env::var(LIFECYCLE_NETWORK_POLICY_SHA256_ENV)
        .context("missing captured network policy digest")?;
    let resolver_present = ryeos_external_execution_contract::parse_lifecycle_input_presence(
        &std::env::var(LIFECYCLE_RESOLVER_PRESENT_ENV)
            .context("missing captured resolver presence")?,
    )?;
    let hosts_present = ryeos_external_execution_contract::parse_lifecycle_input_presence(
        &std::env::var(LIFECYCLE_HOSTS_PRESENT_ENV).context("missing captured hosts presence")?,
    )?;
    // An absent input is delivered as empty bytes with the digest of empty
    // bytes; it carries nothing else.
    ensure!(
        (resolver_present || resolver.is_empty()) && (hosts_present || hosts.is_empty()),
        "absent captured network input carries bytes"
    );
    ensure!(
        lillux::valid_hash(&resolver_digest)
            && lillux::valid_hash(&hosts_digest)
            && lillux::valid_hash(&network_policy_digest)
            && lillux::sha256_hex(&resolver) == resolver_digest
            && lillux::sha256_hex(&hosts) == hosts_digest,
        "captured network input identity changed"
    );
    NetworkContext::from_config_bytes(&resolver, &hosts).context("invalid captured network inputs")
}

fn validate_settings(settings: &Settings) -> Result<()> {
    ensure!(settings.schema == 2, "unsupported settings schema");
    validate_common_settings(
        &settings.owner_id,
        &settings.region,
        &settings.tls_roots_der_base64,
    )?;
    ensure!(
        valid_snapshot_id(&settings.snapshot_id),
        "invalid immutable Render snapshot id"
    );
    Ok(())
}

fn validate_common_settings(owner_id: &str, region: &str, roots: &[String]) -> Result<()> {
    ensure!(
        !owner_id.is_empty()
            && owner_id.len() <= 256
            && owner_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte)),
        "invalid Render owner id"
    );
    ensure!(
        !region.is_empty()
            && region.len() <= 128
            && region
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte)),
        "invalid Render region"
    );
    validate_tls_roots(roots)
}

fn validate_tls_roots(roots: &[String]) -> Result<()> {
    ensure!(
        !roots.is_empty() && roots.len() <= MAX_ROOTS,
        "explicit Render API TLS roots are missing or excessive"
    );
    let mut total = 0usize;
    let mut previous: Option<&str> = None;
    for root in roots {
        ensure!(
            previous.is_none_or(|value| value < root.as_str()),
            "TLS roots are not uniquely ordered"
        );
        previous = Some(root);
        ensure!(
            root.len() <= MAX_ROOT_BYTES.div_ceil(3) * 4,
            "TLS root exceeds its encoded bound"
        );
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(root)
            .context("invalid TLS root encoding")?;
        ensure!(
            !bytes.is_empty()
                && bytes.len() <= MAX_ROOT_BYTES
                && base64::engine::general_purpose::STANDARD.encode(&bytes) == *root,
            "TLS root encoding or size is invalid"
        );
        total = total
            .checked_add(bytes.len())
            .context("TLS root byte count overflow")?;
    }
    ensure!(
        total <= MAX_ROOT_TOTAL_BYTES,
        "TLS root bundle exceeds its byte bound"
    );
    Ok(())
}

fn tls_roots_from_base64(roots: &[String]) -> Result<Vec<Vec<u8>>> {
    roots
        .iter()
        .map(|root| {
            base64::engine::general_purpose::STANDARD
                .decode(root)
                .context("invalid TLS root encoding")
        })
        .collect()
}

fn tls_roots(settings: &Settings) -> Result<Vec<Vec<u8>>> {
    tls_roots_from_base64(&settings.tls_roots_der_base64)
}

fn read_credential() -> Result<Zeroizing<String>> {
    use fail_class::{Classify as _, FailClass};
    ryeos_remote_lease_core::read_credential("Render").classed(FailClass::CredentialFormat)
}

fn send_api_request<S: RenderApiSettings>(
    network: &NetworkContext,
    url: &url::Url,
    method: &str,
    body: Option<Vec<u8>>,
    credential: &Zeroizing<String>,
    absolute_deadline: MonotonicDeadline,
    settings: &S,
    cancellation: &NetworkCancellation,
) -> Result<HttpResponse> {
    ensure!(
        url.scheme() == "https"
            && url.host_str() == Some("api.render.com")
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && (url.path().starts_with("/v1/sandboxes")
                || (method == "GET" && url.path() == "/v1/sandbox-snapshots")),
        "Render API origin or route changed"
    );
    let mut authorization = Zeroizing::new(b"Bearer ".to_vec());
    authorization.extend_from_slice(credential.as_bytes());
    let mut headers = vec![
        Header::new("Accept", "application/json"),
        Header::new_sensitive("Authorization", authorization),
    ];
    let body = if let Some(body) = body {
        headers.push(Header::new("Content-Type", "application/json"));
        RequestBodySource::from_bytes(body)
    } else {
        RequestBodySource::from_bytes(Vec::new())
    };
    let mut limits = Limits::control_plane();
    limits.response_body_bytes = MAX_API_RESPONSE_BYTES;
    limits.response_body_wire_bytes = MAX_API_RESPONSE_BYTES * 2;
    let request = HttpRequest {
        method: method.into(),
        url: url.clone(),
        headers,
        body,
        tls_roots_der: tls_roots_from_base64(settings.tls_roots_der_base64())?,
        limits,
        deadlines: Deadlines::new(SETUP_TIMEOUT, IDLE_TIMEOUT, absolute_deadline),
        cancellation: cancellation.clone(),
    };
    HttpClient::new(network.clone())
        .execute(request)
        .context("Render API request failed")
}

fn read_response(response: HttpResponse) -> std::result::Result<(u16, Vec<u8>), ()> {
    if !has_json_content_type(&response.headers) {
        return Err(());
    }
    let mut body = Vec::new();
    response
        .body
        .take(MAX_API_RESPONSE_BYTES.saturating_add(1))
        .read_to_end(&mut body)
        .map_err(|_| ())?;
    if body.len() as u64 > MAX_API_RESPONSE_BYTES {
        return Err(());
    }
    Ok((response.status, body))
}

fn api_url<S: RenderApiSettings>(
    provider_spec: &ProviderSpec,
    route: RouteName,
    occurrence_id: Option<&str>,
    settings: &S,
    file_path: Option<&str>,
) -> Result<(url::Url, RouteTarget)> {
    let route_target =
        provider_spec.route_target(route, occurrence_id, settings.owner_id(), file_path)?;
    let mut url = url::Url::parse(provider_spec.api_base())?;
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("Render API URL cannot accept path segments"))?;
        segments.pop_if_empty();
        for segment in &route_target.path_segments {
            segments.push(segment);
        }
    }
    if let Some(owner_id) = &route_target.owner_id_query {
        url.query_pairs_mut().append_pair("ownerId", owner_id);
    }
    if let Some(file_path) = &route_target.file_path_query {
        url.query_pairs_mut().append_pair("path", file_path);
    }
    Ok((url, route_target))
}

fn valid_sandbox_id(id: &str) -> bool {
    id.starts_with("sbx-")
        && id.len() > "sbx-".len()
        && id.len() <= 512
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn valid_snapshot_id(id: &str) -> bool {
    id.starts_with("snp-")
        && id.len() > "snp-".len()
        && id.len() <= 256
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn validate_api_url(
    url: &url::Url,
    expected_path_segments: &[String],
    expected_owner_id: Option<&str>,
    expected_upload_path: Option<&str>,
) -> Result<()> {
    let path_segments = url
        .path_segments()
        .ok_or_else(|| anyhow::anyhow!("Render API URL has no path segments"))?
        .collect::<Vec<_>>();
    let query = url.query_pairs().collect::<Vec<_>>();
    let query_matches = match (expected_owner_id, expected_upload_path) {
        (None, None) => query.is_empty(),
        (Some(owner_id), None) => {
            query.len() == 1 && query[0].0 == "ownerId" && query[0].1 == owner_id
        }
        (Some(owner_id), Some(path)) => {
            query.len() == 2
                && query[0].0 == "ownerId"
                && query[0].1 == owner_id
                && query[1].0 == "path"
                && query[1].1 == path
        }
        (None, Some(_)) => false,
    };
    ensure!(
        url.scheme() == "https"
            && url.host_str() == Some("api.render.com")
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && path_segments.len() == expected_path_segments.len()
            && path_segments
                .iter()
                .zip(expected_path_segments)
                .all(|(actual, expected)| *actual == expected.as_str())
            && query_matches,
        "Render API URL is outside the fixed API origin or route"
    );
    Ok(())
}

fn verify_artifact(
    authority: &lillux::InheritedDescriptorAuthority,
    expected_digest: &str,
    expected_bytes: Option<u64>,
) -> Result<LifecycleArtifactInspection> {
    use fail_class::{Classify as _, FailClass};
    authority
        .require_owned_executable()
        .classed(FailClass::ArtifactDigest)?;
    let observation = authority
        .regular_file_observation()
        .classed(FailClass::ArtifactDigest)?;
    let digest = authority
        .digest_regular_file_stable_exact(&observation)
        .classed(FailClass::ArtifactDigest)?;
    let size_matches = expected_bytes.is_none_or(|bytes| bytes == observation.size());
    if !(size_matches && digest == expected_digest) {
        return Err(anyhow::anyhow!("lifecycle artifact identity changed")
            .context(FailClass::ArtifactDigest));
    }
    Ok(LifecycleArtifactInspection {
        descriptor: authority
            .inherited_descriptor()
            .map_err(anyhow::Error::msg)?,
        digest: expected_digest.into(),
        bytes: observation.size(),
    })
}

#[cfg(test)]
mod offline_fixture_tests {
    use super::*;

    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn run_streams_accept_renders_charset_and_nothing_looser() {
        let headers = |values: &[&str]| -> Vec<Header> {
            values
                .iter()
                .map(|value| Header::new("Content-Type", *value))
                .collect()
        };
        // Recorded from Render's run stream, 2026-11-12.
        assert!(has_event_stream_content_type(&headers(&[
            "text/event-stream; charset=utf-8"
        ])));
        assert!(has_event_stream_content_type(&headers(&[
            "text/event-stream"
        ])));
        assert!(has_event_stream_content_type(&headers(&[
            "Text/Event-Stream;charset=UTF-8"
        ])));
        for refused in [
            &["text/plain; charset=utf-8"][..],
            &["text/event-stream; charset=latin-1"][..],
            &["text/event-stream; charset=utf-8; extra=1"][..],
            &["text/event-stream", "text/event-stream"][..],
            &[][..],
        ] {
            assert!(
                !has_event_stream_content_type(&headers(refused)),
                "{refused:?}"
            );
        }
        assert!(has_json_content_type(&headers(&[
            "application/json; charset=utf-8"
        ])));
        assert!(!has_json_content_type(&headers(&["text/event-stream"])));
    }

    #[test]
    fn only_a_direct_refusal_of_the_create_proves_no_sandbox() {
        for status in [400, 401, 403, 404, 409, 422, 429] {
            assert!(create_status_refuses(status), "{status}");
        }
        for status in [200, 201, 202, 302, 408, 425, 500, 502, 503, 504] {
            assert!(!create_status_refuses(status), "{status}");
        }
    }

    #[test]
    fn package_handoff_requires_original_mode_0400_inode_and_exact_bytes() {
        use ryeos_external_execution_contract::LifecycleGuestPackageDelivery;

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("package");
        let bytes = [b'p'; 32];
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let root = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        let file = root
            .open_pinned_regular(OsStr::new("package"), false)
            .unwrap()
            .unwrap();
        let authority = file.inherited_descriptor_authority().unwrap();
        let delivery = LifecycleGuestPackageDelivery {
            descriptor: authority.inherited_descriptor().unwrap(),
            payload_sha256: lillux::sha256_hex(&bytes),
            manifest_sha256: "a".repeat(64),
            regular_bytes: 1,
            framed_bytes: bytes.len() as u64,
        };
        verify_guest_package_handoff(&authority, &delivery).unwrap();
        let mut wrong = delivery.clone();
        wrong.payload_sha256 = "b".repeat(64);
        assert!(verify_guest_package_handoff(&authority, &wrong).is_err());
        let mut wrong_length = delivery.clone();
        wrong_length.framed_bytes += 1;
        assert!(verify_guest_package_handoff(&authority, &wrong_length).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(verify_guest_package_handoff(&authority, &delivery).is_err());
        std::fs::write(&path, [b'q'; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(verify_guest_package_handoff(&authority, &delivery).is_err());
    }

    #[test]
    fn signed_import_descriptor_is_correlated_but_not_guest_trust() {
        use lillux::crypto::{Ed25519SigningKey, Signer as _};
        use ryeos_external_execution_contract::guest_import_authorization::{
            GUEST_IMPORT_AUTHORIZATION_SCHEMA, GUEST_OCCURRENCE_ASSIGNMENT_SCHEMA,
            GuestImportAuthorization, GuestOccurrenceAssignmentDocument,
            SignedGuestImportAuthorization,
        };
        use ryeos_external_execution_contract::staging_package::{
            GUEST_IMPORT_TICKET_SCHEMA, GuestImportTicket,
        };
        use ryeos_external_execution_contract::{
            BoundOccurrence, EXTERNAL_GUEST_INPUT_PROJECTION_SCHEMA, ExternalGuestInputProjection,
            GuestBaseSnapshotInput, GuestMountAccess, GuestMountContentAuthority, GuestMountInput,
            GuestMountKind, GuestMountRole, LifecycleGuestPackageDelivery,
            LifecycleOperationCommon, SupervisorActivationIntent,
        };

        let digest = |character: char| character.to_string().repeat(64);
        let inputs = ExternalGuestInputProjection {
            workspace_view: ryeos_external_execution_contract::GuestWorkspaceView::FullSnapshot,
            schema: EXTERNAL_GUEST_INPUT_PROJECTION_SCHEMA,
            base_snapshot: GuestBaseSnapshotInput {
                descriptor: 56,
                snapshot_hash: digest('a'),
                closure_digest: digest('b'),
                object_count: 3,
                blob_count: 1,
                total_bytes: 1,
            },
            workspace_outputs: None,
            inputs: vec![GuestMountInput {
                role: GuestMountRole::Configuration,
                authority_id: "config".into(),
                descriptor: 64,
                destination: "/runtime/configuration".into(),
                kind: GuestMountKind::RegularFile,
                access: GuestMountAccess::ReadOnly,
                normalized_mode: Some(0o644),
                content_authority: GuestMountContentAuthority::RawFile {
                    sha256: digest('c'),
                },
                bytes: 1,
            }],
            executable_search: Vec::new(),
            environment: BTreeMap::new(),
        };
        let input_identity = inputs.identity_digest().unwrap();
        let attachment_deadline_ms = lillux::time::timestamp_millis() + 60_000;
        let common = LifecycleOperationCommon {
            schema: 1,
            protocol: LIFECYCLE_ADAPTER_PROTOCOL.into(),
            operation_id: "activate-fixture".into(),
            binding_hash: digest('d'),
            settings_digest: digest('e'),
        };
        let occurrence = BoundOccurrence {
            request_digest: digest('f'),
            occurrence_id: "occ-fixture".into(),
        };
        let activation = SupervisorActivationIntent {
            activation_request_digest: digest('1'),
            supervisor_runtime_hash: digest('2'),
            launcher_artifact_hash: digest('3'),
            guest_runtime_artifact_hash: None,
            guest_runtime_artifact_bytes: None,
            attachment_deadline_ms,
            execution_timeout_seconds: 60,
            post_execution_timeout_seconds: 120,
            channel_max_bytes: 1024 * 1024,
        };
        let package = LifecycleGuestPackageDelivery {
            descriptor: 60,
            payload_sha256: digest('4'),
            manifest_sha256: digest('5'),
            regular_bytes: 100,
            framed_bytes: 200,
        };
        let ticket = GuestImportTicket {
            schema: GUEST_IMPORT_TICKET_SCHEMA,
            binding_hash: common.binding_hash.clone(),
            allocation_request_digest: occurrence.request_digest.clone(),
            occurrence_id: occurrence.occurrence_id.clone(),
            activation_request_digest: activation.activation_request_digest.clone(),
            guest_input_identity: input_identity.clone(),
            payload_sha256: package.payload_sha256.clone(),
            manifest_sha256: package.manifest_sha256.clone(),
            framed_bytes: package.framed_bytes,
            regular_bytes: package.regular_bytes,
            bootstrap_sha256: digest('6'),
            supervisor_sha256: digest('7'),
            launcher_sha256: activation.launcher_artifact_hash.clone(),
            maximum_regular_bytes: 1000,
            maximum_framed_bytes: 2000,
        };
        let request = LifecycleAdapterRequest::ActivateSupervisor {
            common: common.clone(),
            occurrence: occurrence.clone(),
            activation: activation.clone(),
            guest_input_identity: input_identity,
            guest_input_projection: Box::new(inputs.clone()),
            guest_package: package,
            import_ticket: Box::new(ticket.clone()),
        };
        request.validate().unwrap();
        let owner = Ed25519SigningKey::from_seed(&[41; 32]);
        let mut signed = SignedGuestImportAuthorization {
            authorization: GuestImportAuthorization {
                schema: GUEST_IMPORT_AUTHORIZATION_SCHEMA,
                placement_thread_id: "T-fixture".into(),
                admitted_capsule_hash: digest('8'),
                base_snapshot_hash: inputs.base_snapshot.snapshot_hash.clone(),
                execution_binding_hash: common.binding_hash,
                allocation_request_digest: occurrence.request_digest,
                occurrence_id: occurrence.occurrence_id,
                activation_request_digest: activation.activation_request_digest,
                supervisor_runtime_hash: activation.supervisor_runtime_hash,
                guest_runtime_manifest_hash: digest('9'),
                attachment_deadline_ms,
                admission_deadline_ms: attachment_deadline_ms,
                max_clock_skew_ms: None,
                nonce_sha256: digest('0'),
                ticket,
                guest_inputs: inputs,
            },
            // The adapter checks transport correlation, not the cryptographic
            // trust decision made by the independently provisioned guest.
            signature_hex: String::new(),
        };
        signed.signature_hex = hex::encode(
            owner
                .sign(&signed.authorization.signing_bytes().unwrap())
                .to_bytes(),
        );
        let canonical = canonical_json(&signed).unwrap();
        verify_signed_import_handoff(&canonical, &request).unwrap();
        let authorization = &signed.authorization;
        let node = Ed25519SigningKey::from_seed(&[43; 32]);
        let assignment =
            ryeos_external_execution::guest_import_authorization::sign_guest_occurrence_assignment(
                GuestOccurrenceAssignmentDocument {
                    schema: GUEST_OCCURRENCE_ASSIGNMENT_SCHEMA,
                    placement_thread_id: authorization.placement_thread_id.clone(),
                    admitted_capsule_hash: authorization.admitted_capsule_hash.clone(),
                    base_snapshot_hash: authorization.base_snapshot_hash.clone(),
                    execution_binding_hash: authorization.execution_binding_hash.clone(),
                    allocation_request_digest: authorization.allocation_request_digest.clone(),
                    occurrence_id: authorization.occurrence_id.clone(),
                    activation_request_digest: authorization.activation_request_digest.clone(),
                    supervisor_runtime_hash: authorization.supervisor_runtime_hash.clone(),
                    guest_runtime_manifest_hash: authorization.guest_runtime_manifest_hash.clone(),
                    owner_public_key_hex: hex::encode(owner.verifying_key().to_bytes()),
                    controller_public_key_hex: hex::encode(node.verifying_key().to_bytes()),
                    attachment_deadline_ms: authorization.attachment_deadline_ms,
                },
                &node,
            )
            .unwrap();
        let assignment_bytes = canonical_json(&assignment).unwrap();
        verify_signed_assignment_handoff(&assignment_bytes, &signed).unwrap();
        let command = guest_owner_run_command(&assignment_bytes).unwrap();
        let LifecycleAdapterRequest::ActivateSupervisor { guest_package, .. } = &request else {
            unreachable!()
        };
        let delivery =
            activation_delivery_plan(&canonical, &assignment_bytes, guest_package).unwrap();
        assert_eq!(
            delivery.signed_import_remote_path,
            SIGNED_IMPORT_REMOTE_PATH
        );
        assert_eq!(
            delivery.signed_import_sha256,
            lillux::sha256_hex(&canonical)
        );
        assert_eq!(delivery.signed_import_bytes, canonical.len() as u64);
        assert_eq!(
            delivery.guest_package_remote_path,
            GUEST_PACKAGE_REMOTE_PATH
        );
        assert_eq!(delivery.guest_package_sha256, guest_package.payload_sha256);
        assert_eq!(delivery.guest_package_bytes, guest_package.framed_bytes);
        assert_eq!(delivery.owner_command, command);
        let encoded = command
            .strip_prefix(&format!("exec {GUEST_OWNER_EXECUTABLE} --assignment-b64 "))
            .unwrap();
        assert!(
            encoded
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        );
        assert_eq!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .unwrap(),
            assignment_bytes
        );
        assert!(guest_owner_run_command(&[]).is_err());
        assert!(
            guest_owner_run_command(&vec![
                b'a';
                ryeos_external_execution_contract::guest_import_authorization::MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES
                    + 1
            ])
            .is_err()
        );
        let mut bad_signature = signed.clone();
        bad_signature.signature_hex = "0".repeat(128);
        assert!(verify_signed_assignment_handoff(&assignment_bytes, &bad_signature).is_err());
        let mut bad_owner = assignment.clone();
        bad_owner.assignment.owner_public_key_hex = hex::encode(
            Ed25519SigningKey::from_seed(&[42; 32])
                .verifying_key()
                .to_bytes(),
        );
        assert!(
            verify_signed_assignment_handoff(&canonical_json(&bad_owner).unwrap(), &signed)
                .is_err()
        );
        let mut unsigned = assignment.clone();
        unsigned.signature_hex = "0".repeat(128);
        assert!(
            verify_signed_assignment_handoff(&canonical_json(&unsigned).unwrap(), &signed).is_err()
        );
        let mut renamed_controller = assignment.clone();
        renamed_controller.assignment.controller_public_key_hex =
            hex::encode(owner.verifying_key().to_bytes());
        assert!(
            verify_signed_assignment_handoff(
                &canonical_json(&renamed_controller).unwrap(),
                &signed
            )
            .is_err()
        );
        let mut changed_assignment = assignment.clone();
        changed_assignment.assignment.occurrence_id = "occ-other".into();
        assert!(
            verify_signed_assignment_handoff(
                &canonical_json(&changed_assignment).unwrap(),
                &signed
            )
            .is_err()
        );
        let mut noncanonical_assignment = assignment_bytes;
        noncanonical_assignment.push(b' ');
        assert!(verify_signed_assignment_handoff(&noncanonical_assignment, &signed).is_err());
        let mut changed = signed;
        changed.authorization.ticket.payload_sha256 = digest('a');
        assert!(
            verify_signed_import_handoff(&canonical_json(&changed).unwrap(), &request).is_err()
        );
        let mut noncanonical = canonical;
        noncanonical.push(b' ');
        assert!(verify_signed_import_handoff(&noncanonical, &request).is_err());
    }

    #[test]
    fn reusable_render_runtime_snapshot_is_distinct_from_each_guest_base() {
        let settings = Settings {
            schema: 2,
            owner_id: "owner-fixture".into(),
            plan: RenderPlan::Standard,
            region: "oregon".into(),
            snapshot_id: "snp-runtime-fixture".into(),
            tls_roots_der_base64: vec!["AA==".into()],
        };
        validate_settings(&settings).unwrap();
        let schema_digest = lillux::sha256_hex(include_bytes!("../fixtures/settings.schema.json"));
        let spec = ProviderSpec::parse(
            include_bytes!("../fixtures/provider-spec.json"),
            &schema_digest,
        )
        .unwrap();
        let first = ryeos_external_execution_contract::AllocationReservation {
            placement_thread_id: "T-first".into(),
            admitted_capsule_hash: "c".repeat(64),
            base_snapshot_hash: "a".repeat(64),
            request_digest: "d".repeat(64),
            maximum_lifetime_seconds: 600,
            contact_deadline_ms: 1_000,
        };
        let mut second = first.clone();
        second.base_snapshot_hash = "b".repeat(64);
        let first_projection =
            project_allocation(&spec, &settings, &first, &BTreeSet::new()).unwrap();
        let second_projection =
            project_allocation(&spec, &settings, &second, &BTreeSet::new()).unwrap();
        assert_eq!(first_projection, second_projection);
        assert_eq!(first_projection.snapshot_id, settings.snapshot_id);

        let evidence_digest =
            |reservation: &ryeos_external_execution_contract::AllocationReservation| {
                let binding_hash = "e".repeat(64);
                let response_sha256 = "f".repeat(64);
                let evidence = AllocationEvidence {
                    schema: 3,
                    provider: "render-sandbox-early-access",
                    operation_id: "operation-fixture",
                    binding_hash: &binding_hash,
                    request_digest: &reservation.request_digest,
                    snapshot_id: &settings.snapshot_id,
                    guest_base_snapshot_hash: &reservation.base_snapshot_hash,
                    sandbox_id: "sbx-fixture",
                    network_policy: &first_projection.network_policy,
                    response_sha256: &response_sha256,
                };
                lillux::sha256_hex(&canonical_json(&evidence).unwrap())
            };
        assert_ne!(evidence_digest(&first), evidence_digest(&second));

        let mut old_settings: serde_json::Value = serde_json::to_value(&settings).unwrap();
        old_settings["base_snapshot_hash"] = serde_json::Value::String(first.base_snapshot_hash);
        assert!(serde_json::from_value::<Settings>(old_settings).is_err());

        let mut missing_snapshot: serde_json::Value = serde_json::to_value(&settings).unwrap();
        missing_snapshot
            .as_object_mut()
            .unwrap()
            .remove("snapshot_id");
        assert!(serde_json::from_value::<Settings>(missing_snapshot).is_err());
        let mut invalid_snapshot = settings;
        invalid_snapshot.snapshot_id = "unbound-image".into();
        assert!(validate_settings(&invalid_snapshot).is_err());
    }

    fn create_projection() -> provider_spec::CreateProjection {
        provider_spec::CreateProjection {
            owner_id: "owner-fixture".into(),
            plan: PlanValue::Standard,
            region: "oregon".into(),
            timeout_seconds: 600,
            network_policy: provider_spec::EgressPolicy::deny_all(),
            snapshot_id: "snp-fixture-001".into(),
        }
    }

    #[test]
    fn unsnapshotted_bootstrap_body_omits_snapshot_id_entirely() {
        let body = CreateSandboxBody {
            owner_id: "owner-fixture".into(),
            plan: RenderPlan::Starter,
            region: "oregon".into(),
            timeout_seconds: 900,
            network_policy: NetworkPolicy::requested(&provider_spec::EgressPolicy::deny_all()),
            snapshot_id: None,
        };
        let encoded = canonical_json(&body).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert!(!value.as_object().unwrap().contains_key("snapshotId"));
        assert_eq!(
            value["networkPolicy"],
            serde_json::json!({"type": "deny-all"})
        );
    }

    #[test]
    fn create_fixture_binds_only_when_all_echoed_fields_match() {
        let create_body = include_bytes!("../fixtures/create-response.json");
        let response: RenderSandbox =
            from_json_slice_strict(create_body, MAX_API_RESPONSE_BYTES as usize).unwrap();
        assert!(create_response_matches(&response, &create_projection()));
        assert_eq!(
            accepted_create_response(201, create_body, &create_projection())
                .as_ref()
                .map(|value| value.id.as_str()),
            Some(response.id.as_str())
        );

        let mut altered: serde_json::Value =
            serde_json::from_slice(include_bytes!("../fixtures/create-response.json")).unwrap();
        altered["region"] = serde_json::Value::String("different-region".into());
        let altered: RenderSandbox =
            serde_json::from_value(altered).expect("fixture remains a complete response");
        assert!(!create_response_matches(&altered, &create_projection()));
    }

    #[test]
    fn snapshot_errors_and_malformed_success_remain_unbound() {
        let snapshot_error = br#"{"code":"snapshot_not_available","message":"not available"}"#;
        for status in [404, 409, 500] {
            assert!(
                accepted_create_response(status, snapshot_error, &create_projection()).is_none()
            );
        }
        assert!(accepted_create_response(201, snapshot_error, &create_projection()).is_none());
        assert!(
            accepted_create_response(
                409,
                include_bytes!("../fixtures/create-response.json"),
                &create_projection(),
            )
            .is_none()
        );
    }

    #[test]
    fn terminal_fixture_requires_the_exact_id_and_timestamp() {
        let response: RenderSandbox = from_json_slice_strict(
            include_bytes!("../fixtures/terminated-response.json"),
            MAX_API_RESPONSE_BYTES as usize,
        )
        .unwrap();
        let settings = Settings {
            schema: 2,
            owner_id: "owner-fixture".into(),
            plan: RenderPlan::Standard,
            region: "oregon".into(),
            snapshot_id: "snp-fixture-001".into(),
            tls_roots_der_base64: vec!["AA==".into()],
        };
        let deny_all = provider_spec::EgressPolicy::deny_all();
        assert_eq!(
            exact_terminal_timestamp(&response, "sbx-fixture-001", &settings, &deny_all),
            Some("2026-09-24T00:01:00Z")
        );
        assert_eq!(
            exact_terminal_timestamp(&response, "sbx-other", &settings, &deny_all),
            None
        );
        let mut altered = settings.clone();
        altered.region = "different-region".into();
        assert_eq!(
            exact_terminal_timestamp(&response, "sbx-fixture-001", &altered, &deny_all),
            None
        );
        altered = settings.clone();
        altered.plan = RenderPlan::Pro;
        assert_eq!(
            exact_terminal_timestamp(&response, "sbx-fixture-001", &altered, &deny_all),
            None
        );
        let mut altered_response: serde_json::Value =
            serde_json::from_slice(include_bytes!("../fixtures/terminated-response.json")).unwrap();
        altered_response["networkPolicy"]["type"] = serde_json::json!("allow-all");
        altered_response["networkPolicy"]["default"] = serde_json::json!("allow-all");
        let altered_response: RenderSandbox = serde_json::from_value(altered_response).unwrap();
        assert_eq!(
            exact_terminal_timestamp(&altered_response, "sbx-fixture-001", &settings, &deny_all),
            None
        );
    }

    fn controller_allow_list() -> provider_spec::EgressPolicy {
        provider_spec::EgressPolicy {
            policy_type: provider_spec::NetworkPolicyType::AllowList,
            rules: vec![provider_spec::EgressRule {
                domain: "controller.example.com".into(),
                protocol: provider_spec::EgressProtocol::Https,
            }],
        }
    }

    fn allow_list_projection() -> provider_spec::CreateProjection {
        provider_spec::CreateProjection {
            network_policy: controller_allow_list(),
            ..create_projection()
        }
    }

    fn echoed_policy(value: serde_json::Value) -> RenderNetworkPolicy {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn create_request_bodies_name_type_and_never_the_deprecated_default() {
        let projection = allow_list_projection();
        let body = CreateSandboxBody {
            owner_id: projection.owner_id.clone(),
            plan: RenderPlan::Standard,
            region: projection.region.clone(),
            timeout_seconds: projection.timeout_seconds,
            network_policy: NetworkPolicy::requested(&projection.network_policy),
            snapshot_id: Some(projection.snapshot_id.clone()),
        };
        assert_eq!(
            canonical_json(&body).unwrap(),
            include_bytes!("../fixtures/create-request-allow-list.json")
        );
        let deny_all = CreateSandboxBody {
            network_policy: NetworkPolicy::requested(&provider_spec::EgressPolicy::deny_all()),
            ..body
        };
        let golden: serde_json::Value =
            serde_json::from_slice(include_bytes!("../fixtures/create-request.json")).unwrap();
        let sent: serde_json::Value =
            serde_json::from_slice(&canonical_json(&deny_all).unwrap()).unwrap();
        assert_eq!(sent, golden);
        assert_eq!(
            sent["networkPolicy"],
            serde_json::json!({"type": "deny-all"})
        );
    }

    #[test]
    fn allow_list_create_echo_binds_only_the_exact_requested_rules() {
        let body = include_bytes!("../fixtures/create-response-allow-list.json");
        let sandbox = accepted_create_response(201, body, &allow_list_projection())
            .expect("the exact echoed allow-list binds");
        assert_eq!(sandbox.id, "sbx-fixture-002");
        // The same echo never binds a deny-all request, and a deny-all echo
        // never binds an allow-list request.
        assert!(accepted_create_response(201, body, &create_projection()).is_none());
        assert!(
            accepted_create_response(
                201,
                include_bytes!("../fixtures/create-response.json"),
                &allow_list_projection()
            )
            .is_none()
        );

        let expected = controller_allow_list();
        let rule = |domain: &str| serde_json::json!({"domain": domain, "protocol": "https"});
        let exact = serde_json::json!({
            "type": "allow-list", "default": "allow-list",
            "rules": [rule("controller.example.com")]
        });
        assert!(echoed_policy(exact.clone()).matches(&expected));
        let mut without_alias = exact.clone();
        without_alias.as_object_mut().unwrap().remove("default");
        assert!(echoed_policy(without_alias).matches(&expected));

        let mut two = expected.clone();
        two.rules.push(provider_spec::EgressRule {
            domain: "relay.example.com".into(),
            protocol: provider_spec::EgressProtocol::Https,
        });
        assert!(
            echoed_policy(serde_json::json!({
                "type": "allow-list",
                "rules": [rule("controller.example.com"), rule("relay.example.com")]
            }))
            .matches(&two)
        );

        for (case, echo, against) in [
            (
                "wrong type",
                serde_json::json!({"type": "allow-all", "default": "allow-all"}),
                &expected,
            ),
            (
                "deny-all type",
                serde_json::json!({"type": "deny-all"}),
                &expected,
            ),
            (
                "default disagrees with type",
                serde_json::json!({"type": "allow-list", "default": "deny-all",
                    "rules": [rule("controller.example.com")]}),
                &expected,
            ),
            (
                "missing rules",
                serde_json::json!({"type": "allow-list"}),
                &expected,
            ),
            (
                "empty rules",
                serde_json::json!({"type": "allow-list", "rules": []}),
                &expected,
            ),
            (
                "missing rule",
                serde_json::json!({"type": "allow-list", "rules": [rule("controller.example.com")]}),
                &two,
            ),
            (
                "extra rule",
                serde_json::json!({"type": "allow-list",
                    "rules": [rule("controller.example.com"), rule("evil.example.net")]}),
                &expected,
            ),
            (
                "reordered rules",
                serde_json::json!({"type": "allow-list",
                    "rules": [rule("relay.example.com"), rule("controller.example.com")]}),
                &two,
            ),
            (
                "different host",
                serde_json::json!({"type": "allow-list", "rules": [rule("api.controller.example.com")]}),
                &expected,
            ),
            (
                "protocol not https",
                serde_json::json!({"type": "allow-list",
                    "rules": [{"domain": "controller.example.com", "protocol": "http"}]}),
                &expected,
            ),
            (
                "protocol missing",
                serde_json::json!({"type": "allow-list",
                    "rules": [{"domain": "controller.example.com"}]}),
                &expected,
            ),
        ] {
            assert!(
                !echoed_policy(echo).matches(against),
                "{case} must not match"
            );
        }

        // A deny-all echo must carry no rules, and its alias must agree.
        let deny_all = provider_spec::EgressPolicy::deny_all();
        assert!(echoed_policy(serde_json::json!({"type": "deny-all"})).matches(&deny_all));
        assert!(
            !echoed_policy(serde_json::json!({"type": "deny-all", "default": "allow-all"}))
                .matches(&deny_all)
        );
        assert!(
            !echoed_policy(serde_json::json!({"type": "deny-all",
                "rules": [rule("controller.example.com")]}))
            .matches(&deny_all)
        );
        // The deprecated alias alone is not an echo of `type`.
        assert!(
            serde_json::from_value::<RenderNetworkPolicy>(
                serde_json::json!({"default": "deny-all"})
            )
            .is_err()
        );
    }

    #[test]
    fn terminal_observation_requires_the_lease_policy_echo() {
        let settings = Settings {
            schema: 2,
            owner_id: "owner-fixture".into(),
            plan: RenderPlan::Standard,
            region: "oregon".into(),
            snapshot_id: "snp-fixture-001".into(),
            tls_roots_der_base64: vec!["AA==".into()],
        };
        let mut value: serde_json::Value =
            serde_json::from_slice(include_bytes!("../fixtures/terminated-response.json")).unwrap();
        value["networkPolicy"] = serde_json::json!({
            "type": "allow-list", "default": "allow-list",
            "rules": [{"domain": "controller.example.com", "protocol": "https"}]
        });
        let terminated: RenderSandbox = serde_json::from_value(value).unwrap();
        assert_eq!(
            exact_terminal_timestamp(
                &terminated,
                "sbx-fixture-001",
                &settings,
                &controller_allow_list()
            ),
            Some("2026-09-24T00:01:00Z")
        );
        assert_eq!(
            exact_terminal_timestamp(
                &terminated,
                "sbx-fixture-001",
                &settings,
                &provider_spec::EgressPolicy::deny_all()
            ),
            None
        );
    }

    #[test]
    fn live_sandbox_shapes_with_idle_timeout_and_group_parse_and_bind() {
        let created = br#"{"createdAt":"2026-10-29T23:16:50Z","id":"sbx-18p4gdbht7ogae00c739p3070","idleTimeoutSeconds":900,"networkPolicy":{"default":"deny-all","type":"deny-all"},"plan":"starter","region":"oregon","sandboxGroupId":"sbg-damv59p42hec73ck8b7g","status":"creating","terminatedAt":null,"timeoutSeconds":600}"#;
        let running = br#"{"createdAt":"2026-10-29T23:16:50Z","id":"sbx-18p4gdbht7ogae00c739p3070","idleTimeoutSeconds":900,"networkPolicy":{"default":"deny-all","type":"deny-all"},"plan":"starter","region":"oregon","sandboxGroupId":"sbg-damv59p42hec73ck8b7g","status":"running","terminatedAt":null,"timeoutSeconds":600}"#;
        let mut projection = create_projection();
        projection.plan = PlanValue::Starter;
        let sandbox = accepted_create_response(201, created, &projection).unwrap();
        assert_eq!(sandbox.idle_timeout_seconds, 900);
        assert_eq!(sandbox.sandbox_group_id, "sbg-damv59p42hec73ck8b7g");
        let polled: RenderSandbox =
            from_json_slice_strict(running, usize::try_from(MAX_API_RESPONSE_BYTES).unwrap())
                .unwrap();
        assert_eq!(polled.status, RenderSandboxStatus::Running);
        // The provider's later `name` label parses on both shapes; a field it
        // has not declared stays refused.
        let mut named: serde_json::Value = serde_json::from_slice(created).unwrap();
        named["name"] = serde_json::json!("label");
        assert!(accepted_create_response(201, named.to_string().as_bytes(), &projection).is_some());
        named["name"] = serde_json::Value::Null;
        assert!(accepted_create_response(201, named.to_string().as_bytes(), &projection).is_some());
        named["name"] = serde_json::json!("");
        assert!(accepted_create_response(201, named.to_string().as_bytes(), &projection).is_some());
        named["name"] = serde_json::json!("bad\nlabel");
        assert!(accepted_create_response(201, named.to_string().as_bytes(), &projection).is_none());
        named["name"] = serde_json::json!("x".repeat(1025));
        assert!(accepted_create_response(201, named.to_string().as_bytes(), &projection).is_none());
        named["name"] = serde_json::json!("label");
        named["undeclared"] = serde_json::json!(true);
        assert!(accepted_create_response(201, named.to_string().as_bytes(), &projection).is_none());
        let mut altered: serde_json::Value = serde_json::from_slice(created).unwrap();
        altered["idleTimeoutSeconds"] = serde_json::json!(0);
        assert!(
            accepted_create_response(201, &serde_json::to_vec(&altered).unwrap(), &projection)
                .is_none()
        );
        altered["idleTimeoutSeconds"] = serde_json::json!(900);
        altered["sandboxGroupId"] = serde_json::json!("other");
        assert!(
            accepted_create_response(201, &serde_json::to_vec(&altered).unwrap(), &projection)
                .is_none()
        );
        altered.as_object_mut().unwrap().remove("sandboxGroupId");
        assert!(
            accepted_create_response(201, &serde_json::to_vec(&altered).unwrap(), &projection)
                .is_none()
        );
    }
    #[test]
    fn a_not_found_settles_only_with_one_of_the_two_proofs() {
        use TerminalBasis::{AcceptedTerminateThenNotFound, PastLatestLeaseEndNotFound};
        // No proof: a 404 is never terminal.
        assert_eq!(
            classify_termination_get(404, false, false),
            TerminationGetStatus::Pending
        );
        // Rule (a): this operation's accepted terminate.
        assert_eq!(
            classify_termination_get(404, true, false),
            TerminationGetStatus::NotFound(AcceptedTerminateThenNotFound)
        );
        // Rule (b): past the latest lease end plus grace.
        assert_eq!(
            classify_termination_get(404, false, true),
            TerminationGetStatus::NotFound(PastLatestLeaseEndNotFound)
        );
        // An accepted terminate is the stronger basis when both hold.
        assert_eq!(
            classify_termination_get(404, true, true),
            TerminationGetStatus::NotFound(AcceptedTerminateThenNotFound)
        );
        for proofs in [(false, false), (true, false), (false, true), (true, true)] {
            assert_eq!(
                classify_termination_get(200, proofs.0, proofs.1),
                TerminationGetStatus::ReadBody
            );
        }
        // Server errors, auth failures, rate limits and the like stay pending
        // whatever proof holds, even long past the lease end.
        for status in [
            301, 400, 401, 403, 408, 409, 410, 422, 429, 500, 502, 503, 504,
        ] {
            for proofs in [(false, false), (true, false), (false, true), (true, true)] {
                assert_eq!(
                    classify_termination_get(status, proofs.0, proofs.1),
                    TerminationGetStatus::Pending,
                    "{status} {proofs:?}"
                );
            }
        }
    }

    #[test]
    fn the_lease_end_proof_is_off_for_an_unbounded_lease_and_before_the_end() {
        use ryeos_external_execution_contract::LatestLeaseEnd;
        let past = LatestLeaseEnd::Bounded { unix_ms: 1_000 };
        let future = LatestLeaseEnd::Bounded {
            unix_ms: ryeos_external_execution_contract::MAX_LATEST_LEASE_END_UNIX_MS,
        };
        assert!(ryeos_remote_lease_core::lease_end_passed(&past));
        assert!(!ryeos_remote_lease_core::lease_end_passed(&future));
        assert!(!ryeos_remote_lease_core::lease_end_passed(
            &LatestLeaseEnd::Unbounded {}
        ));
        // An invalid stated end is refused at request validation and never
        // reads as passed.
        assert!(!ryeos_remote_lease_core::lease_end_passed(
            &LatestLeaseEnd::Bounded { unix_ms: 0 }
        ));
        assert!(!ryeos_remote_lease_core::lease_end_passed(
            &LatestLeaseEnd::Bounded { unix_ms: i64::MAX }
        ));
    }

    #[test]
    fn only_a_2xx_answer_counts_as_an_accepted_terminate() {
        for status in [200, 201, 202, 204] {
            assert!(terminate_request_accepted(status), "{status}");
        }
        for status in [0, 199, 301, 400, 401, 403, 404, 409, 429, 500, 503] {
            assert!(!terminate_request_accepted(status), "{status}");
        }
    }

    #[test]
    fn the_terminal_basis_is_bound_into_the_evidence_digest() {
        let digest = |basis: TerminalBasis| {
            let evidence = TerminalEvidence {
                schema: 1,
                provider: "render-sandbox-early-access",
                terminal_state: "terminated",
                basis,
                operation_id: "op",
                binding_hash: "b",
                request_digest: "r",
                occurrence_id: "sbx",
                termination_request_digest: "t",
                terminated_at: None,
                sandbox_response_sha256: "s",
            };
            lillux::sha256_hex(&canonical_json(&evidence).unwrap())
        };
        assert_ne!(
            digest(TerminalBasis::ObservedTerminated),
            digest(TerminalBasis::AcceptedTerminateThenNotFound)
        );
        assert_ne!(
            digest(TerminalBasis::AcceptedTerminateThenNotFound),
            digest(TerminalBasis::PastLatestLeaseEndNotFound)
        );
        let json = serde_json::to_value(TerminalBasis::AcceptedTerminateThenNotFound).unwrap();
        assert_eq!(json, "accepted_terminate_then_not_found");
    }
}
