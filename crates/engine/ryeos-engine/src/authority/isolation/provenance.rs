use std::collections::{BTreeMap, BTreeSet};

use ryeos_isolation_protocol::{
    ISOLATION_ADAPTER_PROTOCOL, InspectedArtifact, IsolationAdapterProtocolVersion,
    IsolationArtifactRole, IsolationBackendSelection, IsolationCapability, IsolationPlan,
};
use serde::de::Error as _;
use serde::{Deserialize, Serialize};

use super::{IsolationBackendStatus, IsolationMode};
use crate::error::EngineError;

const ISOLATION_ADAPTER_PROTOCOL_IDENTITY_PREFIX: &str = "ryeos.isolation-adapter/v";

/// Canonical identity retained in historical launch provenance.
///
/// Active adapter declarations and requests continue to use
/// [`IsolationAdapterProtocolVersion`], which accepts only the current wire.
/// This type exists solely so an authenticated historical launch can retain
/// the exact protocol generation that actually produced it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IsolationAdapterProtocolIdentity(String);

impl IsolationAdapterProtocolIdentity {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn parse(value: String) -> Result<Self, String> {
        let version = value
            .strip_prefix(ISOLATION_ADAPTER_PROTOCOL_IDENTITY_PREFIX)
            .ok_or_else(|| {
                "isolation adapter protocol identity has the wrong family".to_string()
            })?;
        if version.is_empty()
            || !version.bytes().all(|byte| byte.is_ascii_digit())
            || version.starts_with('0')
        {
            return Err(
                "isolation adapter protocol identity requires a canonical positive u32 version"
                    .to_string(),
            );
        }
        let parsed = version
            .parse::<u32>()
            .map_err(|_| "isolation adapter protocol identity version exceeds u32".to_string())?;
        if parsed == 0 || parsed.to_string() != version {
            return Err(
                "isolation adapter protocol identity requires a canonical positive u32 version"
                    .to_string(),
            );
        }
        Ok(Self(value))
    }
}

impl From<IsolationAdapterProtocolVersion> for IsolationAdapterProtocolIdentity {
    fn from(version: IsolationAdapterProtocolVersion) -> Self {
        match version {
            IsolationAdapterProtocolVersion::Current => {
                Self(ISOLATION_ADAPTER_PROTOCOL.to_string())
            }
        }
    }
}

impl Serialize for IsolationAdapterProtocolIdentity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for IsolationAdapterProtocolIdentity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Self::parse(String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// Secret-free identity of the exact isolation generation and compiled plan
/// used for one launch. Managed execution persists this in its launch ledger;
/// all other paths emit it to their audit surface.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IsolationLaunchProvenance {
    pub policy_digest: Option<String>,
    pub mode: IsolationMode,
    pub backend: Option<IsolationBackendSelection>,
    pub backend_status: IsolationBackendStatus,
    pub bundle_manifest_digest: Option<String>,
    pub signer_fingerprint: Option<String>,
    pub adapter_digest: Option<String>,
    pub adapter_protocol: Option<IsolationAdapterProtocolIdentity>,
    pub payloads: BTreeMap<IsolationArtifactRole, InspectedArtifact>,
    pub effective_capabilities: BTreeSet<IsolationCapability>,
    /// Actually qualified node-generation guarantees, not merely implemented
    /// backend features. The policy digest binds the selected configuration;
    /// process attachment separately retains the exact allocated scope.
    pub process_scope_capabilities: BTreeSet<lillux::ProcessScopeCapability>,
    /// Sealed target-local network inputs in this resolved node generation.
    /// These are local admission facts, not portable program dependencies.
    /// An isolated-network launch receives none of these files; its concrete
    /// mount selection remains committed by plan_digest.
    pub network_runtime_files: BTreeMap<std::path::PathBuf, String>,
    pub plan_digest: Option<String>,
    /// How a disabled-isolation launch delivered its admitted command's exact
    /// bytes. Absence means "not applicable": no admitted command was
    /// delivered by disabled isolation (an enforced launch, which always
    /// materializes a named read-only copy, or callback/class provenance). It
    /// is not a back-compatibility default and never means "written by an
    /// older version". Omitting it keeps enforced provenance byte-identical.
    /// An attempt fact, like the plan digest, not part of the admission class,
    /// and never authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_delivery: Option<IsolationCommandDelivery>,
    /// The execution posture of a launch that did not run under the node's
    /// isolation lane. Absence means confined: the lane's own isolation,
    /// enforced or not, so confined provenance stays byte-identical. Present
    /// only for a host-direct launch, with the exact operator grant that
    /// admitted it. An attempt fact like the plan digest, not admission class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_posture: Option<IsolationExecutionPosture>,
}

/// A launch posture other than confined, recorded in launch provenance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum IsolationExecutionPosture {
    /// Ran on the host, unconfined, as the daemon user, under this grant.
    HostDirect(IsolationHostDirectGrant),
}

/// Exact identity of the operator grant that admitted one host-direct launch:
/// the node-policy generation that carried it, the grant, the pinned subject
/// and the origin and containment it ran under.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IsolationHostDirectGrant {
    pub policy_generation: String,
    pub grant_id: String,
    pub item: String,
    pub signer: String,
    /// Effective source-closure content-manifest digest, or `None` for an
    /// item with no source closure.
    pub source_closure: Option<String>,
    pub runtime_ref: String,
    pub runtime_content_hash: String,
    /// `direct`, `graph_child` or `schedule`.
    pub origin: String,
    pub containment: IsolationHostDirectContainment,
    /// Names delivered from the daemon's boot environment, sorted.
    pub host_env: Vec<String>,
}

/// Whole-descendant containment of a host-direct launch.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IsolationHostDirectContainment {
    /// A cgroup process scope: cancel and recovery reach every descendant.
    Scope,
    /// The strict process group only: a descendant that leaves the group
    /// survives cancel.
    Group,
}

/// The carrier of an admitted command's verified bytes under disabled
/// isolation. Both carriers execute exactly the admitted digest through a
/// retained descriptor; neither reopens a path.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IsolationCommandDelivery {
    /// A kernel-sealed anonymous copy. Immutable even to the workload, but its
    /// executable self lookup names an anonymous file.
    SealedCopy,
    /// The original host inode, proved unwritable by the daemon's effective
    /// identity and re-digested through the retained descriptor. Its
    /// executable self lookup names the real file.
    VerifiedHostInode,
}

impl IsolationLaunchProvenance {
    /// Project one concrete launch onto the node-owned isolation class that
    /// can be promised before a target process is compiled. The redacted plan
    /// digest and the command delivery are deliberately excluded: they are
    /// attempt facts, while every other field identifies the retained
    /// policy/backend generation and its effective capabilities.
    pub fn admission_class(&self) -> Self {
        Self {
            plan_digest: None,
            command_delivery: None,
            execution_posture: None,
            ..self.clone()
        }
    }

    /// Require two launch records to belong to the same node isolation class.
    /// A preflight class has no plan digest; a later concrete attempt may have
    /// one without changing the class promised before authority moved.
    pub fn has_same_admission_class(&self, other: &Self) -> bool {
        self.admission_class() == other.admission_class()
    }
}

pub struct AppliedIsolationLaunch {
    pub request: lillux::SubprocessRequest,
    pub provenance: IsolationLaunchProvenance,
}

/// A subprocess request compiled specifically for a launch that must remain
/// unable to execute user code until its exact process identity is durably
/// attached.
///
/// The inner request is intentionally private: callers must explicitly consume
/// this type when handing it to Lillux's attachment-aware spawn path instead of
/// accidentally passing it to an ordinary spawn API.
pub struct IsolationRequestAwaitingAttachment {
    request: Option<lillux::SubprocessRequest>,
    scope: Option<lillux::ProcessScope>,
    original_backend_capture: Option<std::sync::Arc<super::VerifiedIsolationBackendCapture>>,
}

impl IsolationRequestAwaitingAttachment {
    pub(super) fn new(
        request: lillux::SubprocessRequest,
        scope: Option<lillux::ProcessScope>,
    ) -> Self {
        Self {
            request: Some(request),
            scope,
            original_backend_capture: None,
        }
    }

    /// Only the actual selected runtime compiler can populate this private
    /// request custody. It carries capture facts, not native authority.
    pub(super) fn new_with_original_backend_capture(
        request: lillux::SubprocessRequest,
        capture: std::sync::Arc<super::VerifiedIsolationBackendCapture>,
    ) -> Self {
        Self {
            request: Some(request),
            scope: None,
            original_backend_capture: Some(capture),
        }
    }

    /// The subprocess limits this held request will spawn with, after
    /// isolation has applied its own bounds. The executor sizes what it will
    /// accept from the child's stdout by the stdout limit named here.
    pub fn subprocess_limits(&self) -> Option<&lillux::SubprocessLimits> {
        self.request
            .as_ref()
            .and_then(|request| request.limits.as_ref())
    }

    pub(crate) fn take_original_backend_capture(
        &mut self,
    ) -> Option<std::sync::Arc<super::VerifiedIsolationBackendCapture>> {
        self.original_backend_capture.take()
    }

    /// Require exact post-release applied-launch testimony on this held
    /// supervised adapter request. This is an explicit stronger consumer
    /// contract; ordinary managed launches keep their existing status floor.
    pub fn require_applied_launch_receipt(mut self) -> Result<Self, EngineError> {
        let request = self
            .request
            .as_mut()
            .ok_or_else(|| EngineError::Internal("compiled held request already spent".into()))?;
        let status = request.supervised_status.as_mut().ok_or_else(|| {
            EngineError::IsolationPolicyRefused {
                reason: "held launch has no supervised adapter status channel".into(),
            }
        })?;
        if status
            .validate_existing_native_settlement_requirements(
                ryeos_isolation_protocol::ISOLATION_APPLIED_LAUNCH_STATUS_SCHEMA,
            )
            .map_err(|reason| EngineError::IsolationPolicyRefused { reason })?
        {
            return Ok(self);
        }
        status
            .require_applied_launch_receipt(
                ryeos_isolation_protocol::ISOLATION_APPLIED_LAUNCH_STATUS_SCHEMA,
            )
            .map_err(|reason| EngineError::IsolationPolicyRefused { reason })?;
        status
            .require_mount_preparation_receipt()
            .map_err(|reason| EngineError::IsolationPolicyRefused { reason })?;
        Ok(self)
    }

    /// Consume the typed isolation result through Lillux's matching lifecycle
    /// operation. The raw request is never exposed, so a disabled-isolation
    /// direct launch cannot be silently downgraded to ordinary spawn.
    pub fn spawn(self) -> Result<lillux::ProcessAwaitingAttachment, lillux::SubprocessResult> {
        // The concrete scope was validated and retained BEFORE compiling the
        // plan. It cannot be swapped or omitted at this last launch seam.
        // Its higher owner separately journals recovery through any error.
        let Some(request) = self.request else {
            return Err(lillux::SubprocessResult {
                success: false,
                stdout: String::new(),
                stderr: "compiled held request already spent".into(),
                exit_code: -1,
                signal: None,
                duration_ms: 0.0,
                pid: 0,
                timed_out: false,
                launcher_refusal: None,
                aborted_before_attachment: None,
                target_not_executed: None,
                output_limit_exceeded: None,
                stdout_truncated: false,
                stderr_truncated: false,
                process_creation_busy: None,
            });
        };
        match self.scope {
            Some(scope) => scope
                .spawn_awaiting_attachment(request)
                .map_err(|error| error.result),
            None => lillux::spawn_awaiting_attachment(request),
        }
    }

    /// Narrow the existing unscoped attachment path by its original expiry.
    /// Trusted pooled ownership does not acquire a local process scope.
    pub fn spawn_until(
        self,
        deadline: lillux::time::MonotonicDeadline,
    ) -> Result<lillux::ProcessAwaitingAttachment, EngineError> {
        if self.scope.is_some() {
            return Err(EngineError::Internal(
                "deadline-bound unscoped attachment cannot acquire local scope".into(),
            ));
        }
        let request = self
            .request
            .ok_or_else(|| EngineError::Internal("compiled held request already spent".into()))?;
        lillux::spawn_awaiting_attachment_until(request, deadline)
            .map_err(crate::dispatch::subprocess_spawn_error)
    }
}

/// Provenance paired with an attachment-required subprocess request.
pub struct AppliedIsolationLaunchAwaitingAttachment {
    pub request: IsolationRequestAwaitingAttachment,
    pub provenance: IsolationLaunchProvenance,
    /// Engine-compiled target commitments, before adapter or child contact.
    /// Not a public provenance field: hashes of low-entropy inputs are
    /// sensitive and must remain in protected launch/evaluation custody.
    pub expected_applied_launch: Option<lillux::LinuxSandboxAppliedLaunchCommitments>,
    /// Exact destination/kind/access expectation compiled independently of
    /// adapter translation, before the held target or provider can run.
    pub expected_mount_preparation: Option<lillux::LinuxSandboxMountPreparationCommitments>,
    /// Private compiler custody; callers cannot construct or replace it.
    pub(crate) original_command_binding: Option<super::CompiledOriginalCommandBinding>,
}

pub(super) fn redacted_plan_digest(plan: &IsolationPlan) -> Result<String, EngineError> {
    let mut value =
        serde_json::to_value(plan).map_err(|error| EngineError::IsolationPolicyRefused {
            reason: format!("serialize isolation plan for audit: {error}"),
        })?;
    if let Some(arguments) = value
        .get_mut("target")
        .and_then(|target| target.get_mut("arguments"))
        .and_then(serde_json::Value::as_array_mut)
    {
        for argument in arguments {
            *argument = serde_json::Value::String("<redacted>".to_string());
        }
    }
    if let Some(environment) = value
        .get_mut("environment")
        .and_then(|environment| environment.get_mut("values"))
        .and_then(serde_json::Value::as_object_mut)
    {
        for value in environment.values_mut() {
            *value = serde_json::Value::String("<redacted>".to_string());
        }
    }
    let canonical =
        lillux::canonical_json(&value).map_err(|error| EngineError::IsolationPolicyRefused {
            reason: format!("canonicalize isolation plan audit: {error}"),
        })?;
    Ok(format!(
        "sha256:{}",
        lillux::sha256_hex(canonical.as_bytes())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The former selected_outer_refusal fixture minted owned Lillux custody.
    // L1 intentionally exports no dependency-build fixture/native issuer, so
    // exact outer refusal/transfer controls require the future real root loan.
    // Lower lexical refusal controls remain in Lillux's private unit fixtures.

    fn provenance(protocol: &str) -> IsolationLaunchProvenance {
        IsolationLaunchProvenance {
            policy_digest: None,
            mode: IsolationMode::Enforce,
            backend: None,
            backend_status: IsolationBackendStatus::Available,
            bundle_manifest_digest: None,
            signer_fingerprint: None,
            adapter_digest: None,
            adapter_protocol: Some(serde_json::from_value(protocol.into()).unwrap()),
            payloads: BTreeMap::new(),
            effective_capabilities: BTreeSet::new(),
            process_scope_capabilities: BTreeSet::new(),
            network_runtime_files: BTreeMap::new(),
            plan_digest: Some("sha256:attempt".to_string()),
            command_delivery: None,
            execution_posture: None,
        }
    }

    #[test]
    fn historical_adapter_protocol_identity_round_trips_exactly() {
        let historical: IsolationAdapterProtocolIdentity =
            serde_json::from_str(r#""ryeos.isolation-adapter/v8""#).unwrap();
        assert_eq!(historical.as_str(), "ryeos.isolation-adapter/v8");
        assert_eq!(
            serde_json::to_string(&historical).unwrap(),
            r#""ryeos.isolation-adapter/v8""#
        );

        let current =
            IsolationAdapterProtocolIdentity::from(IsolationAdapterProtocolVersion::Current);
        assert_eq!(
            serde_json::to_value(&current).unwrap(),
            serde_json::to_value(IsolationAdapterProtocolVersion::Current).unwrap()
        );
    }

    #[test]
    fn historical_adapter_protocol_identity_requires_canonical_positive_u32() {
        for refused in [
            "ryeos.isolation-adapter/v",
            "ryeos.isolation-adapter/v0",
            "ryeos.isolation-adapter/v01",
            "ryeos.isolation-adapter/v+1",
            "ryeos.isolation-adapter/v-1",
            "ryeos.isolation-adapter/v 1",
            "ryeos.isolation-adapter/v4294967296",
            "ryeos.isolation-adapter/v1/extra",
            "other.isolation-adapter/v8",
        ] {
            assert!(
                serde_json::from_value::<IsolationAdapterProtocolIdentity>(refused.into()).is_err(),
                "noncanonical protocol identity unexpectedly admitted: {refused}"
            );
        }
        for admitted in [
            "ryeos.isolation-adapter/v1",
            "ryeos.isolation-adapter/v8",
            "ryeos.isolation-adapter/v9",
            "ryeos.isolation-adapter/v4294967295",
        ] {
            let identity: IsolationAdapterProtocolIdentity =
                serde_json::from_value(admitted.into()).unwrap();
            assert_eq!(identity.as_str(), admitted);
        }
    }

    #[test]
    fn confined_launch_provenance_is_byte_identical() {
        let confined = provenance("ryeos.isolation-adapter/v9");
        let value = serde_json::to_value(&confined).unwrap();
        assert!(value.get("execution_posture").is_none());
        let mut host = confined.clone();
        host.execution_posture = Some(IsolationExecutionPosture::HostDirect(
            IsolationHostDirectGrant {
                policy_generation: "a".repeat(64),
                grant_id: "guarded-cargo".into(),
                item: "tool:ryeos/development/guarded-cargo".into(),
                signer: "b".repeat(64),
                source_closure: Some(format!("sha256:{}", "c".repeat(64))),
                runtime_ref: "tool:ryeos/core/runtimes/python/script".into(),
                runtime_content_hash: "d".repeat(64),
                origin: "direct".into(),
                containment: IsolationHostDirectContainment::Scope,
                host_env: vec!["HOME".into(), "PATH".into()],
            },
        ));
        let value = serde_json::to_value(&host).unwrap();
        assert_eq!(
            value["execution_posture"]["host_direct"]["grant_id"],
            "guarded-cargo"
        );
        assert_eq!(
            value["execution_posture"]["host_direct"]["containment"],
            "scope"
        );
        assert_eq!(
            serde_json::from_value::<IsolationLaunchProvenance>(value).unwrap(),
            host
        );
        assert!(host.has_same_admission_class(&confined));
    }

    #[test]
    fn admission_class_keeps_exact_historical_protocol_identity() {
        let historical = provenance("ryeos.isolation-adapter/v8");
        let mut same_class = historical.clone();
        same_class.plan_digest = Some("sha256:another-attempt".to_string());
        assert!(historical.has_same_admission_class(&same_class));

        let current = provenance("ryeos.isolation-adapter/v9");
        assert!(!historical.has_same_admission_class(&current));
    }
}
