//! Signed node capability report: what this node contains, what its host
//! proves, and whether the node's declared capability floor is met.
//!
//! The report is evidence for operators and, later, for peers choosing where
//! work may run. It is never authority: admission re-checks live facts at
//! startup and at invocation. Capability names are open strings so a report
//! can carry names this build does not know, and a requirement that names an
//! unknown capability is refused rather than ignored.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use lillux::process_control::{
    CapabilityEvidence, CapabilityRequirement, HOST_PROVIDER, HostCapabilities, HostFacts,
    PERSISTENCE_DURABLE_STATE, PrivateDirectoryFacts, ProofSource, ResidencyProof, SCOPE_LIMITS,
    decide_private_directory, is_scope_capability,
};
use ryeos_engine::isolation::add_pid_namespace_containment;
use serde::{Deserialize, Serialize};

pub const CAPABILITY_REPORT_SCHEMA: &str = "ryeos.node.capability-report/v12";
/// Provider-delivered environment values available for authorized delivery.
pub const SECRETS_PROVIDER_ENV: &str = "secrets:provider_env";
/// Provider id of the environment the hosting provider delivers to the node
/// process at startup.
pub const PROVIDER_ENV_PROVIDER: &str = "provider_env";
/// The node holds a credential home private to its own account on durable
/// state: the root every credential profile home lives under is a directory
/// owned by the node's account, mode 0700, reached from the app root
/// through directories no other account can replace, all on the app root's
/// mount, and the app root meets `persistence:durable_state`. A workload
/// that enrolls or uses a credential profile names it when its credential
/// must survive the node process with no deadline the host provider imposes.
pub const CREDENTIAL_PRIVATE_HOME: &str = "credential:private_home";
/// The daemon cleared its own dumpable flag at start, so a process of the
/// same account can neither read its memory through `/proc/<pid>/mem` nor
/// attach to it. Measured in the daemon process the report describes.
pub const PROCESS_DAEMON_DUMPABLE: &str = "process:daemon_dumpable";
const REPORT_FILE: &str = "node-capability-report.json";
const MAX_REPORT_BYTES: u64 = 1024 * 1024;

/// The host generation the report describes. A report from another boot or
/// enclosure is stale and must not be used to admit anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportGeneration {
    pub boot_id: String,
    pub cgroup_enclosure: Option<u64>,
}

/// What this node contains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeComposition {
    /// Initialization profile, when the node recorded one.
    pub profile: Option<String>,
    /// Host class the node's signed substrate identity binds: the kind of
    /// host the deployment declared at initialization, whose floor `floor`
    /// reports against.
    pub host_class: String,
    pub bundles: Vec<String>,
    /// Every optional feature compiled into this daemon binary.
    pub compiled_features: Vec<String>,
    pub policy_generation: String,
}

/// How this node can be reached. Exactly one of `ingress` and
/// `ingress_unattested` is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeExposure {
    /// Addresses the node's listeners are bound to, as bound.
    pub listeners: Vec<String>,
    /// What fronts the listeners, as attested by whoever can see it.
    pub ingress: Option<CapabilityEvidence>,
    /// Why nothing about the ingress is attested.
    pub ingress_unattested: Option<String>,
}

impl NodeExposure {
    /// The exposure of `listeners` when no provider attests what fronts
    /// them: a listener is visible to this node, its ingress is not.
    pub fn unattested(listeners: Vec<String>) -> Self {
        Self {
            listeners,
            ingress: None,
            ingress_unattested: Some("no provider attests what fronts this listener".to_owned()),
        }
    }
}

/// The host does not prove what the signed capability floor requires. It is
/// a deterministic fact of this host and policy: starting again changes
/// nothing until the host or the policy does. The text names every unmet
/// entry with its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityFloorRefused(pub String);

impl std::fmt::Display for CapabilityFloorRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for CapabilityFloorRefused {}

impl CapabilityFloorRefused {
    /// The floor refusal anywhere in `error`'s chain, if there is one.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

/// The proof that met one floor entry: which of the entry's names, at what
/// grade, from which provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloorEntryMet {
    pub name: String,
    pub source: ProofSource,
    pub provider: String,
}

/// Result of matching the declared floor against what the host proves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloorAdmission {
    pub requires: Vec<CapabilityRequirement>,
    pub admitted: bool,
    /// Every met entry, by its label, with the proof that met it, so an
    /// admission on a weaker grade the floor names, or on a provider it
    /// merely allows, is always visible.
    pub met_by: BTreeMap<String, FloorEntryMet>,
    /// Each unmet requirement, by its label, with the plain-language reason.
    pub unmet: BTreeMap<String, String>,
}

/// What the node discovered about how durably its persisted identities name
/// the app root's filesystem. Report only: nothing here gates admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurableIdentityFacts {
    /// Whether the app root's durable identity is reattach-stable (the
    /// filesystem UUID, with or without a subvolume id) or attachment-bound
    /// (the device number fallback).
    pub app_root: lillux::IdentityStability,
    /// What a resumed live-root run can check about its project directory.
    pub resume_root_identity: ResumeRootIdentityGuarantee,
}

/// The check a resume can make that a live project directory is the one the
/// run was launched on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResumeRootIdentityGuarantee {
    /// This host exposes a boot identity: a resume within the boot that
    /// launched the run proves whether the directory was replaced. After a
    /// reboot the recorded numbers prove nothing, so nothing is compared.
    SameBoot,
    /// This host exposes no boot identity: a resume never compares the
    /// recorded directory identity.
    Absent,
}

impl ResumeRootIdentityGuarantee {
    /// The guarantee this host supports.
    pub fn observe() -> Self {
        if lillux::current_boot_id().is_some() {
            Self::SameBoot
        } else {
            Self::Absent
        }
    }
}

impl DurableIdentityFacts {
    /// Observe the app root through a pinned descriptor.
    pub fn observe(app_root: &Path) -> Result<Self> {
        let root = lillux::PinnedDirectory::open(app_root)
            .with_context(|| format!("open app root {}", app_root.display()))?
            .with_context(|| format!("app root {} is absent", app_root.display()))?;
        Ok(Self {
            app_root: root.identity()?.filesystem().stability(),
            resume_root_identity: ResumeRootIdentityGuarantee::observe(),
        })
    }
}

/// One publication the node serves now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LivePublicationFacts {
    pub id: String,
    pub bundle_name: String,
    pub version: String,
    pub manifest_hash: String,
    pub not_after: String,
}

/// One publication the node stopped serving, listed for 30 days.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetiredPublicationFacts {
    pub id: String,
    pub bundle_name: String,
    pub retired_at: String,
    /// `operator`, `expired` or `version_cut`; never free text.
    pub reason: String,
}

/// What the node publishes to strangers and the limits it publishes under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationsReport {
    /// When the lists below were read. They change when a publication is
    /// published or retired; an expiry shows from the next such change.
    pub as_of: String,
    pub live: Vec<LivePublicationFacts>,
    /// Publications retired or expired in the last 30 days.
    pub retired: Vec<RetiredPublicationFacts>,
    /// Bytes the `/published` routes serve per rolling 24 hours, node-wide.
    pub daily_byte_cap: u64,
    /// Set when the publication store could not be read.
    pub store_error: Option<String>,
    pub cap_note: String,
    pub per_address_limits: bool,
    pub copies_note: String,
    pub retirement_note: String,
    pub node_key_rotation_note: String,
    pub operator_key_rotation_note: String,
}

/// What the node withholds from a caller that is not its operator, and the
/// limits of how it does so. Every value is derived from the code that
/// enforces the floor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretFloorReport {
    /// A service answer to a non-operator caller that contains a secret value
    /// the node holds is refused whole, never cut or masked.
    pub service_answers_withheld: bool,
    /// The stable code of that refusal.
    pub refusal_code: String,
    /// Whether event and stream records served to a non-operator are masked:
    /// each matched secret replaced by the fixed marker, the record kept.
    pub event_streams_masked: bool,
    /// How a secret is matched: `exact` is a byte-for-byte equality match.
    pub matching: String,
    /// Secret values shorter than this many bytes are never matched.
    pub minimum_matched_bytes: u64,
    pub note: String,
}

impl SecretFloorReport {
    /// The floor this build enforces.
    pub fn current() -> Self {
        let minimum = ryeos_app::secret_floor::MINIMUM_MATCHED_BYTES;
        let marker = ryeos_app::secret_floor::SECRET_FLOOR_MARKER;
        Self {
            service_answers_withheld: true,
            refusal_code: ryeos_app::secret_floor::SECRET_FLOOR_WITHHELD.to_owned(),
            event_streams_masked: true,
            matching: "exact".to_owned(),
            minimum_matched_bytes: minimum as u64,
            note: format!(
                "the match is an equality match on secret values of at least {minimum} bytes, in raw, JSON-escaped or ASCII-escaped form: a reader who controls answer text can confirm a guessed secret, so the floor protects high-entropy secrets only; encoded, hashed, split or shortened values, shorter secrets and values the node does not hold are not matched; in an event or stream record every matched secret is replaced by the fixed marker {marker}; matching is per record, so a secret streamed across two records, part in each, is not matched; and a stored thread event or snapshot that holds one is refused to a raw read; the operator's own answers are never filtered; a project .env overlay value is not matched: it reaches only the operator's own runs and cannot be published: no run or chain publication exists yet, and the first one refuses overlay runs"
            ),
        }
    }
}

impl PublicationsReport {
    fn with_notes(as_of: String, daily_byte_cap: u64) -> Self {
        Self {
            as_of,
            live: Vec::new(),
            retired: Vec::new(),
            daily_byte_cap,
            store_error: None,
            cap_note: "there are no per-address limits yet: a stranger can exhaust both the daily byte cap (every read is then refused until the window rolls) and the in-flight request slots (a request beyond them is answered publication_busy); the caps protect the node's bill, not its availability".to_owned(),
            per_address_limits: false,
            copies_note: ryeos_engine::trust::PUBLICATION_STATEMENT.to_owned(),
            retirement_note: ryeos_engine::trust::PUBLICATION_RETIREMENT_NOTE.to_owned(),
            node_key_rotation_note: ryeos_engine::trust::PUBLICATION_KEY_ROTATION_NOTE.to_owned(),
            operator_key_rotation_note: "a publication is served only while the operator key that signed it is active; after an operator key rotation, sign publications again".to_owned(),
        }
    }

    /// No publications, under `daily_byte_cap`.
    pub fn empty(daily_byte_cap: u64) -> Self {
        Self::with_notes(lillux::time::iso8601_now(), daily_byte_cap)
    }

    /// Read the publication store of the node at `app_root` as of `now`. A
    /// store that cannot be read is reported, never fatal.
    pub fn observe(
        app_root: &Path,
        node_key: &lillux::crypto::VerifyingKey,
        daily_byte_cap: u64,
        now: u64,
    ) -> Self {
        use ryeos_engine::trust::{
            PublicationLedger, PublicationReason, RETIRED_REPORT_WINDOW_SECS,
        };
        let mut report =
            Self::with_notes(lillux::time::iso8601_from_unix_secs(now), daily_byte_cap);
        let ledger = match PublicationLedger::load(app_root, node_key) {
            Ok(ledger) => ledger,
            Err(error) => {
                report.store_error = Some(error.to_string());
                return report;
            }
        };
        let window_start = now.saturating_sub(RETIRED_REPORT_WINDOW_SECS);
        for stored in &ledger.publications {
            let record = &stored.record;
            let retired_at = ledger
                .tombstones
                .iter()
                .find(|tombstone| tombstone.id == record.id);
            let retired = |retired_at: String, reason: PublicationReason| RetiredPublicationFacts {
                id: record.id.clone(),
                bundle_name: record.bundle_name.clone(),
                retired_at,
                reason: reason.as_str().to_owned(),
            };
            match retired_at {
                Some(tombstone) => {
                    let at =
                        lillux::time::unix_secs_from_iso8601(&tombstone.retired_at).unwrap_or(0);
                    if at >= window_start {
                        report
                            .retired
                            .push(retired(tombstone.retired_at.clone(), tombstone.reason));
                    }
                }
                None if record.not_after_secs() <= now => {
                    if record.not_after_secs() >= window_start {
                        report.retired.push(retired(
                            record.not_after.clone(),
                            PublicationReason::Expired,
                        ));
                    }
                }
                None => report.live.push(LivePublicationFacts {
                    id: record.id.clone(),
                    bundle_name: record.bundle_name.clone(),
                    version: record.version.clone(),
                    manifest_hash: record.root.manifest_hash.clone(),
                    not_after: record.not_after.clone(),
                }),
            }
        }
        report.live.sort_by(|a, b| a.id.cmp(&b.id));
        report.retired.sort_by(|a, b| a.id.cmp(&b.id));
        report
    }
}

/// Re-read the publication store into the recorded report and sign it again,
/// so the report follows each publish and retire. Without a recorded report
/// there is nothing to refresh.
pub fn refresh_publications(
    app_root: &Path,
    signing_key: &lillux::crypto::SigningKey,
    daily_byte_cap: u64,
) -> Result<bool> {
    let Some(signed) = SignedNodeCapabilityReport::read_verified(app_root)? else {
        return Ok(false);
    };
    let publications = PublicationsReport::observe(
        app_root,
        &signing_key.verifying_key(),
        daily_byte_cap,
        lillux::time::unix_secs_now(),
    );
    let mut report = signed.report;
    report.publications = publications;
    report.sign(signing_key)?.write(app_root)?;
    Ok(true)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCapabilityReport {
    pub schema: String,
    pub node_fingerprint: String,
    /// Digest of the daemon executable image that assembled this report.
    pub daemon_digest: String,
    pub generated_at: String,
    pub generation: ReportGeneration,
    /// Who the guarantees apply to. `node` means node-wide; a narrower
    /// principal or job qualifier can be named here without a schema change.
    pub subject: String,
    pub composition: NodeComposition,
    pub exposure: NodeExposure,
    pub host: HostFacts,
    /// The root every credential profile home lives under, and every
    /// directory from the app root down to it, as observed.
    pub credential_home: PrivateDirectoryFacts,
    /// How durably persisted identities name the app root's filesystem.
    pub durable_identity: DurableIdentityFacts,
    /// Each import root node policy declares for use in place, with what the
    /// node measured about it at start and whether it is usable now.
    pub in_place_roots: BTreeMap<String, ryeos_node_runtime::in_place_roots::InPlaceRootReport>,
    pub provided: BTreeMap<String, CapabilityEvidence>,
    pub missing: BTreeMap<String, String>,
    /// Budgets a placement could reserve against, by open name.
    pub capacity: BTreeMap<String, u64>,
    pub floor: FloorAdmission,
    /// Present only while the node's enforced isolation holds no backend for
    /// a typed cause: the node starts, every isolation guarantee is refused
    /// with this reason, and the floor entries that name only those
    /// guarantees are the only ones a start tolerates unmet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_refusing: Option<ryeos_engine::isolation::IsolationRefusing>,
    /// The residency proof the native region actually used, recorded after
    /// the reservation made it resident. `host.residency` is the plan made
    /// before any debit; the two differ only if the kernel refused a lock
    /// the limits allowed and the swap proof was used instead.
    pub established_residency: Option<ResidencyProof>,
    /// What the node publishes to strangers, and under what limits.
    pub publications: PublicationsReport,
    /// What the node withholds from a caller that is not its operator.
    pub secret_floor: SecretFloorReport,
}

/// The report, its canonical digest, and the node key's signature over the
/// digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedNodeCapabilityReport {
    pub report: NodeCapabilityReport,
    pub digest: String,
    pub signer: String,
    pub signature: String,
}

#[cfg(test)]
use lillux::process_control::{
    QUIESCENCE_PID_NAMESPACE as PID_NAMESPACE_QUIESCENCE,
    RECOVERY_PID_NAMESPACE as PID_NAMESPACE_RECOVERY,
    TERMINATION_PID_NAMESPACE as PID_NAMESPACE_TERMINATION,
};

/// Inputs from the running node that the host facts cannot know.
pub struct ReportInputs<'a> {
    pub app_root: &'a Path,
    pub node_fingerprint: &'a str,
    /// Digest of the running daemon executable.
    pub daemon_digest: String,
    pub bundles: Vec<String>,
    pub compiled_features: Vec<String>,
    /// Addresses the node's listeners are bound to; empty for a process
    /// that serves no listener.
    pub listeners: Vec<String>,
    pub policy_generation: String,
    pub isolation: &'a ryeos_engine::isolation::IsolationInspection,
    /// The provider id of the protected host-runtime binding that delegated
    /// a cgroup subtree to this node, which every per-scope proof is
    /// attributed to; `None` when no binding did.
    pub host_runtime_provider: Option<&'a str>,
    /// Provider-delivered environment taken at startup. Only its names reach
    /// the report.
    pub provider_environment: &'a ryeos_app::vault::ProviderEnvironment,
    /// What the node measured of its in-place import roots at start.
    pub in_place_roots: BTreeMap<String, ryeos_node_runtime::in_place_roots::InPlaceRootReport>,
    /// What the node publishes to strangers, read from its publication store.
    pub publications: PublicationsReport,
}

impl NodeCapabilityReport {
    /// Observe the host now and assemble the report for this node.
    pub fn assemble(inputs: ReportInputs<'_>) -> Result<Self> {
        // A report that cannot name its generation could be taken as fresh
        // on any later host, so an unreadable boot identity refuses it.
        let (boot_id, cgroup_enclosure) = lillux::process_control::current_host_generation()
            .map_err(anyhow::Error::msg)
            .context("read the host generation for the node capability report")?;
        let resident_bytes = resident_region_bytes()?;
        let mut host = HostFacts::observe(resident_bytes, inputs.app_root);
        if host.boot_id != boot_id || host.container_enclosure != cgroup_enclosure {
            bail!("host generation changed while the node capability report was observed");
        }
        host.declared_lifetime = inputs.isolation.host_lifetime_bound.clone();
        let state_dir =
            ryeos_engine::roots::RuntimeRoot::new(inputs.app_root.to_path_buf()).state();
        let established = ryeos_app::private_artifact_home::ensure_root(&state_dir)
            .err()
            .map(|error| format!("{error:#}"));
        let credential_home = PrivateDirectoryFacts::observe(
            inputs.app_root,
            &ryeos_app::private_artifact_home::root(&state_dir),
        );
        let mut view = host.capabilities();
        add_scope_capabilities(
            &mut view,
            inputs.isolation,
            inputs.host_runtime_provider,
            host.gvisor(),
        );
        add_pid_namespace_containment(
            &mut view,
            &inputs
                .isolation
                .process_scope_readiness
                .descendant_containment
                .pid_namespace,
        );
        // What a workload may declare it needs of this node's isolation and
        // node policy; a protocol's required guarantees are matched against
        // these names when the node selects the one it launches under.
        inputs.isolation.add_policy_guarantees(
            inputs.isolation.mode == ryeos_engine::isolation::IsolationMode::Enforce
                && inputs.isolation.refusing.is_none(),
            &ryeos_engine::isolation::GuaranteeHost {
                gvisor: host.gvisor(),
                ..Default::default()
            },
            &mut view,
        );
        add_provider_environment(&mut view, inputs.provider_environment);
        add_credential_home(&mut view, &credential_home, established.as_deref());
        add_daemon_dumpability(
            &mut view,
            lillux::process_control::current_process_dumpable(),
        );
        let mut capacity = BTreeMap::new();
        if let Some(limit) = &host.cgroup.memory_max
            && let Ok(bytes) = limit.value.parse::<u64>()
        {
            capacity.insert("enclosure_memory_max_bytes".to_owned(), bytes);
        }
        if let Some(limit) = &host.cgroup.pids_max
            && let Ok(tasks) = limit.value.parse::<u64>()
        {
            capacity.insert("enclosure_pids_max".to_owned(), tasks);
        }
        if let Some(refusing) = &inputs.isolation.refusing {
            refusing.refuse_in(&mut view);
        }
        let floor = match_floor(&inputs.isolation.requires_capabilities, &view);
        // Profile and host class come from the identity the signed init
        // completion vouches for, never from the running policy alone, and
        // the running isolation policy must be that class's.
        let identity = crate::init::load_verified_substrate_identity(inputs.app_root)
            .context("verify the substrate identity for the node capability report")?;
        let host_class = identity.bound_host_class()?.to_owned();
        if inputs.isolation.host_class != host_class {
            bail!(
                "the running isolation policy is for host class `{}`, but this node was \
                 initialized under host class `{host_class}`; a node's host class does not change",
                inputs.isolation.host_class
            );
        }
        Ok(Self {
            schema: CAPABILITY_REPORT_SCHEMA.to_owned(),
            node_fingerprint: inputs.node_fingerprint.to_owned(),
            daemon_digest: inputs.daemon_digest,
            generated_at: lillux::time::iso8601_now(),
            generation: ReportGeneration {
                boot_id,
                cgroup_enclosure,
            },
            subject: "node".to_owned(),
            composition: NodeComposition {
                profile: identity.node_profile,
                host_class,
                bundles: inputs.bundles,
                compiled_features: inputs.compiled_features,
                policy_generation: inputs.policy_generation,
            },
            exposure: NodeExposure::unattested(inputs.listeners),
            host,
            credential_home,
            durable_identity: DurableIdentityFacts::observe(inputs.app_root)?,
            in_place_roots: inputs.in_place_roots,
            provided: view.provided,
            missing: view.missing,
            capacity,
            floor,
            isolation_refusing: inputs.isolation.refusing.clone(),
            established_residency: None,
            publications: inputs.publications,
            secret_floor: SecretFloorReport::current(),
        })
    }

    pub fn digest(&self) -> Result<String> {
        let canonical = lillux::canonical_json(&serde_json::to_value(self)?)
            .context("canonicalize node capability report")?;
        Ok(format!(
            "sha256:{}",
            lillux::sha256_hex(canonical.as_bytes())
        ))
    }

    pub fn sign(
        self,
        signing_key: &lillux::crypto::SigningKey,
    ) -> Result<SignedNodeCapabilityReport> {
        use lillux::crypto::Signer as _;
        let digest = self.digest()?;
        let signature = signing_key.sign(signed_message(&digest).as_bytes());
        Ok(SignedNodeCapabilityReport {
            signer: format!("fp:{}", self.node_fingerprint),
            report: self,
            digest,
            signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        })
    }

    /// Refuse, in plain words, when the declared floor is not met: before
    /// the native reservation on the planned residency, or after it on the
    /// residency it established.
    pub fn require_floor(&self) -> Result<()> {
        if self.floor.admitted || self.refusal_tolerates(&self.floor) {
            return Ok(());
        }
        Err(CapabilityFloorRefused(refusal_text(
            self.refusal_stage(),
            &self.floor,
            &self.provided,
        ))
        .into())
    }

    /// The floor for a service that opens no process scopes and admits no
    /// scoped job: every host-level entry must be met, and an entry naming
    /// only per-scope capabilities, which describe only scoped execution, is
    /// not checked.
    pub fn require_floor_without_scopes(&self) -> Result<()> {
        let requires: Vec<CapabilityRequirement> = self
            .floor
            .requires
            .iter()
            .filter(|entry| !entry.names().iter().all(|name| is_scope_capability(name)))
            .cloned()
            .collect();
        let view = HostCapabilities {
            provided: self.provided.clone(),
            missing: self.missing.clone(),
        };
        let floor = match_floor(&requires, &view);
        if floor.admitted || self.refusal_tolerates(&floor) {
            return Ok(());
        }
        Err(
            CapabilityFloorRefused(refusal_text(self.refusal_stage(), &floor, &self.provided))
                .into(),
        )
    }

    /// Whether every unmet entry of `floor` names only guarantees this
    /// report's typed isolation refusal denies. Such a floor does not stop a
    /// start: the node runs and refuses the launches that need isolation.
    /// Any other unmet entry still refuses the start.
    fn refusal_tolerates(&self, floor: &FloorAdmission) -> bool {
        self.isolation_refusing.is_some()
            && floor
                .requires
                .iter()
                .filter(|entry| floor.unmet.contains_key(&entry.label()))
                .all(|entry| {
                    entry.names().iter().all(|name| {
                        ryeos_engine::isolation::IsolationRefusing::REFUSED_NAMES
                            .contains(&name.as_str())
                    })
                })
    }

    /// Record the residency proof a native reservation or host actually
    /// established, re-deciding every residency name and the floor from it.
    /// The caller checks the floor again before admitting work on it.
    pub fn establish_residency(&mut self, proof: ResidencyProof) {
        let mut view = HostCapabilities {
            provided: std::mem::take(&mut self.provided),
            missing: std::mem::take(&mut self.missing),
        };
        self.host.apply_residency(&mut view, Ok(&proof));
        self.floor = match_floor(&self.floor.requires, &view);
        self.provided = view.provided;
        self.missing = view.missing;
        self.established_residency = Some(proof);
    }

    fn refusal_stage(&self) -> &'static str {
        match self.established_residency {
            Some(_) => "after native reservation, on the residency it established",
            None => "before native reservation",
        }
    }
}

/// Why a recorded report was refused as unverified. Each case has a stable
/// code a reader of the record can branch on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportReadFailure {
    /// The file is longer than the reader's bound.
    Oversized,
    /// The file is in an older format than this build writes.
    StaleFormat(String),
    /// The recorded digest is not the digest of the recorded content.
    DigestMismatch,
    /// The report names or is signed by a key other than this node's.
    WrongSigner,
    /// The node's signature over the digest does not verify.
    BadSignature,
}

impl ReportReadFailure {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Oversized => "oversized",
            Self::StaleFormat(_) => "stale_format",
            Self::DigestMismatch => "digest_mismatch",
            Self::WrongSigner => "wrong_signer",
            Self::BadSignature => "bad_signature",
        }
    }

    /// The failure `error` carries, when it carries one.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.downcast_ref::<Self>()
    }
}

impl std::fmt::Display for ReportReadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Oversized => f.write_str("node capability report exceeds its bounded size"),
            Self::StaleFormat(reason) => {
                write!(
                    f,
                    "stale report: {reason}; the next node start writes a current one"
                )
            }
            Self::DigestMismatch => {
                f.write_str("node capability report digest does not match its content")
            }
            Self::WrongSigner => f.write_str("node capability report was not signed by this node"),
            Self::BadSignature => f.write_str("node capability report signature is invalid"),
        }
    }
}

impl std::error::Error for ReportReadFailure {}

impl SignedNodeCapabilityReport {
    pub fn path(app_root: &Path) -> PathBuf {
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
            .state()
            .join(REPORT_FILE)
    }

    pub fn write(&self, app_root: &Path) -> Result<PathBuf> {
        let path = Self::path(app_root);
        let bytes = serde_json::to_vec_pretty(self)?;
        lillux::atomic_fs::atomic_write(&path, &bytes)
            .with_context(|| format!("write node capability report {}", path.display()))?;
        Ok(path)
    }

    /// Read the recorded report and verify its digest and signature against
    /// the node's public identity. Freshness is the caller's question.
    pub fn read_verified(app_root: &Path) -> Result<Option<Self>> {
        Self::read_verified_from(&Self::path(app_root), app_root, MAX_REPORT_BYTES)
    }

    /// [`Self::read_verified`] over the report file at `path`, refusing a file
    /// longer than `max_bytes`. A refusal that has a stable meaning carries a
    /// [`ReportReadFailure`] that [`ReportReadFailure::find`] recovers.
    pub fn read_verified_from(
        path: &Path,
        app_root: &Path,
        max_bytes: u64,
    ) -> Result<Option<Self>> {
        use std::io::Read as _;
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("open {}", path.display())),
        };
        let mut bytes = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max_bytes {
            return Err(ReportReadFailure::Oversized.into());
        }
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).context("parse node capability report")?;
        if let Some(reason) = stale_format(&value) {
            return Err(ReportReadFailure::StaleFormat(reason).into());
        }
        let signed: Self = serde_json::from_value(value).context("parse node capability report")?;
        signed.verify(app_root)?;
        Ok(Some(signed))
    }

    fn verify(&self, app_root: &Path) -> Result<()> {
        if self.report.schema != CAPABILITY_REPORT_SCHEMA {
            return Err(ReportReadFailure::StaleFormat(format!(
                "node capability report schema is not {CAPABILITY_REPORT_SCHEMA}"
            ))
            .into());
        }
        if self.report.host.version != lillux::process_control::HOST_FACTS_VERSION {
            return Err(ReportReadFailure::StaleFormat(format!(
                "host facts version {} is not {}",
                self.report.host.version,
                lillux::process_control::HOST_FACTS_VERSION
            ))
            .into());
        }
        if self.report.digest()? != self.digest {
            return Err(ReportReadFailure::DigestMismatch.into());
        }
        let identity_path = app_root
            .join(ryeos_engine::AI_DIR)
            .join("node/identity/public-identity.json");
        let identity: ryeos_node_runtime::identity::PublicIdentityDoc = serde_json::from_slice(
            &std::fs::read(&identity_path)
                .with_context(|| format!("read {}", identity_path.display()))?,
        )?;
        let fingerprint = identity.verified_fingerprint()?;
        if fingerprint != self.report.node_fingerprint || self.signer != format!("fp:{fingerprint}")
        {
            return Err(ReportReadFailure::WrongSigner.into());
        }
        let key_bytes: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(
                identity
                    .signing_key
                    .strip_prefix("ed25519:")
                    .context("public node identity requires an ed25519 key")?,
            )?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid public node key length"))?;
        let key = lillux::crypto::VerifyingKey::from_bytes(&key_bytes)?;
        if !lillux::signature::verify_signature(
            &signed_message(&self.digest),
            &self.signature,
            &key,
        ) {
            return Err(ReportReadFailure::BadSignature.into());
        }
        Ok(())
    }

    /// Why this report no longer describes the running node, or `None` when
    /// it is current: the host generation (boot and container enclosure) and
    /// the node policy generation must both match.
    pub fn staleness(&self, current_policy_generation: Option<&str>) -> Result<Option<String>> {
        let (boot_id, cgroup_enclosure) =
            lillux::process_control::current_host_generation().map_err(anyhow::Error::msg)?;
        if boot_id != self.report.generation.boot_id
            || cgroup_enclosure != self.report.generation.cgroup_enclosure
        {
            return Ok(Some("the host restarted since this report".to_owned()));
        }
        match current_policy_generation {
            Some(current) if current == self.report.composition.policy_generation => Ok(None),
            Some(current) => Ok(Some(format!(
                "node policy generation is now {current}, not {}",
                self.report.composition.policy_generation
            ))),
            None => Ok(Some(
                "the current node policy generation is unreadable".to_owned(),
            )),
        }
    }

    /// Record the residency proof the reservation actually established,
    /// re-decide every residency name and the floor from it, and re-sign.
    /// The established proof can be weaker than the startup plan when the
    /// kernel refuses a lock the limits allowed, so the caller must check
    /// the floor again before admitting work.
    pub fn with_established_residency(
        self,
        proof: ResidencyProof,
        signing_key: &lillux::crypto::SigningKey,
    ) -> Result<Self> {
        let mut report = self.report;
        report.establish_residency(proof);
        report.sign(signing_key)
    }
}

/// Why a recorded report was written in a format this build no longer
/// reads, judged from its schema and host facts version alone so an older
/// layout is refused as stale rather than as unparseable.
fn stale_format(value: &serde_json::Value) -> Option<String> {
    let report = value.get("report");
    let schema = report
        .and_then(|report| report.get("schema"))
        .and_then(serde_json::Value::as_str);
    if schema != Some(CAPABILITY_REPORT_SCHEMA) {
        return Some(format!(
            "node capability report schema is {}, not {CAPABILITY_REPORT_SCHEMA}",
            schema.unwrap_or("absent")
        ));
    }
    let version = report
        .and_then(|report| report.get("host"))
        .and_then(|host| host.get("version"))
        .and_then(serde_json::Value::as_u64);
    let current = u64::from(lillux::process_control::HOST_FACTS_VERSION);
    if version != Some(current) {
        return Some(format!(
            "host facts version is {}, not {current}",
            version.map_or_else(|| "absent".to_owned(), |version| version.to_string())
        ));
    }
    None
}

/// Signature domain: the schema line, then the digest, so a node signature
/// over this report cannot be replayed as a signature over another document
/// with the same digest text.
fn signed_message(digest: &str) -> String {
    format!("{CAPABILITY_REPORT_SCHEMA}\n{digest}")
}

/// Size of the native resident region whose residency the report proves.
pub fn resident_region_bytes() -> Result<u64> {
    let bytes = lillux_sqlite::original_host_owner::backing::HostStorage::quote_native_region()
        .map_err(anyhow::Error::msg)
        .context("quote the native resident region")?
        .bytes();
    u64::try_from(bytes).context("native resident region size overflow")
}

/// Per-scope guarantees, attributed to the host runtime that delegated the
/// cgroup subtree. The probe exercises the kernel barrier only when the
/// floor names quiescence, so an unqualified quiescence the floor does not
/// name was not probed rather than refused.
fn add_scope_capabilities(
    view: &mut HostCapabilities,
    isolation: &ryeos_engine::isolation::IsolationInspection,
    host_runtime_provider: Option<&str>,
    gvisor: bool,
) {
    let qualified = &isolation.process_scope_capabilities;
    let (provider, absent) = match (&isolation.process_scopes, host_runtime_provider) {
        (ryeos_engine::isolation::IsolationProcessScopePolicy::Unconfigured {}, provider) => (
            provider.unwrap_or_default(),
            Some(
                "node policy configures no process scopes, so no per-job cgroup is opened"
                    .to_owned(),
            ),
        ),
        (_, None) => (
            "",
            Some(
                "no host service or external controller delegated a writable cgroup subtree to \
                 this node"
                    .to_owned(),
            ),
        ),
        (_, Some(provider)) => (provider, None),
    };
    let wanted = isolation
        .requires_capabilities
        .iter()
        .flat_map(|entry| entry.names())
        .filter_map(|name| lillux::ProcessScopeCapability::from_capability_name(name))
        .collect::<std::collections::BTreeSet<_>>();
    let host = ryeos_engine::isolation::GuaranteeHost {
        gvisor,
        scope_provider: provider.to_owned(),
        scope_absent: absent.clone(),
    };
    for capability in lillux::ProcessScopeCapability::ALL {
        let refusal = if let Some(reason) = &absent {
            reason.clone()
        } else if capability == lillux::ProcessScopeCapability::Quiescence
            && !wanted.contains(&capability)
        {
            "not probed: the capability floor does not name it, so the kernel barrier was not \
             exercised"
                .to_owned()
        } else {
            "the delegated cgroup provider's probe scope did not qualify it".to_owned()
        };
        ryeos_engine::isolation::provide_scope_guarantee(
            view,
            capability,
            qualified.contains(&capability),
            &host,
            &refusal,
        );
    }
    add_job_memory(
        view,
        &isolation.job_memory_ceiling,
        &host,
        provider,
        absent.clone(),
    );
    add_controller_reserve(
        view,
        &isolation.job_memory_ceiling,
        &host,
        provider,
        absent.clone(),
        lillux::process_control::enclosing_memory_protection(),
    );
    add_job_controls(view, isolation, &host);
    add_scope_limits(
        view,
        &isolation.process_scope_resource_limits,
        &host,
        provider,
        absent,
    );
}

/// Each job scope's own memory ceiling: the envelope less the controller
/// reserve, applied only where the delegation shows the envelope in force.
pub const JOB_MEMORY_LIMIT: &str = "limits:job_memory";

/// A job cannot raise its own scope's limits or move itself out of its scope:
/// it sees no cgroup filesystem, cannot mount one, and its /proc names only
/// its own processes.
pub const JOB_CONTROLS_ISOLATED: &str = "isolation:job_controls";

fn add_job_memory(
    view: &mut HostCapabilities,
    ceiling: &ryeos_engine::isolation::JobMemoryCeiling,
    host: &ryeos_engine::isolation::GuaranteeHost,
    provider: &str,
    absent: Option<String>,
) {
    if let Some(reason) = absent {
        view.refuse(JOB_MEMORY_LIMIT, reason);
        return;
    }
    match ceiling {
        ryeos_engine::isolation::JobMemoryCeiling::Applied {
            bytes,
            maximum_processes,
            max_scopes,
            delegation_pids_max,
            ..
        } => view.provide(
            JOB_MEMORY_LIMIT,
            host.mechanism_source(),
            provider,
            format!(
                "job_memory_ceiling_bytes {bytes}: every job scope gets memory.max {bytes}, \
                 memory.swap.max 0 and pids.max {maximum_processes}, installed before its \
                 first process runs; a job that exceeds it fails job_memory_limit_exceeded. \
                 The delegation holds at most {} job scopes and {} tasks; a launch past \
                 either is refused job_memory_limit_unavailable",
                budget_text(*max_scopes),
                budget_text(*delegation_pids_max)
            ),
        ),
        ryeos_engine::isolation::JobMemoryCeiling::Absent { reason } => {
            view.refuse(JOB_MEMORY_LIMIT, reason.clone());
        }
    }
}

fn budget_text(value: Option<u64>) -> String {
    value.map_or_else(|| "unbounded".to_owned(), |count| count.to_string())
}

/// The daemon's own memory is protected by `memory.min` = the controller
/// reserve, held only as far as every enclosing cgroup holds it.
pub const CONTROLLER_RESERVE_PROTECTED: &str = "limits:controller_reserve";

fn add_controller_reserve(
    view: &mut HostCapabilities,
    ceiling: &ryeos_engine::isolation::JobMemoryCeiling,
    host: &ryeos_engine::isolation::GuaranteeHost,
    provider: &str,
    absent: Option<String>,
    protection: Result<(u64, String), String>,
) {
    if let Some(reason) = absent {
        view.refuse(CONTROLLER_RESERVE_PROTECTED, reason);
        return;
    }
    let ryeos_engine::isolation::JobMemoryCeiling::Applied {
        controller_reserve_bytes,
        ..
    } = ceiling
    else {
        view.refuse(
            CONTROLLER_RESERVE_PROTECTED,
            "no controller reserve applies: the node gives jobs no ceiling of their own",
        );
        return;
    };
    match protection {
        Ok((held, _)) if held >= *controller_reserve_bytes => view.provide(
            CONTROLLER_RESERVE_PROTECTED,
            host.mechanism_source(),
            provider,
            format!(
                "the daemon's memory is protected: memory.min holds at least \
                 {controller_reserve_bytes} bytes on its cgroup and every ancestor"
            ),
        ),
        Ok((held, cgroup)) => view.refuse(
            CONTROLLER_RESERVE_PROTECTED,
            format!(
                "memory.min on {cgroup} is {held} bytes, below the controller reserve of \
                 {controller_reserve_bytes}; the host's cgroups above the delegation do not \
                 protect it. Job ceilings still apply."
            ),
        ),
        Err(reason) => view.refuse(
            CONTROLLER_RESERVE_PROTECTED,
            format!("{reason}; job ceilings still apply"),
        ),
    }
}

/// Observed, never configured: an enforced runtime whose qualified backend
/// gives every job a private root (no cgroup filesystem in view) and a /proc
/// of its own PID namespace, on a class that grants no host-direct launch.
fn add_job_controls(
    view: &mut HostCapabilities,
    isolation: &ryeos_engine::isolation::IsolationInspection,
    host: &ryeos_engine::isolation::GuaranteeHost,
) {
    // The isolation backend's facts decide this, not the scope provider's,
    // so a node without process scopes still names who proved it.
    let provider = ryeos_engine::isolation::ISOLATION_PROVIDER;
    match isolation.job_controls_gap() {
        None => view.provide(
            JOB_CONTROLS_ISOLATED,
            host.mechanism_source(),
            provider,
            "job_controls_isolated: every job runs in the backend's private root with no \
             cgroup filesystem and a /proc of its own PID namespace, and cannot mount or \
             enter another; it cannot raise its own scope's limits or leave its scope",
        ),
        Some(reason) => view.refuse(
            JOB_CONTROLS_ISOLATED,
            format!("job_controls_isolated is false: {reason}; job ceilings are advisory"),
        ),
    }
}

/// `limits:scope` is a capability of the provider, proven only by the probe
/// having installed and read back its own limits; placing and killing a
/// scope proves nothing about limiting one.
fn add_scope_limits(
    view: &mut HostCapabilities,
    limits: &lillux::ScopeLimitsQualification,
    host: &ryeos_engine::isolation::GuaranteeHost,
    provider: &str,
    absent: Option<String>,
) {
    if let Some(reason) = absent {
        view.refuse(SCOPE_LIMITS, reason);
        return;
    }
    match limits {
        lillux::ScopeLimitsQualification::Qualified => view.provide(
            SCOPE_LIMITS,
            host.mechanism_source(),
            provider,
            "the node can place a job in a scope with its own memory.max, memory.swap.max of 0 \
             and pids.max (installed and read back by the disposable probe scope)",
        ),
        lillux::ScopeLimitsQualification::Refused { reason } => {
            view.refuse(SCOPE_LIMITS, reason.clone());
        }
    }
}

/// Grade the provider-delivered environment. The node cannot observe where
/// the provider got the values, so presence is provider attested, and a
/// delivered value is plain child environment that the recipient's model
/// commands can read. A node that declares no names reports nothing.
fn add_provider_environment(
    view: &mut HostCapabilities,
    environment: &ryeos_app::vault::ProviderEnvironment,
) {
    if environment.declared_names().is_empty() {
        return;
    }
    let present = environment.present_names();
    let absent = environment.absent_names();
    if present.is_empty() {
        view.refuse(
            SECRETS_PROVIDER_ENV,
            format!("declared names absent at startup: {}", absent.join(", ")),
        );
        return;
    }
    let mut basis = format!("declared names present at startup: {}", present.join(", "));
    if !absent.is_empty() {
        basis.push_str(&format!("; absent at startup: {}", absent.join(", ")));
    }
    basis.push_str(
        "; delivered as plain child environment, readable by the recipient's model commands",
    );
    view.provide(
        SECRETS_PROVIDER_ENV,
        ProofSource::ProviderAttested,
        PROVIDER_ENV_PROVIDER,
        basis,
    );
}

/// Grade the daemon's own dumpability from what the kernel reports for the
/// current process, which is the daemon when the report is assembled.
fn add_daemon_dumpability(view: &mut HostCapabilities, dumpable: Result<bool, String>) {
    match dumpable {
        Ok(false) => view.provide(
            PROCESS_DAEMON_DUMPABLE,
            ProofSource::Measured,
            HOST_PROVIDER,
            "daemon_dumpable: false: the daemon cleared dumpability at start; a same-uid \
             process cannot read its memory or attach",
        ),
        Ok(true) => view.refuse(
            PROCESS_DAEMON_DUMPABLE,
            "daemon_dumpable: true: the daemon is dumpable, so a same-uid process can read \
             its memory or attach",
        ),
        Err(reason) => view.refuse(
            PROCESS_DAEMON_DUMPABLE,
            format!("daemon dumpability could not be read: {reason}"),
        ),
    }
}

/// Grade the credential home this node holds, from what it observes. It
/// needs the credential home root, walked from the app root, to be private
/// to the node's account, and the app root to hold durable state. Its grade
/// is the durable-state proof's, which is never above trusted because the
/// absence of a host lifetime is declared rather than measured.
fn add_credential_home(
    view: &mut HostCapabilities,
    home: &PrivateDirectoryFacts,
    establish_refusal: Option<&str>,
) {
    let private = decide_private_directory(home).map_err(|reason| match establish_refusal {
        Some(refusal) => format!("{reason}; the node could not establish it: {refusal}"),
        None => reason,
    });
    let durable = view
        .provided
        .get(PERSISTENCE_DURABLE_STATE)
        .cloned()
        .ok_or_else(|| {
            view.missing
                .get(PERSISTENCE_DURABLE_STATE)
                .cloned()
                .unwrap_or_else(|| "durable state is undecided".to_owned())
        });
    match (private, durable) {
        // The durable-state entry carries its own basis; naming it here
        // keeps this basis within the view's text bound.
        (Ok(basis), Ok(evidence)) => view.provide(
            CREDENTIAL_PRIVATE_HOME,
            evidence.source.clone(),
            HOST_PROVIDER,
            format!(
                "credential home root {basis}; {PERSISTENCE_DURABLE_STATE} is held ({} by {})",
                evidence.source.as_str(),
                evidence.provider
            ),
        ),
        (Err(reason), _) => view.refuse(
            CREDENTIAL_PRIVATE_HOME,
            format!("credential home root: {reason}"),
        ),
        (Ok(_), Err(reason)) => view.refuse(
            CREDENTIAL_PRIVATE_HOME,
            format!("{PERSISTENCE_DURABLE_STATE} is not held: {reason}"),
        ),
    }
}

/// A name is met only by the exact named capability, at a grade the entry
/// accepts, from a provider it accepts. A weaker grade is a different name
/// and never stands in for a stronger one unless the floor entry names it
/// as an alternative. Every admission records which name met each entry,
/// at what grade, from which provider.
pub fn match_floor(requires: &[CapabilityRequirement], view: &HostCapabilities) -> FloorAdmission {
    let mut unmet = BTreeMap::new();
    let mut met_by = BTreeMap::new();
    for entry in requires {
        match view.meets(entry) {
            Ok(name) => {
                let evidence = &view.provided[name];
                met_by.insert(
                    entry.label(),
                    FloorEntryMet {
                        name: name.to_owned(),
                        source: evidence.source.clone(),
                        provider: evidence.provider.clone(),
                    },
                );
            }
            Err(reason) => {
                unmet.insert(entry.label(), reason);
            }
        }
    }
    FloorAdmission {
        requires: requires.to_vec(),
        admitted: unmet.is_empty(),
        met_by,
        unmet,
    }
}

fn refusal_text(
    stage: &str,
    floor: &FloorAdmission,
    provided: &BTreeMap<String, CapabilityEvidence>,
) -> String {
    let mut text =
        format!("startup refused {stage}: this host cannot prove what node policy requires");
    for (name, reason) in &floor.unmet {
        text.push_str(&format!("\n  requires {name}: {reason}"));
    }
    let proven: Vec<&str> = provided.keys().map(String::as_str).collect();
    text.push_str(&format!(
        "\n  this node can prove: {}",
        if proven.is_empty() {
            "nothing".to_owned()
        } else {
            proven.join(", ")
        }
    ));
    text
}

/// The node's current capability view as launch admission judges it: the
/// recorded report re-read, its digest and this node's signature verified, and
/// refused unless it still describes the running node (the host generation and
/// the policy generation), with `credential:private_home` re-observed. The
/// daemon's report reader and the tests that stand a node up both read the
/// report through this one function.
pub fn current_node_capability_view(
    app_root: &std::path::Path,
    policy_generation: &str,
) -> Result<lillux::process_control::HostCapabilities> {
    Ok(current_report_and_view(app_root, policy_generation)?.1)
}

/// The report facts a client reads: the same verified, current report launch
/// admission judges, with its signer, digest and measure time.
pub fn current_node_report_facts(
    app_root: &std::path::Path,
    policy_generation: &str,
) -> Result<ryeos_app::node_requirement_admission::NodeReportFacts> {
    let (signed, capabilities) = current_report_and_view(app_root, policy_generation)?;
    Ok(ryeos_app::node_requirement_admission::NodeReportFacts {
        signer: signed.signer,
        digest: signed.digest,
        generated_at: signed.report.generated_at,
        host_class: signed.report.composition.host_class,
        profile: signed.report.composition.profile,
        kernel_kind: signed.report.host.kernel_kind,
        floor_admitted: signed.report.floor.admitted,
        floor_unmet: signed.report.floor.unmet,
        capabilities,
    })
}

fn current_report_and_view(
    app_root: &std::path::Path,
    policy_generation: &str,
) -> Result<(
    SignedNodeCapabilityReport,
    lillux::process_control::HostCapabilities,
)> {
    use ryeos_app::node_requirement_admission::{
        NodeReportUnreadable, NodeRequirementRefused, NodeRequirementRefusedCode,
    };
    let signed = SignedNodeCapabilityReport::read_verified(app_root)?.ok_or_else(|| {
        NodeRequirementRefused::new(
            NodeRequirementRefusedCode::ReportAbsent,
            "launch refused: no verified node capability report is recorded",
        )
    })?;
    let staleness = signed.staleness(Some(policy_generation)).map_err(|error| {
        NodeReportUnreadable(format!("observe this host's generation: {error:#}"))
    })?;
    if let Some(reason) = staleness {
        anyhow::bail!(NodeRequirementRefused::new(
            NodeRequirementRefusedCode::ReportInvalid,
            format!("launch refused: the recorded node capability report is stale: {reason}"),
        ));
    }
    let mut view = lillux::process_control::HostCapabilities {
        provided: signed.report.provided.clone(),
        missing: signed.report.missing.clone(),
    };
    let credential_home = CREDENTIAL_PRIVATE_HOME;
    if view.provided.contains_key(credential_home) {
        let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
        let observed = lillux::process_control::PrivateDirectoryFacts::observe(
            app_root,
            &ryeos_app::private_artifact_home::root(&state_dir),
        );
        if let Err(reason) = lillux::process_control::decide_private_directory(&observed) {
            view.provided.remove(credential_home);
            view.refuse(
                credential_home,
                format!("credential home root is no longer private at admission: {reason}"),
            );
        }
    }
    Ok((signed, view))
}

/// The spelling a report's `composition.policy_generation` records for a node
/// policy generation digest. The daemon writes it and doctor compares with it,
/// so both go through here.
pub fn report_policy_generation(generation_digest: &str) -> String {
    format!("sha256:{generation_digest}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publications_section_states_the_limits_a_stranger_should_know() {
        let directory = tempfile::tempdir().unwrap();
        let key = lillux::crypto::SigningKey::from_bytes(&[5; 32]);
        let observed = PublicationsReport::observe(
            directory.path(),
            &key.verifying_key(),
            1 << 20,
            1_800_000_000,
        );
        assert!(observed.live.is_empty() && observed.retired.is_empty());
        assert_eq!(observed.store_error, None);
        assert_eq!(observed.daily_byte_cap, 1 << 20);
        assert!(!observed.per_address_limits);
        for part in [
            "no per-address limits yet",
            "exhaust both the daily byte cap",
            "in-flight request slots",
            "not its availability",
        ] {
            assert!(observed.cap_note.contains(part), "{part}");
        }
        assert!(
            observed
                .node_key_rotation_note
                .contains("existing publication links stop verifying; re-share them")
        );
        assert!(observed.copies_note.contains("not recalled"));
        assert!(
            observed
                .retirement_note
                .contains("does not record which operator request")
        );
        assert!(CAPABILITY_REPORT_SCHEMA.ends_with("/v12"));
    }

    #[test]
    fn secret_floor_stream_flag_and_note_agree_with_the_masking_code() {
        // The flag and the note are claims about what the floor does to a
        // stream record; the record here goes through that same masking.
        let report = SecretFloorReport::current();
        let secret = "s".repeat(ryeos_app::secret_floor::MINIMUM_MATCHED_BYTES + 8);
        let floor = ryeos_app::secret_floor::SecretFloor::from_values(vec![secret.clone()]);
        let mut record =
            serde_json::json!({"event_type": "tool_output", "text": format!("a {secret} b")});
        let masked = floor.mask(&mut record);
        let marker = ryeos_app::secret_floor::SECRET_FLOOR_MARKER;
        assert_eq!(report.event_streams_masked, masked);
        assert!(!record.to_string().contains(&secret), "{record}");
        assert_eq!(record["text"], format!("a {marker} b"));
        assert!(report.note.contains(&format!("fixed marker {marker}")));
        assert!(!report.note.contains("not yet masked"));
    }

    #[test]
    fn secret_floor_section_states_what_the_floor_does_and_does_not_do() {
        let floor = SecretFloorReport::current();
        assert!(floor.service_answers_withheld);
        assert_eq!(floor.refusal_code, "secret_floor_withheld");
        assert!(floor.event_streams_masked);
        assert_eq!(floor.matching, "exact");
        assert_eq!(
            floor.minimum_matched_bytes,
            ryeos_app::secret_floor::MINIMUM_MATCHED_BYTES as u64
        );
        for part in [
            "equality match",
            "high-entropy secrets only",
            "encoded, hashed, split or shortened",
            "values the node does not hold",
            "replaced by the fixed marker [withheld]",
            "matching is per record, so a secret streamed across two records",
            "refused to a raw read",
            "operator's own answers are never filtered",
            "a project .env overlay value is not matched",
            "reaches only the operator's own runs",
            "the first one refuses overlay runs",
        ] {
            assert!(floor.note.contains(part), "{part}");
        }
        assert!(
            floor
                .note
                .contains(&format!("{} bytes", floor.minimum_matched_bytes))
        );
    }

    #[test]
    fn an_unreadable_publication_store_is_reported_not_fatal() {
        let directory = tempfile::tempdir().unwrap();
        let store = ryeos_engine::trust::publications_dir(directory.path());
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(store.join(format!("{}.json", "1".repeat(32))), "unsigned").unwrap();
        let key = lillux::crypto::SigningKey::from_bytes(&[5; 32]);
        let observed =
            PublicationsReport::observe(directory.path(), &key.verifying_key(), 1, 1_800_000_000);
        assert!(observed.store_error.is_some());
        assert!(observed.live.is_empty());
    }

    #[test]
    fn durable_identity_facts_report_stability_and_serialize_by_name() {
        let directory = tempfile::tempdir().unwrap();
        let facts = DurableIdentityFacts::observe(directory.path()).unwrap();
        let value = serde_json::to_value(&facts).unwrap();
        assert!(
            ["reattach_stable", "attachment_bound"].contains(&value["app_root"].as_str().unwrap()),
            "{value}"
        );
        assert_eq!(
            serde_json::from_value::<DurableIdentityFacts>(value).unwrap(),
            facts
        );
        assert!(DurableIdentityFacts::observe(&directory.path().join("absent")).is_err());
        let attached = DurableIdentityFacts {
            app_root: lillux::IdentityStability::AttachmentBound,
            resume_root_identity: ResumeRootIdentityGuarantee::Absent,
        };
        assert_eq!(
            serde_json::to_value(attached).unwrap(),
            serde_json::json!({"app_root": "attachment_bound", "resume_root_identity": "absent"})
        );
        let same_boot = DurableIdentityFacts {
            app_root: lillux::IdentityStability::ReattachStable,
            resume_root_identity: ResumeRootIdentityGuarantee::SameBoot,
        };
        assert_eq!(
            serde_json::to_value(same_boot).unwrap()["resume_root_identity"],
            "same_boot"
        );
        assert_eq!(
            facts.resume_root_identity,
            if lillux::current_boot_id().is_some() {
                ResumeRootIdentityGuarantee::SameBoot
            } else {
                ResumeRootIdentityGuarantee::Absent
            }
        );
    }

    use lillux::process_control::{
        CapabilityRequirementSpec, DirectoryStepFacts, HOST_PROVIDER, MAX_CAPABILITY_ENTRIES,
        MAX_CAPABILITY_NAME_BYTES, MAX_CAPABILITY_TEXT_BYTES,
    };

    #[test]
    fn daemon_dumpability_is_provided_only_when_cleared() {
        let mut cleared = HostCapabilities::default();
        add_daemon_dumpability(&mut cleared, Ok(false));
        let evidence = cleared
            .provided
            .get(PROCESS_DAEMON_DUMPABLE)
            .expect("provided when cleared");
        assert_eq!(evidence.source, ProofSource::Measured);
        assert!(evidence.basis.starts_with("daemon_dumpable: false:"));

        let mut dumpable = HostCapabilities::default();
        add_daemon_dumpability(&mut dumpable, Ok(true));
        assert!(!dumpable.provided.contains_key(PROCESS_DAEMON_DUMPABLE));
        assert!(dumpable.missing[PROCESS_DAEMON_DUMPABLE].starts_with("daemon_dumpable: true:"));

        let mut unread = HostCapabilities::default();
        add_daemon_dumpability(&mut unread, Err("no prctl".to_owned()));
        assert!(unread.missing[PROCESS_DAEMON_DUMPABLE].contains("no prctl"));
    }

    fn view(provided: &[&str], missing: &[(&str, &str)]) -> HostCapabilities {
        let mut view = HostCapabilities::default();
        for name in provided {
            view.provide(name, ProofSource::Measured, HOST_PROVIDER, "fixture");
        }
        for (name, reason) in missing {
            view.refuse(name, *reason);
        }
        view
    }

    fn floor(names: &[&str]) -> Vec<CapabilityRequirement> {
        names
            .iter()
            .map(|name| CapabilityRequirement::from(*name))
            .collect()
    }

    fn any_of(names: &[&str]) -> CapabilityRequirement {
        CapabilityRequirement::Spec(CapabilityRequirementSpec {
            name: None,
            any_of: names.iter().map(|name| (*name).to_owned()).collect(),
            accept: Vec::new(),
            providers: Vec::new(),
        })
    }

    fn entry(name: &str, accept: &[&str], providers: &[&str]) -> CapabilityRequirement {
        CapabilityRequirement::Spec(CapabilityRequirementSpec {
            name: Some(name.to_owned()),
            any_of: Vec::new(),
            accept: accept.iter().map(|grade| (*grade).to_owned()).collect(),
            providers: providers
                .iter()
                .map(|provider| (*provider).to_owned())
                .collect(),
        })
    }

    fn met(name: &str, source: ProofSource, provider: &str) -> FloorEntryMet {
        FloorEntryMet {
            name: name.to_owned(),
            source,
            provider: provider.to_owned(),
        }
    }

    fn report(
        provided: HostCapabilities,
        requires: Vec<CapabilityRequirement>,
    ) -> NodeCapabilityReport {
        NodeCapabilityReport {
            schema: CAPABILITY_REPORT_SCHEMA.to_owned(),
            node_fingerprint: "fixture".to_owned(),
            daemon_digest: "sha256:fixture".to_owned(),
            generated_at: "fixture".to_owned(),
            generation: ReportGeneration {
                boot_id: "fixture".to_owned(),
                cgroup_enclosure: None,
            },
            subject: "node".to_owned(),
            composition: NodeComposition {
                profile: None,
                host_class: "hosted".to_owned(),
                bundles: Vec::new(),
                compiled_features: Vec::new(),
                policy_generation: "fixture".to_owned(),
            },
            exposure: NodeExposure::unattested(vec!["127.0.0.1:7400".to_owned()]),
            host: HostFacts::observe(0, Path::new("/")),
            credential_home: private_home(0o700, 40),
            durable_identity: DurableIdentityFacts {
                app_root: lillux::IdentityStability::ReattachStable,
                resume_root_identity: ResumeRootIdentityGuarantee::SameBoot,
            },
            in_place_roots: BTreeMap::new(),
            floor: match_floor(&requires, &provided),
            provided: provided.provided,
            missing: provided.missing,
            capacity: BTreeMap::new(),
            isolation_refusing: None,
            established_residency: None,
            publications: PublicationsReport::empty(1 << 30),
            secret_floor: SecretFloorReport::current(),
        }
    }

    fn private_home(mode: u32, mount: u64) -> PrivateDirectoryFacts {
        let step = |path: &str, mode: u32, mount: u64| DirectoryStepFacts {
            path: path.to_owned(),
            owner_uid: 1000,
            mode,
            mount_id: mount,
        };
        PrivateDirectoryFacts {
            path: "/data/app/.ryeos/state/private-artifact-homes".to_owned(),
            anchor: "/data/app".to_owned(),
            process_uid: Some(1000),
            chain: vec![
                step("/data/app", 0o755, 40),
                step("/data/app/.ryeos", 0o755, 40),
                step("/data/app/.ryeos/state", 0o755, 40),
                step("/data/app/.ryeos/state/private-artifact-homes", mode, mount),
            ],
            walk_refusal: None,
        }
    }

    /// Durable state as a node with a durable volume and no declared host
    /// lifetime reports it.
    fn durable(view: &mut HostCapabilities) {
        view.provide(
            PERSISTENCE_DURABLE_STATE,
            ProofSource::Trusted,
            HOST_PROVIDER,
            "ext4 at /data, durable by mount; no hard lifetime is declared",
        );
    }

    #[test]
    fn the_credential_home_follows_the_home_root_and_durable_state() {
        // A durable node with a private root holds the home at the durable
        // state's grade, naming that entry rather than repeating it.
        let mut controller = view(&["time"], &[]);
        durable(&mut controller);
        add_credential_home(&mut controller, &private_home(0o700, 40), None);
        let home = &controller.provided[CREDENTIAL_PRIVATE_HOME];
        assert_eq!(
            (&home.source, home.provider.as_str()),
            (&ProofSource::Trusted, HOST_PROVIDER)
        );
        assert!(
            home.basis.contains("mode 0700") && home.basis.contains("from /data/app down"),
            "{}",
            home.basis
        );
        assert!(
            home.basis
                .ends_with("persistence:durable_state is held (trusted by host)"),
            "{}",
            home.basis
        );
        // A disposable host: durable state is refused, so the home is not held.
        let bounded_reason = "no persistent disk; 24 h hard lifetime (fixture)";
        let mut bounded = view(&["time"], &[(PERSISTENCE_DURABLE_STATE, bounded_reason)]);
        add_credential_home(&mut bounded, &private_home(0o700, 40), None);
        assert_eq!(
            bounded.missing[CREDENTIAL_PRIVATE_HOME],
            format!("{PERSISTENCE_DURABLE_STATE} is not held: {bounded_reason}")
        );
        // A root another account can read is refused with the observed mode,
        // and a failure to establish the root is named.
        let mut open = view(&["time"], &[]);
        durable(&mut open);
        add_credential_home(
            &mut open,
            &private_home(0o755, 40),
            Some("read-only file system"),
        );
        let reason = &open.missing[CREDENTIAL_PRIVATE_HOME];
        assert!(
            reason.contains("mode 0755") && reason.contains("could not establish it: read-only"),
            "{reason}"
        );
        // A bind mount at the root is refused.
        let mut elsewhere = view(&["time"], &[]);
        durable(&mut elsewhere);
        add_credential_home(&mut elsewhere, &private_home(0o700, 41), None);
        assert!(
            elsewhere.missing[CREDENTIAL_PRIVATE_HOME].contains("not the mount 40 of /data/app")
        );
        // A login floor that accepts the trusted durable state admits the
        // controller and refuses the disposable host; a bare-name floor,
        // which accepts only a measured proof, admits neither.
        let accepting = |name: &str| entry(name, &["measured", "trusted"], &[]);
        let login = vec![
            accepting(CREDENTIAL_PRIVATE_HOME),
            accepting(PERSISTENCE_DURABLE_STATE),
            "time".into(),
        ];
        let admitted = match_floor(&login, &controller);
        assert!(admitted.admitted, "{admitted:?}");
        assert_eq!(
            admitted.met_by[CREDENTIAL_PRIVATE_HOME].provider,
            HOST_PROVIDER
        );
        let refused = match_floor(&login, &bounded);
        assert_eq!(refused.unmet[PERSISTENCE_DURABLE_STATE], bounded_reason);
        let bare = match_floor(&floor(&[PERSISTENCE_DURABLE_STATE]), &controller);
        assert!(
            bare.unmet[PERSISTENCE_DURABLE_STATE].contains("only trusted-proven"),
            "{bare:?}"
        );
        // A remote authoring floor may accept the provider environment instead.
        let either = CapabilityRequirement::Spec(CapabilityRequirementSpec {
            name: None,
            any_of: vec![
                CREDENTIAL_PRIVATE_HOME.to_owned(),
                SECRETS_PROVIDER_ENV.to_owned(),
            ],
            accept: vec!["measured".to_owned(), "provider_attested".to_owned()],
            providers: Vec::new(),
        });
        let mut keyed = bounded.clone();
        keyed.provide(
            SECRETS_PROVIDER_ENV,
            ProofSource::ProviderAttested,
            PROVIDER_ENV_PROVIDER,
            "OPENAI_API_KEY",
        );
        let admitted = match_floor(std::slice::from_ref(&either), &keyed);
        assert_eq!(admitted.met_by[&either.label()].name, SECRETS_PROVIDER_ENV);
        assert!(!match_floor(std::slice::from_ref(&either), &bounded).admitted);
    }

    #[test]
    fn pid_namespace_containment_is_reported_from_its_probe_and_never_as_quiescence() {
        use ryeos_engine::isolation::PidNamespaceContainmentQualification as Probe;
        let mut passed = view(&["time"], &[]);
        add_pid_namespace_containment(
            &mut passed,
            &Probe::qualified_by(
                lillux::process_control::ProofSource::Measured,
                "probed".to_owned(),
            ),
        );
        for name in [PID_NAMESPACE_TERMINATION, PID_NAMESPACE_RECOVERY] {
            let evidence = &passed.provided[name];
            assert_eq!(evidence.source, ProofSource::Measured);
            assert_eq!(evidence.provider, "pid_namespace_init");
        }
        assert!(passed.missing[PID_NAMESPACE_QUIESCENCE].contains("cannot freeze"));
        // Under gVisor the kernel answer is emulated: provider-attested only.
        let mut emulated = view(&["time"], &[]);
        add_pid_namespace_containment(
            &mut emulated,
            &Probe::qualified_by(
                lillux::process_control::ProofSource::ProviderAttested,
                "probed".to_owned(),
            ),
        );
        assert_eq!(
            emulated.provided[PID_NAMESPACE_TERMINATION].source,
            ProofSource::ProviderAttested
        );
        // A floor accepting measured proof is met by a passed probe only.
        let floor = floor(&[PID_NAMESPACE_TERMINATION, PID_NAMESPACE_RECOVERY]);
        assert!(match_floor(&floor, &passed).admitted);
        assert!(!match_floor(&floor, &emulated).admitted);
        let mut failed = view(&["time"], &[]);
        add_pid_namespace_containment(&mut failed, &Probe::not_probed("user namespaces refused"));
        assert!(!failed.provided.contains_key(PID_NAMESPACE_TERMINATION));
        assert_eq!(
            failed.missing[PID_NAMESPACE_TERMINATION],
            "user namespaces refused"
        );
        assert!(!match_floor(&floor, &failed).admitted);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_credential_home_root_is_established_private_before_it_is_graded() {
        let app_root = tempfile::tempdir().unwrap();
        let state_dir =
            ryeos_engine::roots::RuntimeRoot::new(app_root.path().to_path_buf()).state();
        std::fs::create_dir_all(&state_dir).unwrap();
        // Whatever the umask, no directory on the walk is group-writable.
        for directory in state_dir
            .ancestors()
            .take_while(|directory| directory.starts_with(app_root.path()))
        {
            lillux::PinnedDirectory::open(directory)
                .unwrap()
                .unwrap()
                .set_mode(0o755)
                .unwrap();
        }
        let root = ryeos_app::private_artifact_home::ensure_root(&state_dir).unwrap();
        let facts = PrivateDirectoryFacts::observe(app_root.path(), &root);
        assert_eq!(facts.walk_refusal, None, "{facts:?}");
        assert_eq!(
            facts.chain.last().map(|step| step.mode),
            Some(0o700),
            "{facts:?}"
        );
        let mut view = view(&["time"], &[]);
        durable(&mut view);
        add_credential_home(&mut view, &facts, None);
        assert!(
            view.provided.contains_key(CREDENTIAL_PRIVATE_HOME),
            "{view:?}"
        );
        // Establishing it again is idempotent.
        assert_eq!(
            ryeos_app::private_artifact_home::ensure_root(&state_dir).unwrap(),
            root
        );
    }

    #[test]
    fn every_name_and_provider_the_host_reports_is_a_plain_identifier() {
        // A seat reads these as typed leaves, so a name or provider with a
        // space, a path or a URL would be free text in a typed place.
        fn plain(text: &str) -> bool {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b":_.-".contains(&b))
        }
        let host = HostFacts::observe(0, Path::new("/"));
        let view = host.capabilities();
        for (name, proof) in view.provided.iter() {
            assert!(plain(name), "capability name `{name}`");
            assert!(
                plain(&proof.provider),
                "provider `{}` of `{name}`",
                proof.provider
            );
        }
        for name in view.missing.keys() {
            assert!(plain(name), "missing capability name `{name}`");
        }
        for capability in lillux::ProcessScopeCapability::ALL {
            assert!(plain(capability.capability_name()));
        }
    }

    #[test]
    fn every_name_the_node_reports_fits_the_view_bounds() {
        // The host decides its own names; the node adds the per-scope names,
        // the scope limit, the provider environment and the credential home.
        let host = HostFacts::observe(0, Path::new("/"));
        let mut view = host.capabilities();
        let mut names: std::collections::BTreeSet<String> = view
            .provided
            .keys()
            .chain(view.missing.keys())
            .cloned()
            .collect();
        for capability in lillux::ProcessScopeCapability::ALL {
            names.insert(capability.capability_name().to_owned());
        }
        names.extend(
            [SCOPE_LIMITS, SECRETS_PROVIDER_ENV, CREDENTIAL_PRIVATE_HOME].map(str::to_owned),
        );
        names.extend(
            [
                ryeos_engine::isolation::ISOLATION_ENFORCED,
                ryeos_engine::isolation::FILESYSTEM_CAPTURED_EXECUTION,
                ryeos_engine::isolation::CALLBACK_CAPTURED_COMPATIBLE,
                ryeos_engine::isolation::SESSIONS_TRUSTED_PROCESS_GROUP,
                PID_NAMESPACE_TERMINATION,
                PID_NAMESPACE_RECOVERY,
                PID_NAMESPACE_QUIESCENCE,
            ]
            .map(str::to_owned),
        );
        assert!(
            names.len() <= MAX_CAPABILITY_ENTRIES,
            "{} names: {names:?}",
            names.len()
        );
        assert!(
            names
                .iter()
                .all(|name| name.len() <= MAX_CAPABILITY_NAME_BYTES),
            "{names:?}"
        );
        // A credential home basis on a long app root path is kept within the
        // text bound, cut visibly rather than refused.
        durable(&mut view);
        let mut deep = private_home(0o700, 40);
        let long = format!("/{}", "a".repeat(400));
        for step in &mut deep.chain {
            step.path = step.path.replacen("/data/app", &long, 1);
        }
        deep.path = deep.chain.last().unwrap().path.clone();
        deep.anchor = long;
        add_credential_home(&mut view, &deep, None);
        let basis = &view.provided[CREDENTIAL_PRIVATE_HOME].basis;
        assert!(
            basis.len() <= MAX_CAPABILITY_TEXT_BYTES && basis.ends_with(" [cut]"),
            "{basis}"
        );
    }

    #[test]
    fn a_typed_isolation_refusal_never_claims_isolation_and_tolerates_only_its_own_floor_entries() {
        use ryeos_engine::isolation::{IsolationRefusing, IsolationRefusingCause};
        let refusing = IsolationRefusing {
            cause: IsolationRefusingCause::StaleAdapterCopy,
            reason: "the copy is stale; run `ryeos node host setup --confirm`".to_owned(),
        };
        // The view a refusing runtime reports: nothing isolation holds.
        let mut view = HostCapabilities::default();
        view.provide(
            "isolation:namespaces",
            ProofSource::Measured,
            HOST_PROVIDER,
            "probed",
        );
        view.provide(
            "isolation:enforced",
            ProofSource::Measured,
            HOST_PROVIDER,
            "enforced",
        );
        view.provide("accounting", ProofSource::Measured, HOST_PROVIDER, "held");
        refusing.refuse_in(&mut view);
        for name in IsolationRefusing::REFUSED_NAMES {
            assert!(!view.provided.contains_key(name), "{name}");
            assert_eq!(view.missing[name], refusing.reason);
        }
        assert!(view.provided.contains_key("accounting"));
        // The floor is not admitted, and the start tolerates exactly that.
        let only_isolation = floor(&["accounting", "isolation:namespaces", "isolation:enforced"]);
        let mut tolerated = report(view.clone(), only_isolation.clone());
        tolerated.isolation_refusing = Some(refusing.clone());
        assert!(!tolerated.floor.admitted);
        tolerated.require_floor().unwrap();
        tolerated.require_floor_without_scopes().unwrap();
        // A second unmet entry is not the refusal's: the start is refused.
        let mut second = report(
            view.clone(),
            floor(&["accounting", "isolation:namespaces", "time"]),
        );
        second.isolation_refusing = Some(refusing.clone());
        assert!(second.require_floor().is_err());
        // Without the typed refusal an unmet isolation entry refuses as ever.
        let untyped = report(view, only_isolation);
        assert!(untyped.require_floor().is_err());
    }

    #[test]
    fn the_refusing_field_round_trips_signed_and_leaves_other_reports_unchanged() {
        use lillux::crypto::{Signer as _, SigningKey};
        use ryeos_engine::isolation::{IsolationRefusing, IsolationRefusingCause};
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let refusing = IsolationRefusing {
            cause: IsolationRefusingCause::AppArmorUserNamespaces,
            reason: "run `ryeos node host setup --confirm`".to_owned(),
        };
        let mut refusing_report = report(HostCapabilities::default(), Vec::new());
        refusing_report.isolation_refusing = Some(refusing.clone());
        let plain = report(HostCapabilities::default(), Vec::new());

        // A report without the field never names it, so its bytes and digest
        // are those of a report written before the field existed.
        let plain_value = serde_json::to_value(&plain).unwrap();
        assert!(plain_value.get("isolation_refusing").is_none());
        assert!(
            !serde_json::to_string(&plain)
                .unwrap()
                .contains("isolation_refusing")
        );
        let mut old_value = serde_json::to_value(&refusing_report).unwrap();
        assert!(old_value.get("isolation_refusing").is_some());
        old_value
            .as_object_mut()
            .unwrap()
            .remove("isolation_refusing");
        assert_eq!(old_value, plain_value);
        let old_digest = format!(
            "sha256:{}",
            lillux::sha256_hex(lillux::canonical_json(&old_value).unwrap().as_bytes())
        );
        assert_eq!(plain.digest().unwrap(), old_digest);
        assert_ne!(refusing_report.digest().unwrap(), old_digest);

        // A refusing report signs, serializes, reads back with the field, and
        // its digest and signature still verify.
        let signed = refusing_report.clone().sign(&signing_key).unwrap();
        let bytes = serde_json::to_vec_pretty(&signed).unwrap();
        let read: SignedNodeCapabilityReport = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(read.report.isolation_refusing, Some(refusing));
        assert_eq!(read, signed);
        assert_eq!(read.report.digest().unwrap(), read.digest);
        assert!(lillux::signature::verify_signature(
            &signed_message(&read.digest),
            &read.signature,
            &signing_key.verifying_key(),
        ));
        let _ = signing_key.sign(b"");
    }

    #[test]
    fn floor_admits_only_exact_named_capabilities() {
        let host = view(
            &["accounting", "storage:durable_root", "time"],
            &[("termination:scope", "no writable cgroup subtree")],
        );
        let admitted = match_floor(&floor(&["accounting", "time"]), &host);
        assert!(admitted.admitted);
        let refused = match_floor(&floor(&["termination:scope", "time", "warp:drive"]), &host);
        assert!(!refused.admitted);
        assert_eq!(
            refused.unmet["termination:scope"],
            "no writable cgroup subtree"
        );
        assert!(refused.unmet["warp:drive"].contains("does not know how to prove"));
        // Every met entry records the name, grade and provider that met it.
        assert_eq!(
            admitted.met_by["accounting"],
            met("accounting", ProofSource::Measured, HOST_PROVIDER)
        );
        assert_eq!(
            admitted.met_by["time"],
            met("time", ProofSource::Measured, HOST_PROVIDER)
        );
        assert_eq!(admitted.met_by.len(), 2);
        let mut attested = host.clone();
        attested.provide(
            "time",
            ProofSource::ProviderAttested,
            HOST_PROVIDER,
            "gvisor",
        );
        attested.provide(
            "termination:process_group",
            ProofSource::Trusted,
            HOST_PROVIDER,
            "pidfd",
        );
        attested.provide(
            "isolation:namespaces",
            ProofSource::Trusted,
            HOST_PROVIDER,
            "policy",
        );
        // A bare name accepts a measurement only, whatever the name; the
        // refusal names the grade and provider and what was proven.
        let attested_floor = match_floor(
            &floor(&["isolation:namespaces", "termination:process_group", "time"]),
            &attested,
        );
        assert_eq!(
            attested_floor.unmet["termination:process_group"],
            "termination:process_group is only trusted-proven here by host; the floor accepts measured (pidfd)"
        );
        assert_eq!(
            attested_floor.unmet["time"],
            "time is only provider_attested-proven here by host; the floor accepts measured (gvisor)"
        );
        assert!(attested_floor.unmet["isolation:namespaces"].contains("trusted-proven"));
        // The grade is data: a floor that accepts trust for the name is met
        // by it, and records the grade it was met at.
        let trusting = match_floor(
            &[
                entry("termination:process_group", &["trusted"], &[]),
                "accounting".into(),
            ],
            &attested,
        );
        assert!(trusting.admitted, "{trusting:?}");
        assert_eq!(
            trusting.met_by["termination:process_group"],
            met(
                "termination:process_group",
                ProofSource::Trusted,
                HOST_PROVIDER
            )
        );
        let scoped = report(
            host.clone(),
            floor(&["limits:scope", "termination:scope", "time"]),
        );
        assert!(scoped.require_floor().is_err());
        scoped.require_floor_without_scopes().unwrap();
        let mut host_level = scoped.clone();
        host_level.floor = match_floor(&floor(&["limits:enclosure", "termination:scope"]), &host);
        let error = host_level
            .require_floor_without_scopes()
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("requires limits:enclosure") && !error.contains("termination:scope"),
            "{error}"
        );
        let text = refusal_text("before native reservation", &refused, &host.provided);
        assert!(
            text.contains("requires termination:scope: no writable cgroup subtree"),
            "{text}"
        );
        assert!(
            text.contains("can prove: accounting, storage:durable_root, time"),
            "{text}"
        );
    }

    #[test]
    fn a_floor_accepts_a_weaker_grade_only_where_it_names_it() {
        use lillux::process_control::{ACCOUNTING, RESIDENCY_LOCKED, RESIDENCY_SWAP_ABSENT};
        let momentary = view(
            &[RESIDENCY_SWAP_ABSENT, "time"],
            &[
                (ACCOUNTING, "held only by residency:swap_absent"),
                (RESIDENCY_LOCKED, "mlock refused"),
            ],
        );
        // The strong name alone refuses the momentary basis.
        let strict = match_floor(&floor(&[ACCOUNTING, "time"]), &momentary);
        assert!(!strict.admitted);
        assert_eq!(
            strict.unmet[ACCOUNTING],
            "held only by residency:swap_absent"
        );
        // A floor that names the weaker basis admits it, and says so.
        let accepting = vec![any_of(&[ACCOUNTING, RESIDENCY_SWAP_ABSENT]), "time".into()];
        let admitted = match_floor(&accepting, &momentary);
        assert!(admitted.admitted, "{admitted:?}");
        assert_eq!(
            admitted.met_by["any_of(accounting, residency:swap_absent)"].name,
            RESIDENCY_SWAP_ABSENT
        );
        // The same floor on a standing basis is met by the strong name.
        let standing = view(&[ACCOUNTING, RESIDENCY_LOCKED, "time"], &[]);
        assert_eq!(
            match_floor(&accepting, &standing).met_by["any_of(accounting, residency:swap_absent)"]
                .name,
            ACCOUNTING
        );
        // Neither name proven: one unmet entry with every name's reason.
        let neither = view(
            &["time"],
            &[
                (ACCOUNTING, "no proof"),
                (RESIDENCY_SWAP_ABSENT, "swap active"),
            ],
        );
        let refused = match_floor(&accepting, &neither);
        let reason = &refused.unmet["any_of(accounting, residency:swap_absent)"];
        assert!(
            reason.contains("accounting: no proof")
                && reason.contains("residency:swap_absent: swap active"),
            "{reason}"
        );
        // A set's alternatives obey the grade rule too.
        let mut attested = momentary.clone();
        attested.provide(
            RESIDENCY_SWAP_ABSENT,
            ProofSource::ProviderAttested,
            HOST_PROVIDER,
            "gvisor",
        );
        assert!(!match_floor(&accepting, &attested).admitted);
        // An entry with a host-level alternative is checked without scopes.
        let mixed = report(
            momentary.clone(),
            vec![any_of(&[ACCOUNTING, "limits:scope"])],
        );
        assert!(mixed.require_floor_without_scopes().is_err());
    }

    #[test]
    fn trusted_init_enclosure_names_meet_a_floor_that_names_them() {
        use lillux::process_control::{
            RECOVERY_ENCLOSURE_TRUSTED_INIT, TERMINATION_ENCLOSURE_TRUSTED_INIT,
        };
        let mut under_tini = view(&["time"], &[]);
        for name in [
            TERMINATION_ENCLOSURE_TRUSTED_INIT,
            RECOVERY_ENCLOSURE_TRUSTED_INIT,
        ] {
            under_tini.provide(
                name,
                ProofSource::Trusted,
                HOST_PROVIDER,
                "pid 1 is tini, named by node policy",
            );
        }
        // The trusted-init names carry no trust of their own: the floor
        // says in data that it accepts the trusted grade.
        let bare = match_floor(
            &floor(&[
                RECOVERY_ENCLOSURE_TRUSTED_INIT,
                TERMINATION_ENCLOSURE_TRUSTED_INIT,
                "time",
            ]),
            &under_tini,
        );
        assert!(
            bare.unmet[TERMINATION_ENCLOSURE_TRUSTED_INIT]
                .contains("only trusted-proven here by host")
        );
        let trusted = match_floor(
            &[
                entry(RECOVERY_ENCLOSURE_TRUSTED_INIT, &["trusted"], &[]),
                entry(
                    TERMINATION_ENCLOSURE_TRUSTED_INIT,
                    &["measured", "trusted"],
                    &[],
                ),
                "time".into(),
            ],
            &under_tini,
        );
        assert!(trusted.admitted, "{trusted:?}");
        assert_eq!(
            trusted.met_by[TERMINATION_ENCLOSURE_TRUSTED_INIT],
            met(
                TERMINATION_ENCLOSURE_TRUSTED_INIT,
                ProofSource::Trusted,
                HOST_PROVIDER
            )
        );
        // No build provides a name for a node that is itself pid 1; a floor
        // that still names one is unmet, and an any_of beside the trusted-init
        // name is met by it.
        let retired = match_floor(&floor(&["termination:enclosure"]), &under_tini);
        assert!(!retired.admitted);
        assert!(retired.unmet.contains_key("termination:enclosure"));
        let beside = match_floor(
            &[CapabilityRequirement::Spec(CapabilityRequirementSpec {
                name: None,
                any_of: vec![
                    "termination:enclosure".to_owned(),
                    TERMINATION_ENCLOSURE_TRUSTED_INIT.to_owned(),
                ],
                accept: vec!["measured".to_owned(), "trusted".to_owned()],
                providers: Vec::new(),
            })],
            &under_tini,
        );
        assert!(beside.admitted, "{beside:?}");
    }

    fn delegated_host() -> ryeos_engine::isolation::GuaranteeHost {
        ryeos_engine::isolation::GuaranteeHost {
            gvisor: false,
            scope_provider: "host_service".to_owned(),
            scope_absent: None,
        }
    }

    #[test]
    fn limits_scope_is_provided_only_when_the_probe_installed_limits() {
        let mut view = view(&["time"], &[]);
        add_scope_limits(
            &mut view,
            &lillux::ScopeLimitsQualification::Qualified,
            &delegated_host(),
            "host_service",
            None,
        );
        let proof = &view.provided[SCOPE_LIMITS];
        assert_eq!(proof.provider, "host_service");
        assert!(
            proof
                .basis
                .contains("can place a job in a scope with its own memory.max"),
            "{}",
            proof.basis
        );
        assert!(match_floor(&floor(&[SCOPE_LIMITS, "time"]), &view).admitted);
    }

    #[test]
    fn termination_without_installed_limits_does_not_provide_limits_scope() {
        // The probe placed and killed its scope (termination and recovery
        // qualified) but could not limit it: limits:scope stays refused,
        // naming the control that failed, and a floor that lists it is unmet.
        let mut view = view(&["termination:scope", "recovery:scope", "time"], &[]);
        let reason = "the probe scope could not install its own memory.max, memory.swap.max of 0 \
                      and pids.max: open memory.swap.max: No such file or directory";
        add_scope_limits(
            &mut view,
            &lillux::ScopeLimitsQualification::Refused {
                reason: reason.to_owned(),
            },
            &delegated_host(),
            "host_service",
            None,
        );
        assert!(!view.provided.contains_key(SCOPE_LIMITS));
        assert!(view.missing[SCOPE_LIMITS].contains("memory.swap.max"));
        let refused = match_floor(&floor(&[SCOPE_LIMITS, "termination:scope", "time"]), &view);
        assert!(!refused.admitted, "{refused:?}");
    }

    #[test]
    fn limits_scope_without_a_delegated_provider_is_refused_with_that_reason() {
        let mut view = view(&["time"], &[]);
        add_scope_limits(
            &mut view,
            &lillux::ScopeLimitsQualification::Qualified,
            &delegated_host(),
            "",
            Some("node policy configures no process scopes, so no per-job cgroup is opened".into()),
        );
        assert!(!view.provided.contains_key(SCOPE_LIMITS));
        assert!(view.missing[SCOPE_LIMITS].contains("configures no process scopes"));
    }

    #[test]
    fn a_floor_may_constrain_the_provider_of_a_proof() {
        let mut runit = view(&["time"], &[]);
        for name in ["termination:scope", "recovery:scope", SCOPE_LIMITS] {
            runit.provide(
                name,
                ProofSource::Measured,
                "host_service",
                "qualified by a disposable probe scope",
            );
        }
        // Open providers: met, with the provider recorded.
        let open = match_floor(&floor(&["termination:scope", "time"]), &runit);
        assert!(open.admitted, "{open:?}");
        assert_eq!(
            open.met_by["termination:scope"],
            met("termination:scope", ProofSource::Measured, "host_service")
        );
        // Constrained to another provider: refused with the exact mismatch.
        let oci_only = vec![
            entry("termination:scope", &[], &["external_controller:oci"]),
            "time".into(),
        ];
        let refused = match_floor(&oci_only, &runit);
        assert!(!refused.admitted);
        assert_eq!(
            refused.unmet["termination:scope"],
            "termination:scope is proven here by host_service (measured); the floor accepts only \
             external_controller:oci (qualified by a disposable probe scope)"
        );
        let text = refusal_text("before native reservation", &refused, &runit.provided);
        assert!(
            text.contains(
                "requires termination:scope: termination:scope is proven here by host_service"
            ),
            "{text}"
        );
        // Constrained to the provider that proved it: admitted.
        let service_only = vec![
            entry(
                "termination:scope",
                &[],
                &["host_service", "external_controller"],
            ),
            "time".into(),
        ];
        let admitted = match_floor(&service_only, &runit);
        assert!(admitted.admitted, "{admitted:?}");
        assert_eq!(
            admitted.met_by["termination:scope"].provider,
            "host_service"
        );
        // A provider-attested proof from the right provider needs the grade
        // accepted as well, and the grade is judged first.
        let mut emulated = runit.clone();
        emulated.provide(
            "termination:scope",
            ProofSource::ProviderAttested,
            "host_service",
            "under gVisor",
        );
        let graded = match_floor(&service_only, &emulated);
        assert!(graded.unmet["termination:scope"].starts_with("termination:scope is only provider_attested-proven here by host_service; the floor accepts measured"));
        let widened = vec![
            entry(
                "termination:scope",
                &["measured", "provider_attested"],
                &["host_service"],
            ),
            "time".into(),
        ];
        let accepted = match_floor(&widened, &emulated);
        assert!(accepted.admitted, "{accepted:?}");
        assert_eq!(
            accepted.met_by["termination:scope"].source,
            ProofSource::ProviderAttested
        );
        // The admission round-trips with its provider.
        let value = serde_json::to_value(&accepted).unwrap();
        assert_eq!(
            value["met_by"]["termination:scope"]["provider"],
            "host_service"
        );
        assert_eq!(
            value["met_by"]["termination:scope"]["source"],
            "provider_attested"
        );
        let parsed: FloorAdmission = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, accepted);
    }

    #[test]
    fn the_established_residency_re_decides_the_floor() {
        use lillux::process_control::{ACCOUNTING, RESIDENCY_LOCKED, RESIDENCY_SWAP_ABSENT};
        let signing_key = lillux::crypto::SigningKey::from_bytes(&[7; 32]);
        let mut planned = view(&["time"], &[]);
        let lock = ResidencyProof::Locked {
            basis: "cap".to_owned(),
        };
        let host = HostFacts::observe(0, Path::new("/"));
        host.apply_residency(&mut planned, Ok(&lock));
        let weaker = ResidencyProof::SwapAbsent {
            basis: "no swap now".to_owned(),
        };

        let strict = report(planned.clone(), floor(&[ACCOUNTING, "time"]));
        strict.require_floor().unwrap();
        let signed = strict
            .sign(&signing_key)
            .unwrap()
            .with_established_residency(weaker.clone(), &signing_key)
            .unwrap();
        assert!(!signed.report.provided.contains_key(ACCOUNTING));
        assert!(!signed.report.provided.contains_key(RESIDENCY_LOCKED));
        assert!(signed.report.provided.contains_key(RESIDENCY_SWAP_ABSENT));
        assert_eq!(signed.digest, signed.report.digest().unwrap());
        let refusal = signed.report.require_floor().unwrap_err();
        let typed = CapabilityFloorRefused::find(&refusal.context("Phase 1: fixture"))
            .cloned()
            .unwrap();
        let error = typed.to_string();
        assert!(
            error.contains("after native reservation") && error.contains("requires accounting"),
            "{error}"
        );

        let accepting = report(
            planned,
            vec![any_of(&[ACCOUNTING, RESIDENCY_SWAP_ABSENT]), "time".into()],
        );
        let signed = accepting
            .sign(&signing_key)
            .unwrap()
            .with_established_residency(weaker, &signing_key)
            .unwrap();
        signed.report.require_floor().unwrap();
        assert_eq!(
            signed.report.floor.met_by["any_of(accounting, residency:swap_absent)"],
            met(RESIDENCY_SWAP_ABSENT, ProofSource::Measured, HOST_PROVIDER)
        );
    }

    #[test]
    fn a_service_without_scopes_re_decides_its_floor_on_the_established_residency() {
        use lillux::process_control::{ACCOUNTING, RESIDENCY_SWAP_ABSENT};
        let mut planned = view(&["time"], &[]);
        let host = HostFacts::observe(0, Path::new("/"));
        host.apply_residency(
            &mut planned,
            Ok(&ResidencyProof::Locked {
                basis: "cap".to_owned(),
            }),
        );
        let mut service = report(planned, floor(&[ACCOUNTING, "termination:scope", "time"]));
        service.require_floor_without_scopes().unwrap();
        service.establish_residency(ResidencyProof::SwapAbsent {
            basis: "no swap now".to_owned(),
        });
        assert!(service.provided.contains_key(RESIDENCY_SWAP_ABSENT));
        let error = service
            .require_floor_without_scopes()
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("after native reservation") && error.contains("requires accounting"),
            "{error}"
        );
    }

    #[test]
    fn an_ephemeral_app_root_refuses_a_floor_that_requires_durable_storage() {
        use lillux::process_control::STORAGE_DURABLE_ROOT;
        let reason = "the app root /data/app is on overlay (the container's writable layer), \
                      discarded when the container is replaced";
        let ephemeral = view(&["time"], &[(STORAGE_DURABLE_ROOT, reason)]);
        let durable = report(ephemeral.clone(), floor(&[STORAGE_DURABLE_ROOT, "time"]));
        for error in [
            durable.require_floor(),
            durable.require_floor_without_scopes(),
        ] {
            let error = error.unwrap_err().to_string();
            assert!(
                error.contains(&format!("requires {STORAGE_DURABLE_ROOT}: {reason}")),
                "{error}"
            );
        }
        // A disposable floor that does not name it admits on the same root.
        report(ephemeral, floor(&["time"])).require_floor().unwrap();
        let mut volume = view(&["time"], &[]);
        volume.provide(
            STORAGE_DURABLE_ROOT,
            ProofSource::Measured,
            HOST_PROVIDER,
            "ext4 mounted at /data, durable by mount",
        );
        report(volume, floor(&[STORAGE_DURABLE_ROOT, "time"]))
            .require_floor()
            .unwrap();
    }

    #[test]
    fn the_report_carries_the_daemon_digest_and_an_unattested_exposure() {
        let signing_key = lillux::crypto::SigningKey::from_bytes(&[7; 32]);
        let fixture = report(view(&["time"], &[]), floor(&["time"]));
        assert_eq!(fixture.exposure.listeners, ["127.0.0.1:7400"]);
        assert_eq!(fixture.exposure.ingress, None);
        assert_eq!(
            fixture.exposure.ingress_unattested.as_deref(),
            Some("no provider attests what fronts this listener")
        );
        let value = serde_json::to_value(&fixture).unwrap();
        assert_eq!(value["daemon_digest"], "sha256:fixture");
        assert!(value["composition"].get("native_services").is_none());
        assert_eq!(
            value["composition"]["compiled_features"],
            serde_json::json!([])
        );
        assert_eq!(value["composition"]["host_class"], "hosted");
        let signed = fixture.clone().sign(&signing_key).unwrap();
        let mut reclassed = fixture.clone();
        reclassed.composition.host_class = "local".to_owned();
        assert_ne!(
            reclassed.digest().unwrap(),
            signed.digest,
            "the digest covers the host class"
        );
        let mut renamed = fixture;
        renamed.daemon_digest = "sha256:other".to_owned();
        assert_ne!(
            renamed.digest().unwrap(),
            signed.digest,
            "the digest covers the daemon image"
        );
    }

    fn provider_environment(
        declared: &[&str],
        values: &[(&str, &str)],
    ) -> ryeos_app::vault::ProviderEnvironment {
        ryeos_app::vault::ProviderEnvironment::captured(
            declared
                .iter()
                .map(|name| {
                    ryeos_node_runtime::node_policy::sections::provider_environment::ProviderEnvironmentName {
                        name: (*name).to_owned(),
                        recipients: ryeos_node_runtime::node_policy::sections::recipients::NameRecipients {
                            principals: vec!["fp:operator".to_owned()],
                            capabilities: Vec::new(),
                        },
                    }
                })
                .collect(),
            values
                .iter()
                .map(|(name, value)| ((*name).to_owned(), zeroize::Zeroizing::new((*value).to_owned())))
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn the_provider_environment_is_graded_by_name_only() {
        let mut undeclared = view(&["time"], &[]);
        add_provider_environment(&mut undeclared, &provider_environment(&[], &[]));
        assert!(!undeclared.provided.contains_key(SECRETS_PROVIDER_ENV));
        assert!(!undeclared.missing.contains_key(SECRETS_PROVIDER_ENV));

        let mut absent = view(&["time"], &[]);
        add_provider_environment(&mut absent, &provider_environment(&["OPENAI_API_KEY"], &[]));
        assert!(!absent.provided.contains_key(SECRETS_PROVIDER_ENV));
        assert!(absent.missing[SECRETS_PROVIDER_ENV].contains("OPENAI_API_KEY"));

        let mut present = view(&["time"], &[]);
        add_provider_environment(
            &mut present,
            &provider_environment(
                &["ANTHROPIC_API_KEY", "OPENAI_API_KEY"],
                &[("OPENAI_API_KEY", "sk-provider-value")],
            ),
        );
        let evidence = &present.provided[SECRETS_PROVIDER_ENV];
        assert_eq!(evidence.source, ProofSource::ProviderAttested);
        assert_eq!(evidence.provider, PROVIDER_ENV_PROVIDER);
        assert!(
            evidence
                .basis
                .contains("declared names present at startup: OPENAI_API_KEY")
        );
        assert!(
            evidence
                .basis
                .contains("absent at startup: ANTHROPIC_API_KEY")
        );
        assert!(
            evidence
                .basis
                .contains("readable by the recipient's model commands")
        );
        assert!(!present.missing.contains_key(SECRETS_PROVIDER_ENV));

        let serialized = serde_json::to_string(&report(present, floor(&["time"]))).unwrap();
        assert!(serialized.contains(SECRETS_PROVIDER_ENV));
        assert!(!serialized.contains("sk-provider-value"));
    }

    #[test]
    fn a_report_in_an_older_format_is_refused_as_stale() {
        let current = serde_json::json!({
            "report": {"schema": CAPABILITY_REPORT_SCHEMA, "host": {"version": lillux::process_control::HOST_FACTS_VERSION}}
        });
        assert_eq!(stale_format(&current), None);
        let older_schema = serde_json::json!({
            "report": {"schema": "ryeos.node.capability-report/v6", "host": {"version": 5}}
        });
        assert!(
            stale_format(&older_schema)
                .unwrap()
                .contains("capability-report/v6")
        );
        let older_host = serde_json::json!({
            "report": {"schema": CAPABILITY_REPORT_SCHEMA, "host": {"version": 5}}
        });
        assert!(
            stale_format(&older_host)
                .unwrap()
                .contains("host facts version is 5")
        );
        assert!(
            stale_format(&serde_json::json!({}))
                .unwrap()
                .contains("absent")
        );

        let app_root = tempfile::tempdir().unwrap();
        let path = SignedNodeCapabilityReport::path(app_root.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec(&older_schema).unwrap()).unwrap();
        let error = SignedNodeCapabilityReport::read_verified(app_root.path())
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("stale report:"), "{error}");
    }

    /// A node's identity files under a fresh app root, and a fixture report
    /// naming that node.
    fn recorded_node() -> (
        tempfile::TempDir,
        ryeos_node_runtime::identity::NodeIdentity,
        NodeCapabilityReport,
    ) {
        let app_root = tempfile::tempdir().unwrap();
        let identity_dir = app_root.path().join(".ryeos/node/identity");
        std::fs::create_dir_all(&identity_dir).unwrap();
        let node = ryeos_node_runtime::identity::NodeIdentity::create(
            &identity_dir.join("private_key.pem"),
        )
        .unwrap();
        node.write_public_identity(&identity_dir.join("public-identity.json"))
            .unwrap();
        let mut fixture = report(view(&["time"], &[]), floor(&["time"]));
        fixture.node_fingerprint = node.fingerprint().to_owned();
        (app_root, node, fixture)
    }

    fn write_value(app_root: &Path, value: &serde_json::Value) {
        let path = SignedNodeCapabilityReport::path(app_root);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
    }

    fn failure_code(app_root: &Path) -> &'static str {
        let error = SignedNodeCapabilityReport::read_verified(app_root).unwrap_err();
        ReportReadFailure::find(&error)
            .unwrap_or_else(|| panic!("an untyped refusal: {error:#}"))
            .code()
    }

    #[test]
    fn a_recorded_report_reads_back_verified() {
        let (app_root, node, fixture) = recorded_node();
        let signed = fixture.sign(node.signing_key()).unwrap();
        signed.write(app_root.path()).unwrap();
        let read = SignedNodeCapabilityReport::read_verified(app_root.path())
            .unwrap()
            .unwrap();
        assert_eq!(read, signed);
    }

    #[test]
    fn an_absent_report_reads_as_none() {
        let (app_root, _node, _fixture) = recorded_node();
        assert!(
            SignedNodeCapabilityReport::read_verified(app_root.path())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_tampered_digest_is_refused_with_its_code() {
        let (app_root, node, fixture) = recorded_node();
        let signed = fixture.sign(node.signing_key()).unwrap();
        let mut value = serde_json::to_value(&signed).unwrap();
        value["digest"] = serde_json::json!("sha256:00");
        write_value(app_root.path(), &value);
        assert_eq!(failure_code(app_root.path()), "digest_mismatch");

        // Changing the content under an unchanged digest is the same refusal.
        let mut value = serde_json::to_value(&signed).unwrap();
        value["report"]["composition"]["host_class"] = serde_json::json!("local");
        write_value(app_root.path(), &value);
        assert_eq!(failure_code(app_root.path()), "digest_mismatch");
    }

    #[test]
    fn a_report_signed_by_another_key_is_refused_as_a_bad_signature() {
        let (app_root, node, fixture) = recorded_node();
        let other =
            ryeos_node_runtime::identity::NodeIdentity::create(&app_root.path().join("other.pem"))
                .unwrap();
        assert_ne!(other.fingerprint(), node.fingerprint());
        fixture
            .sign(other.signing_key())
            .unwrap()
            .write(app_root.path())
            .unwrap();
        assert_eq!(failure_code(app_root.path()), "bad_signature");
    }

    #[test]
    fn a_report_naming_another_node_is_refused_as_a_wrong_signer() {
        let (app_root, node, mut fixture) = recorded_node();
        fixture.node_fingerprint = "f".repeat(64);
        fixture
            .sign(node.signing_key())
            .unwrap()
            .write(app_root.path())
            .unwrap();
        assert_eq!(failure_code(app_root.path()), "wrong_signer");
    }

    #[test]
    fn an_older_format_is_refused_with_its_code() {
        let (app_root, _node, _fixture) = recorded_node();
        write_value(
            app_root.path(),
            &serde_json::json!({
                "report": {"schema": "ryeos.node.capability-report/v6", "host": {"version": 5}}
            }),
        );
        assert_eq!(failure_code(app_root.path()), "stale_format");
    }

    #[test]
    fn a_report_over_the_bound_is_refused_whole() {
        let (app_root, node, fixture) = recorded_node();
        let signed = fixture.sign(node.signing_key()).unwrap();
        let path = signed.write(app_root.path()).unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        let error =
            SignedNodeCapabilityReport::read_verified_from(&path, app_root.path(), size - 1)
                .unwrap_err();
        assert_eq!(
            ReportReadFailure::find(&error),
            Some(&ReportReadFailure::Oversized)
        );
        assert!(
            SignedNodeCapabilityReport::read_verified_from(&path, app_root.path(), size)
                .unwrap()
                .is_some()
        );
    }
}
