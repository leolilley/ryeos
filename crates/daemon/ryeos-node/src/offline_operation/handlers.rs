//! The handlers: the stopped-node cores, each taking the state lock the
//! application already holds.
//!
//! A handler reads only its arguments, its digest-verified inputs and the
//! node's own state. It never reads the process environment, the image or any
//! other path the request did not pin. Output artifacts that the node trusts
//! (capacity documents, init-completion reseals, composed bindings) are
//! signed, as they always were, by the keys on this node's volume: the local
//! operator key where an operator signs, the node key where the node signs.
//! A remote signer authorizes an operation; it never signs what the operation
//! produces.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ryeos_app::execution_history_reset::{
    ExecutionHistoryResetOptions, ExecutionHistorySchemaCut, ExecutionHistoryScratchRepairOptions,
    repair_execution_history_scratch_locked, run_execution_history_reset_with_progress_locked,
};
use ryeos_app::node_config::sections::external_execution::compose::{
    ComposeLimits, ComposeRequest, ComposeTransportRequest, DEFAULT_CAPACITY_GROUP,
    compose_external_execution_binding, installed_binding_credential_generation,
};
use ryeos_app::node_config::sections::external_execution::compose_qualification::{
    QualificationBindingRequest, compose_qualification_session_binding,
    installed_qualification_binding_report,
};
use ryeos_app::node_config::sections::runtime_snapshot_production::compose::{
    ProducerFactsSource, ProductionComposeRequest, ProductionLimits, StandaloneProducerFacts,
    compose_runtime_snapshot_production_binding, installed_production_credential_generation,
};
use ryeos_app::node_config::sections::runtime_snapshot_qualification::compose::{
    QualificationComposeRequest, QualificationLimits,
    compose_runtime_snapshot_qualification_binding,
};
use ryeos_node_runtime::config::{Config, ConfigSources};
use ryeos_state::external_execution::admission::AdmittedExternalCandidateProgram;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::contract::is_digest;
use super::host::TypedReport;
use super::table::{HandlerContext, Prepared, VerifiedInputs};

// ── Arguments ────────────────────────────────────────────────────────────

/// Arguments of an operation that takes none.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyArguments {}

/// Replace the signed policy generation from the image seed.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyReplaceArguments {
    /// Digest of the image seed tree, as measured.
    pub seed_digest: String,
    pub node_profile: String,
    pub host_class: String,
    /// The substrate image this request is for, `sha256:<hex>`.
    pub substrate_image_digest: String,
    /// Publisher trust documents to pin, as paths inside the seed tree. The
    /// seed digest covers them.
    pub trust_documents: Vec<String>,
    /// The operator's keep/reset choices for sections the replacement would
    /// otherwise refuse to decide. Absent when there are none, so a request
    /// without choices is byte-identical to one made before they existed.
    #[serde(
        default,
        skip_serializing_if = "ryeos_node_runtime::node_policy::generation::PolicyCarryChoices::is_empty"
    )]
    pub policy_carry: ryeos_node_runtime::node_policy::generation::PolicyCarryChoices,
    /// Installed bindings the replacement may strand, each named
    /// `<section>/<id>`. Absent when there are none, for the same reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invalidate_bindings: Vec<ryeos_app::node_config::coherence::BindingRef>,
}

impl PolicyReplaceArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(is_digest(&self.seed_digest), "seed digest is not a digest");
        ryeos_node_runtime::node_policy::generation::validate_init_profile_name(&self.node_profile)
            .context("node profile name")?;
        ensure!(
            ryeos_engine::isolation::valid_host_class_name(&self.host_class),
            "host class `{}` is not a canonical name",
            self.host_class
        );
        ensure!(
            self.substrate_image_digest
                .strip_prefix("sha256:")
                .is_some_and(is_digest),
            "substrate image digest is not `sha256:<hex>`"
        );
        ensure!(
            self.trust_documents.len() <= 16,
            "more than 16 trust documents"
        );
        for document in &self.trust_documents {
            seed_relative(Path::new("/"), document)?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyApplyArguments {
    pub section: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeArguments {
    pub id: String,
    pub backend: String,
    /// `https` or `file-relay`.
    pub transport: String,
    pub origin: Option<String>,
    pub owner_workspace_id: Option<String>,
    pub private_mailbox_parent: Option<String>,
    pub account: String,
    pub capacity_group: Option<String>,
    pub guest_runtime_manifest_hash: String,
}

impl ComposeArguments {
    /// Transport flags that contradict each other are refused with the inputs
    /// they name.
    pub fn validate(&self, inputs: &BTreeMap<String, String>) -> Result<()> {
        match self.transport.as_str() {
            "https" => {
                ensure!(
                    self.owner_workspace_id.is_none() && self.private_mailbox_parent.is_none(),
                    "transport https takes an origin and TLS roots, not the file-relay arguments"
                );
                ensure!(self.origin.is_some(), "transport https requires an origin");
                ensure!(
                    inputs.contains_key("tls_roots"),
                    "transport https requires the `tls_roots` input"
                );
            }
            "file-relay" => {
                ensure!(
                    self.origin.is_none() && !inputs.contains_key("tls_roots"),
                    "transport file-relay carries no origin and no TLS roots"
                );
                ensure!(
                    self.owner_workspace_id.is_some() && self.private_mailbox_parent.is_some(),
                    "transport file-relay requires an owner workspace id and a private mailbox parent"
                );
            }
            other => bail!("transport must be `https` or `file-relay`, not `{other}`"),
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotComposeArguments {
    pub id: String,
    /// Installed external-execution binding to take the provider facts from;
    /// exclusive with `backend`, `account`, `owner_id` and the `tls_roots`
    /// input, which together state them outright.
    pub binding: Option<String>,
    pub backend: Option<String>,
    pub account: Option<String>,
    pub owner_id: Option<String>,
    pub sandbox_group_id: String,
    pub region: String,
    pub source_plan: String,
    pub contact_timeout_seconds: Option<u32>,
    pub maximum_bootstrap_lifetime_seconds: Option<u32>,
    pub maximum_upload_bytes: Option<u64>,
}

impl SnapshotComposeArguments {
    /// Exactly one source of provider facts: the binding alone, or every
    /// stated fact with the roots input.
    pub fn validate(&self, inputs: &BTreeMap<String, String>) -> Result<()> {
        ProviderFactsArguments {
            binding: &self.binding,
            backend: &self.backend,
            account: &self.account,
            owner_id: &self.owner_id,
        }
        .validate(inputs)
    }
}

/// The arguments that name where provider facts come from.
struct ProviderFactsArguments<'a> {
    binding: &'a Option<String>,
    backend: &'a Option<String>,
    account: &'a Option<String>,
    owner_id: &'a Option<String>,
}

impl ProviderFactsArguments<'_> {
    fn validate(&self, inputs: &BTreeMap<String, String>) -> Result<()> {
        let stated = [
            self.backend.is_some(),
            self.account.is_some(),
            self.owner_id.is_some(),
            inputs.contains_key("tls_roots"),
        ];
        if self.binding.is_some() {
            ensure!(
                !stated.contains(&true),
                "a binding supplies backend, account, owner and trust roots; \
                 do not state them beside it"
            );
        } else {
            ensure!(
                !stated.contains(&false),
                "without a binding the backend, account, owner id and `tls_roots` input must \
                 all be stated"
            );
        }
        Ok(())
    }

    /// The facts source the arguments select, reading the roots input when
    /// the facts are stated.
    fn source(&self, inputs: &VerifiedInputs) -> Result<ProducerFactsSource> {
        Ok(match self.binding {
            Some(id) => ProducerFactsSource::ExternalBinding { id: id.clone() },
            None => ProducerFactsSource::Standalone(StandaloneProducerFacts {
                backend: self.backend.clone().context("backend")?,
                account: self.account.clone().context("account")?,
                owner_id: self.owner_id.clone().context("owner id")?,
                roots_pem: utf8(inputs.require("tls_roots")?, "TLS roots")?.to_owned(),
            }),
        })
    }
}

/// Compose the qualification-only structured-session binding a consumer
/// qualification's Worker session is placed under.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualificationSessionComposeArguments {
    pub id: String,
    /// Installed external-execution binding to take the provider facts from;
    /// exclusive with `backend`, `account`, `owner_id` and the `tls_roots`
    /// input, which together state them outright.
    pub binding: Option<String>,
    pub backend: Option<String>,
    pub account: Option<String>,
    pub owner_id: Option<String>,
    pub policy_ref: String,
    pub provider_declaration_id: String,
    pub runtime_manifest_hash: String,
    /// Measured guest-owner runtime of the provider snapshot; defaults to the
    /// runtime manifest when the qualified runtime is the snapshot's owner.
    #[serde(default)]
    pub guest_runtime_manifest_hash: Option<String>,
    pub runtime_member_sha256: String,
    pub snapshot_id: String,
    pub plan: String,
    pub region: String,
    pub private_mailbox_parent: String,
    pub capacity_group: Option<String>,
}

impl QualificationSessionComposeArguments {
    pub fn validate(&self, inputs: &BTreeMap<String, String>) -> Result<()> {
        ProviderFactsArguments {
            binding: &self.binding,
            backend: &self.backend,
            account: &self.account,
            owner_id: &self.owner_id,
        }
        .validate(inputs)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualificationComposeArguments {
    pub id: String,
    pub snapshot_binding: String,
    pub verifier: String,
    pub contact_timeout_seconds: Option<u32>,
    pub delivery_timeout_seconds: Option<u32>,
    pub maximum_lifetime_seconds: Option<u32>,
}

/// Recompose installed bindings against the installed bundles. An empty
/// list recomposes every binding whose pins the installed bundles fail; the
/// optional `consumer_verifiers` input carries the running node's derive.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecomposeArguments {
    #[serde(default)]
    pub bindings: Vec<ryeos_app::node_config::recompose::BindingRef>,
}

/// Retire one installed binding signed under a retired schema, named
/// `<section>/<id>`. A binding that is still current is refused.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetireArguments {
    pub binding: ryeos_app::node_config::recompose::BindingRef,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityArguments {
    pub reason: String,
}

/// Move one bundle-release operation record aside, named by its operation
/// id, its file name, or its path inside the operations directory.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbandonReleaseRecordArguments {
    pub record: String,
    pub reason: String,
}

impl AbandonReleaseRecordArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.record.is_empty() && self.record.len() <= 4096 && !self.record.contains('\0'),
            "the record to abandon is empty or not a name"
        );
        ensure!(
            !self.reason.trim().is_empty() && self.reason.len() <= 1024,
            "abandoning a bundle release record needs a reason of at most 1024 bytes"
        );
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionHistoryResetArguments {
    pub discard_project_heads: bool,
    pub schema_cut: Option<SchemaCutArguments>,
    pub discard_unreadable_lifetime_fence_after_reboot: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaCutArguments {
    pub from: u32,
    pub to: u32,
}

/// The principal class a delegated grant writes. Only the remote classes:
/// a local-client grant carries no origin binding, so it is never written on
/// a remote signer's authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantClass {
    /// The node key of a remote ryeos node, bound to its site.
    RemoteNode,
    /// An operator key forwarded by a remote ryeos node of one origin site.
    RemotePrincipal,
}

/// Most scopes one grant operation may name.
pub const MAX_GRANT_SCOPES: usize = 64;

/// Reconcile one node-signed grant for a remote node or a remote operator,
/// with the same core `ryeos authorize-client` uses.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeClientArguments {
    /// The raw 32-byte Ed25519 public key, base64.
    pub public_key: String,
    pub scopes: Vec<String>,
    pub label: String,
    pub class: GrantClass,
    /// The site the grant is bound to: the remote node's own site, or the
    /// site whose node forwards the operator.
    pub origin_site_id: String,
    /// Union the scopes with the grant already on disk instead of replacing
    /// them.
    #[serde(default)]
    pub merge_scopes: bool,
    /// Allow changing an existing grant's class or origin site. The node is
    /// stopped while the operation applies, which that change requires.
    #[serde(default)]
    pub allow_semantic_conversion: bool,
    /// Requested grant lifetime in seconds. Absent: the class maximum of the
    /// node's signed authorization policy. Above that maximum: refused.
    #[serde(default)]
    pub lifetime_secs: Option<u64>,
}

impl AuthorizeClientArguments {
    pub fn validate(&self) -> Result<()> {
        self.verifying_key()?;
        ensure!(!self.scopes.is_empty(), "scopes must not be empty");
        ensure!(
            self.scopes.len() <= MAX_GRANT_SCOPES,
            "more than {MAX_GRANT_SCOPES} scopes"
        );
        ensure!(
            !self.label.trim().is_empty() && self.label.len() <= 128,
            "the label must be 1 to 128 bytes"
        );
        ensure!(
            !self.scopes.iter().any(|scope| scope.contains('*')),
            "a delegated grant names exact scopes; wildcards are refused"
        );
        ryeos_node_runtime::identity::validate_canonical_site_id(&self.origin_site_id)
            .context("origin site id is not canonical")?;
        Ok(())
    }

    fn verifying_key(&self) -> Result<lillux::crypto::PublicKey> {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&self.public_key)
            .context("the public key is not base64")?;
        let bytes: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .context("the public key is not 32 bytes (Ed25519)")?;
        lillux::crypto::PublicKey::from_raw(lillux::crypto::KeyAlgorithm::Ed25519, &bytes)
            .context("the public key is not Ed25519")
    }
}

/// Pin a remote node as a trust anchor from its descriptor (the `descriptor`
/// input), without contacting it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePinArguments {
    /// The name the remote is pinned under.
    pub name: String,
}

impl RemotePinArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.is_empty()
                && self.name.len() <= 64
                && self
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'),
            "remote name `{}` is not a plain name",
            self.name
        );
        Ok(())
    }
}

/// Longest registry name, in bytes.
pub const MAX_REGISTRY_NAME_BYTES: usize = 64;

/// The closed grammar of a registry name, checked before the name forms any
/// path: 1 to 64 bytes of ASCII letters, digits, `-`, `_` and `.`, not
/// starting with `.`. The registry pin record and both registry operations
/// use this one check.
pub fn is_registry_name(name: &str) -> bool {
    (1..=MAX_REGISTRY_NAME_BYTES).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Pin a registry: the node whose signed index names resolve through, at
/// `url`, anchored by its node key fingerprint. It grants nothing; every
/// pulled byte is still bound by the publisher pin and the node key.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryPinArguments {
    pub name: String,
    /// The registry node's base URL: scheme and host, no path.
    pub url: String,
    /// The registry node key fingerprint, `fp:` and 64 lowercase hex digits,
    /// or the 64 digits alone.
    pub node_fingerprint: String,
}

/// Why `text` is not a key fingerprint (exactly 64 lowercase hex), or `None`
/// when it is one. When only the case is wrong the reason names the
/// lowercased form, since these arguments are typed by an operator.
fn fingerprint_refusal(text: &str) -> Option<String> {
    let error = lillux::crypto::Fingerprint::parse(text).err()?;
    let lower = text.to_ascii_lowercase();
    if lillux::crypto::Fingerprint::parse(&lower).is_ok() {
        Some(format!("{error}; did you mean {lower}?"))
    } else {
        Some(error.to_string())
    }
}

impl RegistryPinArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            is_registry_name(&self.name),
            "registry name `{}` is not a plain name",
            self.name
        );
        let fingerprint = self
            .node_fingerprint
            .strip_prefix("fp:")
            .unwrap_or(&self.node_fingerprint);
        if let Some(reason) = fingerprint_refusal(fingerprint) {
            bail!("node_fingerprint must be 64 lowercase hex digits: {reason}");
        }
        ensure!(!self.url.is_empty(), "the registry url is empty");
        Ok(())
    }
}

/// Remove a registry pin.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryUnpinArguments {
    pub name: String,
}

impl RegistryUnpinArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            is_registry_name(&self.name),
            "registry name `{}` is not a plain name",
            self.name
        );
        Ok(())
    }
}

/// Install a bundle from an archive (the `archive` input), replacing the
/// installed bundle of that name when there is one.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleReplaceArguments {
    pub name: String,
    /// Keep the installed `.ryeos/bin`, `.ryeos/objects` and `.ryeos/refs` when the
    /// archive omits them.
    #[serde(default)]
    pub preserve_runtime_artifacts: bool,
}

impl BundleReplaceArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.is_empty()
                && self.name.len() <= 64
                && self.name.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'_'
                    || b == b'-'),
            "bundle name `{}` is not 1-64 lowercase letters, digits, `_` or `-`",
            self.name
        );
        Ok(())
    }
}

// ── Shared pieces ────────────────────────────────────────────────────────

fn config(ctx: &HandlerContext<'_>) -> Result<Config> {
    let config = Config::load(&ConfigSources {
        app_root: Some(ctx.app_root.to_path_buf()),
        ..ConfigSources::default()
    })
    .context("load the node's bootstrap configuration")?;
    ensure!(
        config.app_root == ctx.app_root,
        "the node's configuration names another app root"
    );
    Ok(config)
}

/// The configured operator's public identity. The node never needs the
/// operator's key to know who the operator is.
fn operator_public(
    ctx: &HandlerContext<'_>,
) -> Result<ryeos_node_runtime::operator_identity::OperatorPublicIdentity> {
    Ok(ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(ctx.app_root)?)
}

/// A path named inside the image seed: relative, without `.` or `..`.
fn seed_relative(root: &Path, relative: &str) -> Result<PathBuf> {
    let path = Path::new(relative);
    ensure!(
        !relative.is_empty()
            && path
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "`{relative}` is not a plain path inside the image seed"
    );
    Ok(root.join(path))
}

fn read_json<T: serde::de::DeserializeOwned>(bytes: &[u8], what: &str) -> Result<T> {
    serde_json::from_slice(bytes).with_context(|| format!("parse {what}"))
}

fn utf8<'a>(bytes: &'a [u8], what: &str) -> Result<&'a str> {
    std::str::from_utf8(bytes).with_context(|| format!("{what} is not UTF-8"))
}

/// The credential generation a signed request names: derived from its digest,
/// so the same request always names the generation it installed and two
/// requests never name the same one.
pub fn derived_credential_generation(request_digest: &str) -> String {
    lillux::sha256_hex(
        format!("ryeos/offline-operation-credential-generation/v1:{request_digest}").as_bytes(),
    )
}

// ── Trust ────────────────────────────────────────────────────────────────

/// Role and scope a signer is pinned with. Absent lists mean the role's
/// default.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPinArguments {
    pub role: String,
    #[serde(default)]
    pub spaces: Vec<String>,
    #[serde(default)]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub projects: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustScopeArguments {
    pub fingerprint: String,
    pub spaces: Vec<String>,
    pub kinds: Vec<String>,
    #[serde(default)]
    pub projects: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustFingerprintArguments {
    pub fingerprint: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustSucceedArguments {
    pub old_fingerprint: String,
}

fn trust_scope(
    role: ryeos_engine::trust::SignerRole,
    spaces: &[String],
    kinds: &[String],
    projects: &[String],
) -> Result<ryeos_engine::trust::SignerScope> {
    use ryeos_engine::trust::{SignerRole, SignerScope, SignerSpace};
    let mut scope = match role {
        SignerRole::Publisher => SignerScope::publisher_default(),
        SignerRole::Operator => SignerScope::operator_default(),
        SignerRole::Authoring => SignerScope::authoring_default(),
        SignerRole::ProjectAuthor => SignerScope {
            spaces: vec![SignerSpace::Project],
            kinds: vec![ryeos_engine::trust::ALL_KINDS.to_string()],
            projects: Vec::new(),
        },
    };
    if !spaces.is_empty() {
        scope.spaces = spaces
            .iter()
            .map(|space| {
                SignerSpace::parse(space).with_context(|| {
                    format!("`{space}` is not a signer space (bundle, project, node)")
                })
            })
            .collect::<Result<_>>()?;
    }
    if !kinds.is_empty() {
        scope.kinds = kinds.to_vec();
    }
    scope.projects = trust_scope_projects(projects)?;
    scope
        .validate()
        .map_err(|reason| anyhow::anyhow!("trust_scope_invalid: {reason}"))?;
    Ok(scope)
}

/// Parse project scope entries: `pid:v1:<owner>/<name>` or `own:<name>`. A path
/// is refused: it is not a project scope.
fn trust_scope_projects(
    projects: &[String],
) -> Result<Vec<ryeos_engine::trust::ProjectScopeEntry>> {
    projects
        .iter()
        .map(|project| {
            project
                .parse()
                .map_err(|reason| anyhow::anyhow!("trust_scope_invalid: {reason}"))
        })
        .collect()
}

fn validate_trust_scope_lists(
    spaces: &[String],
    kinds: &[String],
    projects: &[String],
) -> Result<()> {
    ensure!(
        spaces.len() <= 3 && kinds.len() <= 64 && projects.len() <= 256,
        "scope lists are too long"
    );
    Ok(())
}

impl TrustPinArguments {
    pub fn validate(&self) -> Result<()> {
        let role = ryeos_engine::trust::SignerRole::parse(&self.role)
            .with_context(|| format!("`{}` is not a signer role", self.role))?;
        validate_trust_scope_lists(&self.spaces, &self.kinds, &self.projects)?;
        trust_scope(role, &self.spaces, &self.kinds, &self.projects).map(|_| ())
    }
}

impl TrustScopeArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(is_digest(&self.fingerprint), "fingerprint is not a digest");
        validate_trust_scope_lists(&self.spaces, &self.kinds, &self.projects)?;
        let scope = ryeos_engine::trust::SignerScope {
            spaces: self
                .spaces
                .iter()
                .map(|s| {
                    ryeos_engine::trust::SignerSpace::parse(s)
                        .with_context(|| format!("`{s}` is not a signer space"))
                })
                .collect::<Result<_>>()?,
            kinds: self.kinds.clone(),
            projects: trust_scope_projects(&self.projects)?,
        };
        scope
            .validate()
            .map_err(|reason| anyhow::anyhow!("trust_scope_invalid: {reason}"))
    }
}

impl TrustFingerprintArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(is_digest(&self.fingerprint), "fingerprint is not a digest");
        Ok(())
    }
}

fn trust_actor<'a>(
    ctx: &'a HandlerContext<'_>,
    operator: &'a str,
) -> crate::trust_registry::Actor<'a> {
    crate::trust_registry::Actor {
        node_key: ctx.node.signing_key(),
        operator,
        request_digest: ctx.request_digest,
    }
}

fn run_trust_change(
    ctx: &HandlerContext<'_>,
    change: crate::trust_registry::Change,
) -> Result<Value> {
    let operator_fp = operator_public(ctx)?.fingerprint().to_owned();
    let outcome = crate::trust_registry::apply_change(
        ctx.app_root,
        ctx.state_lock,
        &trust_actor(ctx, &operator_fp),
        &change,
    )?;
    Ok(json!({
        "records": outcome.records,
        "events_written": outcome.events_written,
        "registry_digest": outcome.registry_digest,
    }))
}

/// A registry change that stops a key (retire or revoke): the key's grants
/// end first, then the registry event is written, and the receipt carries
/// both.
fn run_trust_stop(
    ctx: &HandlerContext<'_>,
    change: crate::trust_registry::Change,
    fingerprint: &str,
    stop: crate::signer_grants::SignerStop,
) -> Result<Value> {
    let operator_fp = operator_public(ctx)?.fingerprint().to_owned();
    let auth_dir = super::authorized_keys_dir(ctx.app_root);
    let (outcome, ended) = crate::trust_registry::apply_change_with(
        ctx.app_root,
        ctx.state_lock,
        &trust_actor(ctx, &operator_fp),
        &change,
        || {
            crate::signer_grants::end_signer_grants(
                &auth_dir,
                ctx.node,
                fingerprint,
                stop,
                &operator_fp,
                ctx.request_digest,
            )
        },
    )?;
    let mut receipt = json!({
        "records": outcome.records,
        "events_written": outcome.events_written,
        "registry_digest": outcome.registry_digest,
    });
    if let (Some(receipt), Value::Object(grants)) = (receipt.as_object_mut(), ended.to_receipt()) {
        receipt.extend(grants);
    }
    Ok(receipt)
}

pub(super) fn trust_pin(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: TrustPinArguments = ctx.arguments()?;
    arguments.validate()?;
    let role = ryeos_engine::trust::SignerRole::parse(&arguments.role).context("signer role")?;
    let scope = trust_scope(
        role,
        &arguments.spaces,
        &arguments.kinds,
        &arguments.projects,
    )?;
    let doc = ryeos_engine::trust::PublisherTrustDoc::parse(utf8(
        ctx.inputs.require("signer")?,
        "signer trust document",
    )?)
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    // The key enters a signer role: judge its algorithm from the key-role
    // table, keeping the typed refusal.
    lillux::crypto::admit_tagged(&doc.public_key, role.as_str())
        .map_err(|refusal| crate::trust_registry::TrustChangeError::KeyNotAdmitted { refusal })?;
    let key = doc
        .decode_verifying_key()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    run_trust_change(
        ctx,
        crate::trust_registry::Change::Pin {
            key,
            label: doc.owner,
            role,
            scope,
        },
    )
}

pub(super) fn trust_scope_change(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: TrustScopeArguments = ctx.arguments()?;
    arguments.validate()?;
    let scope = ryeos_engine::trust::SignerScope {
        spaces: arguments
            .spaces
            .iter()
            .map(|s| {
                ryeos_engine::trust::SignerSpace::parse(s)
                    .with_context(|| format!("`{s}` is not a signer space"))
            })
            .collect::<Result<_>>()?,
        kinds: arguments.kinds,
        projects: trust_scope_projects(&arguments.projects)?,
    };
    run_trust_change(
        ctx,
        crate::trust_registry::Change::Scope {
            fingerprint: arguments.fingerprint,
            scope,
        },
    )
}

pub(super) fn trust_retire(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: TrustFingerprintArguments = ctx.arguments()?;
    arguments.validate()?;
    let fingerprint = arguments.fingerprint.clone();
    run_trust_stop(
        ctx,
        crate::trust_registry::Change::Retire {
            fingerprint: arguments.fingerprint,
        },
        &fingerprint,
        crate::signer_grants::SignerStop::Retired,
    )
}

pub(super) fn trust_revoke(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: TrustFingerprintArguments = ctx.arguments()?;
    arguments.validate()?;
    let fingerprint = arguments.fingerprint.clone();
    run_trust_stop(
        ctx,
        crate::trust_registry::Change::Revoke {
            fingerprint: arguments.fingerprint,
        },
        &fingerprint,
        crate::signer_grants::SignerStop::Revoked,
    )
}

pub(super) fn trust_succeed(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: TrustSucceedArguments = ctx.arguments()?;
    ensure!(
        is_digest(&arguments.old_fingerprint),
        "old fingerprint is not a digest"
    );
    let statement = utf8(ctx.inputs.require("succession")?, "succession statement")?.to_owned();
    run_trust_change(
        ctx,
        crate::trust_registry::Change::Succeed {
            old_fingerprint: arguments.old_fingerprint,
            statement,
        },
    )
}

// ── Key rotation ─────────────────────────────────────────────────────────

fn rotate_key(ctx: &HandlerContext<'_>, key: crate::key_rotation::RotatedKey) -> Result<Value> {
    let _: EmptyArguments = ctx.arguments()?;
    let statement = utf8(ctx.inputs.require("succession")?, "succession statement")?;
    let genesis = match key {
        crate::key_rotation::RotatedKey::Operator => Some(ctx.inputs.require("genesis")?),
        crate::key_rotation::RotatedKey::Authoring => None,
    };
    crate::key_rotation::rotate(
        key,
        crate::key_rotation::RotationRequest {
            app_root: ctx.app_root,
            state_lock: ctx.state_lock,
            node_key: ctx.node.signing_key(),
            request_digest: ctx.request_digest,
            signer_fingerprint: &ctx.request.signer_fingerprint,
            signer: ctx.sealing_signer(),
            statement,
            genesis,
        },
    )
}

pub(super) fn operator_rotate(ctx: &HandlerContext<'_>) -> Result<Value> {
    rotate_key(ctx, crate::key_rotation::RotatedKey::Operator)
}

pub(super) fn authoring_rotate(ctx: &HandlerContext<'_>) -> Result<Value> {
    rotate_key(ctx, crate::key_rotation::RotatedKey::Authoring)
}

// ── Policy ───────────────────────────────────────────────────────────────

pub(super) fn reset_policy_generation(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: PolicyReplaceArguments = ctx.arguments()?;
    arguments.validate()?;
    let seed = ctx
        .host
        .image_seed()
        .context("this process has no image seed; policy replacement needs one")?;
    ensure!(
        seed.substrate_image_digest == arguments.substrate_image_digest,
        "the request is for substrate image {}, this process runs {}",
        arguments.substrate_image_digest,
        seed.substrate_image_digest
    );
    let measured = super::seed::seed_tree_digest(&seed.root)?;
    ensure!(
        measured == arguments.seed_digest,
        "the image seed measures {measured}, not the {} the request pinned",
        arguments.seed_digest
    );
    let expected = ctx
        .expected("policy_generation")
        .context("the request pins no policy generation")?;
    let trust_files = arguments
        .trust_documents
        .iter()
        .map(|document| seed_relative(&seed.root, document))
        .collect::<Result<Vec<_>>>()?;
    // The replacement generation is put in place by the act applier, with
    // its log entry, once initialization has staged it.
    let publish = |staged: &Path| -> Result<()> {
        let policies = ryeos_node_runtime::node_policy::generation::policy_directory(ctx.app_root);
        let relative = |path: &Path| {
            path.strip_prefix(ctx.app_root)
                .map(Path::to_path_buf)
                .context("the node policy generation is under the app root")
        };
        super::act::apply(
            ctx,
            ryeos_node_runtime::act_applier::Act {
                kind: "policy_change".to_owned(),
                actor: super::act::identity_of(ctx, &ctx.request.signer_fingerprint)?,
                subject: None,
                act: json!({
                    "change": "reset_generation",
                    "operation": ctx.request.operation,
                    "node_profile": arguments.node_profile,
                    "generation": expected,
                    "request_digest": ctx.request_digest,
                }),
                writes: vec![ryeos_node_runtime::act_applier::FileWrite::tree(
                    relative(&policies)?,
                    relative(staged)?,
                    ryeos_node_runtime::act_applier::tree_digest(&policies)?,
                )],
            },
        )?;
        Ok(())
    };
    let report = crate::init::run_init_under_lock(
        &crate::InitOptions {
            app_root: ctx.app_root.to_path_buf(),
            bind: None,
            uds_path: None,
            source_dir: seed.root,
            trust_files,
            node_profile: Some(arguments.node_profile.clone()),
            host_class: Some(arguments.host_class.clone()),
            substrate_identity: None,
            replace_node_policy_generation: true,
            policy_carry: arguments.policy_carry.clone(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: arguments.invalidate_bindings.clone(),
            skip_preflight: false,
        },
        ctx.state_lock,
        Some(expected),
        crate::init::InitAuthority::RequestAct(ctx.sealing_signer(), &publish),
    )
    .context("replace the node policy generation in a locked initialization")?;
    // The pinned generation was checked before anything changed.
    Ok(json!({
        "node_profile": arguments.node_profile,
        "host_class": arguments.host_class,
        "node_fingerprint": report.node_key_fingerprint,
        "bundles": report.bundles_installed,
        "policy_generation": expected,
        "capacity_amendment": report.capacity_amendment,
        "invalidated_bindings": report.invalidated_bindings,
    }))
}

/// The policy generation a member replacement would publish, and the trust
/// it was prepared under. Pure: nothing is written.
fn plan_policy_apply(
    app_root: &Path,
    section: &str,
    policy: &[u8],
) -> Result<(
    ryeos_engine::trust::TrustStore,
    ryeos_node_runtime::node_policy::generation::NodePolicyUpdate,
)> {
    let table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
    table
        .get(section)
        .with_context(|| format!("unknown node-policy section `{section}`"))?;
    let body: Value =
        serde_yaml::from_str(utf8(policy, "policy input")?).context("parse policy input")?;
    ensure!(body.is_object(), "node policy input must be a mapping");
    for forbidden in ["category", "section"] {
        ensure!(
            body.get(forbidden).is_none(),
            "node policy input declares path-owned field `{forbidden}`"
        );
    }
    let body = admit_policy_input_roots(app_root, section, body)?;
    let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .context("load trust store for current node policies")?;
    if section == ryeos_node_runtime::node_policy::sections::host_access::SECTION_NAME {
        check_host_access_signers(app_root, &trust_store, &body)?;
    }
    if section == ryeos_node_runtime::node_policy::sections::caller_roles::SECTION_NAME {
        crate::init::genesis::require_caller_roles_body_installed(app_root, &body)?;
    }
    // Every member but this section's must be the file the authority log's
    // head records (the files on disk, before the log records any) and keep
    // its signature; this section's own file is replaced whole.
    let live = ryeos_node_runtime::act_applier::tree_members(
        &app_root.join(super::node_space_edit::policy::NODE_POLICIES_DIR),
    )?
    .unwrap_or_default();
    let head = super::node_space_edit::policy::logged_node_policies(app_root)?;
    let member = format!("{section}.yaml");
    // This section's file is a hand edit when it is not the file the head
    // records or, before the log records any, when it reads unsigned.
    let hand_edit = match &head {
        Some(logged) => live.get(&member) != logged.get(&member),
        None => !ryeos_node_runtime::node_policy::generation::policy_members_all_signed(
            app_root,
            &trust_store,
        ),
    };
    let logged = head.unwrap_or_else(|| live.clone());
    // The replacement generation must stay the isolation policy of the host
    // class the node's substrate identity binds, read from the fully verified
    // completion (registrations, capacity and the live generation included).
    // Only when this section's file is the hand edit `ryeos node sign-edit`
    // queued this request for, which the generation loader refuses, is it
    // read from the sealed completion alone.
    let substrate = if hand_edit {
        crate::init::sealed_substrate_identity(app_root)
    } else {
        crate::load_verified_substrate_identity(app_root)
    }
    .context("verify the node's substrate identity for policy apply")?;
    let update =
        ryeos_node_runtime::node_policy::generation::prepare_logged_policy_member_replacement(
            app_root,
            &trust_store,
            &table,
            substrate.bound_host_class()?,
            section,
            body,
            Path::new("offline-operation-input/policy"),
            &logged,
        )?;
    Ok((trust_store, update))
}

/// An external-content body's declared import roots, measured and recorded in
/// `roots` as initialization does for the profile's, so a root an operator
/// declares on an existing node is admitted. Other sections pass unchanged.
fn admit_policy_input_roots(app_root: &Path, section: &str, body: Value) -> Result<Value> {
    if section != ryeos_node_runtime::node_policy::sections::external_content::SECTION_NAME {
        return Ok(body);
    }
    ryeos_node_runtime::node_policy::sections::external_content::admit_declared_roots(
        &body, app_root,
    )
}

/// A host-access grant hands its item operator-equivalent authority, so its
/// signer must be pinned in the node trust store and must not be the node's
/// own key: runtime-authored items are node-signed and never gain host access.
fn check_host_access_signers(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
    body: &Value,
) -> Result<()> {
    let policy: ryeos_node_runtime::node_policy::sections::host_access::NodeHostAccessPolicy =
        serde_json::from_value(body.clone()).context("parse node host_access policy input")?;
    let node_key = ryeos_node_runtime::identity::node_identity_fingerprint(app_root)?;
    for grant in &policy.grants {
        ensure!(
            grant.signer != node_key,
            "{}: host_access grant `{}` names this node's own key {} as signer; runtime-authored items never gain host access",
            ryeos_node_runtime::node_policy::sections::host_access::HostAccessRefusal::SIGNER_REFUSED,
            grant.id,
            grant.signer
        );
        ensure!(
            trust_store.is_trusted(&grant.signer),
            "{}: host_access grant `{}` names signer {}, which is not pinned in this node's trust store",
            ryeos_node_runtime::node_policy::sections::host_access::HostAccessRefusal::SIGNER_REFUSED,
            grant.id,
            grant.signer
        );
    }
    Ok(())
}

/// The digest of the policy generation that replacing `section` with
/// `policy` would publish, for the request builder to pin as the result.
pub fn prospective_policy_apply_digest(
    app_root: &Path,
    section: &str,
    policy: &[u8],
) -> Result<String> {
    let (_, update) = plan_policy_apply(app_root, section, policy)?;
    Ok(update.generation().digest().to_owned())
}

pub(super) fn policy_apply(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: PolicyApplyArguments = ctx.arguments()?;
    let expected = ctx
        .expected("policy_generation")
        .context("the request pins no policy generation")?;
    let (trust_store, update) = plan_policy_apply(
        ctx.app_root,
        &arguments.section,
        ctx.inputs.require("policy")?,
    )?;
    ensure!(
        update.generation().digest() == expected,
        "the policy generation this would publish has digest {}, not the {expected} the request pinned; nothing was changed",
        update.generation().digest()
    );
    // The capacity issuance pins the `native_capacity` policy it was granted
    // under, so that section cannot change by publication alone: the
    // operator amends the issuance to the new policy first, under the same
    // lock, so the republished generation and the account agree when the
    // completion is resealed below. A rerun converges on the same amendment.
    let capacity_amendment = if arguments.section
        == ryeos_node_runtime::node_policy::sections::native_capacity::SECTION_NAME
    {
        let body = update
            .generation()
            .policies()
            .get(&arguments.section)
            .context("the prepared policy generation lacks its native_capacity member")?;
        let policy: ryeos_node_runtime::node_policy::sections::native_capacity::NodeNativeCapacityPolicy =
            serde_json::from_value(body.clone())
                .context("parse the prepared native_capacity policy")?;
        Some(crate::native_capacity::amend_capacity_policy(
            crate::native_capacity::CapacityPolicyAmendmentRequest {
                app_root: ctx.app_root,
                state_lock: ctx.state_lock,
                signer: ctx.operator_authorized()?,
                policy: &policy,
                reason: &format!("node policy generation {expected}"),
                command: &ctx.command_label(),
            },
        )?)
    } else {
        None
    };
    // The new generation is staged beside the live one and verified; the
    // act applier exchanges it in with its log entry.
    let staged = ryeos_node_runtime::node_policy::generation::stage_policy_update(
        ctx.app_root,
        &update,
        ctx.node,
        &trust_store,
        ctx.state_lock,
    )
    .context("stage the signed node policy generation")?;
    let policies = ryeos_node_runtime::node_policy::generation::policy_directory(ctx.app_root);
    let relative = |path: &Path| {
        path.strip_prefix(ctx.app_root)
            .map(Path::to_path_buf)
            .context("the node policy generation is under the app root")
    };
    super::act::apply(
        ctx,
        ryeos_node_runtime::act_applier::Act {
            kind: "policy_change".to_owned(),
            actor: super::act::identity_of(ctx, &ctx.request.signer_fingerprint)?,
            subject: None,
            act: json!({
                "change": "offline",
                "operation": ctx.request.operation,
                "section": arguments.section,
                "generation": expected,
                "request_digest": ctx.request_digest,
            }),
            writes: vec![ryeos_node_runtime::act_applier::FileWrite::tree(
                relative(&policies)?,
                relative(staged.path())?,
                ryeos_node_runtime::act_applier::tree_digest(&policies)?,
            )],
        },
    )
    .context("publish the signed node policy generation")?;
    crate::init::seal_init_completion_after_policy_update(
        ctx.app_root,
        update.generation().digest(),
        ctx.state_lock,
        ctx.sealing_signer(),
    )
    .context("commit updated node policy generation into initialized state")?;
    // The generation replaced is the one the request was checked against;
    // a receipt reader sees the pair without re-deriving either.
    Ok(json!({
        "section": arguments.section,
        "signer_fingerprint": ctx.node.fingerprint(),
        "policy_generation": expected,
        "capacity_amendment": capacity_amendment,
        "before_ref": ctx.request.precondition.get(super::facts::FACT_POLICY_GENERATION),
        "after_ref": expected,
    }))
}

/// Write the acceptance record for the sections and shipped digests the
/// operator's request pinned, naming the request's digest.
pub(super) fn policy_accept_shipped(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: crate::unreapplied_sections::AcceptShippedArguments = ctx.arguments()?;
    arguments.validate()?;
    // Accepting is the operator's act: the request must be the node's own
    // operator's, not a delegated signer's.
    ctx.operator_authorized()?;
    let (accepted, bytes) = crate::unreapplied_sections::signed_acceptances(
        ctx.app_root,
        ctx.node.signing_key(),
        &arguments.sections,
        ctx.request_digest,
    )?;
    // The record is written by the act applier, with its log entry.
    let record = crate::unreapplied_sections::acceptances_path(ctx.app_root);
    super::act::apply(
        ctx,
        ryeos_node_runtime::act_applier::Act {
            kind: "policy_change".to_owned(),
            actor: super::act::identity_of(ctx, &ctx.request.signer_fingerprint)?,
            subject: None,
            act: json!({
                "change": "accept_shipped",
                "operation": ctx.request.operation,
                "sections": accepted.iter().map(|entry| &entry.section).collect::<Vec<_>>(),
                "request_digest": ctx.request_digest,
            }),
            writes: vec![ryeos_node_runtime::act_applier::FileWrite::put(
                record
                    .strip_prefix(ctx.app_root)
                    .context("the acceptance record is under the app root")?
                    .to_path_buf(),
                bytes,
                ryeos_node_runtime::act_applier::file_digest(&record)?,
            )],
        },
    )?;
    Ok(json!({
        "accepted": accepted,
        "record": crate::unreapplied_sections::acceptances_path(ctx.app_root),
        "signer_fingerprint": ctx.node.fingerprint(),
    }))
}

// ── Composition ──────────────────────────────────────────────────────────

pub(super) fn external_compose(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: ComposeArguments = ctx.arguments()?;
    arguments.validate(&ctx.request.inputs)?;
    let settings: Value = serde_yaml::from_str(utf8(ctx.inputs.require("settings")?, "settings")?)
        .context("parse settings")?;
    let settings_digest = lillux::sha256_hex(lillux::canonical_json(&settings)?.as_bytes());
    if let Some(expected) = ctx.expected("settings_digest") {
        ensure!(
            settings_digest == expected,
            "the settings digest is {settings_digest}, not the {expected} the request pinned; nothing was changed"
        );
    }
    let generation = derived_credential_generation(ctx.request_digest);
    if installed_binding_credential_generation(ctx.app_root, &arguments.id)?.as_deref()
        == Some(generation.as_str())
    {
        return Ok(json!({
            "id": arguments.id,
            "credential_generation": generation,
            "settings_digest": settings_digest,
            "already_installed": true,
        }));
    }
    let program: AdmittedExternalCandidateProgram =
        read_json(ctx.inputs.require("program")?, "program")?;
    let limits: ComposeLimits = match ctx.inputs.get("limits") {
        Some(bytes) => read_json(bytes, "limits")?,
        None => ComposeLimits::default(),
    };
    let optional = |slot: &str| -> Result<Option<Value>> {
        ctx.inputs
            .get(slot)
            .map(|bytes| read_json(bytes, slot))
            .transpose()
    };
    let transport = match arguments.transport.as_str() {
        "https" => ComposeTransportRequest::Https {
            origin: arguments.origin.clone().context("origin")?,
            roots_pem: utf8(ctx.inputs.require("tls_roots")?, "TLS roots")?.to_owned(),
        },
        _ => ComposeTransportRequest::FileRelay {
            owner_workspace_id: arguments.owner_workspace_id.clone().context("owner")?,
            private_mailbox_parent: arguments
                .private_mailbox_parent
                .clone()
                .context("mailbox parent")?,
        },
    };
    let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(ctx.app_root)
        .context("load trust store for the node policy")?;
    let node_policy = ryeos_node_runtime::node_policy::load_snapshot(
        ctx.app_root,
        &trust_store,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
    )
    .context("load verified node policy generation")?;
    let report = compose_external_execution_binding(ComposeRequest {
        app_root: ctx.app_root,
        state_lock: ctx.state_lock,
        id: arguments.id.clone(),
        backend: arguments.backend.clone(),
        program,
        transport,
        account: arguments.account.clone(),
        capacity_group: arguments
            .capacity_group
            .clone()
            .unwrap_or_else(|| DEFAULT_CAPACITY_GROUP.to_owned()),
        credential_generation: generation,
        settings,
        guest_runtime_manifest_hash: arguments.guest_runtime_manifest_hash.clone(),
        runtime_qualification: optional("runtime_qualification")?,
        runtime_content_qualification: optional("runtime_content_qualification")?,
        limits,
        node_policy: &node_policy,
    })?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn snapshot_compose(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: SnapshotComposeArguments = ctx.arguments()?;
    arguments.validate(&ctx.request.inputs)?;
    let facts_source = ProviderFactsArguments {
        binding: &arguments.binding,
        backend: &arguments.backend,
        account: &arguments.account,
        owner_id: &arguments.owner_id,
    }
    .source(ctx.inputs)?;
    let generation = derived_credential_generation(ctx.request_digest);
    if installed_production_credential_generation(ctx.app_root, &arguments.id)?.as_deref()
        == Some(generation.as_str())
    {
        return Ok(json!({
            "id": arguments.id,
            "credential_generation": generation,
            "already_installed": true,
        }));
    }
    let defaults = ProductionLimits::default();
    let report = compose_runtime_snapshot_production_binding(ProductionComposeRequest {
        app_root: ctx.app_root,
        state_lock: ctx.state_lock,
        id: arguments.id.clone(),
        facts_source,
        snapshot_spec: ctx.inputs.require("provider_spec")?.to_vec(),
        sandbox_group_id: arguments.sandbox_group_id.clone(),
        region: arguments.region.clone(),
        source_plan: arguments.source_plan.clone(),
        credential_generation: generation,
        limits: ProductionLimits {
            contact_timeout_seconds: arguments
                .contact_timeout_seconds
                .unwrap_or(defaults.contact_timeout_seconds),
            maximum_bootstrap_lifetime_seconds: arguments
                .maximum_bootstrap_lifetime_seconds
                .unwrap_or(defaults.maximum_bootstrap_lifetime_seconds),
            maximum_upload_bytes: arguments
                .maximum_upload_bytes
                .unwrap_or(defaults.maximum_upload_bytes),
        },
    })?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn qualification_session_compose(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: QualificationSessionComposeArguments = ctx.arguments()?;
    arguments.validate(&ctx.request.inputs)?;
    let generation = derived_credential_generation(ctx.request_digest);
    if installed_binding_credential_generation(ctx.app_root, &arguments.id)?.as_deref()
        == Some(generation.as_str())
    {
        return Ok(serde_json::to_value(
            installed_qualification_binding_report(ctx.app_root, &arguments.id)?,
        )?);
    }
    let facts_source = ProviderFactsArguments {
        binding: &arguments.binding,
        backend: &arguments.backend,
        account: &arguments.account,
        owner_id: &arguments.owner_id,
    }
    .source(ctx.inputs)?;
    let limits: ComposeLimits = match ctx.inputs.get("limits") {
        Some(bytes) => read_json(bytes, "limits")?,
        None => ComposeLimits::default(),
    };
    let report = compose_qualification_session_binding(QualificationBindingRequest {
        app_root: ctx.app_root,
        state_lock: ctx.state_lock,
        id: arguments.id.clone(),
        facts_source,
        policy_ref: arguments.policy_ref.clone(),
        provider_declaration_id: arguments.provider_declaration_id.clone(),
        runtime_manifest_hash: arguments.runtime_manifest_hash.clone(),
        guest_runtime_manifest_hash: arguments
            .guest_runtime_manifest_hash
            .clone()
            .unwrap_or_else(|| arguments.runtime_manifest_hash.clone()),
        runtime_member_sha256: arguments.runtime_member_sha256.clone(),
        snapshot_id: arguments.snapshot_id.clone(),
        plan: arguments.plan.clone(),
        region: arguments.region.clone(),
        private_mailbox_parent: arguments.private_mailbox_parent.clone(),
        capacity_group: arguments
            .capacity_group
            .clone()
            .unwrap_or_else(|| DEFAULT_CAPACITY_GROUP.to_owned()),
        credential_generation: generation,
        limits,
    })?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn snapshot_qualification_compose(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: QualificationComposeArguments = ctx.arguments()?;
    let defaults = QualificationLimits::default();
    let consumer_verifiers = ctx
        .inputs
        .get("consumer_verifiers")
        .map(|bytes| read_json::<Value>(bytes, "consumer verifiers"))
        .transpose()?;
    let launch_shape = read_json::<Value>(ctx.inputs.require("launch_shape")?, "launch shape")?;
    let report = compose_runtime_snapshot_qualification_binding(QualificationComposeRequest {
        app_root: ctx.app_root,
        state_lock: ctx.state_lock,
        id: arguments.id.clone(),
        snapshot_binding_id: arguments.snapshot_binding.clone(),
        provider_spec: ctx.inputs.require("provider_spec")?.to_vec(),
        verifier_artifact_hash: arguments.verifier.clone(),
        consumer_verifiers,
        launch_shape,
        limits: QualificationLimits {
            contact_timeout_seconds: arguments
                .contact_timeout_seconds
                .unwrap_or(defaults.contact_timeout_seconds),
            delivery_timeout_seconds: arguments
                .delivery_timeout_seconds
                .unwrap_or(defaults.delivery_timeout_seconds),
            maximum_lifetime_seconds: arguments
                .maximum_lifetime_seconds
                .unwrap_or(defaults.maximum_lifetime_seconds),
        },
    })?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn recompose(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: RecomposeArguments = ctx.arguments()?;
    let consumer_verifiers = ctx
        .inputs
        .get("consumer_verifiers")
        .map(|bytes| read_json(bytes, "consumer verifiers"))
        .transpose()?;
    let report = ryeos_app::node_config::recompose::recompose_bindings(
        ryeos_app::node_config::recompose::RecomposeRequest {
            app_root: ctx.app_root,
            state_lock: ctx.state_lock,
            bindings: arguments.bindings,
            consumer_verifiers,
            dry_run: false,
        },
    )?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn retire(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: RetireArguments = ctx.arguments()?;
    let report = ryeos_app::node_config::retire::retire_binding(
        ryeos_app::node_config::retire::RetireRequest {
            app_root: ctx.app_root,
            state_lock: ctx.state_lock,
            binding: arguments.binding,
            dry_run: false,
        },
    )?;
    Ok(serde_json::to_value(report)?)
}

// ── Bundle-release records ───────────────────────────────────────────────

pub(super) fn validate_abandon_release_record(
    request: &super::contract::RequestBody,
) -> Result<()> {
    let arguments: AbandonReleaseRecordArguments =
        serde_json::from_value(request.arguments.clone())?;
    arguments.validate()
}

/// The record is moved, never deleted; what it named is no longer rooted.
pub(super) fn abandon_release_record(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: AbandonReleaseRecordArguments = ctx.arguments()?;
    arguments.validate()?;
    ctx.operator_authorized()?;
    let report = ryeos_app::bundle_publication::release_records::ReleaseRecordStore::for_app_root(
        ctx.app_root,
    )
    .abandon(&arguments.record)?;
    let mut value = serde_json::to_value(report)?;
    value["reason"] = Value::String(arguments.reason);
    Ok(value)
}

// ── Capacity and restart ─────────────────────────────────────────────────

pub(super) fn capacity_reissue(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: CapacityArguments = ctx.arguments()?;
    let command = ctx.command_label();
    let report =
        crate::native_capacity::reissue_capacity(crate::native_capacity::ReissueRequest {
            app_root: ctx.app_root,
            state_lock: ctx.state_lock,
            signer: ctx.operator_authorized()?,
            reason: &arguments.reason,
            command: &command,
        })?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn capacity_repair_account(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: CapacityArguments = ctx.arguments()?;
    let command = ctx.command_label();
    let report =
        crate::native_capacity::repair_capacity_account(crate::native_capacity::RepairRequest {
            app_root: ctx.app_root,
            state_lock: ctx.state_lock,
            signer: ctx.operator_authorized()?,
            reason: &arguments.reason,
            command: &command,
        })?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn capacity_reanchor(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: CapacityArguments = ctx.arguments()?;
    let command = ctx.command_label();
    let report =
        crate::native_capacity::reanchor_capacity(crate::native_capacity::ReanchorRequest {
            app_root: ctx.app_root,
            state_lock: ctx.state_lock,
            signer: ctx.operator_authorized()?,
            reason: &arguments.reason,
            command: &command,
        })?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn allow_restart(ctx: &HandlerContext<'_>) -> Result<Value> {
    let _: EmptyArguments = ctx.arguments()?;
    let cleared = crate::lifecycle_marker::clear_restart_inhibition(
        ctx.app_root,
        ctx.state_lock,
        &ctx.command_label(),
    )?;
    Ok(json!({ "cleared": cleared }))
}

// ── Limits ───────────────────────────────────────────────────────────────

/// Reseal the init completion with the limits the request names. Every other
/// reseal carries the previous limits forward; this is the one change path.
pub(super) fn set_limits(ctx: &HandlerContext<'_>) -> Result<Value> {
    let limits: ryeos_node_runtime::offline_limits::OfflineLimits = ctx.arguments()?;
    limits.validate()?;
    crate::init::seal_current_init_completion_with_limits(
        ctx.app_root,
        None,
        ctx.sealing_signer(),
        None,
        Some(limits),
    )
    .context("reseal the init completion with the new offline limits")?;
    Ok(json!({ "offline_limits": limits }))
}

// ── Resets ───────────────────────────────────────────────────────────────

pub(crate) fn reset_execution_history(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: ExecutionHistoryResetArguments = ctx.arguments()?;
    let mut capacity_cut = None;
    if let Some(cut) = &arguments.schema_cut {
        ensure!(
            cut.from != cut.to,
            "execution-history schema cut must name distinct epochs"
        );
        // Native-capacity records written before pid namespaces were recorded
        // live outside the runtime database this reset retires, so the cut
        // re-records them here, under the same exclusive state lock. A no-op
        // unless a capacity file carries exactly that pre-cut shape.
        let report = crate::native_capacity::retire_pre_cut_identity_records(
            ctx.app_root,
            ctx.state_lock,
        )
        .context("native-capacity records of the previous schema could not be re-recorded")?;
        ctx.host
            .observe_report(TypedReport::NativeCapacityCut(&report));
        capacity_cut = Some(report);
    }
    let options = ExecutionHistoryResetOptions {
        app_root: Some(ctx.app_root.to_path_buf()),
        dry_run: false,
        discard_project_heads: arguments.discard_project_heads,
        schema_cut: arguments.schema_cut.map(|cut| ExecutionHistorySchemaCut {
            from: cut.from,
            to: cut.to,
        }),
        discard_unreadable_lifetime_fence_after_reboot: arguments
            .discard_unreadable_lifetime_fence_after_reboot,
    };
    // The installed composition decides whether the scheduler takes part, as
    // daemon startup decides it. An unselected scheduler is never opened.
    let participant = ctx.host.scheduler_history_participant(ctx.app_root)?;
    let report = run_execution_history_reset_with_progress_locked(
        &options,
        participant.as_deref(),
        &mut |event| ctx.host.observe_execution_history_reset(event),
        ctx.state_lock,
    )
    .context("offline execution-history reset failed")?;
    ctx.host
        .observe_report(TypedReport::ExecutionHistoryReset(&report));
    let mut value = serde_json::to_value(report)?;
    if let (Some(capacity), Some(object)) = (capacity_cut, value.as_object_mut()) {
        object.insert(
            "native_capacity_cut".to_owned(),
            serde_json::to_value(capacity)?,
        );
    }
    Ok(value)
}

/// The reset exactly as the offline operation `node.reset.execution-history`
/// runs it, for tests against an initialised node.
#[cfg(test)]
pub(crate) fn reset_execution_history_for_test(
    app_root: &Path,
    state_lock: &ryeos_node_runtime::state_lock::StateLock,
    from: u32,
    to: u32,
) -> Result<Value> {
    use crate::offline_operation::contract::{REQUEST_SCHEMA, RequestBody, SignedRequest};
    use crate::offline_operation::host::BareHost;
    use crate::offline_operation::table::VerifiedInputs;
    let node = ryeos_node_runtime::identity::NodeIdentity::load(
        &ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).node_signing_key_path(),
    )?;
    let request = RequestBody {
        schema: REQUEST_SCHEMA.to_owned(),
        node_fingerprint: node.fingerprint().to_owned(),
        signer_fingerprint: "b".repeat(64),
        signer_grant_digest: None,
        signer_origin_site_id: None,
        operation: "node.reset.execution-history".to_owned(),
        arguments: json!({
            "discard_project_heads": false,
            "schema_cut": { "from": from, "to": to },
            "discard_unreadable_lifetime_fence_after_reboot": false,
        }),
        inputs: BTreeMap::new(),
        expected_result: BTreeMap::new(),
        precondition: BTreeMap::new(),
        issued_at: "2026-11-13T00:00:00Z".to_owned(),
        not_after: "2026-11-13T01:00:00Z".to_owned(),
    };
    let inputs = VerifiedInputs::new(BTreeMap::new());
    reset_execution_history(&HandlerContext {
        app_root,
        state_lock,
        request: &request,
        signed: &SignedRequest {
            body: request.clone(),
            signature: String::new(),
        },
        request_digest: &"c".repeat(64),
        inputs: &inputs,
        host: &BareHost,
        node: &node,
        arrived_local: false,
        receipt: None,
    })
}

pub(super) fn reset_execution_history_scratch(ctx: &HandlerContext<'_>) -> Result<Value> {
    let _: EmptyArguments = ctx.arguments()?;
    let report = repair_execution_history_scratch_locked(
        &ExecutionHistoryScratchRepairOptions {
            app_root: Some(ctx.app_root.to_path_buf()),
            dry_run: false,
        },
        ctx.state_lock,
    )
    .context("execution-history scratch repair failed")?;
    ctx.host
        .observe_report(TypedReport::ExecutionHistoryScratch(&report));
    Ok(serde_json::to_value(report)?)
}

pub(super) fn reset_accounting(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: crate::accounting_reset::ResetArguments = ctx.arguments()?;
    arguments.validate()?;
    let signer = ctx.operator_authorized()?;
    let config = config(ctx)?;
    let receipt = crate::accounting_reset::apply(
        &config.runtime_state_dir(),
        &arguments,
        signer,
        ctx.node.fingerprint(),
        ctx.request_digest,
        &lillux::time::iso8601_now(),
    )?;
    Ok(serde_json::to_value(receipt)?)
}

pub(super) fn reset_replay_indexes(ctx: &HandlerContext<'_>) -> Result<Value> {
    let _: EmptyArguments = ctx.arguments()?;
    let config = config(ctx)?;
    let activation = ryeos_app::offline_native::reset_replay_indexes(&config, ctx.state_lock)
        .context("activate current replay indexes through the offline native host")?;
    ctx.host
        .observe_report(TypedReport::ReplayIndexes(&activation.report));
    Ok(json!({
        "database": activation.database,
        "replay_indexes": activation.report,
        "native_connections": activation.facts.tickets_issued,
    }))
}

pub(super) fn reset_external_content_bindings(ctx: &HandlerContext<'_>) -> Result<Value> {
    let _: EmptyArguments = ctx.arguments()?;
    let config = config(ctx)?;
    let reset =
        ryeos_app::offline_native::reset_external_content_bindings(&config, ctx.state_lock, false)
            .context("reset external-content bindings through the offline native host")?;
    Ok(json!({
        "bindings": reset.bindings,
        "native_connections": reset.facts.tickets_issued,
    }))
}

pub(super) fn reissue_registrations(ctx: &HandlerContext<'_>) -> Result<Value> {
    let _: EmptyArguments = ctx.arguments()?;
    let report =
        crate::registrations_reissue::reissue_bundle_registrations(ctx.app_root, ctx.node, false)?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn reset_bundle_events(ctx: &HandlerContext<'_>) -> Result<Value> {
    let _: EmptyArguments = ctx.arguments()?;
    let config = config(ctx)?;
    let reset = ryeos_app::offline_native::reset_bundle_events(&config, ctx.state_lock, false)
        .context("reset bundle events through the offline native host")?;
    Ok(json!({
        "heads": reset.heads,
        "unrecognised": reset.unrecognised,
        "native_connections": reset.facts.tickets_issued,
    }))
}

pub(super) fn purge_quarantined_large_objects(ctx: &HandlerContext<'_>) -> Result<Value> {
    let _: EmptyArguments = ctx.arguments()?;
    let config = config(ctx)?;
    let purged = ryeos_app::operator_external_content::purge_quarantined_large_objects(
        &config,
        ctx.state_lock,
        false,
    )
    .context("purge the large-object quarantine")?;
    Ok(serde_json::to_value(purged)?)
}

// ── Grants, remotes and bundles ──────────────────────────────────────────

pub(super) fn authorize_client(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: AuthorizeClientArguments = ctx.arguments()?;
    arguments.validate()?;
    let public_key = arguments.verifying_key()?;
    let fingerprint = lillux::crypto::fingerprint(&public_key);
    // The configured operator's grant never lapses and is managed by init and
    // the authorization reset; a delegated grant must not rewrite it.
    let operator =
        operator_public(ctx).context("load operator identity to guard the operator grant")?;
    ensure!(
        fingerprint != operator.fingerprint(),
        "grant_is_operator: the configured operator's grant is managed by `ryeos init` and \
         `ryeos node reset authorization`; it cannot be written through node.authorize-client"
    );
    let class = match arguments.class {
        GrantClass::RemoteNode => {
            ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemoteNode
        }
        GrantClass::RemotePrincipal => {
            ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemotePrincipal
        }
    };
    // The grant's lifetime is bounded by the node's signed policy; the
    // request's signer and digest are the evidence of who asked.
    let policy =
        ryeos_node_runtime::node_policy::sections::authorization::NodeAuthorizationPolicy::load_offline(
            ctx.app_root,
            ctx.node,
        )?;
    // Read once: it dates the grant's signed `created_at` and its expiry.
    let issued_at = lillux::time::unix_secs_now();
    // The signer passes the grant on from what it holds; the grant is held by
    // the identity the admitted key acts for.
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(ctx.app_root)
        .map_err(|error| anyhow::anyhow!("load the node signer registry: {error}"))?;
    let terms = ryeos_node_runtime::identity::GrantTerms {
        expires_at: policy
            .expiry_for(class, arguments.lifetime_secs, issued_at)
            .map_err(|error| anyhow::anyhow!("{}: {error}", error.code()))?,
        authorized_by: ryeos_node_runtime::identity::AuthorizedBy::principal_request(
            &ctx.request.signer_fingerprint,
            Some(ctx.request_digest.to_owned()),
        ),
        issued: ryeos_node_runtime::identity::Issuance::passed_on(
            ryeos_node_runtime::identity::identity_of_key(&trust, &ctx.request.signer_fingerprint)?,
            &ctx.request.signer_fingerprint,
        ),
    };
    // The signer passes on only what it holds now with leave to pass it on,
    // and the grant carries the conditions of the entries that give it.
    let mut content = ryeos_node_runtime::identity::GrantContent::direct_any(
        ryeos_node_runtime::identity::identity_of_key(&trust, &fingerprint)?,
        arguments.label.as_str(),
        &arguments.scopes,
    );
    content.conditions = ryeos_node_runtime::offline_admission::offline_pass_on_conditions(
        ctx.app_root,
        &super::envelope::authorized_keys_dir(ctx.app_root),
        ctx.node,
        issued_at,
        &ctx.request.signer_fingerprint,
        &arguments.scopes,
    )
    .map_err(|refusal| match refusal {
        ryeos_node_runtime::offline_admission::OfflineRefusal::Refused { code, detail } => {
            anyhow::anyhow!("{code}: {detail}")
        }
        other => anyhow::anyhow!("{other:?}"),
    })?;
    let subject = match arguments.class {
        GrantClass::RemoteNode => ryeos_node_runtime::identity::AuthorizedKeySubject::RemoteNode {
            origin_site_id: &arguments.origin_site_id,
        },
        GrantClass::RemotePrincipal => {
            ryeos_node_runtime::identity::AuthorizedKeySubject::RemotePrincipal {
                origin_site_id: &arguments.origin_site_id,
            }
        }
    };
    // The canonical reconciliation, under the state lock the application
    // holds: the node is stopped, so a class or origin change is allowed
    // when the request asks for it. The grant is written by the act
    // applier, with its log entry.
    let keys_dir = super::envelope::authorized_keys_dir(ctx.app_root);
    let subject_identity = content.identity.clone();
    let plan = ryeos_node_runtime::identity::plan_authorized_key_reconcile_for_subject(
        &keys_dir,
        &fingerprint,
        &arguments.public_key,
        &content,
        &lillux::time::iso8601_from_unix_secs(issued_at),
        &terms,
        ctx.node,
        ryeos_node_runtime::identity::WildcardPolicy::Reject,
        arguments.merge_scopes,
        subject,
        arguments.allow_semantic_conversion,
    )
    .context("reconcile the authorized-key grant")?;
    let path = keys_dir.join(format!("{fingerprint}.toml"));
    let target = path
        .strip_prefix(ctx.app_root)
        .context("the grant directory is under the app root")?
        .to_path_buf();
    super::act::apply(
        ctx,
        ryeos_node_runtime::act_applier::Act {
            kind: ryeos_node_runtime::act_applier::GRANT_ISSUE_KIND.to_owned(),
            actor: super::act::identity_of(ctx, &ctx.request.signer_fingerprint)?,
            subject: Some(subject_identity),
            act: json!({
                "issue": "offline",
                "operation": ctx.request.operation,
                "key": format!("fp:{fingerprint}"),
                "request_digest": ctx.request_digest,
            }),
            writes: vec![ryeos_node_runtime::act_applier::FileWrite::put(
                target,
                plan.signed,
                plan.expected_hash,
            )],
        },
    )?;
    let (dropped_scopes, transition) = (plan.dropped, plan.transition);
    Ok(json!({
        "fingerprint": fingerprint,
        "path": path,
        "principal_class": transition.principal_class.as_str(),
        "origin_site_id": transition.origin_site_id,
        "previous_principal_class": transition
            .previous_principal_class
            .map(|class| class.as_str().to_owned()),
        "previous_origin_site_id": transition.previous_origin_site_id,
        "dropped_scopes": dropped_scopes,
        "merged": arguments.merge_scopes,
        "expires_at": terms.expires_at.to_grant_text(),
    }))
}

// ── Project registrations ────────────────────────────────────────────────

/// Register or unregister one live checkout under an owner's project name.
/// The registration is inert until the owner+name trust cut: only
/// `ryeos node doctor` reads it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectRegistrationArguments {
    /// Absolute checkout path; the node canonicalizes it.
    pub path: String,
    /// The project name. Register defaults it to the name the checkout's
    /// `.ryeos/manifest.yaml` declares and requires the two to agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The owner principal, `pid:v1:<64 lowercase hex>`; defaults to the
    /// principal the node's operator key acts for. Never the principal of
    /// the node key or of the authoring key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Only for `node.project.move`: the absolute path the checkout
    /// registered at `path` now lives at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

impl ProjectRegistrationArguments {
    pub fn validate(&self) -> Result<()> {
        if let Some(to) = &self.to {
            ensure!(
                Path::new(to).is_absolute() && to.len() <= 4096 && !to.contains(['\0', '\n', '\r']),
                "the new project path must be an absolute path"
            );
        }
        ensure!(
            Path::new(&self.path).is_absolute()
                && self.path.len() <= 4096
                && !self.path.contains(['\0', '\n', '\r']),
            "the project path must be an absolute path"
        );
        if let Some(name) = &self.name {
            ryeos_state::project_identity::ProjectName::new(name.as_str())?;
        }
        if let Some(owner) = &self.owner {
            owner.parse::<ryeos_state::principal_id::PrincipalId>()?;
        }
        Ok(())
    }
}

/// The owner principal a registration names: by default the principal the
/// operator key acts for, from the node's ownership resolver; an explicit
/// owner is the operator granting that principal a place on this node. Never
/// the principal of the node key or of the authoring key, which sign on the
/// node's behalf and own no project.
fn registration_owner(
    ctx: &HandlerContext<'_>,
    requested: Option<&str>,
) -> Result<ryeos_state::principal_id::PrincipalId> {
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(ctx.app_root)
        .map_err(|error| anyhow::anyhow!("load the node signer registry: {error}"))?;
    let owner = match requested {
        Some(owner) => owner.parse::<ryeos_state::principal_id::PrincipalId>()?,
        None => {
            ryeos_app::project_owner::owner_for_in(&trust, &operator_public(ctx)?.principal_id())?
                .principal
        }
    };
    let node_owner = trust
        .owner_for(ctx.node.fingerprint())
        .map(|resolved| resolved.principal)
        .ok();
    ensure!(
        node_owner.as_ref() != Some(&owner),
        "project_owner_is_node_key: the node key signs on the node's behalf and owns no project"
    );
    let authoring_owns = trust
        .records()
        .filter(|record| record.role == ryeos_engine::trust::SignerRole::Authoring)
        .filter_map(|record| {
            trust.succession().and_then(|graph| {
                graph
                    .signing_principal_of(&record.fingerprint, None)
                    .ok()
                    .flatten()
            })
        })
        .any(|principal| principal == owner);
    ensure!(
        !authoring_owns,
        "project_owner_is_authoring_key: the authoring key signs runtime drafts and owns no project"
    );
    Ok(owner)
}

pub(super) fn project_register(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: ProjectRegistrationArguments = ctx.arguments()?;
    arguments.validate()?;
    ensure!(arguments.to.is_none(), "only a move names a new path");
    let owner = registration_owner(ctx, arguments.owner.as_deref())?;
    let (path, declared) =
        crate::project_registry::inspect_checkout(ctx.app_root, Path::new(&arguments.path))?;
    let declared = declared.with_context(|| {
        format!(
            "project_manifest_missing: {} has no {}; a registered checkout's name is the `name:` of its manifest",
            path.display(),
            ryeos_state::project_identity::PROJECT_DECLARATION_PATH
        )
    })?;
    let name = match &arguments.name {
        Some(name) => ryeos_state::project_identity::ProjectName::new(name.as_str())?,
        None => declared.clone(),
    };
    ensure!(
        name == declared,
        "project_name_mismatch: {} declares `{declared}`, not `{name}`",
        path.display()
    );
    let identity = ryeos_state::project_identity::ProjectIdentity::new(owner, name);
    let outcome =
        crate::project_registry::register(&crate::project_registry::RegistrationChange {
            app_root: ctx.app_root,
            node: ctx.node,
            request_digest: ctx.request_digest,
            path: &path,
            identity: &identity,
        })?;
    Ok(serde_json::to_value(outcome)?)
}

pub(super) fn project_unregister(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: ProjectRegistrationArguments = ctx.arguments()?;
    arguments.validate()?;
    ensure!(arguments.to.is_none(), "only a move names a new path");
    let owner = registration_owner(ctx, arguments.owner.as_deref())?;
    // A checkout that was deleted can still be unregistered: the path is then
    // taken as given, and the name must be stated.
    let (path, declared) =
        match crate::project_registry::inspect_checkout(ctx.app_root, Path::new(&arguments.path)) {
            Ok(inspected) => inspected,
            Err(_) => (PathBuf::from(&arguments.path), None),
        };
    let name = match (&arguments.name, declared) {
        (Some(name), _) => ryeos_state::project_identity::ProjectName::new(name.as_str())?,
        (None, Some(declared)) => declared,
        (None, None) => bail!(
            "project_name_required: {} declares no name; state the registered name with --name",
            path.display()
        ),
    };
    let identity = ryeos_state::project_identity::ProjectIdentity::new(owner, name);
    let outcome =
        crate::project_registry::unregister(&crate::project_registry::RegistrationChange {
            app_root: ctx.app_root,
            node: ctx.node,
            request_digest: ctx.request_digest,
            path: &path,
            identity: &identity,
        })?;
    Ok(serde_json::to_value(outcome)?)
}

/// `node.project.move`: the checkout registered at `path` now lives at `to`.
/// The registration keeps the checkout's id, so what is keyed by it stays in
/// place. The old path is taken as given (the folder is already gone); the
/// new one must be a checkout declaring the registered name.
pub(super) fn project_move(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: ProjectRegistrationArguments = ctx.arguments()?;
    arguments.validate()?;
    let to = arguments
        .to
        .as_deref()
        .context("project_move_target_required: state the new path with `to`")?;
    let owner = registration_owner(ctx, arguments.owner.as_deref())?;
    let (to, declared) = crate::project_registry::inspect_checkout(ctx.app_root, Path::new(to))?;
    let declared = declared.with_context(|| {
        format!(
            "project_manifest_missing: {} has no {}; a registered checkout's name is the `name:` of its manifest",
            to.display(),
            ryeos_state::project_identity::PROJECT_DECLARATION_PATH
        )
    })?;
    let name = match &arguments.name {
        Some(name) => ryeos_state::project_identity::ProjectName::new(name.as_str())?,
        None => declared.clone(),
    };
    ensure!(
        name == declared,
        "project_name_mismatch: {} declares `{declared}`, not `{name}`",
        to.display()
    );
    let from =
        match crate::project_registry::inspect_checkout(ctx.app_root, Path::new(&arguments.path)) {
            Ok((from, _)) => from,
            Err(_) => PathBuf::from(&arguments.path),
        };
    let identity = ryeos_state::project_identity::ProjectIdentity::new(owner, name);
    let outcome =
        crate::project_registry::move_checkout(&crate::project_registry::RegistrationMove {
            app_root: ctx.app_root,
            node: ctx.node,
            request_digest: ctx.request_digest,
            from: &from,
            to: &to,
            identity: &identity,
        })?;
    Ok(serde_json::to_value(outcome)?)
}

// ── Pinned principal records ─────────────────────────────────────────────

/// End the enrolled grant of every self-enrolled key the change just made no
/// longer belongs to the owner its grant records. Runs in the same operation
/// as the pin or unpin that moved the owner.
fn end_moved_enrolments(
    ctx: &HandlerContext<'_>,
) -> Result<crate::signer_grants::SignerGrantsEnded> {
    let operator_fp = operator_public(ctx)?.fingerprint().to_owned();
    let auth_dir = super::authorized_keys_dir(ctx.app_root);
    crate::signer_grants::end_moved_enrolments(
        ctx.app_root,
        &auth_dir,
        ctx.node,
        &operator_fp,
        ctx.request_digest,
    )
}

/// The head a principal record must have for `node.principal.pin` to pin it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalPinArguments {
    pub expected_head_digest: String,
}

impl PrincipalPinArguments {
    pub fn validate(&self) -> Result<()> {
        match lillux::Sha256Digest::parse(&self.expected_head_digest) {
            Ok(_) => Ok(()),
            Err(lillux::DigestParseError::Untagged) => bail!(
                "principal_head_untagged: pass the head as sha256:<hex>, the form the pin \
                 preview and `ryeos trust principal list` print"
            ),
            Err(error) => bail!("expected_head_digest: {error}"),
        }
    }
}

/// Which principal's pin `node.principal.unpin` withdraws, and why.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalUnpinArguments {
    /// `pid:v1:<hex>`.
    pub principal: String,
    pub reason: String,
}

impl PrincipalUnpinArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.principal
                .strip_prefix("pid:v1:")
                .is_some_and(is_digest),
            "principal is not a `pid:v1:` id"
        );
        ensure!(
            !self.reason.trim().is_empty()
                && self.reason.len() <= ryeos_engine::trust::MAX_PIN_REVOCATION_REASON_BYTES
                && !self.reason.contains('\0'),
            "a reason of 1 to 1024 bytes is required"
        );
        Ok(())
    }
}

/// The name a key state is reported under.
pub fn principal_key_state_name(state: ryeos_engine::trust::PrincipalKeyState) -> &'static str {
    use ryeos_engine::trust::PrincipalKeyState;
    match state {
        PrincipalKeyState::Active => "active",
        PrincipalKeyState::Retired => "retired",
        PrincipalKeyState::Revoked => "revoked",
    }
}

/// A principal record read from request input: bounded JSON, verified under
/// the row its owner takes on the node at `app_root`, as the pin write and
/// the pin read judge it.
pub fn parse_principal_record(
    bytes: &[u8],
    app_root: &std::path::Path,
) -> Result<(
    ryeos_engine::trust::PrincipalRecord,
    ryeos_engine::trust::VerifiedPrincipalRecord,
)> {
    let record: ryeos_engine::trust::PrincipalRecord = read_json(bytes, "principal record")?;
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .map_err(|error| anyhow::anyhow!("load the node key: {error}"))?;
    let facts = ryeos_engine::trust::PrincipalOwnerFacts::load(app_root, &node_key)
        .map_err(|error| anyhow::anyhow!("load the node's operator signers: {error}"))?;
    let verified = record.verify_owned(&facts)?;
    Ok((record, verified))
}

/// What pinning `verified` would change on the node at `app_root`: the pin
/// already in force for its principal, if any, compared with the new record.
pub fn principal_pin_plan(
    app_root: &Path,
    verified: &ryeos_engine::trust::VerifiedPrincipalRecord,
) -> Result<ryeos_engine::trust::PinReport> {
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .map_err(|error| anyhow::anyhow!("load the node key: {error}"))?;
    let pins = ryeos_engine::trust::load_principal_pins(app_root, &node_key)?;
    let old = pins
        .iter()
        .find(|entry| entry.principal == *verified.principal());
    Ok(ryeos_engine::trust::pin_report(
        old.map(|entry| &entry.record),
        verified,
    ))
}

pub(super) fn principal_pin(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: PrincipalPinArguments = ctx.arguments()?;
    arguments.validate()?;
    let (record, verified) = parse_principal_record(ctx.inputs.require("record")?, ctx.app_root)?;
    ensure!(
        verified.head_digest() == arguments.expected_head_digest,
        // The record's own head is not shown, so it is never copied into a
        // retried request as the expected head.
        "principal_pin_head_mismatch: the record's head is not the expected head {}; confirm \
         the head with the person whose record this is, out of band",
        arguments.expected_head_digest
    );
    let report = principal_pin_plan(ctx.app_root, &verified)?;
    let node_key = ryeos_engine::trust::load_node_verifying_key(ctx.app_root)
        .map_err(|error| anyhow::anyhow!("load the node key: {error}"))?;
    let previous = ryeos_engine::trust::load_principal_pins(ctx.app_root, &node_key)?
        .into_iter()
        .find(|entry| entry.principal == *verified.principal())
        .map(|entry| entry.record);
    ryeos_engine::trust::write_principal_pin(
        ctx.app_root,
        ctx.node.signing_key(),
        &record,
        ctx.request_digest,
    )?;
    let added: Vec<Value> = report
        .added_events
        .iter()
        .map(|event| {
            Ok(json!({
                "kind": serde_json::to_value(event.kind)?,
                "seq": event.seq,
                "subject": event.subject,
            }))
        })
        .collect::<Result<_>>()?;
    let keys: Vec<Value> = report
        .keys
        .iter()
        .map(|(fp, state)| json!({ "fp": fp, "state": principal_key_state_name(*state) }))
        .collect();
    let mut ended = end_pinned_stops(ctx, previous.as_ref(), &verified)?;
    let moved = end_moved_enrolments(ctx)?;
    ended.revoked.extend(moved.revoked);
    ended.operator_grant_ended |= moved.operator_grant_ended;
    let mut receipt = json!({
        "principal": verified.principal().to_string(),
        "head_seq": verified.head_seq(),
        "head_digest": verified.head_digest(),
        "added_events": added,
        "keys": keys,
    });
    if let (Some(receipt), Value::Object(grants)) = (receipt.as_object_mut(), ended.to_receipt()) {
        receipt.extend(grants);
    }
    Ok(receipt)
}

/// End the authorized-key grants of every key a freshly pinned record stops:
/// revoked keys as revoked, retired keys as retired. A key counts when the
/// previously pinned record did not already stop it the same way; a repeat of
/// the pinned head compares against nothing, so a rerun after an interrupted
/// pin ends any grant left standing. Grants already ended are skipped.
fn end_pinned_stops(
    ctx: &HandlerContext<'_>,
    previous: Option<&ryeos_engine::trust::VerifiedPrincipalRecord>,
    pinned: &ryeos_engine::trust::VerifiedPrincipalRecord,
) -> Result<crate::signer_grants::SignerGrantsEnded> {
    use ryeos_engine::trust::PrincipalKeyState;
    let previous = previous.filter(|old| old.head_digest() != pinned.head_digest());
    let state_before = |fp: &str| {
        previous.and_then(|old| old.keys().find(|(old_fp, _)| *old_fp == fp).map(|(_, s)| s))
    };
    let operator_fp = operator_public(ctx)?.fingerprint().to_owned();
    let auth_dir = super::authorized_keys_dir(ctx.app_root);
    let mut combined = crate::signer_grants::SignerGrantsEnded {
        revoked: Vec::new(),
        operator_grant_ended: false,
    };
    for (fp, state) in pinned.keys() {
        let stop = match state {
            PrincipalKeyState::Active => continue,
            PrincipalKeyState::Retired => crate::signer_grants::SignerStop::Retired,
            PrincipalKeyState::Revoked => crate::signer_grants::SignerStop::Revoked,
        };
        if state_before(fp) == Some(state) {
            continue;
        }
        let fingerprint = fp.strip_prefix("fp:").unwrap_or(fp);
        let ended = crate::signer_grants::end_signer_grants(
            &auth_dir,
            ctx.node,
            fingerprint,
            stop,
            &operator_fp,
            ctx.request_digest,
        )?;
        combined.revoked.extend(ended.revoked);
        combined.operator_grant_ended |= ended.operator_grant_ended;
    }
    Ok(combined)
}

pub(super) fn principal_unpin(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: PrincipalUnpinArguments = ctx.arguments()?;
    arguments.validate()?;
    let pin_id = ryeos_engine::trust::revoke_principal_pin(
        ctx.app_root,
        ctx.node.signing_key(),
        &arguments.principal,
        &arguments.reason,
        ctx.request_digest,
    )?;
    let moved = end_moved_enrolments(ctx)?;
    let mut receipt = json!({ "principal": arguments.principal, "pin_id": pin_id });
    if let (Some(fields), Value::Object(grants)) = (receipt.as_object_mut(), moved.to_receipt()) {
        fields.extend(grants);
    }
    Ok(receipt)
}

pub(super) fn remote_pin(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: RemotePinArguments = ctx.arguments()?;
    arguments.validate()?;
    ctx.host.pin_remote(super::host::RemotePin {
        app_root: ctx.app_root,
        state_lock: ctx.state_lock,
        node: ctx.node,
        name: &arguments.name,
        descriptor: ctx.inputs.require("descriptor")?,
    })
}

pub(super) fn registry_pin(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: RegistryPinArguments = ctx.arguments()?;
    arguments.validate()?;
    ctx.host.pin_registry(super::host::RegistryPinWrite {
        app_root: ctx.app_root,
        state_lock: ctx.state_lock,
        node: ctx.node,
        name: &arguments.name,
        url: &arguments.url,
        node_fingerprint: &arguments.node_fingerprint,
    })
}

pub(super) fn registry_unpin(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: RegistryUnpinArguments = ctx.arguments()?;
    arguments.validate()?;
    ctx.host.unpin_registry(super::host::RegistryUnpin {
        app_root: ctx.app_root,
        state_lock: ctx.state_lock,
        name: &arguments.name,
    })
}

pub(super) fn bundle_replace(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: BundleReplaceArguments = ctx.arguments()?;
    arguments.validate()?;
    let registration = ctx
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/bundles")
        .join(format!("{}.yaml", arguments.name));
    let registration_digest = || -> Result<Option<String>> {
        match std::fs::read(&registration) {
            Ok(bytes) => Ok(Some(format!("sha256:{}", lillux::sha256_hex(&bytes)))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error)
                .with_context(|| format!("read bundle registration {}", registration.display())),
        }
    };
    let before = registration_digest()?;
    let installer = super::bundle_admission::OfflineInstaller::of(ctx)?;
    let mut result = {
        ctx.host.replace_bundle(super::host::BundleReplace {
            app_root: ctx.app_root,
            state_lock: ctx.state_lock,
            node: ctx.node,
            name: &arguments.name,
            archive: ctx.inputs.require("archive")?,
            preserve_runtime_artifacts: arguments.preserve_runtime_artifacts,
            admission: installer.admission(),
        })?
    };
    // The registration digests before and after, so a receipt reader sees
    // what was replaced without re-deriving it.
    let after = registration_digest()?;
    if let Value::Object(map) = &mut result {
        map.insert("before_ref".to_owned(), json!(before));
        map.insert("after_ref".to_owned(), json!(after));
    }
    Ok(result)
}

// ── Bundle state homes ───────────────────────────────────────────────────

/// Export one namespace, or every namespace, of a bundle's state home as a
/// signed archive written to a path the operator names.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleStateExportArguments {
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Absolute path of the archive to create; it must not exist.
    pub output: String,
}

impl BundleStateExportArguments {
    pub fn validate(&self) -> Result<()> {
        validate_state_target(&self.bundle_id, self.namespace.as_deref())?;
        ensure!(
            Path::new(&self.output).is_absolute()
                && Path::new(&self.output).file_name().is_some()
                && !self.output.contains('\0'),
            "the export output must be an absolute path naming a new file"
        );
        Ok(())
    }
}

/// Install a signed archive's namespaces into the node's state homes.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleStateImportArguments {
    /// Namespaces of the archive the operator lets replace an existing,
    /// different namespace. Any other existing namespace refuses the import.
    #[serde(default)]
    pub replace_namespaces: Vec<String>,
}

impl BundleStateImportArguments {
    pub fn validate(&self) -> Result<()> {
        for namespace in &self.replace_namespaces {
            ryeos_bundle::runtime_authority::validate_state_home_segment(
                "replace namespace",
                namespace,
            )
            .map_err(anyhow::Error::msg)?;
        }
        Ok(())
    }
}

/// Delete one namespace, or a bundle's whole state home.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleStateRemoveArguments {
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

impl BundleStateRemoveArguments {
    pub fn validate(&self) -> Result<()> {
        validate_state_target(&self.bundle_id, self.namespace.as_deref())
    }
}

fn validate_state_target(bundle_id: &str, namespace: Option<&str>) -> Result<()> {
    ryeos_state::objects::validate_bundle_identifier("bundle_id", bundle_id)
        .map_err(|error| anyhow::anyhow!("{error:#}"))?;
    if let Some(namespace) = namespace {
        ryeos_bundle::runtime_authority::validate_state_home_segment("namespace", namespace)
            .map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

pub(super) fn bundle_state_export(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: BundleStateExportArguments = ctx.arguments()?;
    arguments.validate()?;
    let output = Path::new(&arguments.output);
    let parent = output
        .parent()
        .context("the export output has no parent directory")?;
    let name = output
        .file_name()
        .context("the export output names no file")?;
    let directory = lillux::PinnedDirectory::open(parent)?.with_context(|| {
        format!(
            "the export output directory {} does not exist",
            parent.display()
        )
    })?;
    if directory.entry_no_follow(name)?.is_some() {
        // A node that died after writing the archive and before the receipt
        // finds its own archive here: the same bundle, signed by this node.
        let existing = lillux::read_regular_file_bounded_no_follow(
            output,
            ryeos_app::bundle_state_transfer::MAX_ARCHIVE_BYTES,
        )
        .with_context(|| {
            format!(
                "{} already exists and is not a readable archive",
                output.display()
            )
        })?;
        let parsed = ryeos_app::bundle_state_transfer::parse_archive(&existing)?;
        parsed.manifest.verify(ctx.node.verifying_key())?;
        ensure!(
            parsed.manifest.bundle_id == arguments.bundle_id,
            "{} already exists and holds another bundle's state; export to a new path",
            output.display()
        );
        return Ok(json!({
            "bundle_id": parsed.manifest.bundle_id,
            "namespaces": parsed.manifest.namespaces.iter().map(|ns| ns.name.clone()).collect::<Vec<_>>(),
            "files": parsed.files.len(),
            "archive_sha256": lillux::sha256_hex(&existing),
            "output": arguments.output,
            "already_exported": true,
        }));
    }
    let (archive, summary) = ryeos_app::bundle_state_transfer::export_archive(
        ctx.app_root,
        ctx.node,
        &arguments.bundle_id,
        arguments.namespace.as_deref(),
    )?;
    let mut file = directory
        .open_regular_create(name, true, true, 0o600)
        .with_context(|| {
            format!(
                "create the archive {}; it must not already exist",
                output.display()
            )
        })?;
    std::io::Write::write_all(&mut file, &archive)?;
    file.sync_all()?;
    Ok(json!({
        "bundle_id": summary.bundle_id,
        "namespaces": summary.namespaces,
        "files": summary.files,
        "bytes": summary.bytes,
        "archive_sha256": summary.archive_sha256,
        "output": arguments.output,
    }))
}

/// Write a signed backup of the node's credentials, sealed to an operator-held
/// recovery key.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialBackupArguments {
    /// The recovery key's public half (`x25519-public:<base64>`).
    pub recipient: String,
    /// Absolute path of the backup to create, outside the app root; it must
    /// not exist.
    pub output: String,
}

impl CredentialBackupArguments {
    pub fn validate(&self) -> Result<()> {
        lillux::vault::decode_public_key(&self.recipient)
            .context("the recovery recipient is not an x25519 public key")?;
        ensure!(
            Path::new(&self.output).is_absolute()
                && Path::new(&self.output).file_name().is_some()
                && !self.output.contains('\0'),
            "the backup output must be an absolute path naming a new file"
        );
        Ok(())
    }
}

/// True when `path`, resolved through its existing parent, lies inside
/// `app_root`.
pub fn path_is_inside_app_root(path: &Path, app_root: &Path) -> Result<bool> {
    let parent = path.parent().context("the path has no parent directory")?;
    let parent = std::fs::canonicalize(parent)
        .with_context(|| format!("the directory {} does not exist", parent.display()))?;
    let app_root = std::fs::canonicalize(app_root)
        .with_context(|| format!("resolve the app root {}", app_root.display()))?;
    Ok(parent.starts_with(&app_root))
}

pub(super) fn credential_backup(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: CredentialBackupArguments = ctx.arguments()?;
    arguments.validate()?;
    let recipient = lillux::vault::decode_public_key(&arguments.recipient)?;
    let output = Path::new(&arguments.output);
    ensure!(
        !path_is_inside_app_root(output, ctx.app_root)?,
        "credential_backup_output_inside_app_root: write the backup outside the node's app root"
    );
    let parent = output
        .parent()
        .context("the backup output has no parent directory")?;
    let name = output
        .file_name()
        .context("the backup output names no file")?;
    let directory = lillux::PinnedDirectory::open(parent)?.with_context(|| {
        format!(
            "the backup output directory {} does not exist",
            parent.display()
        )
    })?;
    if directory.entry_no_follow(name)?.is_some() {
        // A node that died after writing the backup and before the receipt
        // finds its own backup here: signed by this node, to this recipient.
        let existing = lillux::read_regular_file_bounded_no_follow(
            output,
            ryeos_app::credential_backup::MAX_BACKUP_BYTES,
        )
        .with_context(|| {
            format!(
                "{} already exists and is not a readable backup",
                output.display()
            )
        })?;
        let parsed = ryeos_app::credential_backup::parse_backup(&existing)?;
        parsed.verify_signed_by(ctx.node.verifying_key())?;
        ensure!(
            parsed.manifest.recovery_recipient == arguments.recipient,
            "{} already exists and is sealed to another recovery key; back up to a new path",
            output.display()
        );
        return Ok(json!({
            "source_node": parsed.manifest.source_node,
            "created_at": parsed.manifest.created_at,
            "absent_keys": parsed.manifest.absent_keys,
            "files": parsed.manifest.files.len(),
            "backup_sha256": lillux::sha256_hex(&existing),
            "output": arguments.output,
            "already_written": true,
        }));
    }
    let (backup, summary) =
        ryeos_app::credential_backup::create_backup(ctx.app_root, ctx.node, &recipient)?;
    let mut file = directory
        .open_regular_create(name, true, true, 0o600)
        .with_context(|| {
            format!(
                "create the backup {}; it must not already exist",
                output.display()
            )
        })?;
    std::io::Write::write_all(&mut file, &backup)?;
    file.sync_all()?;
    directory.sync()?;
    Ok(json!({
        "source_node": summary.source_node,
        "created_at": summary.created_at,
        "plain_files": summary.plain_files,
        "sealed_files": summary.sealed_files,
        "absent_keys": summary.absent_keys,
        "backup_sha256": summary.backup_sha256,
        "output": arguments.output,
    }))
}

pub(super) fn bundle_state_import(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: BundleStateImportArguments = ctx.arguments()?;
    arguments.validate()?;
    let archive = ctx.inputs.require("archive")?;
    let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(ctx.app_root)
        .context("load the node trust registry")?;
    let own_fingerprint = ctx.node.principal_id();
    let own_key = ctx.node.verifying_key().clone();
    let signer_key = |signer: &str| -> Option<lillux::crypto::PublicKey> {
        if signer == own_fingerprint {
            return Some(own_key.clone());
        }
        trust_store
            .get(signer.strip_prefix("fp:").unwrap_or(signer))
            .map(|trusted| trusted.verifying_key.clone())
    };
    let bootstrap = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root: ctx.app_root,
        trust_store: &trust_store,
    };
    let installed = bootstrap
        .load_bundle_section()
        .context("load the node's bundle registrations")?;
    let namespace_backed = |bundle_id: &str, namespace: &str| -> std::result::Result<(), String> {
        let record = installed
            .iter()
            .find(|record| record.name == bundle_id)
            .ok_or_else(|| format!("bundle `{bundle_id}` is not installed on this node"))?;
        let manifest = ryeos_bundle::manifest::load_verified_manifest(
            &record.path.join(ryeos_engine::AI_DIR),
            bundle_id,
            &trust_store,
        )
        .map_err(|error| format!("its manifest does not verify: {error:#}"))?
        .manifest;
        let decl = manifest
            .runtime_authority
            .state_home
            .as_ref()
            .ok_or_else(|| {
                "its signed manifest declares no `runtime_authority.state_home`".to_owned()
            })?;
        if decl.namespaces.backs(namespace) {
            Ok(())
        } else {
            Err(format!(
                "its signed manifest does not declare state namespace `{namespace}`"
            ))
        }
    };
    let summary = ryeos_app::bundle_state_transfer::import_archive(
        ctx.app_root,
        ctx.node,
        archive,
        &ryeos_app::bundle_state_transfer::ImportPolicy {
            signer_key: &signer_key,
            namespace_backed: &namespace_backed,
            replace: &arguments.replace_namespaces,
        },
    )?;
    Ok(json!({
        "bundle_id": summary.bundle_id,
        "created": summary.created,
        "replaced": summary.replaced,
        "unchanged": summary.unchanged,
        "files": summary.files,
    }))
}

/// Receipt first: the receipt lists one digest, the sha256 of the canonical
/// listing of every file the removal will delete, so the receipt names exactly
/// what was discarded before anything is.
pub(super) fn bundle_state_remove_prepare(ctx: &HandlerContext<'_>) -> Result<Prepared> {
    let arguments: BundleStateRemoveArguments = ctx.arguments()?;
    arguments.validate()?;
    let digest = ryeos_app::bundle_state_transfer::listing_digest(
        ctx.app_root,
        ctx.node,
        &arguments.bundle_id,
        arguments.namespace.as_deref(),
    )?;
    Ok(Prepared::discarding(vec![digest]))
}

pub(super) fn bundle_state_remove_effect(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: BundleStateRemoveArguments = ctx.arguments()?;
    arguments.validate()?;
    let summary = ryeos_app::bundle_state_transfer::remove_state(
        ctx.app_root,
        ctx.node,
        &arguments.bundle_id,
        arguments.namespace.as_deref(),
    )?;
    Ok(json!({
        "bundle_id": summary.bundle_id,
        "namespaces": summary.namespaces,
        "bundle_home_removed": summary.bundle_home_removed,
    }))
}

// ── Authorization reset ──────────────────────────────────────────────────

/// Grants a receipt can list; a node with more refuses the reset rather than
/// write a receipt it cannot hold.
const MAX_DISCARDED_GRANTS: usize = 1024;
const MAX_GRANT_BYTES: u64 = 1024 * 1024;

pub(super) fn authorization_reset_prepare(ctx: &HandlerContext<'_>) -> Result<Prepared> {
    let _: EmptyArguments = ctx.arguments()?;
    let directory = super::envelope::authorized_keys_dir(ctx.app_root);
    let mut digests = Vec::new();
    if let Some(pinned) = lillux::PinnedDirectory::open(&directory)? {
        let mut entries = pinned.entries_no_follow()?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        ensure!(
            entries.len() <= MAX_DISCARDED_GRANTS,
            "the authorized-key namespace holds more than {MAX_DISCARDED_GRANTS} entries"
        );
        for entry in entries {
            let digest = match entry.entry_type {
                lillux::PinnedEntryType::Regular => {
                    let file = pinned
                        .open_regular(&entry.name, false)?
                        .context("grant vanished while the reset listed it")?;
                    lillux::sha256_hex(&lillux::read_open_regular_file_bounded(
                        file,
                        MAX_GRANT_BYTES,
                    )?)
                }
                _ => lillux::sha256_hex(
                    format!("non-regular:{}", entry.name.to_string_lossy()).as_bytes(),
                ),
            };
            digests.push(digest);
        }
    }
    // The operator must be known before the receipt promises the swap.
    operator_public(ctx)?;
    Ok(Prepared::discarding(digests))
}

pub(super) fn authorization_reset_effect(ctx: &HandlerContext<'_>) -> Result<Value> {
    let node = ctx.node;
    let operator =
        operator_public(ctx).context("load operator identity for authorization reset")?;
    let authorized_keys_dir = super::envelope::authorized_keys_dir(ctx.app_root);
    let parent = authorized_keys_dir
        .parent()
        .ok_or_else(|| anyhow::anyhow!("authorized-key namespace has no parent directory"))?;
    std::fs::create_dir_all(parent)?;
    if let Some(entry_type) = lillux::inspect_optional_entry_no_follow(&authorized_keys_dir)? {
        ensure!(
            entry_type == lillux::PinnedEntryType::Directory,
            "authorized-key namespace is not a regular directory: {}",
            authorized_keys_dir.display()
        );
    }
    // The staging name is this operation's own. A staging tree left by a run
    // that died is removed: the state lock is held, so nothing else is using it.
    let staging = parent.join(".authorized_keys.offline-reset");
    if lillux::inspect_optional_entry_no_follow(&staging)?.is_some() {
        lillux::remove_dir_all_durable(&staging)
            .context("remove authorization reset staging left by an interrupted run")?;
    }
    std::fs::create_dir(&staging)?;
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(ctx.app_root)
        .map_err(|error| anyhow::anyhow!("load the node signer registry: {error}"))?;
    // The operator is admitted again as a first holder: the full role and
    // the offline operations, under the genesis custody rule, with its key's
    // custody stated on the grant as the node finds it, its genesis or its
    // pinned record states it.
    let node_identity = ryeos_node_runtime::identity::identity_of_key(&trust, node.fingerprint())?;
    let (custody, _) = ryeos_node_runtime::condition::key_custody(
        ctx.app_root,
        node.fingerprint(),
        &trust,
        operator.fingerprint(),
        None,
    )
    .with_context(|| {
        format!(
            "reset_custody_unknown: where the operator key {} is held is neither found by \
             the node nor stated by its genesis or a pinned record",
            operator.fingerprint()
        )
    })?;
    ensure!(
        custody != ryeos_node_runtime::condition::KeyCustody::Unknown,
        "reset_custody_unknown: the operator key {} is stated as held differently by the \
         node's records",
        operator.fingerprint()
    );
    // The role is the one genesis gave its first holders, and the custody
    // rule is the one that role's installed item names now.
    let genesis = ryeos_node_runtime::node_genesis::read_node_genesis(
        ctx.app_root,
        &node.signing_key().public_key(),
    )?
    .context(
        "reset_genesis_missing: this node has no genesis record, so the role its first \
         holder takes is unknown; set the node up again",
    )?;
    let role = &genesis
        .holders
        .first()
        .context("reset_genesis_missing: the node's genesis names no holder")?
        .role;
    let rule = crate::init::genesis::first_holder_custody_rule(
        &crate::init::genesis::read_installed_role(ctx.app_root, role)?,
    )?;
    crate::init::genesis::write_genesis_grant(
        &staging,
        operator.verifying_key(),
        &crate::init::genesis::first_holder_content(
            &ryeos_node_runtime::identity::identity_of_key(&trust, operator.fingerprint())?,
            role,
            rule.as_ref(),
        ),
        Some(custody),
        &node_identity,
        node.signing_key(),
        &lillux::time::iso8601_now(),
        // The operator asked for this reset through the signed offline
        // request whose digest the receipt records.
        Some((ctx.request.signer_fingerprint.as_str(), ctx.request_digest)),
    )?;
    // The act applier puts the new namespace in place in one exchange, so
    // the live namespace is whole at every instant, and logs the reset.
    let relative = |path: &Path| {
        path.strip_prefix(ctx.app_root)
            .map(Path::to_path_buf)
            .context("the authorized-key namespace is under the app root")
    };
    let target = relative(&authorized_keys_dir)?;
    super::act::apply(
        ctx,
        ryeos_node_runtime::act_applier::Act {
            kind: "authorization_reset".to_owned(),
            actor: super::act::identity_of(ctx, &ctx.request.signer_fingerprint)?,
            subject: Some(ryeos_node_runtime::identity::identity_of_key(
                &trust,
                operator.fingerprint(),
            )?),
            act: json!({
                "reset": "offline",
                "operation": ctx.request.operation,
                "key": format!("fp:{}", operator.fingerprint()),
                "request_digest": ctx.request_digest,
            }),
            writes: vec![ryeos_node_runtime::act_applier::FileWrite::tree(
                target.clone(),
                relative(&staging)?,
                ryeos_node_runtime::act_applier::tree_digest(&authorized_keys_dir)?,
            )],
        },
    )?;
    Ok(json!({
        "operator_fingerprint": operator.fingerprint(),
        "authorized_keys_dir": authorized_keys_dir,
    }))
}

/// Revoke one authorized-key grant, and by default every grant it granted,
/// leaving node-signed tombstones.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationRevokeArguments {
    /// Fingerprint (64 lowercase hex) of the grant to revoke.
    pub fingerprint: String,
    /// Why the grant is revoked, recorded in its tombstone.
    pub reason: String,
    /// Revoke only the named grant, not the grants it granted.
    #[serde(default)]
    pub keep_delegates: bool,
}

impl AuthorizationRevokeArguments {
    pub fn validate(&self) -> Result<()> {
        if let Some(reason) = fingerprint_refusal(&self.fingerprint) {
            bail!("the fingerprint must be a lowercase SHA-256 digest: {reason}");
        }
        let reason = self.reason.trim();
        ensure!(
            !reason.is_empty()
                && reason.len()
                    <= ryeos_node_runtime::grant_revocation::MAX_REVOCATION_REASON_BYTES,
            "grant_revocation_reason_invalid: a revocation needs a reason of 1 to {} bytes",
            ryeos_node_runtime::grant_revocation::MAX_REVOCATION_REASON_BYTES
        );
        Ok(())
    }
}

fn revocation_plan(
    ctx: &HandlerContext<'_>,
    arguments: &AuthorizationRevokeArguments,
) -> Result<Vec<ryeos_node_runtime::identity::PlannedRevocation>> {
    let operator = operator_public(ctx)
        .context("load operator identity to protect its grant from a cascade")?;
    let auth_dir = super::envelope::authorized_keys_dir(ctx.app_root);
    ryeos_node_runtime::identity::plan_revocation_cascade(
        &auth_dir,
        &arguments.fingerprint,
        arguments.keep_delegates,
        &[operator.fingerprint().to_owned()],
        ctx.node,
    )
}

pub(super) fn authorization_revoke_prepare(ctx: &HandlerContext<'_>) -> Result<Prepared> {
    let arguments: AuthorizationRevokeArguments = ctx.arguments()?;
    arguments.validate()?;
    let plan = revocation_plan(ctx, &arguments)?;
    if plan[0].grant_digest.is_none() {
        // Nothing on disk for the target: a rerun of a finished revocation
        // is fine, an unknown fingerprint is refused before any receipt.
        let known = ryeos_node_runtime::grant_revocation::inspect_tombstones(
            &ryeos_node_runtime::grant_revocation::revocations_dir(
                &super::envelope::authorized_keys_dir(ctx.app_root),
            ),
            ctx.node,
        )?
        .into_iter()
        .any(|entry| {
            matches!(
                entry.state,
                ryeos_node_runtime::grant_revocation::TombstoneState::Sound(ref tombstone)
                    if tombstone.fingerprint == arguments.fingerprint
            )
        });
        if !known {
            let error = ryeos_node_runtime::identity::AuthorizedKeyRevokeError::NotFound {
                fingerprint: arguments.fingerprint.clone(),
            };
            anyhow::bail!("{}: {error}", error.code());
        }
    }
    Ok(Prepared::discarding(
        plan.into_iter()
            .filter_map(|step| step.grant_digest)
            .collect(),
    ))
}

pub(super) fn authorization_revoke_effect(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: AuthorizationRevokeArguments = ctx.arguments()?;
    arguments.validate()?;
    let operator = operator_public(ctx)
        .context("load operator identity to protect its grant from a cascade")?;
    let keys_dir = super::envelope::authorized_keys_dir(ctx.app_root);
    let planned = ryeos_node_runtime::identity::plan_revocation_withdrawals(
        &keys_dir,
        &arguments.fingerprint,
        &arguments.reason,
        &ctx.request.signer_fingerprint,
        arguments.keep_delegates,
        &[operator.fingerprint().to_owned()],
        ctx.node,
    )
    .map_err(|error| {
        match error.downcast_ref::<ryeos_node_runtime::identity::AuthorizedKeyRevokeError>() {
            Some(refusal) => anyhow::anyhow!("{}: {refusal}", refusal.code()),
            None => error,
        }
    })?;
    // Each withdrawal is one act, written by the act applier with its log
    // entry: the tombstone first, so the grant is refused from then on,
    // then the grant file's removal. A withdrawal already finished writes
    // nothing.
    let actor = super::act::identity_of(ctx, &ctx.request.signer_fingerprint)?;
    let relative = |path: &std::path::Path| {
        path.strip_prefix(ctx.app_root)
            .map(std::path::Path::to_path_buf)
            .context("the grant directory is under the app root")
    };
    let mut acts = Vec::new();
    for withdrawal in &planned {
        let mut writes = Vec::new();
        if let Some(tombstone) = &withdrawal.tombstone {
            writes.push(ryeos_node_runtime::act_applier::FileWrite::put(
                relative(&tombstone.path)?,
                tombstone.signed.clone(),
                None,
            ));
        }
        if let Some((path, digest)) = &withdrawal.grant_file {
            writes.push(ryeos_node_runtime::act_applier::FileWrite::remove(
                relative(path)?,
                digest.clone(),
            ));
        }
        if writes.is_empty() {
            continue;
        }
        let receipt = &withdrawal.receipt;
        acts.push(ryeos_node_runtime::act_applier::Act {
            kind: ryeos_node_runtime::act_applier::GRANT_WITHDRAW_KIND.to_owned(),
            actor: actor.clone(),
            subject: super::act::identity_of(ctx, &receipt.fingerprint).ok(),
            act: json!({
                "withdraw": "offline",
                "operation": ctx.request.operation,
                "key": format!("fp:{}", receipt.fingerprint),
                "grant_digest": receipt.grant_digest,
                "cascaded_from": receipt.cascaded_from.as_ref().map(|fp| format!("fp:{fp}")),
                "request_digest": ctx.request_digest,
            }),
            writes,
        });
    }
    super::act::apply_each(ctx, acts)?;
    Ok(json!({
        "revoked": planned.iter().map(|withdrawal| {
            let grant = &withdrawal.receipt;
            json!({
                "fingerprint": grant.fingerprint,
                "grant_digest": grant.grant_digest,
                "revoked_at": grant.revoked_at,
                "reason": grant.reason,
                "already_revoked": grant.already_revoked,
                "cascaded_from": grant.cascaded_from,
            })
        }).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offline_operation::contract::{REQUEST_SCHEMA, RequestBody, SignedRequest};
    use crate::offline_operation::host::BareHost;
    use crate::offline_operation::table::VerifiedInputs;
    use ryeos_engine::roots::RuntimeRoot;
    use ryeos_node_runtime::identity::NodeIdentity;
    use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};

    #[test]
    fn operator_typed_uppercase_fingerprints_are_refused_with_the_lowercased_fix() {
        let upper = "AB".repeat(32);
        let lower = upper.to_ascii_lowercase();
        let pin = RegistryPinArguments {
            name: "main".into(),
            url: "https://registry.example".into(),
            node_fingerprint: format!("fp:{upper}"),
        };
        let revoke = AuthorizationRevokeArguments {
            fingerprint: upper.clone(),
            reason: "retired".into(),
            keep_delegates: false,
        };
        for error in [
            pin.validate().unwrap_err().to_string(),
            revoke.validate().unwrap_err().to_string(),
        ] {
            assert!(error.contains("64 lowercase hex"), "{error}");
            assert!(error.contains(&format!("did you mean {lower}?")), "{error}");
        }
    }

    #[test]
    fn a_policy_apply_admits_an_import_root_declared_after_init() {
        let tmp = tempfile::tempdir().unwrap();
        let app_root = tmp.path().join("app");
        let imports = tmp.path().join("imports");
        std::fs::create_dir_all(&app_root).unwrap();
        std::fs::create_dir_all(&imports).unwrap();
        let body: Value = serde_yaml::from_str(&format!(
            r#"
schema: {}
roots: {{}}
declared_roots:
  release-imports:
    path: {}
limits:
  max_depth: 11
  max_entries: 65536
  max_file_bytes: 1503300328
  max_total_bytes: 2147483648
  store_budget_bytes: 4294967296
  minimum_free_bytes: 2147483648
content_tier:
  max_entries: 10000
  max_file_bytes: 33554432
  max_total_bytes: 268435456
  max_manifest_bytes: 1048576
managed_activation:
  enabled: false
"#,
            ryeos_node_runtime::node_policy::sections::external_content::EXTERNAL_CONTENT_POLICY_SCHEMA,
            imports.display()
        ))
        .unwrap();
        let admitted = admit_policy_input_roots(&app_root, "external_content", body.clone())
            .expect("declared root admitted");
        let root = &admitted["roots"]["release-imports"];
        assert_eq!(root["path"], json!(imports.display().to_string()));
        assert!(root.get("root_identity").is_some(), "{admitted}");
        // Re-applying the admitted body is stable, so the prospective and the
        // applied generation digests agree.
        assert_eq!(
            admit_policy_input_roots(&app_root, "external_content", admitted.clone()).unwrap(),
            admitted
        );
        // Other sections pass through untouched.
        assert_eq!(
            admit_policy_input_roots(&app_root, "host_access", body.clone()).unwrap(),
            body
        );
    }

    #[test]
    fn a_snapshot_compose_names_one_source_of_provider_facts() {
        let arguments = |binding: Option<&str>, backend: bool, account: bool, owner: bool| {
            SnapshotComposeArguments {
                id: "producer".into(),
                binding: binding.map(str::to_owned),
                backend: backend.then(|| "test-backend".to_owned()),
                account: account.then(|| "acct".to_owned()),
                owner_id: owner.then(|| "usr-1".to_owned()),
                sandbox_group_id: "sbg-1".into(),
                region: "oregon".into(),
                source_plan: "standard".into(),
                contact_timeout_seconds: None,
                maximum_bootstrap_lifetime_seconds: None,
                maximum_upload_bytes: None,
            }
        };
        let none = BTreeMap::new();
        let roots = BTreeMap::from([("tls_roots".to_owned(), "f".repeat(64))]);
        assert!(
            arguments(Some("operator"), false, false, false)
                .validate(&none)
                .is_ok()
        );
        assert!(arguments(None, true, true, true).validate(&roots).is_ok());
        let mixed = [
            arguments(Some("operator"), true, false, false).validate(&none),
            arguments(Some("operator"), false, false, false).validate(&roots),
        ];
        for refused in mixed {
            assert!(format!("{:#}", refused.unwrap_err()).contains("do not state them beside it"));
        }
        let incomplete = [
            arguments(None, true, true, true).validate(&none),
            arguments(None, true, true, false).validate(&roots),
            arguments(None, false, false, false).validate(&none),
        ];
        for refused in incomplete {
            assert!(format!("{:#}", refused.unwrap_err()).contains("must all be stated"));
        }
    }

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|p| p.join("bundles").is_dir())
            .expect("workspace root with bundles/ directory")
            .to_path_buf()
    }

    #[test]
    fn recompose_operation_is_idempotent_on_replay() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().to_path_buf();
        let node =
            NodeIdentity::create(&RuntimeRoot::new(state.clone()).node_signing_key_path()).unwrap();
        let lock = StateLock::acquire(&default_lock_path(&state)).unwrap();
        let request = |bindings: serde_json::Value| RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: node.fingerprint().to_owned(),
            signer_fingerprint: "b".repeat(64),
            signer_grant_digest: None,
            signer_origin_site_id: None,
            operation: "node.external-execution.recompose".to_owned(),
            arguments: json!({ "bindings": bindings }),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition: BTreeMap::new(),
            issued_at: "2026-11-13T00:00:00Z".to_owned(),
            not_after: "2026-11-13T01:00:00Z".to_owned(),
        };
        let inputs = VerifiedInputs::new(BTreeMap::new());
        let run = |request: &RequestBody| {
            recompose(&HandlerContext {
                app_root: &state,
                state_lock: &lock,
                request,
                signed: &SignedRequest {
                    body: request.clone(),
                    signature: String::new(),
                },
                request_digest: &"c".repeat(64),
                inputs: &inputs,
                host: &BareHost,
                node: &node,
                arrived_local: false,
                receipt: None,
            })
        };
        // A node whose bindings already match its bundles: the effect and its
        // replay both publish nothing and report the same.
        let all = request(json!([]));
        let first = run(&all).expect("first application");
        let replay = run(&all).expect("replay after the crash");
        assert_eq!(first, replay);
        assert_eq!(first["recomposed"], json!([]));
        // A named binding that is not installed is refused, typed, every time.
        let absent = request(json!(["runtime_snapshot_production/render-snapshot"]));
        for _ in 0..2 {
            let error = run(&absent).unwrap_err();
            let refusal = error
                .downcast_ref::<ryeos_app::node_config::recompose::RecomposeRefusal>()
                .unwrap_or_else(|| panic!("typed refusal: {error:#}"));
            assert_eq!(
                refusal.code,
                ryeos_app::node_config::recompose::RECOMPOSE_BINDING_NOT_INSTALLED
            );
        }
        assert!(
            serde_json::from_value::<RecomposeArguments>(json!({"bindings": ["bundles/core"]}))
                .is_err()
        );
    }

    #[test]
    fn retire_arguments_name_one_binding_section_and_id() {
        let named = json!({"binding": "external_execution/w9"});
        assert!(serde_json::from_value::<RetireArguments>(named).is_ok());
        for refused in [
            json!({"binding": "bundles/core"}),
            json!({"binding": "w9"}),
            json!({"binding": "external_execution/../x"}),
            json!({"binding": "external_execution/w9", "extra": 1}),
            json!({}),
        ] {
            assert!(serde_json::from_value::<RetireArguments>(refused).is_err());
        }
    }

    #[test]
    fn a_qualification_compose_without_a_launch_shape_is_refused_naming_the_input() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().to_path_buf();
        let node =
            NodeIdentity::create(&RuntimeRoot::new(state.clone()).node_signing_key_path()).unwrap();
        let lock = StateLock::acquire(&default_lock_path(&state)).unwrap();
        let request = RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: node.fingerprint().to_owned(),
            signer_fingerprint: "b".repeat(64),
            signer_grant_digest: None,
            signer_origin_site_id: None,
            operation: "node.external-execution.snapshot-qualification-compose".to_owned(),
            arguments: json!({
                "id": "qualifier",
                "snapshot_binding": "producer",
                "verifier": "3".repeat(64),
            }),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition: BTreeMap::new(),
            issued_at: "2026-11-13T00:00:00Z".to_owned(),
            not_after: "2026-11-13T01:00:00Z".to_owned(),
        };
        let inputs = VerifiedInputs::new(BTreeMap::from([(
            "provider_spec".to_owned(),
            br#"{"schema":1}"#.to_vec(),
        )]));
        let error = snapshot_qualification_compose(&HandlerContext {
            app_root: &state,
            state_lock: &lock,
            request: &request,
            signed: &SignedRequest {
                body: request.clone(),
                signature: String::new(),
            },
            request_digest: &"c".repeat(64),
            inputs: &inputs,
            host: &BareHost,
            node: &node,
            arrived_local: false,
            receipt: None,
        })
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("input `launch_shape` is absent"),
            "{error:#}"
        );
        let spec =
            super::super::table::lookup("node.external-execution.snapshot-qualification-compose")
                .unwrap();
        assert!(spec.slot("launch_shape").is_some_and(|slot| slot.required));
    }

    #[test]
    fn a_caller_roles_apply_naming_a_role_the_node_lacks_is_refused_with_nothing_written() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        crate::init::run_init(&crate::InitOptions {
            app_root: state.clone(),
            bind: None,
            uds_path: None,
            source_dir: workspace_root().join("bundles"),
            trust_files: vec![workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml")],
            node_profile: Some("core".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: Some(
                crate::SubstrateIdentity::new(
                    format!("sha256:{}", "1".repeat(64)),
                    1,
                    Some("core".to_owned()),
                    Some("local".to_owned()),
                )
                .unwrap(),
            ),
            replace_node_policy_generation: false,
            policy_carry: Default::default(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        })
        .expect("initial generation");
        let policies = ryeos_node_runtime::node_policy::generation::policy_directory(&state);
        let before = ryeos_node_runtime::act_applier::tree_digest(&policies).unwrap();
        let body = |no_key: &str| {
            format!(
                "schema: 1\nno_key: {no_key}\nunknown_key:\n  token: null\n  listed: null\n  open: null\n"
            )
            .into_bytes()
        };
        // The core profile installs no UI, so the UI's no-key role is one this
        // node lacks, as is a role no bundle ships.
        for missing in ["no-key-ui", "no-such-role"] {
            let refusal = format!(
                "{:#}",
                prospective_policy_apply_digest(&state, "caller_roles", &body(missing))
                    .unwrap_err()
            );
            assert!(
                refusal.contains("caller_role_unknown") && refusal.contains(missing),
                "{refusal}"
            );
        }
        prospective_policy_apply_digest(&state, "caller_roles", &body("no-key"))
            .expect("a role the node installs is accepted");
        assert_eq!(
            ryeos_node_runtime::act_applier::tree_digest(&policies).unwrap(),
            before,
            "nothing is written"
        );
    }

    #[test]
    fn a_policy_apply_rerun_after_a_crash_reproduces_the_pinned_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        crate::init::run_init(&crate::InitOptions {
            app_root: state.clone(),
            bind: None,
            uds_path: None,
            source_dir: workspace_root().join("bundles"),
            trust_files: vec![workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml")],
            node_profile: Some("standard".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: Some(
                crate::SubstrateIdentity::new(
                    lillux::Sha256Digest::from_bare_hex(&"1".repeat(64))
                        .unwrap()
                        .to_string(),
                    1,
                    Some("standard".to_owned()),
                    Some("local".to_owned()),
                )
                .unwrap(),
            ),
            replace_node_policy_generation: false,
            policy_carry: Default::default(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        })
        .expect("initial generation");
        let policy = b"schema: 2\npatterns:\n  - \"*.trace\"\n".to_vec();
        let pinned = prospective_policy_apply_digest(&state, "ingest_ignore", &policy).unwrap();
        let node =
            NodeIdentity::load(&RuntimeRoot::new(state.clone()).node_signing_key_path()).unwrap();
        let lock = StateLock::acquire(&default_lock_path(&state)).unwrap();
        // The node's operator signs, holding its genesis grant for the
        // operation, on the operator socket.
        let operator =
            ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(&state).unwrap();
        let request = RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: node.fingerprint().to_owned(),
            signer_fingerprint: operator.fingerprint().to_owned(),
            signer_grant_digest: None,
            signer_origin_site_id: None,
            operation: "node.policy-apply".to_owned(),
            arguments: json!({ "section": "ingest_ignore" }),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::from([("policy_generation".to_owned(), pinned.clone())]),
            precondition: BTreeMap::new(),
            issued_at: "2026-10-28T00:00:00Z".to_owned(),
            not_after: "2026-10-28T01:00:00Z".to_owned(),
        };
        let operator_key = lillux::crypto::load_signing_key(
            &RuntimeRoot::new(state.clone()).operator_signing_key_path(),
        )
        .unwrap();
        let signed = SignedRequest::sign(request.clone(), &operator_key).unwrap();
        let inputs = VerifiedInputs::new(BTreeMap::from([("policy".to_owned(), policy)]));
        let context = HandlerContext {
            app_root: &state,
            state_lock: &lock,
            request: &request,
            signed: &signed,
            request_digest: &"c".repeat(64),
            inputs: &inputs,
            host: &BareHost,
            node: &node,
            arrived_local: true,
            receipt: None,
        };
        let logged = || {
            ryeos_node_runtime::authority_log::AuthorityLog::open_read(&state, node.verifying_key())
                .unwrap()
                .entries()
                .iter()
                .filter(|entry| entry.envelope.kind == "policy_change")
                .count()
        };
        policy_apply(&context).expect("first application");
        assert_eq!(logged(), 1, "the change is one logged act");
        let first = crate::verify_init_completion(&state).unwrap().unwrap();
        assert_eq!(first.policy_generation_digest, pinned);
        // The node died before the receipt: the very same request runs again.
        policy_apply(&context).expect("rerun after the crash");
        let second = crate::verify_init_completion(&state).unwrap().unwrap();
        assert_eq!(second.policy_generation_digest, pinned);
        assert_eq!(logged(), 2, "the rerun is logged again");
    }
}
