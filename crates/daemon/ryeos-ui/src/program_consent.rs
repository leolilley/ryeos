//! A visitor's consent to a program, and the document it consents to.
//!
//! A program is a bundle whose UI is not signed by a publisher the node's
//! policy lists. Its own-bundle executing affordances and input route compile
//! tagged as needing the visitor's consent; every act through them is judged
//! here against a signed record kept in the visitor's own principal space.
//!
//! Two digests are bound by a record, and a change to either asks again:
//!
//! * the **consent digest**: the canonical-JSON digest of the
//!   [`ProgramConsentDocument`] the daemon builds from the bundle's verified
//!   manifest and the bundle's signed services, views and Surfaces in the
//!   current generation, and
//! * the **manifest digest**: the verified manifest's body digest.
//!
//! The record names the bundle by name and by its verified publisher
//! fingerprint, so a bundle of the same name from another publisher never
//! inherits the consent, and it names this node, so it is good here only. It
//! is signed by the principal's own key under a signing domain of its own:
//! the signed bytes verify as nothing else, and nothing else verifies as a
//! consent record.
//!
//! Nothing is cached. Every judgement reads the record from disk, verifies it
//! under the signer's current grant, resolves the signer's owner now and
//! recomputes both digests from the current generation.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context, Result};
use base64::Engine as _;
use lillux::crypto::{Signature, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_engine::contracts::ItemSourceRoot;

/// Schema name inside the consent document.
pub const PROGRAM_CONSENT_SCHEMA: &str = "ryeos.program_consent.v1";
pub use ryeos_client_base::program_consent::{
    PROGRAM_CONSENT_RECORD_SCHEMA, ProgramConsentBody, SignedProgramConsent,
};
/// Contract of the describe service's answer.
pub const DESCRIPTION_CONTRACT: &str = "ryeos.ui.program_consent_description.v1";
/// Directory of records inside a principal's space, one file per bundle.
pub const CONSENT_DIR: &str = "ui-consent";
/// Largest record file read back from a principal's space.
const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// The view widget that draws a program's consent.
pub const CONSENT_WIDGET: &str = "consent";
/// The node read the consent widget is bound to.
pub const DESCRIBE_SERVICE_REF: &str = "service:ui/program/consent/describe";
/// The signed route that stores a record.
pub const GRANT_SERVICE_REF: &str = "service:ui/consent/grant";
/// The route that deletes a record.
pub const WITHDRAW_SERVICE_REF: &str = "service:ui/consent/withdraw";
/// The source channel the daemon binds on a consent widget.
pub const CONSENT_SOURCE_CHANNEL: &str = "consent";
/// The affordance id the daemon binds on a consent widget for withdrawal.
pub const WITHDRAW_AFFORDANCE_ID: &str = "consent_withdraw";

pub use crate::compiled_binding::REFUSAL_PROGRAM_ACT_WITHOUT_CONSENT;
/// A record that no longer matches the program, or whose signer no longer
/// speaks for the visitor.
pub const REFUSAL_PROGRAM_CONSENT_STALE: &str = "program_consent_stale";

/// One service the bundle ships and the capabilities its target needs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramService {
    pub service: String,
    /// Sorted and without duplicates.
    pub required_caps: Vec<String>,
}

/// What a visitor consents to. Built only by the daemon, from verified data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramConsentDocument {
    pub schema: String,
    pub bundle: String,
    /// The fingerprint the bundle's manifest verified under.
    pub publisher_fingerprint: String,
    pub runtime_authority: ryeos_bundle::manifest::RuntimeAuthorityDecls,
    /// The bundle's own services, sorted by service ref.
    pub services: Vec<ProgramService>,
    /// Services the bundle's views and Surfaces bind as reads, sorted.
    pub view_reads: Vec<String>,
    /// Services the bundle's views and Surfaces bind as acts, sorted.
    pub view_acts: Vec<String>,
}

impl ProgramConsentDocument {
    /// The consent digest: sha256 of the document's canonical JSON.
    pub fn digest(&self) -> Result<String> {
        ryeos_state::objects::canonical_value_digest(
            &serde_json::to_value(self).context("serialize program consent document")?,
        )
    }
}

/// The program as the current generation has it.
#[derive(Debug, Clone, PartialEq)]
pub struct CurrentProgram {
    pub document: ProgramConsentDocument,
    pub consent_digest: String,
    pub manifest_digest: String,
}

/// Verify a record's shape and its signature under `key`, which must be the
/// key the body's signer names.
pub fn verify_record(
    record: &SignedProgramConsent,
    key: &VerifyingKey,
) -> Result<(), ConsentRefusal> {
    if let Some(reason) = record.body.shape_error() {
        return Err(ConsentRefusal::Malformed(reason.to_owned()));
    }
    let fingerprint = record
        .body
        .signer_fingerprint()
        .ok_or(ConsentRefusal::BadSignature)?;
    if lillux::signature::compute_fingerprint(key) != fingerprint {
        return Err(ConsentRefusal::BadSignature);
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&record.signature)
        .map_err(|_| ConsentRefusal::BadSignature)?;
    let signature = Signature::from_slice(&raw).map_err(|_| ConsentRefusal::BadSignature)?;
    let bytes = record
        .body
        .signing_bytes()
        .map_err(|error| ConsentRefusal::Malformed(format!("{error:#}")))?;
    key.verify(&bytes, &signature)
        .map_err(|_| ConsentRefusal::BadSignature)
}

/// Why a stored record no longer stands for the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StaleReason {
    PublisherChanged,
    ManifestChanged,
    ConsentDocumentChanged,
    NodeChanged,
    SignatureInvalid,
    SignerNotGranted,
    SignerNotActiveForOwner,
    PrincipalSpaceUnresolved,
}

impl StaleReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::PublisherChanged => "publisher_changed",
            Self::ManifestChanged => "manifest_changed",
            Self::ConsentDocumentChanged => "consent_document_changed",
            Self::NodeChanged => "node_changed",
            Self::SignatureInvalid => "signature_invalid",
            Self::SignerNotGranted => "signer_not_granted",
            Self::SignerNotActiveForOwner => "signer_not_active_for_owner",
            Self::PrincipalSpaceUnresolved => "principal_space_unresolved",
        }
    }
}

/// The visitor's consent to one program, as judged now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConsentState {
    None,
    Current,
    Stale { reason: StaleReason },
}

/// A typed refusal. Every variant has a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentRefusal {
    Missing { bundle: String },
    Stale { bundle: String, reason: StaleReason },
    NeedsSignedRequest,
    WrongSigner,
    BadSignature,
    NotBound { bundle: String },
    NotAProgram { bundle: String },
    Malformed(String),
}

impl std::fmt::Display for ConsentRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = self.code();
        match self {
            Self::Missing { bundle } => write!(
                f,
                "{code}: the visitor has not consented to program `{bundle}` on this node"
            ),
            Self::Stale { bundle, reason } => write!(
                f,
                "{code}: the consent to program `{bundle}` no longer stands ({}); consent again",
                reason.code()
            ),
            Self::NeedsSignedRequest => write!(
                f,
                "{code}: a consent is stored only from a request signed by the key that signed it, never from a browser session"
            ),
            Self::WrongSigner => write!(
                f,
                "{code}: the record is signed by another key than the request that carries it"
            ),
            Self::BadSignature => write!(
                f,
                "{code}: the record does not verify under its signer's key"
            ),
            Self::NotBound { bundle } => write!(
                f,
                "{code}: this session draws no consent widget for program `{bundle}`"
            ),
            Self::NotAProgram { bundle } => {
                write!(f, "{code}: `{bundle}` is not an installed, verified bundle")
            }
            Self::Malformed(reason) => write!(f, "{code}: {reason}"),
        }
    }
}

impl std::error::Error for ConsentRefusal {}

impl ConsentRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing { .. } => REFUSAL_PROGRAM_ACT_WITHOUT_CONSENT,
            Self::Stale { .. } => REFUSAL_PROGRAM_CONSENT_STALE,
            Self::NeedsSignedRequest => "program_consent_needs_signed_request",
            Self::WrongSigner => "program_consent_wrong_signer",
            Self::BadSignature => "program_consent_bad_signature",
            Self::NotBound { .. } => "program_consent_not_bound",
            Self::NotAProgram { .. } => "program_consent_not_a_program",
            Self::Malformed(_) => "program_consent_malformed",
        }
    }

    fn status(&self) -> u16 {
        match self {
            Self::Stale { .. } => 409,
            Self::Malformed(_) | Self::NotAProgram { .. } => 400,
            _ => 403,
        }
    }

    /// The refusal as a typed handler error.
    pub fn into_handler_error(self) -> HandlerError {
        let mut body = json!({
            "code": self.code(),
            "error": self.to_string(),
            "retryable": false,
        });
        if let Self::Stale { reason, .. } = &self {
            body["reason"] = json!(reason.code());
        }
        HandlerError::Structured {
            code: self.code().to_owned(),
            status: self.status(),
            body,
        }
    }
}

/// The services one view or Surface binds: its sources and input channels as
/// reads, its executing affordances and its input route as acts.
fn collect_bound_services(
    value: &Value,
    reads: &mut BTreeSet<String>,
    acts: &mut BTreeSet<String>,
) {
    if let Some(sources) = value.get("sources").and_then(Value::as_object) {
        for source in sources.values() {
            if let Some(item_ref) = source.get("ref").and_then(Value::as_str) {
                reads.insert(item_ref.to_owned());
            }
        }
    }
    if let Some(input) = value.get("input") {
        for channel in ["mentions", "completion"] {
            if let Some(item_ref) = input
                .get(channel)
                .and_then(|declaration| declaration.get("ref"))
                .and_then(Value::as_str)
            {
                reads.insert(item_ref.to_owned());
            }
        }
        if let Some(item_ref) = input
            .get("route")
            .and_then(|route| route.get("invoke"))
            .and_then(|invoke| invoke.get("ref"))
            .and_then(Value::as_str)
        {
            acts.insert(item_ref.to_owned());
        }
    }
    if let Some(items) = value.get("affordances").and_then(Value::as_array) {
        for affordance in items {
            let Some(invoke) = affordance.get("invoke") else {
                continue;
            };
            if invoke.get("plane").and_then(Value::as_str) == Some("rye")
                && let Some(item_ref) = invoke.get("ref").and_then(Value::as_str)
            {
                acts.insert(item_ref.to_owned());
            }
        }
    }
}

/// Build the program as the current generation has it. The manifest is
/// verified against the node's trust store; services are compiled exactly as
/// a binding target is; views and Surfaces are read from their verified
/// effective definitions. Only items the engine resolves from this bundle
/// count: an item another root shadows is not the bundle's in this
/// generation. `prepared` must be projectless, so the document never depends
/// on a session's project.
pub(crate) fn current_program(
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    prepared: &crate::handlers::ui_invocations_dispatch::PreparedInvocation,
    bundle: &str,
) -> Result<CurrentProgram, HandlerError> {
    use ryeos_engine::contracts::{
        LogicalProject, LogicalProjectAbsence, SubjectResolutionAuthority,
    };
    use ryeos_engine::engine::EffectiveItemRequest;

    let not_a_program = || {
        ConsentRefusal::NotAProgram {
            bundle: bundle.to_owned(),
        }
        .into_handler_error()
    };
    ryeos_client_base::bundle_name::validate_bundle_name(bundle).map_err(|_| not_a_program())?;
    let engine = &prepared.exec_ctx.engine;
    let root = engine
        .registered_bundle_root(bundle)
        .ok_or_else(not_a_program)?
        .to_path_buf();
    let verified = ryeos_bundle::manifest::load_verified_manifest(
        &root.join(ryeos_engine::AI_DIR),
        bundle,
        &engine.node_trust_store,
    )
    .map_err(|_| not_a_program())?;

    // Candidates are the refs the bundle's own root holds; the engine then
    // decides, across every root, whether the bundle's item is the one that
    // resolves.
    let own_root = ItemSourceRoot::Bundle {
        name: bundle.to_owned(),
    };
    let mut roots = engine.resolution_roots(
        None,
        LogicalProject::Absent(LogicalProjectAbsence::Projectless),
    );
    roots.ordered.retain(|root| root.identity == own_root);

    let service_refs = ryeos_engine::item_resolution::enumerate_in_process_registry_refs(
        &roots,
        &engine.kinds,
        ryeos_engine::kind_registry::InProcessRegistryKind::Services,
    )
    .map_err(|error| {
        HandlerError::Internal(format!("enumerate services of `{bundle}`: {error}"))
    })?;
    let mut services = Vec::new();
    for service_ref in service_refs {
        // A ref that does not compile as a trusted service target can be
        // neither bound nor acted through, so it is not part of what a
        // visitor consents to.
        let Ok(target) = crate::handlers::ui_launch_mint::compile_target(
            generation,
            prepared,
            &service_ref.to_string(),
        ) else {
            continue;
        };
        let from_bundle = matches!(
            target.identity.origins.first().map(|origin| &origin.source_root),
            Some(root) if *root == own_root
        );
        if !from_bundle {
            continue;
        }
        let required_caps: BTreeSet<String> = target.required_caps.into_iter().collect();
        services.push(ProgramService {
            service: target.identity.canonical_ref,
            required_caps: required_caps.into_iter().collect(),
        });
    }
    services.sort();
    services.dedup();

    let mut view_reads = BTreeSet::new();
    let mut view_acts = BTreeSet::new();
    for kind in ["view", "surface"] {
        let Some(schema) = engine.kinds.get(kind) else {
            continue;
        };
        for item_ref in ryeos_engine::item_resolution::enumerate_kind_refs(&roots, schema, kind) {
            let request = EffectiveItemRequest {
                logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
                expected_kind: Some(kind.to_owned()),
                item_ref,
                project_root: None,
                subject_resolution_authority: SubjectResolutionAuthority::for_live_project_root(
                    None,
                ),
            };
            let Ok(item) = generation.effective_item(request) else {
                continue;
            };
            if !item.trusted || item.provenance.root.source_root != own_root {
                continue;
            }
            collect_bound_services(&item.composed_value, &mut view_reads, &mut view_acts);
        }
    }

    let document = ProgramConsentDocument {
        schema: PROGRAM_CONSENT_SCHEMA.to_owned(),
        bundle: bundle.to_owned(),
        publisher_fingerprint: verified.signer_fingerprint,
        runtime_authority: verified.manifest.runtime_authority,
        services,
        view_reads: view_reads.into_iter().collect(),
        view_acts: view_acts.into_iter().collect(),
    };
    let consent_digest = document
        .digest()
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    Ok(CurrentProgram {
        document,
        consent_digest,
        manifest_digest: verified.body_digest,
    })
}

/// The file that holds `principal_id`'s record for `bundle`, in the space of
/// the principal's owner. Succession and key links are followed, so every
/// key that speaks for one person reaches the same record.
pub(crate) fn record_path(
    state: &AppState,
    principal_id: &str,
    bundle: &str,
) -> Result<PathBuf, ConsentRefusal> {
    ryeos_client_base::bundle_name::validate_bundle_name(bundle).map_err(|_| {
        ConsentRefusal::NotAProgram {
            bundle: bundle.to_owned(),
        }
    })?;
    let resolver = ryeos_app::principal::HostedPrincipalResolver::for_app_root(
        &state.config.app_root,
        &state.engine.trust_store,
    );
    let store = ryeos_app::principal::PrincipalStore::resolve_with(&resolver, principal_id)
        .map_err(|_| ConsentRefusal::Stale {
            bundle: bundle.to_owned(),
            reason: StaleReason::PrincipalSpaceUnresolved,
        })?;
    Ok(store
        .paths()
        .root
        .join(CONSENT_DIR)
        .join(format!("{bundle}.yaml")))
}

/// Read the stored record, or `None` when there is none.
fn read_record(path: &std::path::Path) -> Result<Option<SignedProgramConsent>, HandlerError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(HandlerError::Internal(format!(
                "read consent record {}: {error}",
                path.display()
            )));
        }
    };
    if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
        return Err(ConsentRefusal::Malformed(
            "the stored consent record is not a bounded regular file".into(),
        )
        .into_handler_error());
    }
    let text = std::fs::read_to_string(path).map_err(|error| {
        HandlerError::Internal(format!("read consent record {}: {error}", path.display()))
    })?;
    serde_yaml::from_str(&text).map(Some).map_err(|error| {
        ConsentRefusal::Malformed(format!("stored record: {error}")).into_handler_error()
    })
}

/// The verifying key of `fingerprint` as this node grants it now, or `None`
/// when the node holds no live grant for it.
fn granted_key(state: &AppState, fingerprint: &str) -> Option<VerifyingKey> {
    ryeos_node_runtime::identity::load_verified_authorized_key(
        fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .ok()
    .flatten()
    .map(|grant| grant.public_key)
}

/// Judge `record` against the program now, for the visitor `principal_id`.
/// The signer must be an active key whose owner is the principal's owner; the
/// signature must verify under the signer's current grant; the record must
/// name this node, the bundle's current publisher and both current digests.
pub(crate) fn judge_record(
    state: &AppState,
    principal_id: &str,
    record: &SignedProgramConsent,
    program: &CurrentProgram,
) -> ConsentState {
    let trust = &state.engine.trust_store;
    let signer = record.body.signer_fingerprint();
    let same_owner = signer.is_some_and(|signer| {
        match (trust.owner_for(signer), trust.owner_for(principal_id)) {
            (Ok(signer_owner), Ok(principal_owner)) => {
                signer_owner.principal == principal_owner.principal
            }
            _ => false,
        }
    });
    judge(
        record,
        &JudgedFacts {
            signer_key: signer.and_then(|signer| granted_key(state, signer)),
            signer_speaks_for_principal: same_owner,
            node: state.identity.principal_id(),
        },
        program,
    )
}

/// What the node knows now about a record's signer and itself.
pub(crate) struct JudgedFacts {
    /// The signer's key as the node grants it now; `None` when it holds no
    /// live grant.
    pub signer_key: Option<VerifyingKey>,
    /// Whether the signer is an active key whose owner is the visitor's
    /// owner.
    pub signer_speaks_for_principal: bool,
    /// `fp:` of this node.
    pub node: String,
}

/// Judge a record against the facts and the program now.
pub(crate) fn judge(
    record: &SignedProgramConsent,
    facts: &JudgedFacts,
    program: &CurrentProgram,
) -> ConsentState {
    let stale = |reason| ConsentState::Stale { reason };
    let Some(key) = facts.signer_key.as_ref() else {
        return stale(StaleReason::SignerNotGranted);
    };
    if verify_record(record, key).is_err() {
        return stale(StaleReason::SignatureInvalid);
    }
    if !facts.signer_speaks_for_principal {
        return stale(StaleReason::SignerNotActiveForOwner);
    }
    if record.body.node != facts.node {
        return stale(StaleReason::NodeChanged);
    }
    if record.body.bundle != program.document.bundle
        || record.body.publisher_fingerprint != program.document.publisher_fingerprint
    {
        return stale(StaleReason::PublisherChanged);
    }
    if record.body.manifest_digest != program.manifest_digest {
        return stale(StaleReason::ManifestChanged);
    }
    if record.body.consent_digest != program.consent_digest {
        return stale(StaleReason::ConsentDocumentChanged);
    }
    ConsentState::Current
}

/// The visitor's consent state for `bundle`, read from disk now.
pub(crate) fn consent_state(
    state: &AppState,
    principal_id: &str,
    program: &CurrentProgram,
) -> Result<ConsentState, HandlerError> {
    let path = match record_path(state, principal_id, &program.document.bundle) {
        Ok(path) => path,
        Err(ConsentRefusal::Stale { reason, .. }) => return Ok(ConsentState::Stale { reason }),
        Err(refusal) => return Err(refusal.into_handler_error()),
    };
    Ok(match read_record(&path)? {
        None => ConsentState::None,
        Some(record) => judge_record(state, principal_id, &record, program),
    })
}

/// Refuse an act through `bundle`'s UI unless the visitor's record stands for
/// the program as it is now.
pub(crate) fn require_current_consent(
    state: &AppState,
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    prepared: &crate::handlers::ui_invocations_dispatch::PreparedInvocation,
    principal_id: &str,
    bundle: &str,
) -> Result<(), HandlerError> {
    let program = current_program(generation, prepared, bundle)?;
    let judged = consent_state(state, principal_id, &program)?;
    act_admitted(bundle, judged).map_err(ConsentRefusal::into_handler_error)
}

/// Whether an act through `bundle`'s UI is admitted under `judged`: only a
/// current record admits it. No record (never given, or withdrawn) refuses
/// it as without consent; any other state refuses it as stale.
pub(crate) fn act_admitted(bundle: &str, judged: ConsentState) -> Result<(), ConsentRefusal> {
    match judged {
        ConsentState::Current => Ok(()),
        ConsentState::None => Err(ConsentRefusal::Missing {
            bundle: bundle.to_owned(),
        }),
        ConsentState::Stale { reason } => Err(ConsentRefusal::Stale {
            bundle: bundle.to_owned(),
            reason,
        }),
    }
}

/// Store a record after a fresh verify and a recompute of both digests. The
/// caller has already established that the request was signed by the key
/// that signed the record.
pub(crate) async fn store_record(
    state: &AppState,
    principal_id: &str,
    record: &SignedProgramConsent,
    program: &CurrentProgram,
) -> Result<(), HandlerError> {
    match judge_record(state, principal_id, record, program) {
        ConsentState::Current => {}
        ConsentState::Stale {
            reason: StaleReason::SignatureInvalid,
        } => return Err(ConsentRefusal::BadSignature.into_handler_error()),
        ConsentState::Stale { reason } => {
            return Err(ConsentRefusal::Stale {
                bundle: program.document.bundle.clone(),
                reason,
            }
            .into_handler_error());
        }
        ConsentState::None => {
            return Err(HandlerError::Internal(
                "a record under judgement has no consent state".into(),
            ));
        }
    }
    let path = record_path(state, principal_id, &program.document.bundle)
        .map_err(ConsentRefusal::into_handler_error)?;
    let resolver = ryeos_app::principal::HostedPrincipalResolver::for_app_root(
        &state.config.app_root,
        &state.engine.trust_store,
    );
    let store = ryeos_app::principal::PrincipalStore::locked_with(&resolver, principal_id)
        .await
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    store
        .write_yaml(&path, record)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::{Signer as _, SigningKey};

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn fp(key: &SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.verifying_key())
    }

    const NODE: &str = "fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn program() -> CurrentProgram {
        let document = ProgramConsentDocument {
            schema: PROGRAM_CONSENT_SCHEMA.to_owned(),
            bundle: "prog".to_owned(),
            publisher_fingerprint: "b".repeat(64),
            runtime_authority: Default::default(),
            services: vec![ProgramService {
                service: "service:prog/write".to_owned(),
                required_caps: vec!["ryeos.execute.service.prog/write".to_owned()],
            }],
            view_reads: vec!["service:prog/read".to_owned()],
            view_acts: vec!["service:prog/write".to_owned()],
        };
        CurrentProgram {
            consent_digest: document.digest().unwrap(),
            document,
            manifest_digest: "c".repeat(64),
        }
    }

    fn signed_by(signer: &SigningKey, program: &CurrentProgram) -> SignedProgramConsent {
        let body = ProgramConsentBody {
            schema: PROGRAM_CONSENT_RECORD_SCHEMA.to_owned(),
            bundle: program.document.bundle.clone(),
            publisher_fingerprint: program.document.publisher_fingerprint.clone(),
            manifest_digest: program.manifest_digest.clone(),
            consent_digest: program.consent_digest.clone(),
            signer: format!("fp:{}", fp(signer)),
            node: NODE.to_owned(),
        };
        let signature = signer.sign(&body.signing_bytes().unwrap());
        SignedProgramConsent {
            body,
            signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        }
    }

    fn facts(signer: &SigningKey) -> JudgedFacts {
        JudgedFacts {
            signer_key: Some(signer.verifying_key()),
            signer_speaks_for_principal: true,
            node: NODE.to_owned(),
        }
    }

    #[test]
    fn a_record_for_the_program_as_it_is_stands() {
        let visitor = key(1);
        let program = program();
        let record = signed_by(&visitor, &program);
        assert_eq!(
            judge(&record, &facts(&visitor), &program),
            ConsentState::Current
        );
    }

    #[test]
    fn a_record_signed_by_another_key_is_refused() {
        let visitor = key(1);
        let other = key(2);
        let program = program();
        // Signed by another key but naming the visitor as signer.
        let mut record = signed_by(&other, &program);
        record.body.signer = format!("fp:{}", fp(&visitor));
        assert_eq!(
            judge(&record, &facts(&visitor), &program),
            ConsentState::Stale {
                reason: StaleReason::SignatureInvalid
            }
        );
        // Signed by another key, verified under that key's grant, but that key
        // does not speak for the visitor.
        let record = signed_by(&other, &program);
        let not_the_visitor = JudgedFacts {
            signer_speaks_for_principal: false,
            ..facts(&other)
        };
        assert_eq!(
            judge(&record, &not_the_visitor, &program),
            ConsentState::Stale {
                reason: StaleReason::SignerNotActiveForOwner
            }
        );
    }

    #[test]
    fn a_change_to_either_digest_or_the_publisher_asks_again() {
        let visitor = key(1);
        let consented = program();
        let record = signed_by(&visitor, &consented);

        let mut manifest = consented.clone();
        manifest.manifest_digest = "d".repeat(64);
        assert_eq!(
            judge(&record, &facts(&visitor), &manifest),
            ConsentState::Stale {
                reason: StaleReason::ManifestChanged
            }
        );

        let mut document = consented.clone();
        document
            .document
            .view_acts
            .push("service:prog/other".to_owned());
        document.consent_digest = document.document.digest().unwrap();
        assert_ne!(document.consent_digest, consented.consent_digest);
        assert_eq!(
            judge(&record, &facts(&visitor), &document),
            ConsentState::Stale {
                reason: StaleReason::ConsentDocumentChanged
            }
        );

        let mut publisher = consented.clone();
        publisher.document.publisher_fingerprint = "e".repeat(64);
        assert_eq!(
            judge(&record, &facts(&visitor), &publisher),
            ConsentState::Stale {
                reason: StaleReason::PublisherChanged
            }
        );
    }

    #[test]
    fn a_record_is_good_on_one_node_while_its_signer_holds_a_grant() {
        let visitor = key(1);
        let program = program();
        let record = signed_by(&visitor, &program);
        let elsewhere = JudgedFacts {
            node: format!("fp:{}", "f".repeat(64)),
            ..facts(&visitor)
        };
        assert_eq!(
            judge(&record, &elsewhere, &program),
            ConsentState::Stale {
                reason: StaleReason::NodeChanged
            }
        );
        let ungranted = JudgedFacts {
            signer_key: None,
            ..facts(&visitor)
        };
        assert_eq!(
            judge(&record, &ungranted, &program),
            ConsentState::Stale {
                reason: StaleReason::SignerNotGranted
            }
        );
    }

    #[test]
    fn an_act_needs_a_current_record_and_names_why_not() {
        assert!(act_admitted("prog", ConsentState::Current).is_ok());
        // No record, as before any grant or after a withdrawal.
        let missing = act_admitted("prog", ConsentState::None).unwrap_err();
        assert_eq!(missing.code(), "program_act_without_consent");
        let stale = act_admitted(
            "prog",
            ConsentState::Stale {
                reason: StaleReason::ManifestChanged,
            },
        )
        .unwrap_err();
        assert_eq!(stale.code(), "program_consent_stale");
        let HandlerError::Structured { status, body, .. } = stale.into_handler_error() else {
            panic!("a typed refusal");
        };
        assert_eq!(status, 409);
        assert_eq!(body["reason"], "manifest_changed");
    }

    #[test]
    fn the_signing_domain_is_the_records_own() {
        let program = program();
        let record = signed_by(&key(1), &program);
        let signed = String::from_utf8(record.body.signing_bytes().unwrap()).unwrap();
        let body = serde_json::to_string(&record.body).unwrap();
        assert_eq!(
            signed,
            lillux::sha256_hex(
                format!(
                    "{}\n{body}",
                    ryeos_client_base::program_consent::PROGRAM_CONSENT_SIGNING_DOMAIN
                )
                .as_bytes()
            )
        );
        // The same body without the domain is not what was signed.
        assert_ne!(signed, lillux::sha256_hex(body.as_bytes()));
    }

    #[test]
    fn the_consent_digest_is_the_canonical_digest_of_the_document() {
        let program = program();
        assert_eq!(
            program.consent_digest,
            ryeos_state::objects::canonical_value_digest(
                &serde_json::to_value(&program.document).unwrap()
            )
            .unwrap()
        );
        assert_eq!(program.document.schema, "ryeos.program_consent.v1");
    }
}
