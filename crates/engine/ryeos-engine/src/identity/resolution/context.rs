//! Resolution context — stateful pipeline execution environment.
//!
//! Threads engine refs (`KindRegistry`, `MetadataParserRegistry`,
//! `ResolutionRoots`, `TrustStore`) through the steps so they can do real
//! work — load items from disk, verify signatures, parse metadata.
//!
//! The context itself owns mutable pipeline state (ancestors, edges,
//! visited set, step outputs). Steps mutate it via `&mut`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use serde_json::Value;

use crate::canonical_ref::CanonicalRef;
use crate::contracts::{
    ItemSourceRoot, ItemSpace, ProbedAbsence, TrustClass as ContractTrustClass,
};
use crate::error::{EngineError, ParseErrKind};
use crate::item_resolution::ResolutionRoots;
use crate::kind_registry::KindRegistry;
use crate::parsers::ParserDispatcher;
use crate::trust::TrustStore;

use super::alias::AliasResolver;
use super::decl::ResolutionStepDecl;
use super::types::{
    ResolutionEdge, ResolutionError, ResolutionFailureClass, ResolutionOutput, ResolutionStepName,
    ResolvedAncestor, TrustClass, effective_trust,
};

/// Result of loading an item: identity / trust / raw bytes (as a
/// `ResolvedAncestor` minus its hop-specific fields), and the parsed
/// metadata document the steps inspect.
///
/// Steps fill in `requested_id`, `resolved_ref`, `alias_resolution`,
/// `added_by` from their own context when promoting a `LoadedItem` to a
/// full `ResolvedAncestor`.
pub(crate) struct LoadedItem {
    pub source_path: PathBuf,
    pub source_space: ItemSpace,
    pub source_root: ItemSourceRoot,
    pub trust_class: TrustClass,
    pub signer_fingerprint: Option<String>,
    pub raw_content: String,
    pub source_content_digest: String,
    pub raw_content_digest: String,
    /// Engine-side parsed metadata document (e.g. extracted markdown/xml
    /// fields). Used by steps to read `extends`/`references` etc.; not
    /// shipped in the envelope (runtimes re-parse `raw_content`).
    pub parsed: Value,
    /// Negative dependencies of THIS item's own resolution (paths probed
    /// absent at a precedence >= its winner). Accumulated into the context.
    pub probed_absent: Vec<ProbedAbsence>,
}

impl LoadedItem {
    pub fn source_path(&self) -> &PathBuf {
        &self.source_path
    }

    /// Promote a verified load result to a full `ResolvedAncestor` by
    /// stamping the hop-specific fields the caller knows.
    pub(crate) fn into_ancestor(
        self,
        requested_id: String,
        resolved_ref: String,
        alias_resolution: Option<super::types::AliasHop>,
        added_by: ResolutionStepName,
    ) -> ResolvedAncestor {
        ResolvedAncestor {
            requested_id,
            resolved_ref,
            source_path: self.source_path,
            source_space: self.source_space,
            source_root: self.source_root,
            trust_class: self.trust_class,
            signer_fingerprint: self.signer_fingerprint,
            alias_resolution,
            added_by,
            raw_content: self.raw_content,
            source_content_digest: self.source_content_digest,
            raw_content_digest: self.raw_content_digest,
        }
    }
}

/// Shared registries used throughout one resolution pipeline.
#[derive(Clone, Copy)]
pub(crate) struct ResolutionServices<'a> {
    kinds: &'a KindRegistry,
    parsers: &'a ParserDispatcher,
    roots: &'a ResolutionRoots,
    trust_store: &'a TrustStore,
}

impl<'a> ResolutionServices<'a> {
    pub(crate) fn new(
        kinds: &'a KindRegistry,
        parsers: &'a ParserDispatcher,
        roots: &'a ResolutionRoots,
        trust_store: &'a TrustStore,
    ) -> Self {
        Self {
            kinds,
            parsers,
            roots,
            trust_store,
        }
    }
}

/// Execution environment for the resolution pipeline.
///
/// Borrows the engine registries for the lifetime of one pipeline run;
/// owns the mutable composition state.
pub struct ResolutionContext<'a> {
    /// The item the pipeline is resolving for.
    pub current_ref: CanonicalRef,

    // Engine refs (borrowed).
    pub(crate) kinds: &'a KindRegistry,
    pub(crate) parsers: &'a ParserDispatcher,
    pub(crate) roots: &'a ResolutionRoots,
    pub(crate) trust_store: &'a TrustStore,
    pub(crate) project_authority: Option<(
        &'a std::path::Path,
        &'a dyn crate::project_content::AuthoritativeProjectContent,
    )>,

    /// Alias expansion (recursive, with depth + cycle protection).
    pub(crate) aliases: AliasResolver,

    /// Loaded root item — populated once at pipeline start. Steps read
    /// the root's parsed metadata via `root_loaded.parsed` instead of
    /// re-loading from disk on every step entry.
    pub(crate) root_loaded: LoadedItem,
    /// Promoted root ancestor (built once from `root_loaded`); shipped
    /// as `ResolutionOutput.root` in `into_output`.
    pub(crate) root_ancestor: ResolvedAncestor,

    /// Bottom-up topological extends chain (deepest ancestor first),
    /// each ancestor inlining its verified bytes — replaces the old
    /// `ordered_refs` + `ancestor_payloads` HashMap pair.
    pub ancestors: Vec<ResolvedAncestor>,
    /// Parsed values produced by the parser dispatcher for each
    /// ancestor, in lockstep with `ancestors`. Steps push here in the
    /// same order they push to `ancestors` so composers can iterate
    /// them as parallel slices.
    pub ancestor_parsed: Vec<Value>,
    /// Lateral references edges, deduplicated by `(from_source_path, to_source_path)`.
    pub references_edges: Vec<ResolutionEdge>,
    /// Verified, content-pinned items resolved through the references step.
    /// Deduplicated by canonical ref. Each entry carries full verified bytes
    /// + trust class. Populated by the `resolve_references` step.
    pub referenced_items: Vec<ResolvedAncestor>,
    /// Source paths currently on the DFS recursion stack — populated on
    /// entry, cleared on return. A path appearing here when about to be
    /// recursed into is a true cycle (A → … → A), distinct from a node
    /// that has already been fully resolved.
    pub(crate) visiting_extends: HashSet<PathBuf>,
    /// Source paths whose extends subtree has already been resolved and
    /// pushed to `ancestors`. Presence-only — used to dedup
    /// independently of the on-stack cycle test.
    pub(crate) done_extends: HashSet<PathBuf>,
    /// Per-step structured output.
    pub step_outputs: HashMap<String, Value>,
    /// Accumulated negative dependencies across every item loaded during this
    /// pipeline run (root + ancestors + references). Interior-mutable because
    /// the step-facing `load_item` is `&self`; resolution is single-threaded.
    pub(crate) probed_absent: std::cell::RefCell<Vec<ProbedAbsence>>,
}

impl<'a> ResolutionContext<'a> {
    /// Build a context after the pipeline has loaded the root item.
    ///
    /// `root_loaded` is provided by the caller (typically
    /// `run_resolution_pipeline`) so the root is loaded exactly once,
    /// not per-step.
    pub(crate) fn new(
        current_ref: CanonicalRef,
        services: ResolutionServices<'a>,
        aliases: AliasResolver,
        root_loaded: LoadedItem,
        project_authority: Option<(
            &'a std::path::Path,
            &'a dyn crate::project_content::AuthoritativeProjectContent,
        )>,
    ) -> Self {
        // Seed the negative-dependency accumulator with the root item's own
        // probes before `root_loaded` is moved into the context.
        let root_probes = root_loaded.probed_absent.clone();
        // Build the root ancestor up-front so `into_output` can ship a
        // `ResolvedAncestor` as `root` without keeping `LoadedItem` alive.
        let root_ancestor = ResolvedAncestor {
            requested_id: current_ref.to_string(),
            resolved_ref: current_ref.to_string(),
            source_path: root_loaded.source_path.clone(),
            source_space: root_loaded.source_space,
            source_root: root_loaded.source_root.clone(),
            trust_class: root_loaded.trust_class,
            signer_fingerprint: root_loaded.signer_fingerprint.clone(),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: root_loaded.raw_content.clone(),
            source_content_digest: root_loaded.source_content_digest.clone(),
            raw_content_digest: root_loaded.raw_content_digest.clone(),
        };
        let ResolutionServices {
            kinds,
            parsers,
            roots,
            trust_store,
        } = services;
        Self {
            current_ref,
            kinds,
            parsers,
            roots,
            trust_store,
            project_authority,
            aliases,
            root_loaded,
            root_ancestor,
            ancestors: Vec::new(),
            ancestor_parsed: Vec::new(),
            references_edges: Vec::new(),
            referenced_items: Vec::new(),
            visiting_extends: HashSet::new(),
            done_extends: HashSet::new(),
            step_outputs: HashMap::new(),
            probed_absent: std::cell::RefCell::new(root_probes),
        }
    }

    /// Consume the context and produce the final pipeline output.
    ///
    /// Composition happens here while the parsed values are still in
    /// scope — the parser dispatcher's `Value` outputs never make it
    /// into the envelope, only the composed view does.
    /// Consume the context, producing the output plus the negative
    /// dependencies (probed-absent paths) accumulated across every load. The
    /// probes are an admission-time cache concern and never ship in the
    /// `ResolutionOutput` envelope.
    pub fn into_output_with_probes(
        self,
        composers: &crate::composers::ComposerRegistry,
        kind: &str,
        include_references_in_trust: bool,
    ) -> Result<(ResolutionOutput, Vec<ProbedAbsence>), ResolutionError> {
        let mut effective_trust_class =
            effective_trust(self.root_ancestor.trust_class, &self.ancestors);
        if include_references_in_trust {
            for item in &self.referenced_items {
                effective_trust_class = effective_trust_class.min(item.trust_class);
            }
        }

        let composed = composers.compose(
            kind,
            &self.root_ancestor,
            &self.root_loaded.parsed,
            &self.ancestors,
            &self.ancestor_parsed,
        )?;

        // ── Post-composition instance validation ──────────────────
        // Validate the composed value against the kind's
        // `composed_value_contract`. Errors block resolution; warnings
        // are carried on the error for callers that want them but do
        // not themselves block.
        //
        // The kind schema must exist: the pipeline already resolved the
        // kind to reach this point, and `compose()` used the same
        // registry lookup. A missing schema here is an internal bug.
        let kind_schema = self
            .kinds
            .get(kind)
            .expect("kind schema must exist: pipeline already resolved this kind");
        let report = kind_schema
            .composed_value_contract
            .validate_instance(&composed.composed);
        if !report.is_ok() {
            return Err(ResolutionError::ComposedValueContractViolation {
                kind: kind.to_string(),
                item_ref: self.current_ref.to_string(),
                report,
            });
        }

        let probed_absent = self.probed_absent.into_inner();
        Ok((
            ResolutionOutput {
                root: self.root_ancestor,
                ancestors: self.ancestors,
                references_edges: self.references_edges,
                referenced_items: self.referenced_items,
                step_outputs: self.step_outputs,
                effective_trust_class,
                composed,
            },
            probed_absent,
        ))
    }

    /// Consume the context and produce the final pipeline output, discarding
    /// the negative-dependency record. Callers that do not cache use this.
    pub fn into_output(
        self,
        composers: &crate::composers::ComposerRegistry,
        kind: &str,
        include_references_in_trust: bool,
    ) -> Result<ResolutionOutput, ResolutionError> {
        self.into_output_with_probes(composers, kind, include_references_in_trust)
            .map(|(output, _probes)| output)
    }

    /// Run a single declared step.
    pub fn run_step(&mut self, decl: &ResolutionStepDecl) -> Result<(), ResolutionError> {
        match decl {
            ResolutionStepDecl::ResolveExtendsChain { field, max_depth } => {
                super::steps::extends::run(self, field, *max_depth)
            }
            ResolutionStepDecl::ResolveReferences { field, max_depth } => {
                super::steps::references::run(self, field, *max_depth)
            }
        }
    }

    /// Record arbitrary structured output for a step.
    pub fn record_step_output(&mut self, step: &str, output: Value) {
        self.step_outputs.insert(step.to_string(), output);
    }

    /// Load an item using the context's borrowed registries.
    /// Thin wrapper around `load_item_at` so steps don't have to thread
    /// `kinds`/`parsers`/`roots`/`trust_store` themselves.
    pub(crate) fn load_item(
        &self,
        ref_: &CanonicalRef,
        referenced_by: &str,
        step: ResolutionStepName,
    ) -> Result<LoadedItem, ResolutionError> {
        let loaded = load_item_at(
            ResolutionServices::new(self.kinds, self.parsers, self.roots, self.trust_store),
            ref_,
            referenced_by,
            step,
            self.project_authority,
        )?;
        self.probed_absent
            .borrow_mut()
            .extend(loaded.probed_absent.iter().cloned());
        Ok(loaded)
    }
}

/// Load an item from disk, verify its signature, parse its metadata.
///
/// `step` is the caller's step name — flowed into any failure so triage
/// points at the actual step (extends vs references, or `PipelineInit`
/// for root-load failures) instead of always claiming the extends step
/// failed.
///
/// Mirrors `plan_builder::resolve_executor_chain` so the trust posture
/// is identical to what the dispatcher uses. Free function so the
/// pipeline can load the root before any `ResolutionContext` exists.
pub(crate) fn load_item_at(
    services: ResolutionServices<'_>,
    ref_: &CanonicalRef,
    referenced_by: &str,
    step: ResolutionStepName,
    project_authority: Option<(
        &std::path::Path,
        &dyn crate::project_content::AuthoritativeProjectContent,
    )>,
) -> Result<LoadedItem, ResolutionError> {
    let ResolutionServices {
        kinds,
        parsers,
        roots,
        trust_store,
    } = services;
    let raw = load_item_raw(
        kinds,
        roots,
        trust_store,
        ref_,
        referenced_by,
        step,
        project_authority,
    )?;

    let kind_schema = kinds
        .get(&ref_.kind)
        .ok_or_else(|| ResolutionError::StepFailed {
            step,
            class: ResolutionFailureClass::InvalidDefinition,
            reason: format!("unknown kind: {}", ref_.kind),
        })?;
    let source_format = kind_schema
        .resolved_format_for(&raw.matched_ext)
        .ok_or_else(|| ResolutionError::StepFailed {
            step,
            class: ResolutionFailureClass::InternalInvariant,
            reason: format!("no source format for ext {}", raw.matched_ext),
        })?;

    let parsed = parsers
        .dispatch(
            &source_format.parser,
            &raw.content,
            Some(&raw.source_path),
            &source_format.signature,
        )
        .map_err(|e| ResolutionError::StepFailed {
            step,
            class: parser_failure_class(&e),
            reason: format!("parse {}: {e}", raw.source_path.display()),
        })?;

    // Path-anchoring validator. Runs at every load point — same
    // contract as `Engine::resolve`. Daemon stays kind-agnostic; the
    // schema declares which fields are required and anchored.
    crate::kind_registry::validate_metadata_anchoring(
        &parsed,
        &kind_schema.extraction_rules,
        &kind_schema.directory,
        &raw.winner_ai_root,
        &raw.source_path,
    )
    .map_err(|source| ResolutionError::MetadataAnchoringFailed {
        item_ref: ref_.to_string(),
        source: Box::new(source),
    })?;

    // Source contract: the parsed value, before composition. A kind
    // without one has no source check.
    if let Some(contract) = &kind_schema.source_value_contract {
        let report = contract.validate_instance(&parsed);
        if !report.is_ok() {
            return Err(ResolutionError::SourceValueContractViolation {
                kind: ref_.kind.to_string(),
                item_ref: ref_.to_string(),
                layer: raw.source_space,
                report,
            });
        }
    }

    Ok(LoadedItem {
        source_path: raw.source_path,
        source_space: raw.source_space,
        source_root: raw.source_root,
        trust_class: raw.trust_class,
        signer_fingerprint: raw.signer_fingerprint,
        raw_content: raw.raw_content,
        source_content_digest: raw.source_content_digest,
        raw_content_digest: raw.raw_content_digest,
        parsed,
        probed_absent: raw.probed_absent,
    })
}

/// The verified, signature-stripped bytes of a single item WITHOUT
/// parsing its body or running metadata anchoring.
///
/// This is the part of item loading that does NOT depend on the body
/// being well-formed: resolve the winner path, read, classify trust via
/// Ed25519 verification, and strip+digest. Shared by [`load_item_at`]
/// (which then parses + anchors) and the corpus projector (which must
/// tolerate a malformed body so a bad item still reaches `validate`).
pub(crate) struct RawLoadedItem {
    pub source_path: PathBuf,
    pub source_space: ItemSpace,
    pub source_root: ItemSourceRoot,
    pub winner_ai_root: PathBuf,
    pub matched_ext: String,
    /// Exact checked-generation signature embedding used for this source.
    pub signature_envelope: crate::contracts::SignatureEnvelope,
    pub trust_class: TrustClass,
    pub signer_fingerprint: Option<String>,
    /// Original file content (signature intact) — the parser's input.
    pub content: String,
    /// Signature-stripped bytes shipped to runtimes.
    pub raw_content: String,
    /// SHA-256 of `content`, including the signature envelope.
    pub source_content_digest: String,
    pub raw_content_digest: String,
    /// See [`LoadedItem::probed_absent`].
    pub probed_absent: Vec<ProbedAbsence>,
}

pub(crate) fn load_item_raw(
    kinds: &KindRegistry,
    roots: &ResolutionRoots,
    trust_store: &TrustStore,
    ref_: &CanonicalRef,
    referenced_by: &str,
    step: ResolutionStepName,
    project_authority: Option<(
        &std::path::Path,
        &dyn crate::project_content::AuthoritativeProjectContent,
    )>,
) -> Result<RawLoadedItem, ResolutionError> {
    let started = std::time::Instant::now();
    let outcome = read_and_verify_item(
        kinds,
        roots,
        trust_store,
        ref_,
        referenced_by,
        step,
        project_authority,
    );
    tracing::debug!(
        target: "ryeos_engine::timing",
        work = "item_load",
        item_ref = %ref_,
        source_content_digest = outcome
            .as_ref()
            .map_or("", |item| item.source_content_digest.as_str()),
        elapsed_us = started.elapsed().as_micros() as u64,
        "engine work timing"
    );
    outcome
}

/// Discover one item, read its source and verify its signature.
fn read_and_verify_item(
    kinds: &KindRegistry,
    roots: &ResolutionRoots,
    trust_store: &TrustStore,
    ref_: &CanonicalRef,
    referenced_by: &str,
    step: ResolutionStepName,
    project_authority: Option<(
        &std::path::Path,
        &dyn crate::project_content::AuthoritativeProjectContent,
    )>,
) -> Result<RawLoadedItem, ResolutionError> {
    let kind_schema = kinds
        .get(&ref_.kind)
        .ok_or_else(|| ResolutionError::StepFailed {
            step,
            class: ResolutionFailureClass::InvalidDefinition,
            reason: format!("unknown kind: {}", ref_.kind),
        })?;

    let result = match project_authority {
        Some((project_root, project_content)) => {
            crate::item_resolution::resolve_item_full_under_project_authority(
                roots,
                kind_schema,
                ref_,
                project_root,
                project_content,
            )
        }
        None => crate::item_resolution::resolve_item_full(roots, kind_schema, ref_),
    };
    let result = match result {
        Ok(result) => result,
        Err(EngineError::ItemNotFound { .. }) => {
            return Err(ResolutionError::MissingItem {
                item_ref: ref_.to_string(),
                referenced_by: referenced_by.to_string(),
            });
        }
        Err(refusal @ EngineError::ProjectShadowsBundleItem { .. }) => {
            return Err(ResolutionError::ProjectShadowsBundleItem {
                refusal: Box::new(refusal),
            });
        }
        Err(EngineError::ItemResolutionUnavailable { .. }) => {
            return Err(ResolutionError::StepFailed {
                step,
                class: ResolutionFailureClass::DependencyUnavailable,
                reason: format!("resolve {ref_}: resolver storage is unavailable"),
            });
        }
        Err(error) => {
            return Err(ResolutionError::StepFailed {
                step,
                class: ResolutionFailureClass::InternalInvariant,
                reason: format!("resolve {ref_}: {error}"),
            });
        }
    };

    let content = match project_authority {
        Some((project_root, project_content)) => {
            crate::item_resolution::read_resolved_source_under_project_authority(
                &result,
                project_root,
                project_content,
            )
        }
        None => crate::item_resolution::read_item_source_no_follow(&result.winner_path),
    }
    .map_err(|error| ResolutionError::StepFailed {
        step,
        class: ResolutionFailureClass::DependencyUnavailable,
        reason: error.to_string(),
    })?;

    let source_format = kind_schema
        .resolved_format_for(&result.matched_ext)
        .ok_or_else(|| ResolutionError::StepFailed {
            step,
            class: ResolutionFailureClass::InternalInvariant,
            reason: format!("no source format for ext {}", result.matched_ext),
        })?;

    // Verify integrity / trust class. This must use the same
    // cryptographic primitive as `Engine::verify`: a trusted signer
    // classification is only possible after Ed25519 verification, not
    // from signature-header presence or fingerprint membership alone.
    let sig_header =
        crate::item_resolution::parse_signature_header(&content, &source_format.signature);
    let (trust_class, signer_fingerprint) = match &sig_header {
        Some(header) => {
            let (contract_trust, signer) = crate::trust::verify_item_signature(
                &content,
                header,
                &source_format.signature,
                trust_store,
                &crate::trust::SignerContext::new(
                    result.winner_space,
                    &ref_.kind,
                    roots.signer_project(),
                ),
            )
            .map_err(|e| {
                let record_revoked = matches!(
                    &e,
                    crate::error::EngineError::Trust(
                        crate::trust::TrustError::PrincipalKeyRevoked { .. }
                    )
                );
                ResolutionError::IntegrityFailure {
                    item_ref: ref_.to_string(),
                    reason: e.to_string(),
                    refusal: record_revoked.then(|| std::sync::Arc::new(e)),
                }
            })?;

            let trust_class = match (contract_trust, result.winner_space) {
                (ContractTrustClass::Trusted, ItemSpace::Bundle) => TrustClass::TrustedBundle,
                (ContractTrustClass::Trusted, ItemSpace::Project) => TrustClass::TrustedProject,
                (ContractTrustClass::Trusted, ItemSpace::Node) => TrustClass::TrustedNode,
                (ContractTrustClass::Untrusted, _) => TrustClass::UntrustedProject,
                (ContractTrustClass::Unsigned, _) => TrustClass::Unsigned,
            };
            (trust_class, signer.map(|value| value.0))
        }
        None => (TrustClass::Unsigned, None),
    };

    let source_content_digest = crate::item_resolution::content_hash(&content);

    // Strip the signature line so the envelope ships clean bytes —
    // runtimes don't need (or trust) the daemon-stripped signature.
    // Envelope-aware: only strip lines matching THIS kind's signature
    // envelope.
    let raw_content = lillux::signature::strip_signature_lines_with_envelope(
        &content,
        &source_format.signature.prefix,
        source_format.signature.suffix.as_deref(),
    );
    // Hash the *post-strip* bytes — what the runtime parses and what the
    // envelope binds to.
    let raw_content_digest = crate::item_resolution::content_hash(&raw_content);

    Ok(RawLoadedItem {
        probed_absent: result.probed_absent,
        source_path: result.winner_path,
        source_space: result.winner_space,
        source_root: result.winner_root_identity,
        winner_ai_root: result.winner_ai_root,
        matched_ext: result.matched_ext,
        signature_envelope: source_format.signature.clone(),
        trust_class,
        signer_fingerprint,
        content,
        raw_content,
        source_content_digest,
        raw_content_digest,
    })
}

/// Extract a frontmatter field as a single string.
///
/// Strict: missing field is `Ok(None)`, but every other malformed
/// shape is a hard error so a typo can't quietly degrade to "no
/// parent declared".
///
///   * field absent  → `Ok(None)`
///   * `null`        → Err (use absence; explicit null is ambiguous)
///   * single string → `Ok(Some(s))`
///   * array         → Err (multi-parent deferred to advanced path)
///   * anything else → Err
pub(crate) fn field_as_string(
    parsed: &Value,
    field: &str,
) -> Result<Option<String>, super::types::ResolutionError> {
    match parsed.get(field) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(Value::Null) => Err(super::types::ResolutionError::StepFailed {
            step: super::types::ResolutionStepName::ResolveExtendsChain,
            class: super::types::ResolutionFailureClass::InvalidDefinition,
            reason: format!(
                "field `{field}` is explicitly null; omit the field instead of declaring it null"
            ),
        }),
        Some(Value::Array(_)) => Err(super::types::ResolutionError::StepFailed {
            step: super::types::ResolutionStepName::ResolveExtendsChain,
            class: super::types::ResolutionFailureClass::InvalidDefinition,
            reason: format!(
                "field `{field}` must be a single string; multi-parent extends \
                 is deferred to the advanced resolution path"
            ),
        }),
        Some(other) => Err(super::types::ResolutionError::StepFailed {
            step: super::types::ResolutionStepName::ResolveExtendsChain,
            class: super::types::ResolutionFailureClass::InvalidDefinition,
            reason: format!(
                "field `{field}` must be a string; got {}",
                other_type(other)
            ),
        }),
    }
}

fn other_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Extract a frontmatter field as a list of strings.
///
/// Strict mirror of `field_as_string`: every malformed shape is a hard
/// error so silent edge-loss can't happen.
///
///   * field absent           → `Ok(vec![])`
///   * single string          → `Ok(vec![s])`
///   * array of all strings   → `Ok(strings)`
///   * `null`                 → Err
///   * array w/ any non-string → Err
///   * anything else          → Err
pub(crate) fn field_as_list(
    parsed: &Value,
    field: &str,
    step: super::types::ResolutionStepName,
) -> Result<Vec<String>, super::types::ResolutionError> {
    match parsed.get(field) {
        None => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (i, v) in arr.iter().enumerate() {
                match v {
                    Value::String(s) => out.push(s.clone()),
                    other => {
                        return Err(super::types::ResolutionError::StepFailed {
                            step,
                            class: super::types::ResolutionFailureClass::InvalidDefinition,
                            reason: format!(
                                "field `{field}` element [{i}] must be a string; got {}",
                                other_type(other)
                            ),
                        });
                    }
                }
            }
            Ok(out)
        }
        Some(Value::Null) => Err(super::types::ResolutionError::StepFailed {
            step,
            class: super::types::ResolutionFailureClass::InvalidDefinition,
            reason: format!(
                "field `{field}` is explicitly null; omit the field instead of declaring it null"
            ),
        }),
        Some(other) => Err(super::types::ResolutionError::StepFailed {
            step,
            class: super::types::ResolutionFailureClass::InvalidDefinition,
            reason: format!(
                "field `{field}` must be a string or array of strings; got {}",
                other_type(other)
            ),
        }),
    }
}

fn parser_failure_class(error: &EngineError) -> ResolutionFailureClass {
    match error {
        EngineError::Shared(error) => parser_failure_class(error),
        EngineError::ProcessCreationBusy { .. } => ResolutionFailureClass::ProcessCreationBusy,
        EngineError::ParserFailed {
            kind: ParseErrKind::Syntax | ParseErrKind::Schema,
            ..
        } => ResolutionFailureClass::InvalidDefinition,
        EngineError::HandlerBinaryMissing { .. } | EngineError::HandlerSpawnFailed { .. } => {
            ResolutionFailureClass::DependencyUnavailable
        }
        EngineError::ParserFailed {
            kind: ParseErrKind::Internal,
            ..
        }
        | EngineError::ParserNotRegistered { .. }
        | EngineError::HandlerExitNonZero { .. }
        | EngineError::HandlerProtocolViolation { .. }
        | EngineError::Handler(_)
        | EngineError::Internal(_) => ResolutionFailureClass::InternalInvariant,
        _ => ResolutionFailureClass::InternalInvariant,
    }
}

/// Canonicalize a possibly-bare ID against a default kind.
///
/// `directive:foo/bar` and `@alias` pass through unchanged.
/// A bare `foo/bar` becomes `<default_kind>:foo/bar`.
pub(crate) fn ensure_canonical(id: &str, default_kind: &str) -> String {
    if id.starts_with('@') || id.contains(':') {
        id.to_string()
    } else {
        format!("{default_kind}:{id}")
    }
}

#[cfg(test)]
mod parser_failure_class_tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn shared_parser_failure_preserves_its_classification() {
        let error = EngineError::Shared(Arc::new(EngineError::ParserFailed {
            parser_id: "parser:test/example".to_string(),
            kind: ParseErrKind::Syntax,
            message: "invalid input".to_string(),
        }));
        assert_eq!(
            parser_failure_class(&error),
            ResolutionFailureClass::InvalidDefinition
        );
    }

    #[test]
    fn busy_parser_spawn_is_process_creation_busy() {
        let error = EngineError::Shared(Arc::new(EngineError::ProcessCreationBusy {
            subject: "parser:test/example".to_string(),
            detail: "timed out after 5000 ms".to_string(),
        }));
        assert_eq!(
            parser_failure_class(&error),
            ResolutionFailureClass::ProcessCreationBusy
        );
    }
}
