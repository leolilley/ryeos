//! Daemon-side kind composers — produce `KindComposedView` from the
//! resolved root + extends chain so the envelope ships a single composed
//! view that both launcher (policy) and runtime (prompt) consume.
//!
//! Subprocess-based, mirroring `parsers::ParserDispatcher`:
//!
//!   * Composer handler binaries register at boot via the
//!     `HandlerRegistry` (see `handlers::registry`). Their canonical
//!     refs are `handler:ryeos/core/<name>` (e.g.
//!     `handler:ryeos/core/extends-chain`,
//!     `handler:ryeos/core/identity`, `handler:ryeos/core/extends-chain`).
//!   * Kind schemas declare `composer: handler:ryeos/core/<name>`
//!     (REQUIRED on every kind — there is no silent "no composer"
//!     path) and an optional `composer_config:` blob the handler
//!     validates and consumes.
//!   * `ComposerRegistry::from_kinds` walks loaded kind schemas and
//!     binds each kind name to its declared handler PLUS the
//!     handler-validated config blob. The `compose()` call spawns
//!     the handler binary through the immutable node isolation and decodes the
//!     wire response into a
//!     `KindComposedView`.
//!
//! The engine code never names a kind in Rust string literals — the
//! kind→composer mapping is entirely data.

mod result_cache;

pub use result_cache::ComposeResultCacheStats;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ryeos_handler_protocol::{
    ComposeInput, ComposeItemContext, ComposeRequest, ComposeSuccess, ComposerFieldRequirement,
    ComposerFieldSemantics, HandlerRequest, HandlerResponse, ResolutionStepNameWire,
    TrustClassWire,
};
use serde_json::Value;

use crate::error::EngineError;
use crate::handlers::subprocess::run_handler_subprocess;
use crate::handlers::{HandlerRegistry, HandlerServes, VerifiedHandler};
use crate::kind_registry::{KindRegistry, KindSchema};
use crate::resolution::{
    KindComposedView, ResolutionError, ResolutionFailureClass, ResolutionStepDecl,
    ResolutionStepName, ResolvedAncestor, TrustClass,
};

const COMPOSE_TIMEOUT: Duration = Duration::from_secs(30);

/// One bound composer entry: the verified handler plus the kind
/// schema's `composer_config` blob it was bound with at boot.
///
/// The handler is held by `Arc<VerifiedHandler>` so the dispatcher
/// can hand a cheap reference to long-lived contexts that walk many
/// kinds. Config validation is performed at boot time by
/// `boot_validation` via a subprocess call — `from_kinds` does not
/// validate the config itself (parser symmetry: the parser dispatcher
/// also defers config validation to boot).
#[derive(Debug, Clone)]
struct BoundComposer {
    handler: Arc<VerifiedHandler>,
    config: Value,
    field_requirements: Vec<ComposerFieldRequirement>,
}

impl BoundComposer {
    /// The cache key of `request` to this composer, when its response may be
    /// cached: the handler's signed descriptor declares content-addressed
    /// results and its exact binary is resolved.
    fn result_cache_key(
        &self,
        handler_registry_fingerprint: &str,
        request: &ComposeRequest,
    ) -> Option<result_cache::ComposeResultCacheKey> {
        let VerifiedHandler::Resolved {
            canonical_ref,
            descriptor,
            descriptor_content_digest,
            resolved_binary_hash,
            ..
        } = self.handler.as_ref()
        else {
            return None;
        };
        if !descriptor.cache.is_content_addressed() {
            return None;
        }
        result_cache::ComposeResultCacheKey::new(
            handler_registry_fingerprint,
            canonical_ref,
            descriptor_content_digest,
            resolved_binary_hash,
            request,
        )
    }
}

/// Registry of kind composers, one per kind name.
///
/// Built data-drivenly via `from_kinds`: each kind schema declares a
/// composer handler ref (`handler:ryeos/core/<name>`) + an optional
/// `composer_config`, and we look the ref up in the supplied
/// `HandlerRegistry` to bind kind→(handler, config).
///
/// Symmetric in shape to how `ParserDispatcher` is built from
/// descriptors + handlers. There is no `with_defaults()` constructor
/// — the kind schemas are the only source of truth for which composer
/// handles which kind.
#[derive(Debug, Clone)]
pub struct ComposerRegistry {
    composers: HashMap<String, BoundComposer>,
    launch_runtime: Arc<crate::handlers::subprocess::HandlerLaunchRuntime>,
    /// Fingerprint of the handler registry the composers were bound from.
    handler_registry_fingerprint: String,
    // Follow-up for any future runtime isolation-policy apply: the launch
    // runtime, and with it the isolation snapshot, is fixed when this registry
    // is built, and no running daemon replaces it, so the cache below never
    // outlives a policy change. A runtime apply must rebuild this registry
    // (and so start an empty cache) or add the isolation snapshot's identity
    // to the cache key.
    /// Responses of composers that declare content-addressed results. Owned
    /// by this registry and its clones only, so every response in it was
    /// produced under this registry's handlers and this launch runtime: the
    /// same isolation snapshot, mounts and scrubbed environment.
    results: Arc<result_cache::ComposeResultCache>,
}

impl ComposerRegistry {
    /// Empty registry. Mostly useful in tests where no composer dispatch
    /// is exercised; production paths build via `from_kinds`.
    pub fn new() -> Self {
        Self {
            composers: HashMap::new(),
            launch_runtime: Arc::new(crate::handlers::subprocess::HandlerLaunchRuntime::disabled()),
            handler_registry_fingerprint: String::new(),
            results: Arc::default(),
        }
    }

    /// Build by walking loaded kind schemas: for each kind, look up
    /// its declared composer handler ref in `handlers` (verifying
    /// `serves: composer`), and bind the kind name to (handler, config).
    ///
    /// Symmetric in shape to how `ParserDispatcher` is built from
    /// descriptors + the handler registry. Fails loud if any kind
    /// references an unknown handler ref or one that does not serve
    /// `composer`.
    ///
    /// `composer_config` validation happens at boot via subprocess
    /// (see `boot_validation::validate_boot`), not here — `from_kinds`
    /// only checks the structural binding so engine startup can
    /// distinguish wiring errors (this fn) from per-handler validation
    /// errors (boot validation aggregates those into `BootIssue`s).
    pub fn from_kinds(
        kinds: &KindRegistry,
        handlers: &Arc<HandlerRegistry>,
    ) -> Result<Self, EngineError> {
        let mut composers: HashMap<String, BoundComposer> = HashMap::new();
        let mut missing: Vec<(String, String)> = Vec::new();
        let mut wrong_serves: Vec<(String, String)> = Vec::new();

        let mut kind_names: Vec<&str> = kinds.kinds().collect();
        kind_names.sort();
        for kind in kind_names {
            let schema = match kinds.get(kind) {
                Some(s) => s,
                None => continue,
            };
            match handlers.ensure_serves(&schema.composer, HandlerServes::Composer) {
                Ok(handler) => {
                    composers.insert(
                        kind.to_owned(),
                        BoundComposer {
                            handler: Arc::new(handler.clone()),
                            config: schema.composer_config.clone(),
                            field_requirements: field_requirements_for_schema(schema),
                        },
                    );
                }
                Err(crate::handlers::HandlerError::NotRegistered { .. }) => {
                    missing.push((kind.to_owned(), schema.composer.clone()));
                }
                Err(crate::handlers::HandlerError::ServesMismatch { .. }) => {
                    wrong_serves.push((kind.to_owned(), schema.composer.clone()));
                }
                Err(other) => {
                    return Err(EngineError::SchemaLoaderError {
                        reason: format!(
                            "ComposerRegistry::from_kinds: kind `{kind}` composer ref \
                             `{}` failed handler-registry lookup: {other}",
                            schema.composer
                        ),
                    });
                }
            }
        }

        if !missing.is_empty() || !wrong_serves.is_empty() {
            let mut detail = String::new();
            for (k, h) in &missing {
                detail.push_str(&format!(
                    "\n  - kind `{k}` declares composer `{h}` which is not registered in HandlerRegistry"
                ));
            }
            for (k, h) in &wrong_serves {
                detail.push_str(&format!(
                    "\n  - kind `{k}` composer `{h}` is registered but does not serve `composer`"
                ));
            }
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "ComposerRegistry::from_kinds: {} faulty kind binding(s):{detail}",
                    missing.len() + wrong_serves.len()
                ),
            });
        }

        Ok(Self {
            composers,
            launch_runtime: Arc::clone(handlers.launch_runtime()),
            handler_registry_fingerprint: handlers.fingerprint().to_owned(),
            results: Arc::default(),
        })
    }

    /// Test-only registration for synthetic cross-registry fixtures.
    /// Production has no registration escape hatch: every bound composer and
    /// exact-value requirement comes from the verified kind registry and every
    /// production registry retains the immutable node isolation snapshot.
    #[cfg(test)]
    pub(crate) fn register(&mut self, kind: &str, handler: Arc<VerifiedHandler>, config: Value) {
        self.composers.insert(
            kind.to_string(),
            BoundComposer {
                handler,
                config,
                field_requirements: Vec::new(),
            },
        );
    }

    /// True iff a composer is bound for `kind`.
    pub fn contains(&self, kind: &str) -> bool {
        self.composers.contains_key(kind)
    }

    /// Iterate over the kinds for which a composer is registered.
    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.composers.keys().map(|s| s.as_str())
    }

    /// Look up the canonical handler ref + composer_config bound to
    /// `kind`. Used by boot validation to drive subprocess-based
    /// `composer_config` validation without exposing the
    /// `VerifiedHandler` itself.
    pub fn handler_ref_for(&self, kind: &str) -> Option<(&str, &Value)> {
        self.composers
            .get(kind)
            .map(|b| (b.handler.canonical_ref(), &b.config))
    }

    /// Run the composer for `kind`. Spawns the handler subprocess
    /// through the immutable node isolation, serializes
    /// `(root, ancestors)` as a slim `ComposeRequest`, and decodes
    /// the response into a `KindComposedView`.
    ///
    /// Returns `ResolutionError::StepFailed` when the handler reports
    /// a `ComposeErr`, and bubbles transport / protocol failures via
    /// `EngineError` mapped through `ResolutionError::StepFailed`.
    pub fn compose(
        &self,
        kind: &str,
        root: &ResolvedAncestor,
        root_parsed: &Value,
        ancestors: &[ResolvedAncestor],
        ancestor_parsed: &[Value],
    ) -> Result<KindComposedView, ResolutionError> {
        let bound = self
            .composers
            .get(kind)
            .ok_or_else(|| ResolutionError::StepFailed {
                step: ResolutionStepName::PipelineInit,
                class: ResolutionFailureClass::InternalInvariant,
                reason: format!(
                    "no composer bound for kind `{kind}` — production paths must \
                     bind every kind via ComposerRegistry::from_kinds"
                ),
            })?;

        if ancestors.len() != ancestor_parsed.len() {
            return Err(ResolutionError::StepFailed {
                step: ResolutionStepName::PipelineInit,
                class: ResolutionFailureClass::InternalInvariant,
                reason: format!(
                    "ancestors ({}) / ancestor_parsed ({}) length mismatch — \
                     caller must keep them parallel",
                    ancestors.len(),
                    ancestor_parsed.len()
                ),
            });
        }

        // The request is built here, from the items the caller has just
        // loaded and signature-verified. The cache key is computed from this
        // request, so a response is only reused for the same verified content.
        let request = ComposeRequest {
            composer_config: bound.config.clone(),
            root: to_compose_input(root, root_parsed.clone()),
            ancestors: ancestors
                .iter()
                .zip(ancestor_parsed.iter())
                .map(|(a, p)| to_compose_input(a, p.clone()))
                .collect(),
        };

        // What a cache hit skips, because no process is launched: the
        // per-launch check that the executable on disk still has its admitted
        // digest, and, outside a guarded operation, the per-launch
        // verification of the installed bundles. The executable digest in
        // the key is the one recorded when the handler registry was loaded.
        // A held response was produced by a launch that passed both checks
        // for that same digest, so what is served is still the admitted
        // binary's output for this exact request. A hit never vouches for
        // the bundles as they are now: that remains the enclosing guarded
        // operation's verification.
        let success = match bound.result_cache_key(&self.handler_registry_fingerprint, &request) {
            Some(key) => self
                .results
                .get_or_launch(key, || self.launch_compose(bound, request))?,
            None => self.launch_compose(bound, request)?,
        };

        // The engine's own checks run on every compose, whether the response
        // was just produced or was held: they depend on this kind's
        // requirements, which are not part of the request.
        validate_declared_capability_narrowing(
            kind,
            root_parsed,
            ancestor_parsed,
            &success.composed,
        )?;
        validate_composed_field_requirements(
            kind,
            &bound.field_requirements,
            root_parsed,
            ancestor_parsed,
            &success.composed,
        )?;
        Ok(success_to_view(success))
    }

    /// Launch the composer subprocess for one request. Every failure, a
    /// launch that could not start or timed out and a composer that reported
    /// an error alike, is an `Err`, and an `Err` is never cached.
    fn launch_compose(
        &self,
        bound: &BoundComposer,
        request: ComposeRequest,
    ) -> Result<ComposeSuccess, ResolutionError> {
        let response = run_handler_subprocess(
            &bound.handler,
            &HandlerRequest::Compose(request),
            COMPOSE_TIMEOUT,
            &self.launch_runtime,
        )
        .map_err(engine_to_resolution_error)?;

        match response {
            HandlerResponse::ComposeOk(success) => Ok(success),
            HandlerResponse::ComposeErr { step, reason } => Err(ResolutionError::StepFailed {
                step: wire_step_to_engine(step),
                class: ResolutionFailureClass::InvalidDefinition,
                reason,
            }),
            other => Err(ResolutionError::StepFailed {
                step: ResolutionStepName::PipelineInit,
                class: ResolutionFailureClass::InternalInvariant,
                reason: format!(
                    "composer handler `{}` returned unexpected response: {other:?}",
                    bound.handler.canonical_ref()
                ),
            }),
        }
    }

    /// Counts of this registry's compose-result cache.
    pub fn result_cache_stats(&self) -> ComposeResultCacheStats {
        self.results.stats()
    }
}

/// Independent engine-side defense for the common execution-capability
/// contract. A trusted composer remains responsible for producing the value,
/// but cannot admit a direct-edge widening or publish a value other than the
/// nearest valid declaration.
fn validate_declared_capability_narrowing(
    kind: &str,
    root: &Value,
    ancestors: &[Value],
    composed: &Value,
) -> Result<(), ResolutionError> {
    let mut effective: Option<Vec<String>> = None;
    for source in ancestors.iter().chain(std::iter::once(root)) {
        let Some(declared) = source
            .get("requires")
            .and_then(|value| value.get("capabilities"))
            .and_then(|value| value.get("declared"))
            .filter(|value| !value.is_null())
        else {
            continue;
        };
        let child = declared
            .as_array()
            .ok_or_else(|| invalid_capability_definition(kind, "declared must be a list"))?
            .iter()
            .map(|value| {
                value.as_str().map(String::from).ok_or_else(|| {
                    invalid_capability_definition(kind, "declared must contain only strings")
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(parent) = effective.as_ref()
            && let Some(widened) = child.iter().find(|child| {
                !parent
                    .iter()
                    .any(|parent| capability_pattern_covers(parent, child))
            })
        {
            return Err(invalid_capability_definition(
                kind,
                &format!("declared widens its direct parent with `{widened}`"),
            ));
        }
        effective = Some(child);
    }

    let actual = composed
        .get("requires")
        .and_then(|value| value.get("capabilities"))
        .and_then(|value| value.get("declared"))
        .filter(|value| !value.is_null());
    let expected = effective
        .as_ref()
        .map(|caps| caps.iter().cloned().map(Value::String).collect::<Vec<_>>())
        .map(Value::Array);
    if actual != expected.as_ref() {
        return Err(ResolutionError::StepFailed {
            step: ResolutionStepName::PipelineInit,
            class: ResolutionFailureClass::InternalInvariant,
            reason: format!(
                "composer for kind `{kind}` changed the effective requires.capabilities.declared value"
            ),
        });
    }
    Ok(())
}

fn invalid_capability_definition(kind: &str, reason: &str) -> ResolutionError {
    ResolutionError::StepFailed {
        step: ResolutionStepName::PipelineInit,
        class: ResolutionFailureClass::InvalidDefinition,
        reason: format!("kind `{kind}` has invalid requires.capabilities.{reason}"),
    }
}

use crate::capability_cover::capability_pattern_covers;

/// Derive exact-value composer requirements from one verified kind schema.
///
/// The contract is entirely schema-shaped: no kind name, item ref, composer
/// handler, or handler-private strategy appears here.
pub(crate) fn field_requirements_for_schema(schema: &KindSchema) -> Vec<ComposerFieldRequirement> {
    let semantics = if schema
        .resolution
        .iter()
        .any(|step| matches!(step, ResolutionStepDecl::ResolveExtendsChain { .. }))
    {
        ComposerFieldSemantics::InheritOrReplace
    } else {
        ComposerFieldSemantics::RootVerbatim
    };
    let mut requirements = Vec::new();
    if let Some(target) = schema.execution.as_ref().and_then(|e| e.target.as_ref())
        && target.request_format.is_some()
    {
        requirements.push(ComposerFieldRequirement {
            path: target.path.clone(),
            semantics: ComposerFieldSemantics::RootVerbatim,
        });
    }
    if let Some(declaration) = schema
        .execution
        .as_ref()
        .and_then(|execution| execution.history_policy.as_ref())
    {
        requirements.push(ComposerFieldRequirement {
            path: vec![declaration.composed_path.clone()],
            semantics,
        });
    }
    if let Some(declaration) = schema
        .execution
        .as_ref()
        .and_then(|execution| execution.hooks.as_ref())
    {
        requirements.push(ComposerFieldRequirement {
            path: declaration.authored_path.clone(),
            semantics: if schema
                .resolution
                .iter()
                .any(|step| matches!(step, ResolutionStepDecl::ResolveExtendsChain { .. }))
            {
                ComposerFieldSemantics::InheritOrReplace
            } else {
                ComposerFieldSemantics::RootVerbatim
            },
        });
    }
    if schema.external_content_contract().is_some() {
        requirements.push(ComposerFieldRequirement {
            path: vec!["external_content".to_string()],
            semantics,
        });
    }
    requirements
}

/// Defense in depth after every compose: verify the handler actually emitted
/// the exact value it acknowledged at boot. This catches handler regressions
/// independently of config validation and keeps destructive policy fields from
/// being partially merged or reinterpreted at runtime.
fn validate_composed_field_requirements(
    kind: &str,
    requirements: &[ComposerFieldRequirement],
    root: &Value,
    ancestors: &[Value],
    composed: &Value,
) -> Result<(), ResolutionError> {
    for requirement in requirements {
        let expected = match requirement.semantics {
            ComposerFieldSemantics::RootVerbatim => value_at_path(root, &requirement.path),
            ComposerFieldSemantics::InheritOrReplace => value_at_path(root, &requirement.path)
                .or_else(|| {
                    ancestors
                        .iter()
                        .rev()
                        .find_map(|ancestor| value_at_path(ancestor, &requirement.path))
                }),
        };
        let actual = value_at_path(composed, &requirement.path);
        if actual != expected {
            return Err(ResolutionError::StepFailed {
                step: ResolutionStepName::PipelineInit,
                class: ResolutionFailureClass::InternalInvariant,
                reason: format!(
                    "composer for kind `{kind}` violated {:?} semantics for exact-value path `{}`",
                    requirement.semantics,
                    requirement.path.join(".")
                ),
            });
        }
    }
    Ok(())
}

fn value_at_path<'a>(value: &'a Value, path: &[String]) -> Option<&'a Value> {
    path.iter()
        .try_fold(value, |current, segment| current.get(segment))
}

impl Default for ComposerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn to_compose_input(a: &ResolvedAncestor, parsed: Value) -> ComposeInput {
    ComposeInput {
        item: ComposeItemContext {
            requested_id: a.requested_id.clone(),
            resolved_ref: a.resolved_ref.clone(),
            trust_class: trust_class_to_wire(a.trust_class),
        },
        parsed,
    }
}

fn trust_class_to_wire(t: TrustClass) -> TrustClassWire {
    match t {
        TrustClass::TrustedBundle => TrustClassWire::TrustedBundle,
        TrustClass::TrustedProject => TrustClassWire::TrustedProject,
        TrustClass::TrustedNode => TrustClassWire::TrustedNode,
        TrustClass::UntrustedProject => TrustClassWire::UntrustedProject,
        TrustClass::Unsigned => TrustClassWire::Unsigned,
    }
}

fn wire_step_to_engine(s: ResolutionStepNameWire) -> ResolutionStepName {
    match s {
        ResolutionStepNameWire::PipelineInit => ResolutionStepName::PipelineInit,
        ResolutionStepNameWire::ResolveExtendsChain => ResolutionStepName::ResolveExtendsChain,
        ResolutionStepNameWire::ResolveReferences => ResolutionStepName::ResolveReferences,
    }
}

fn success_to_view(s: ComposeSuccess) -> KindComposedView {
    KindComposedView {
        composed: s.composed,
        derived: s.derived.into_iter().collect(),
        policy_facts: s.policy_facts.into_iter().collect(),
    }
}

fn engine_to_resolution_error(e: EngineError) -> ResolutionError {
    let class = match &e {
        error if error.is_process_creation_busy() => ResolutionFailureClass::ProcessCreationBusy,
        EngineError::HandlerBinaryMissing { .. } | EngineError::HandlerSpawnFailed { .. } => {
            ResolutionFailureClass::DependencyUnavailable
        }
        _ => ResolutionFailureClass::InternalInvariant,
    };
    ResolutionError::StepFailed {
        step: ResolutionStepName::PipelineInit,
        class,
        reason: format!("composer handler subprocess failed: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kind_registry::KindRegistry;
    use crate::resolution::{ResolutionStepName, ResolvedAncestor, TrustClass};
    use crate::test_support::load_live_handler_registry;
    use crate::trust::{TrustStore, TrustedSigner};
    use lillux::crypto::Ed25519SigningKey;
    use lillux::signature::compute_fingerprint;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn handler_spawn_busy_maps_to_process_creation_busy() {
        let busy = || EngineError::ProcessCreationBusy {
            subject: "handler:ryeos/core/extends-chain".to_string(),
            detail: "timed out after 5000 ms".to_string(),
        };
        for error in [busy(), EngineError::Shared(std::sync::Arc::new(busy()))] {
            assert!(matches!(
                engine_to_resolution_error(error),
                ResolutionError::StepFailed {
                    class: ResolutionFailureClass::ProcessCreationBusy,
                    ..
                }
            ));
        }
        // A missing binary is still a hard dependency failure.
        assert!(matches!(
            engine_to_resolution_error(EngineError::HandlerSpawnFailed {
                handler: "handler:x".to_string(),
                detail: "no such file".to_string(),
            }),
            ResolutionError::StepFailed {
                class: ResolutionFailureClass::DependencyUnavailable,
                ..
            }
        ));
    }

    fn tempdir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rye_composer_reg_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Trust store anchored to the platform-author key — needed so
    /// schemas signed in this test fixture verify under the same
    /// loader path the production engine uses.
    fn signing_key_with_trust() -> (Ed25519SigningKey, TrustStore) {
        let sk = Ed25519SigningKey::from_seed(&[5u8; 32]);
        let vk = sk.verifying_key();
        let ts = TrustStore::from_signers(vec![TrustedSigner {
            fingerprint: compute_fingerprint(&vk),
            verifying_key: vk,
            label: None,
        }]);
        (sk, ts)
    }

    #[test]
    fn engine_rejects_direct_edge_capability_widening() {
        let ancestors = vec![json!({
            "requires": {"capabilities": {"declared": ["ryeos.execute.tool.read"]}}
        })];
        let root = json!({
            "requires": {"capabilities": {"declared": ["ryeos.execute.tool.write"]}}
        });
        let error = validate_declared_capability_narrowing("synthetic", &root, &ancestors, &root)
            .unwrap_err();
        assert!(error.to_string().contains("widens its direct parent"));
    }

    #[test]
    fn engine_rejects_composer_capability_projection_divergence() {
        let root = json!({
            "requires": {"capabilities": {"declared": ["ryeos.execute.tool.read"]}}
        });
        let composed = json!({
            "requires": {"capabilities": {"declared": ["ryeos.execute.tool.write"]}}
        });
        let error =
            validate_declared_capability_narrowing("synthetic", &root, &[], &composed).unwrap_err();
        assert!(error.to_string().contains("changed the effective"));
    }

    fn write_kind(
        root: &std::path::Path,
        kind: &str,
        composer: &str,
        composer_config_yaml: Option<&str>,
        sk: &Ed25519SigningKey,
    ) {
        let cfg_block = composer_config_yaml
            .map(|c| format!("composer_config:\n{c}"))
            .unwrap_or_default();
        let yaml = format!(
            "\
location:
  directory: {kind}s
resolution: []
effective_trust:
  include_references: false
formats:
  - extensions: [\".md\"]
    parser: parser:ryeos/core/markdown/extends_chain
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
composer: {composer}
{cfg_block}composed_value_contract:
  root_type: mapping
  required: {{}}
"
        );
        let dir = root.join(kind);
        fs::create_dir_all(&dir).unwrap();
        let signed = lillux::signature::sign_content(&yaml, sk, "#", None);
        fs::write(dir.join(format!("{kind}.kind-schema.yaml")), signed).unwrap();
    }

    /// Synthetic kind names — engine code under
    /// `crates/engine/ryeos-engine/src/composers/` contains zero string literals
    /// naming a real kind. The composer refs are real handler refs
    /// that the live `HandlerRegistry` can resolve to a verified
    /// composer binary.
    #[test]
    fn from_kinds_binds_each_kind_to_its_declared_handler() {
        crate::skip_without_live_bundles!();
        let root = tempdir();
        let (sk, ts) = signing_key_with_trust();
        let cfg = "  extends_field: ext\n  fields: []\n";
        write_kind(
            &root,
            "alpha",
            "handler:ryeos/core/extends-chain",
            Some(cfg),
            &sk,
        );
        write_kind(&root, "beta", "handler:ryeos/core/identity", None, &sk);
        write_kind(
            &root,
            "gamma",
            "handler:ryeos/core/extends-chain",
            Some(cfg),
            &sk,
        );
        let kinds = KindRegistry::load_base(&[root], &ts).unwrap();

        let handlers = load_live_handler_registry();
        let reg = ComposerRegistry::from_kinds(&kinds, &handlers).unwrap();
        assert!(reg.contains("alpha"));
        assert!(reg.contains("beta"));
        assert!(reg.contains("gamma"));
        let mut names: Vec<&str> = reg.kinds().collect();
        names.sort();
        assert_eq!(names, vec!["alpha", "beta", "gamma"]);
    }

    /// The generic extends-chain composer projects effective capabilities
    /// directly from the composed value; no kind-specific composer participates.
    #[test]
    fn extends_chain_projects_effective_caps() {
        crate::skip_without_live_bundles!();
        let root = tempdir();
        let (sk, ts) = signing_key_with_trust();
        let cfg = r#"
  extends_field: ext
  fields: []
  policy_facts:
    - name: effective_caps
      path: ["permissions", "execute"]
      expect: array_of_strings
"#;
        write_kind(
            &root,
            "directive",
            "handler:ryeos/core/extends-chain",
            Some(cfg),
            &sk,
        );
        let kinds = KindRegistry::load_base(std::slice::from_ref(&root), &ts).unwrap();

        let handlers = load_live_handler_registry();
        let reg = ComposerRegistry::from_kinds(&kinds, &handlers).unwrap();

        let parsed = json!({
            "permissions": {
                "execute": ["ryeos.execute.tool.echo", "ryeos.execute.tool.read"]
            }
        });
        let anc = ResolvedAncestor {
            requested_id: "directive:test".into(),
            resolved_ref: "directive:test".into(),
            source_path: root.join("directive/test.directive.md"),
            source_space: crate::contracts::ItemSpace::Bundle,
            source_root: crate::contracts::ItemSourceRoot::Bundle {
                name: "fixture".to_string(),
            },
            trust_class: TrustClass::TrustedBundle,
            signer_fingerprint: Some("fixture-signer".to_string()),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: String::new(),
            source_content_digest: String::new(),
            raw_content_digest: String::new(),
        };
        let view = reg.compose("directive", &anc, &parsed, &[], &[]).unwrap();
        let caps = view.policy_fact_string_seq("effective_caps");
        assert_eq!(
            caps,
            vec!["ryeos.execute.tool.echo", "ryeos.execute.tool.read"],
            "extends_chain effective_caps projection must work unchanged"
        );
    }

    /// The shipped composers declare content-addressed results, so the live
    /// registry answers a repeated request without a second launch, launches
    /// again for changed content, and never keeps a failed compose.
    #[test]
    fn shipped_composers_reuse_a_response_only_for_the_same_request() {
        crate::skip_without_live_bundles!();
        let root = tempdir();
        let (sk, ts) = signing_key_with_trust();
        let cfg = "  extends_field: extends\n  fields: []\n";
        write_kind(
            &root,
            "directive",
            "handler:ryeos/core/extends-chain",
            Some(cfg),
            &sk,
        );
        let kinds = KindRegistry::load_base(std::slice::from_ref(&root), &ts).unwrap();
        let handlers = load_live_handler_registry();
        let reg = ComposerRegistry::from_kinds(&kinds, &handlers).unwrap();
        // A clone, as a request engine holds, shares the cache.
        let clone = reg.clone();

        let item = |trust_class| ResolvedAncestor {
            requested_id: "directive:test".into(),
            resolved_ref: "directive:test".into(),
            source_path: root.join("directive/test.directive.md"),
            source_space: crate::contracts::ItemSpace::Bundle,
            source_root: crate::contracts::ItemSourceRoot::Bundle {
                name: "fixture".to_string(),
            },
            trust_class,
            signer_fingerprint: Some("fixture-signer".to_string()),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: String::new(),
            source_content_digest: String::new(),
            raw_content_digest: String::new(),
        };
        let trusted = item(TrustClass::TrustedBundle);
        let original = json!({"body": "original"});
        let edited = json!({"body": "edited in place"});
        let counts = |registry: &ComposerRegistry| {
            let stats = registry.result_cache_stats();
            (stats.hits, stats.misses)
        };

        let first = reg
            .compose("directive", &trusted, &original, &[], &[])
            .unwrap();
        assert_eq!(counts(&reg), (0, 1));
        let again = clone
            .compose("directive", &trusted, &original, &[], &[])
            .unwrap();
        assert_eq!(
            counts(&reg),
            (1, 1),
            "the same request is not launched again"
        );
        assert_eq!(again.composed, first.composed);

        // The same ref with different content.
        let changed = reg
            .compose("directive", &trusted, &edited, &[], &[])
            .unwrap();
        assert_eq!(counts(&reg), (1, 2));
        assert_ne!(changed.composed, first.composed);

        // The same content verified under another trust class is another
        // request, whatever the composer then makes of it.
        let _ = reg.compose(
            "directive",
            &item(TrustClass::UntrustedProject),
            &original,
            &[],
            &[],
        );
        assert_eq!(counts(&reg), (1, 3));

        // A compose the handler refuses is launched each time and never held.
        let entries = reg.result_cache_stats().entries;
        let malformed = json!({"extends": 7});
        for attempt in 1..=2 {
            assert!(
                reg.compose("directive", &trusted, &malformed, &[], &[])
                    .is_err()
            );
            assert_eq!(counts(&reg), (1, 3 + attempt));
            assert_eq!(reg.result_cache_stats().entries, entries);
        }

        // A registry bound again from the same kinds starts with no responses.
        let rebuilt = ComposerRegistry::from_kinds(&kinds, &handlers).unwrap();
        rebuilt
            .compose("directive", &trusted, &original, &[], &[])
            .unwrap();
        assert_eq!(counts(&rebuilt), (0, 1));
    }

    /// A composer whose launch fails is launched again on every attempt:
    /// the failure reaches the caller and nothing is held for the request.
    #[test]
    fn a_composer_that_cannot_be_launched_is_never_cached() {
        let root = tempdir();
        let handler = VerifiedHandler::Resolved {
            canonical_ref: "handler:test/absent-composer".into(),
            descriptor: crate::handlers::HandlerDescriptor {
                category: "test".into(),
                name: "absent-composer".into(),
                kind: "handler".into(),
                serves: HandlerServes::Composer,
                binary_ref: "bin/test/absent-composer".into(),
                abi_version: "v3".into(),
                required_caps: Vec::new(),
                description: String::new(),
                cache: crate::handlers::descriptor::HandlerResultCachePolicy::ContentAddressed,
            },
            trust_class: TrustClass::TrustedBundle,
            bundle_root: root.clone(),
            descriptor_path: root.join("absent-composer.yaml"),
            descriptor_content_digest: "d".repeat(64),
            descriptor_signer_fingerprint: "f".repeat(64),
            // No file exists here, so the launch itself fails.
            resolved_binary_path: root.join("absent-composer"),
            resolved_binary_hash: "b".repeat(64),
            resolved_binary_manifest_hash: "m".repeat(64),
            resolved_binary_signer_fingerprint: "f".repeat(64),
        };
        let mut reg = ComposerRegistry::new();
        reg.register("synthetic", Arc::new(handler), json!({}));

        let item = ResolvedAncestor {
            requested_id: "synthetic:test".into(),
            resolved_ref: "synthetic:test".into(),
            source_path: root.join("test.yaml"),
            source_space: crate::contracts::ItemSpace::Bundle,
            source_root: crate::contracts::ItemSourceRoot::Bundle {
                name: "fixture".to_string(),
            },
            trust_class: TrustClass::TrustedBundle,
            signer_fingerprint: Some("fixture-signer".to_string()),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: String::new(),
            source_content_digest: String::new(),
            raw_content_digest: String::new(),
        };
        for attempt in 1..=3 {
            let error = reg
                .compose("synthetic", &item, &json!({"body": "x"}), &[], &[])
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("composer handler subprocess failed"),
                "{error}"
            );
            let stats = reg.result_cache_stats();
            assert_eq!((stats.hits, stats.misses, stats.entries), (0, attempt, 0));
        }
    }

    #[test]
    fn from_kinds_fails_loud_for_unregistered_handler() {
        crate::skip_without_live_bundles!();
        let root = tempdir();
        let (sk, ts) = signing_key_with_trust();
        write_kind(&root, "alpha", "handler:totally/made/up", None, &sk);
        let kinds = KindRegistry::load_base(&[root], &ts).unwrap();

        let handlers = load_live_handler_registry();
        let err = ComposerRegistry::from_kinds(&kinds, &handlers).unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("handler:totally/made/up") && msg.contains("alpha"),
            "expected unknown-handler error naming both kind and handler, got: {msg}"
        );
    }

    #[test]
    fn exact_value_guard_rejects_partial_merge_and_preserves_null() {
        let requirements = vec![ComposerFieldRequirement {
            path: vec!["policy".into()],
            semantics: ComposerFieldSemantics::InheritOrReplace,
        }];
        let root = json!({"other": true});
        let ancestors = vec![
            json!({"policy": {"base": true}}),
            json!({"policy": {"nearest": true}}),
        ];
        validate_composed_field_requirements(
            "synthetic",
            &requirements,
            &root,
            &ancestors,
            &json!({"policy": {"nearest": true}}),
        )
        .unwrap();
        assert!(
            validate_composed_field_requirements(
                "synthetic",
                &requirements,
                &root,
                &ancestors,
                &json!({"policy": {"base": true, "nearest": true}}),
            )
            .is_err()
        );

        let root_null = json!({"policy": null});
        validate_composed_field_requirements(
            "synthetic",
            &requirements,
            &root_null,
            &ancestors,
            &json!({"policy": null}),
        )
        .unwrap();
    }
}

#[cfg(test)]
mod current_target_verbatim_controls {
    use super::*;
    #[test]
    fn whole_target_presence_null_and_nested_replacement_are_enforced() {
        let requirements = vec![ComposerFieldRequirement {
            path: vec!["supported_target".into()],
            semantics: ComposerFieldSemantics::RootVerbatim,
        }];
        let root = serde_json::json!({"supported_target":{"schema":"ryeos.execution_target.v1",
            "os":"linux","arch":"x86_64","resources":[],"original_physical_bounds":null}});
        validate_composed_field_requirements("control", &requirements, &root, &[], &root).unwrap();
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"supported_target":null}),
            serde_json::json!({"supported_target":{"os":"linux","arch":"x86_64"}}),
        ] {
            assert!(
                validate_composed_field_requirements("control", &requirements, &root, &[], &bad)
                    .is_err()
            );
        }
        assert!(
            validate_composed_field_requirements(
                "control",
                &requirements,
                &serde_json::json!({}),
                &[],
                &root
            )
            .is_err()
        );
    }
}
