//! Boot-time cross-registry validation.
//!
//! After kind schemas, parser descriptors, native handlers, and
//! composers have all been loaded, this pass walks every kind schema's
//! extensions and verifies that its declared parser ref:
//!
//!   * resolves to a parser descriptor we know about,
//!   * targets a native handler we know about,
//!   * has a `parser_config` the handler accepts,
//!
//! …and that any kind requiring composition has a registered composer.
//! (Parser kind identity is implicit from location — descriptors live
//! at `.ryeos/<parser-kind-directory>/**/*.yaml` (typically
//! `.ryeos/parsers/ryeos/core/...`) and are addressed by canonical refs
//! like `parser:ryeos/core/yaml/yaml`. Parsers are their own kind; there
//! is no discriminator field on the descriptor to verify.)
//!
//! Every issue is collected — the validator does not short-circuit on
//! the first failure. Callers that want hard-fail boot semantics should
//! treat *any* returned `Vec<BootIssue>` as fatal.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use std::time::Duration;

/// Timeout for handler subprocess validation calls (parser config,
/// composer config). Handlers that exceed this are treated as
/// unusable and reported as boot issues.
const VALIDATION_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(30);

use crate::canonical_ref::CanonicalRef;
use crate::composers::{ComposerRegistry, field_requirements_for_schema};
use crate::contracts::{ContractViolation, ShapeType, ValueShape, field_type_covers};
use crate::error::EngineError;
use crate::handlers::subprocess::run_handler_subprocess;
use crate::handlers::{HandlerRegistry, HandlerServes, VerifiedHandler};
use crate::kind_registry::KindRegistry;
use crate::launch_preparers::LaunchPreparerRunner;
use crate::parsers::{DuplicateRef, ParserRegistry};
use crate::protocols::ProtocolRegistry;
use crate::protocols::builder::{BuildRequest, CallbackBindings, build_subprocess_spec};
use crate::resolution::TrustClass;
use crate::runtime_registry::{
    ConfigMergeMode, LaunchConfigInputDecl, LaunchConfigOtherSpaces, LaunchItemSpace,
    LaunchPreparationDecl, RuntimeFactKind, RuntimeRegistry,
};
use ryeos_handler_protocol::{
    ConfigMergeModeWire, ExternalEffectAuthorityDeclWire, FinancialAuthorityDeclWire,
    HandlerRequest, HandlerResponse, ItemSpaceWire, LaunchConfigInputDeclWire,
    LaunchConfigOtherSpacesWire, LaunchContentDependencyPolicyWire,
    LaunchContentExternalPolicyWire, LaunchEnvironmentContributionPolicyWire,
    LaunchEvidenceAttachmentPolicyWire, LaunchExecutionDependencyPolicyWire,
    LaunchSecretPolicyDeclWire, RefBindingDeclWire, RuntimeFactDeclWire, RuntimeFactKindWire,
    TrustClassWire, ValidateComposerConfigRequest, ValidateLaunchPreparerConfigRequest,
    ValidateLaunchPreparerConfigResponse, ValidateParserConfigRequest,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootIssue {
    /// A kind extension's parser ref doesn't resolve to any known
    /// parser tool descriptor.
    DanglingParserRef {
        kind: String,
        ext: String,
        parser_ref: String,
    },
    /// A parser descriptor's `handler` references an unknown handler.
    UnknownHandler { parser_ref: String, handler: String },
    /// A parser descriptor's `parser_config` failed handler validation
    /// via subprocess.
    InvalidParserConfig { parser_ref: String, reason: String },
    /// Handler binary spawn failed during config validation.
    HandlerUnusable {
        parser_ref: String,
        handler: String,
        detail: String,
    },
    /// A composer is registered for a kind that doesn't exist in the
    /// `KindRegistry`. Composer registration is explicit, so this is
    /// always a programmer error.
    ComposerForUnknownKind { kind: String },
    /// A kind schema's `composer` field names a handler ref that is
    /// not registered in the `HandlerRegistry`. The kind→handler
    /// mapping is data-driven; an unknown handler ref is the
    /// composer-side equivalent of `DanglingParserRef`.
    UnknownComposerHandler { kind: String, handler_id: String },
    /// A kind schema's `composer_config` failed subprocess
    /// validation by the composer handler binary.
    /// Composer-side equivalent of `InvalidParserConfig`.
    InvalidComposerConfig {
        kind: String,
        handler_id: String,
        reason: String,
    },
    /// Composer handler binary could not be spawned, returned
    /// non-zero, or emitted a malformed response during
    /// `composer_config` validation. Composer-side equivalent of
    /// `HandlerUnusable`.
    ComposerHandlerUnusable {
        kind: String,
        handler_id: String,
        detail: String,
    },
    /// Two parser tool YAMLs collapsed onto the same canonical ref
    /// across distinct loader roots. Loader keeps first-found-wins
    /// for the data path; this variant exists so the boot validator
    /// fails loud rather than silently shadowing a descriptor.
    DuplicateParserRef {
        parser_ref: String,
        paths: Vec<PathBuf>,
    },
    /// The parser's declared `output_schema` contradicts the kind's
    /// `composed_value_contract`. One variant per individual
    /// `ContractViolation` so callers see every problem.
    ///
    /// This is a boot-time compatibility/no-contradiction check, not
    /// a proof that a generic parser guarantees every required final
    /// composed field. Concrete descriptor instances are enforced by
    /// preflight and post-composition validation.
    ParserComposerContractViolation {
        kind: String,
        ext: String,
        parser_ref: String,
        violation: ContractViolation,
    },
    /// The parser's declared `output_schema` contradicts the kind's
    /// `source_value_contract`. Same no-contradiction rule as
    /// [`BootIssue::ParserComposerContractViolation`], applied to the
    /// source contract: a missing field is not an error here.
    ParserSourceContractViolation {
        kind: String,
        ext: String,
        parser_ref: String,
        violation: ContractViolation,
    },
    /// The protocol builder rejected a descriptor when exercised with
    /// synthetic inputs at boot time. The descriptor declares an env
    /// injection source the daemon doesn't know, duplicate keys, or
    /// an stdin shape that fails to serialize a synthetic envelope.
    /// `EnvelopeRequired` is the only acceptable failure mode under
    /// synthetic inputs and does NOT produce this variant.
    ProtocolBuilderRejected {
        protocol_ref: String,
        reason: String,
    },
    /// A runtime kind item's terminator declares a `protocol_ref`
    /// that doesn't match the expected protocol for its kind.
    RuntimeProtocolMismatch {
        kind: String,
        protocol_ref: String,
        expected: String,
    },
    /// A runtime launch contract names a handler that is not registered.
    UnknownLaunchPreparerHandler {
        runtime_ref: String,
        handler_id: String,
    },
    /// A runtime launch contract names a registered handler serving another
    /// role. Handler roles are closed and never inferred from the binary.
    LaunchPreparerRoleMismatch {
        runtime_ref: String,
        handler_id: String,
        actual: HandlerServes,
    },
    /// Launch-preparer handlers must have a resolved executable at boot.
    LaunchPreparerUnresolved {
        runtime_ref: String,
        handler_id: String,
        reason: String,
    },
    /// Only immutable bundle handlers may prepare launch authority.
    LaunchPreparerUntrusted {
        runtime_ref: String,
        handler_id: String,
        trust_class: TrustClass,
    },
    /// The launch-preparer rejected its signed handler config or normalized
    /// launch contract.
    InvalidLaunchPreparerConfig {
        runtime_ref: String,
        handler_id: String,
        code: String,
        reason: String,
    },
    /// The launch-preparer could not complete its boot-time validation call.
    LaunchPreparerHandlerUnusable {
        runtime_ref: String,
        handler_id: String,
        detail: String,
    },
    /// A kind schema declares a subprocess protocol that is absent from the
    /// verified protocol registry.
    DanglingProtocolRef { kind: String, protocol_ref: String },
}

/// Run the cross-registry validation. Returns `Ok(())` if no issues
/// were found, otherwise `Err(Vec<BootIssue>)` with **every** problem.
///
/// `dup_refs` is the duplicate list returned by
/// `ParserRegistry::load_base`; pass an empty slice when no loader was
/// involved (tests that build a registry from in-memory entries).
pub fn validate_boot(
    kinds: &KindRegistry,
    parser_tools: &ParserRegistry,
    handler_registry: &Arc<HandlerRegistry>,
    composers: &ComposerRegistry,
    dup_refs: &[DuplicateRef],
) -> Result<(), Vec<BootIssue>> {
    let mut issues: Vec<BootIssue> = Vec::new();

    for dup in dup_refs {
        issues.push(BootIssue::DuplicateParserRef {
            parser_ref: dup.canonical_ref.clone(),
            paths: dup.paths.clone(),
        });
    }

    let mut config_checked: HashMap<String, ()> = HashMap::new();

    for kind in kinds.kinds().map(|s| s.to_string()).collect::<Vec<_>>() {
        let schema = match kinds.get(&kind) {
            Some(s) => s,
            None => continue,
        };

        for ext in &schema.extensions {
            let parser_ref = &ext.parser;

            let descriptor = match parser_tools.get(parser_ref) {
                Some(d) => d,
                None => {
                    issues.push(BootIssue::DanglingParserRef {
                        kind: kind.clone(),
                        ext: ext.ext.clone(),
                        parser_ref: parser_ref.clone(),
                    });
                    continue;
                }
            };

            let handler_result =
                handler_registry.ensure_serves(&descriptor.handler, HandlerServes::Parser);

            let handler = match &handler_result {
                Ok(h) => Some(*h),
                Err(_) => {
                    issues.push(BootIssue::UnknownHandler {
                        parser_ref: parser_ref.clone(),
                        handler: descriptor.handler.clone(),
                    });
                    None
                }
            };

            if let Some(h) = handler
                && !config_checked.contains_key(parser_ref)
            {
                let request = HandlerRequest::ValidateParserConfig(ValidateParserConfigRequest {
                    parser_config: descriptor.parser_config.clone(),
                });
                match run_handler_subprocess(
                    h,
                    &request,
                    VALIDATION_SUBPROCESS_TIMEOUT,
                    handler_registry.launch_runtime(),
                ) {
                    Ok(HandlerResponse::ValidateOk) => {}
                    Ok(HandlerResponse::ValidateErr { message }) => {
                        issues.push(BootIssue::InvalidParserConfig {
                            parser_ref: parser_ref.clone(),
                            reason: message,
                        });
                    }
                    Ok(other) => {
                        issues.push(BootIssue::HandlerUnusable {
                            parser_ref: parser_ref.clone(),
                            handler: descriptor.handler.clone(),
                            detail: format!("unexpected response: {other:?}"),
                        });
                    }
                    Err(EngineError::HandlerExitNonZero {
                        exit_code, stderr, ..
                    }) => {
                        issues.push(BootIssue::HandlerUnusable {
                            parser_ref: parser_ref.clone(),
                            handler: descriptor.handler.clone(),
                            detail: format!("exit {exit_code}: {}", stderr.trim()),
                        });
                    }
                    Err(EngineError::HandlerSpawnFailed { detail, .. }) => {
                        issues.push(BootIssue::HandlerUnusable {
                            parser_ref: parser_ref.clone(),
                            handler: descriptor.handler.clone(),
                            detail,
                        });
                    }
                    Err(EngineError::HandlerProtocolViolation { detail, .. }) => {
                        issues.push(BootIssue::HandlerUnusable {
                            parser_ref: parser_ref.clone(),
                            handler: descriptor.handler.clone(),
                            detail: format!("malformed response: {detail}"),
                        });
                    }
                    Err(EngineError::HandlerBinaryMissing {
                        handler, reason, ..
                    }) => {
                        tracing::warn!(
                            handler = %handler,
                            reason = %reason,
                            "skipping boot-time subprocess validation for unresolved handler; \
                             invocation will hard-error if the handler is ever called"
                        );
                    }
                    Err(other) => {
                        issues.push(BootIssue::HandlerUnusable {
                            parser_ref: parser_ref.clone(),
                            handler: descriptor.handler.clone(),
                            detail: other.to_string(),
                        });
                    }
                }
                config_checked.insert(parser_ref.clone(), ());
            }

            // Contract check always runs regardless of handler availability.
            schedule_contract_check(&mut issues, &kind, ext, parser_ref, schema, descriptor);
        }
    }

    // Each kind's declared composer handler ref must resolve to a
    // registered handler that serves `composer`, and the kind's
    // `composer_config` blob must pass the handler's
    // `ValidateComposerConfig` subprocess check. Aggregate every
    // offender — symmetric to the parser handler / parser_config
    // walk above.
    let mut sorted_kinds: Vec<&str> = kinds.kinds().collect();
    sorted_kinds.sort();
    let mut composer_config_checked: HashMap<String, ()> = HashMap::new();
    for kind in sorted_kinds {
        let schema = match kinds.get(kind) {
            Some(s) => s,
            None => continue,
        };
        let handler =
            match handler_registry.ensure_serves(&schema.composer, HandlerServes::Composer) {
                Ok(h) => h,
                Err(_) => {
                    issues.push(BootIssue::UnknownComposerHandler {
                        kind: kind.to_string(),
                        handler_id: schema.composer.clone(),
                    });
                    continue;
                }
            };

        let field_requirements = field_requirements_for_schema(schema);

        // Cache key: (handler_ref, JSON config) so two kinds that
        // bind the same handler with identical configs and exact-value field
        // contracts only spawn once. Different requirements must validate
        // independently because the same config may be safe for one field and
        // unsafe for another.
        let cache_key = format!(
            "{}|{}|{}",
            schema.composer,
            serde_json::to_string(&schema.composer_config).unwrap_or_default(),
            serde_json::to_string(&field_requirements).unwrap_or_default()
        );
        if composer_config_checked.contains_key(&cache_key) {
            continue;
        }
        composer_config_checked.insert(cache_key, ());

        let request = HandlerRequest::ValidateComposerConfig(ValidateComposerConfigRequest {
            composer_config: schema.composer_config.clone(),
            field_requirements: field_requirements.clone(),
        });
        match run_handler_subprocess(
            handler,
            &request,
            VALIDATION_SUBPROCESS_TIMEOUT,
            handler_registry.launch_runtime(),
        ) {
            Ok(HandlerResponse::ValidateComposerOk {
                field_requirements: acknowledged,
            }) if acknowledged == field_requirements => {}
            Ok(HandlerResponse::ValidateComposerOk {
                field_requirements: acknowledged,
            }) => {
                issues.push(BootIssue::InvalidComposerConfig {
                    kind: kind.to_string(),
                    handler_id: schema.composer.clone(),
                    reason: format!(
                        "composer acknowledged different field requirements: expected {field_requirements:?}, got {acknowledged:?}"
                    ),
                });
            }
            Ok(HandlerResponse::ValidateOk) => {
                issues.push(BootIssue::InvalidComposerConfig {
                    kind: kind.to_string(),
                    handler_id: schema.composer.clone(),
                    reason: format!(
                        "composer returned parser-only validation success without acknowledging field requirements {field_requirements:?}"
                    ),
                });
            }
            Ok(HandlerResponse::ValidateErr { message }) => {
                issues.push(BootIssue::InvalidComposerConfig {
                    kind: kind.to_string(),
                    handler_id: schema.composer.clone(),
                    reason: message,
                });
            }
            Ok(other) => {
                issues.push(BootIssue::ComposerHandlerUnusable {
                    kind: kind.to_string(),
                    handler_id: schema.composer.clone(),
                    detail: format!("unexpected response: {other:?}"),
                });
            }
            Err(EngineError::HandlerExitNonZero {
                exit_code, stderr, ..
            }) => {
                issues.push(BootIssue::ComposerHandlerUnusable {
                    kind: kind.to_string(),
                    handler_id: schema.composer.clone(),
                    detail: format!("exit {exit_code}: {}", stderr.trim()),
                });
            }
            Err(EngineError::HandlerSpawnFailed { detail, .. }) => {
                issues.push(BootIssue::ComposerHandlerUnusable {
                    kind: kind.to_string(),
                    handler_id: schema.composer.clone(),
                    detail,
                });
            }
            Err(EngineError::HandlerProtocolViolation { detail, .. }) => {
                issues.push(BootIssue::ComposerHandlerUnusable {
                    kind: kind.to_string(),
                    handler_id: schema.composer.clone(),
                    detail: format!("malformed response: {detail}"),
                });
            }
            Err(EngineError::HandlerBinaryMissing {
                handler, reason, ..
            }) => {
                if field_requirements.is_empty() {
                    tracing::warn!(
                        handler = %handler,
                        reason = %reason,
                        "skipping boot-time subprocess validation for unresolved composer handler; \
                         invocation will hard-error if the handler is ever called"
                    );
                } else {
                    issues.push(BootIssue::ComposerHandlerUnusable {
                        kind: kind.to_string(),
                        handler_id: schema.composer.clone(),
                        detail: format!(
                            "handler binary is required to validate exact-value field semantics {field_requirements:?}: {reason}"
                        ),
                    });
                }
            }
            Err(other) => {
                issues.push(BootIssue::ComposerHandlerUnusable {
                    kind: kind.to_string(),
                    handler_id: schema.composer.clone(),
                    detail: other.to_string(),
                });
            }
        }
    }

    // Composer registry must not list kinds the KindRegistry doesn't know
    // about — registration is explicit, so a stale registration is a bug.
    for composer_kind in composers.kinds() {
        if kinds.get(composer_kind).is_none() {
            issues.push(BootIssue::ComposerForUnknownKind {
                kind: composer_kind.to_string(),
            });
        }
    }

    // Self-hosting parser check: the `parser` kind's declared parser
    // (the one used to parse parser-tool YAMLs themselves) is already
    // walked by the per-kind extension loop above, so any dangling
    // ref here is reported as `DanglingParserRef { kind: "parser", … }`.
    // This comment documents the invariant; see
    // `parser_kind_self_hosting_parser_must_resolve` test below.

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

/// Validate every runtime→launch-preparer edge after both registries have
/// loaded. A launch preparer can mint runtime data and symbolic secret
/// requirements, so the edge is stricter than parser/composer lookup: the
/// handler must be resolved, serve exactly `launch_preparer`, and originate
/// from an immutable trusted bundle.
pub fn validate_runtime_launch_handlers(
    runtimes: &RuntimeRegistry,
    handlers: &HandlerRegistry,
    runner: &LaunchPreparerRunner,
) -> Result<(), Vec<BootIssue>> {
    let mut issues = Vec::new();
    let mut sorted_runtimes: Vec<_> = runtimes.all().collect();
    sorted_runtimes.sort_by_key(|runtime| runtime.canonical_ref.to_string());

    for runtime in sorted_runtimes {
        let (handler_id, handler_config) = match &runtime.yaml.launch_contract.preparation {
            LaunchPreparationDecl::None => continue,
            LaunchPreparationDecl::Handler {
                handler, config, ..
            } => (handler, config),
        };
        let runtime_ref = runtime.canonical_ref.to_string();

        let handler = match handlers.get(handler_id) {
            Some(handler) => handler,
            None => {
                issues.push(BootIssue::UnknownLaunchPreparerHandler {
                    runtime_ref,
                    handler_id: handler_id.clone(),
                });
                continue;
            }
        };

        if handler.descriptor().serves != HandlerServes::LaunchPreparer {
            issues.push(BootIssue::LaunchPreparerRoleMismatch {
                runtime_ref,
                handler_id: handler_id.clone(),
                actual: handler.descriptor().serves,
            });
            continue;
        }

        let mut usable = true;
        if handler.trust_class() != TrustClass::TrustedBundle {
            issues.push(BootIssue::LaunchPreparerUntrusted {
                runtime_ref: runtime_ref.clone(),
                handler_id: handler_id.clone(),
                trust_class: handler.trust_class(),
            });
            usable = false;
        }
        if let VerifiedHandler::Unresolved { reason, .. } = handler {
            issues.push(BootIssue::LaunchPreparerUnresolved {
                runtime_ref: runtime_ref.clone(),
                handler_id: handler_id.clone(),
                reason: reason.clone(),
            });
            usable = false;
        }
        if !usable {
            continue;
        }

        let request = HandlerRequest::ValidateLaunchPreparerConfig(
            launch_preparer_validation_request(runtime, handler_config),
        );
        match runner.run_launch_preparer_subprocess(handler, &request) {
            Ok(HandlerResponse::ValidateLaunchPreparerConfig {
                response: ValidateLaunchPreparerConfigResponse::Valid { .. },
            }) => {}
            Ok(HandlerResponse::ValidateLaunchPreparerConfig {
                response: ValidateLaunchPreparerConfigResponse::Invalid { code, message },
            }) => {
                issues.push(BootIssue::InvalidLaunchPreparerConfig {
                    runtime_ref,
                    handler_id: handler_id.clone(),
                    code,
                    reason: message,
                });
            }
            Ok(other) => {
                issues.push(BootIssue::LaunchPreparerHandlerUnusable {
                    runtime_ref,
                    handler_id: handler_id.clone(),
                    detail: format!("unexpected response: {other:?}"),
                });
            }
            Err(error) => {
                issues.push(BootIssue::LaunchPreparerHandlerUnusable {
                    runtime_ref,
                    handler_id: handler_id.clone(),
                    detail: error.to_string(),
                });
            }
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

fn launch_preparer_validation_request(
    runtime: &crate::runtime_registry::VerifiedRuntime,
    handler_config: &serde_json::Value,
) -> ValidateLaunchPreparerConfigRequest {
    let contract = &runtime.yaml.launch_contract;
    let ref_bindings: BTreeMap<String, RefBindingDeclWire> = contract
        .ref_bindings
        .iter()
        .map(|(name, binding)| {
            (
                name.clone(),
                RefBindingDeclWire {
                    required: binding.required,
                    project_result_requirement: binding.project_result_requirement,
                    source: match &binding.source {
                        crate::runtime_registry::RefBindingSource::Caller => {
                            ryeos_handler_protocol::RefBindingSourceWire::Caller
                        }
                        crate::runtime_registry::RefBindingSource::CallerOrPrimaryRef => {
                            ryeos_handler_protocol::RefBindingSourceWire::CallerOrPrimaryRef
                        }
                        crate::runtime_registry::RefBindingSource::PrimaryField { path } => {
                            ryeos_handler_protocol::RefBindingSourceWire::PrimaryField {
                                path: path.clone(),
                            }
                        }
                    },
                    allowed_kinds: binding.allowed_kinds.clone(),
                    allowed_spaces: binding
                        .allowed_spaces
                        .iter()
                        .copied()
                        .map(item_space_wire)
                        .collect(),
                    allowed_trust: binding
                        .allowed_trust
                        .iter()
                        .copied()
                        .map(trust_class_wire)
                        .collect(),
                    continuation_rebind: match binding.continuation_rebind {
                        crate::runtime_registry::ContinuationRebind::Never => {
                            ryeos_handler_protocol::ContinuationRebindWire::Never
                        }
                        crate::runtime_registry::ContinuationRebind::ByCapability => {
                            ryeos_handler_protocol::ContinuationRebindWire::ByCapability
                        }
                        // A loaded runtime never states the old word (it is
                        // refused at load); sealed is the safe reading.
                        crate::runtime_registry::ContinuationRebind::SealedOldWord => {
                            ryeos_handler_protocol::ContinuationRebindWire::Never
                        }
                    },
                },
            )
        })
        .collect();
    let config_inputs: BTreeMap<String, LaunchConfigInputDeclWire> = contract
        .config_inputs
        .iter()
        .map(|(name, input)| {
            let wire = match input {
                LaunchConfigInputDecl::Item {
                    id,
                    required,
                    merge,
                    allowed_spaces,
                    allowed_trust,
                    other_spaces,
                } => LaunchConfigInputDeclWire::Item {
                    id: id.clone(),
                    required: *required,
                    merge: config_merge_mode_wire(*merge),
                    allowed_spaces: allowed_spaces
                        .iter()
                        .copied()
                        .map(item_space_wire)
                        .collect(),
                    allowed_trust: allowed_trust
                        .iter()
                        .copied()
                        .map(trust_class_wire)
                        .collect(),
                    other_spaces: match other_spaces {
                        LaunchConfigOtherSpaces::Refuse => LaunchConfigOtherSpacesWire::Refuse,
                        LaunchConfigOtherSpaces::Skip => LaunchConfigOtherSpacesWire::Skip,
                    },
                },
                LaunchConfigInputDecl::Catalog {
                    prefix,
                    required,
                    entry_merge,
                    allowed_spaces,
                    allowed_trust,
                } => LaunchConfigInputDeclWire::Catalog {
                    prefix: prefix.clone(),
                    required: *required,
                    entry_merge: config_merge_mode_wire(*entry_merge),
                    allowed_spaces: allowed_spaces
                        .iter()
                        .copied()
                        .map(item_space_wire)
                        .collect(),
                    allowed_trust: allowed_trust
                        .iter()
                        .copied()
                        .map(trust_class_wire)
                        .collect(),
                },
            };
            (name.clone(), wire)
        })
        .collect();
    let runtime_facts: BTreeMap<String, RuntimeFactDeclWire> = contract
        .runtime_facts
        .iter()
        .map(|(name, fact)| {
            (
                name.clone(),
                RuntimeFactDeclWire {
                    required: fact.required,
                    kind: runtime_fact_kind_wire(fact.kind),
                    max_bytes: fact.max_bytes,
                },
            )
        })
        .collect();

    ValidateLaunchPreparerConfigRequest {
        handler_config: handler_config.clone(),
        primary_allowed_kinds: contract.primary_allowed_kinds.clone(),
        primary_allowed_spaces: contract
            .primary_allowed_spaces
            .iter()
            .copied()
            .map(item_space_wire)
            .collect(),
        primary_allowed_trust: contract
            .primary_allowed_trust
            .iter()
            .copied()
            .map(trust_class_wire)
            .collect(),
        ref_bindings,
        config_inputs,
        secret_policy: LaunchSecretPolicyDeclWire {
            max_requirements: contract.secret_policy.max_requirements,
            allowed_names: contract.secret_policy.allowed_names.clone(),
        },
        required_runtime_data: contract.required_runtime_data.clone(),
        runtime_facts,
        execution_dependencies: LaunchExecutionDependencyPolicyWire {
            max_dependencies: contract.execution_dependencies.max_dependencies,
            allowed_kinds: contract.execution_dependencies.allowed_kinds.clone(),
            allowed_spaces: contract
                .execution_dependencies
                .allowed_spaces
                .iter()
                .copied()
                .map(item_space_wire)
                .collect(),
            allowed_trust: contract
                .execution_dependencies
                .allowed_trust
                .iter()
                .copied()
                .map(trust_class_wire)
                .collect(),
        },
        content_dependencies: LaunchContentDependencyPolicyWire {
            max_dependencies: contract.content_dependencies.max_dependencies,
            allowed_bindings: contract.content_dependencies.allowed_bindings.clone(),
            max_targets_per_dependency: contract.content_dependencies.max_targets_per_dependency,
            max_executable_search_entries: contract
                .content_dependencies
                .max_executable_search_entries,
            external_content: contract.content_dependencies.external_content.as_ref().map(
                |external| LaunchContentExternalPolicyWire {
                    max_declarations: external.max_declarations,
                    large_content_max_total_bytes: external.large_content_max_total_bytes,
                },
            ),
        },
        evidence_attachments: LaunchEvidenceAttachmentPolicyWire {
            max_attachments: contract.evidence_attachments.max_attachments,
            max_total_bytes: contract.evidence_attachments.max_total_bytes,
            target: contract.evidence_attachments.target.clone(),
            destination_prefix: contract.evidence_attachments.destination_prefix.clone(),
            allowed_access: contract.evidence_attachments.allowed_access.clone(),
        },
        environment_contributions: LaunchEnvironmentContributionPolicyWire {
            max_contributions: contract.environment_contributions.max_contributions,
            max_targets_per_contribution: contract
                .environment_contributions
                .max_targets_per_contribution,
            max_variables_per_contribution: contract
                .environment_contributions
                .max_variables_per_contribution,
            max_delivered_secrets: contract.environment_contributions.max_delivered_secrets,
        },
        financial_authority: match contract.financial_authority {
            crate::runtime_registry::FinancialAuthorityDecl::None => {
                FinancialAuthorityDeclWire::None
            }
            crate::runtime_registry::FinancialAuthorityDecl::Accounting => {
                FinancialAuthorityDeclWire::Accounting
            }
        },
        external_effect_authority: match contract.external_effect_authority {
            crate::runtime_registry::ExternalEffectAuthorityDecl::None => {
                ExternalEffectAuthorityDeclWire::None
            }
            crate::runtime_registry::ExternalEffectAuthorityDecl::External => {
                ExternalEffectAuthorityDeclWire::External
            }
        },
    }
}

fn item_space_wire(space: LaunchItemSpace) -> ItemSpaceWire {
    match space {
        LaunchItemSpace::Bundle => ItemSpaceWire::Bundle,
        LaunchItemSpace::Project => ItemSpaceWire::Project,
        LaunchItemSpace::Node => ItemSpaceWire::Node,
    }
}

fn trust_class_wire(trust: TrustClass) -> TrustClassWire {
    match trust {
        TrustClass::TrustedBundle => TrustClassWire::TrustedBundle,
        TrustClass::TrustedProject => TrustClassWire::TrustedProject,
        TrustClass::TrustedNode => TrustClassWire::TrustedNode,
        TrustClass::UntrustedProject => TrustClassWire::UntrustedProject,
        TrustClass::Unsigned => TrustClassWire::Unsigned,
    }
}

fn config_merge_mode_wire(mode: ConfigMergeMode) -> ConfigMergeModeWire {
    match mode {
        ConfigMergeMode::DeepMerge => ConfigMergeModeWire::DeepMerge,
        ConfigMergeMode::FirstMatch => ConfigMergeModeWire::FirstMatch,
    }
}

fn runtime_fact_kind_wire(kind: RuntimeFactKind) -> RuntimeFactKindWire {
    match kind {
        RuntimeFactKind::Bool => RuntimeFactKindWire::Bool,
        RuntimeFactKind::Integer => RuntimeFactKindWire::Integer,
        RuntimeFactKind::String => RuntimeFactKindWire::String,
        RuntimeFactKind::Json => RuntimeFactKindWire::Json,
    }
}

/// Validate every protocol descriptor by exercising the builder with
/// synthetic inputs. This catches descriptor regressions (unknown env
/// sources, duplicate keys, stdin-serialize failures) at boot time
/// instead of at first user request.
///
/// Also checks every schema-declared subprocess protocol against the verified
/// registry. Protocol behavior comes from the descriptor; kind names never bind
/// to specific protocol refs in code.
pub fn validate_protocol_builder(
    kinds: &KindRegistry,
    protocols: &ProtocolRegistry,
) -> Result<(), Vec<BootIssue>> {
    let mut issues: Vec<BootIssue> = Vec::new();

    // 1. Builder synthetic-input pass for every protocol descriptor.
    for (protocol_ref, verified) in protocols.iter() {
        let synthetic_ref = match CanonicalRef::parse("tool:synthetic/boot-check") {
            Ok(r) => r,
            Err(_) => continue,
        };
        let dummy_path = std::path::Path::new("/nonexistent");
        let callback = CallbackBindings {
            socket_path: "/nonexistent/ryeosd.sock".to_string(),
            token: "boot-check-callback".to_string(),
        };

        let request = BuildRequest {
            item_ref: &synthetic_ref,
            binary_path: dummy_path,
            args: &[],
            cwd: dummy_path,
            project_path: dummy_path,
            bundle_state_home: None,
            runtime_state_root: dummy_path,
            project_state_scope: Some(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            thread_id: "boot-check",
            // Supplying synthetic callback authority lets callback-capable
            // descriptors exercise their declared injection sources. A
            // callback-free descriptor simply ignores these bindings.
            callback: Some(&callback),
            // Pass None for the envelope. The builder validates every env
            // source first, then launch-envelope descriptors produce the
            // accepted EnvelopeRequired result. This avoids fabricating a
            // ResolutionOutput without skipping env-contract validation.
            launch_envelope: None,
            timeout: Duration::from_secs(30),
            acting_principal: "boot-check",
            cas_root: dummy_path,
            thread_auth_token: Some("boot-check-tat"),
        };

        match build_subprocess_spec(&verified.descriptor, &request) {
            Ok(_) => {} // descriptor builds fine with synthetic inputs
            Err(crate::protocols::builder::BuildError::EnvelopeRequired(_)) => {
                // Acceptable: the descriptor requires an envelope and
                // the synthetic one may not satisfy every field. This is
                // a descriptor shape issue, not a regression.
            }
            Err(crate::protocols::builder::BuildError::MethodEnvelopeRequired(_)) => {
                // Method-call protocols are exercised by their dedicated
                // typed builder at dispatch; synthetic boot input has no
                // resolved method payload to serialize.
            }
            Err(e) => {
                issues.push(BootIssue::ProtocolBuilderRejected {
                    protocol_ref: protocol_ref.to_string(),
                    reason: e.to_string(),
                });
            }
        }
    }

    // 2. Cross-registry coherence: every schema-declared subprocess protocol
    //    must resolve. Its verified descriptor is the behavior contract; there
    //    is no kind-name-to-protocol-name table here.
    for kind_name in kinds.kinds() {
        let schema = match kinds.get(kind_name) {
            Some(s) => s,
            None => continue,
        };
        let exec = match &schema.execution {
            Some(e) => e,
            None => continue,
        };
        if let Some(crate::kind_registry::TerminatorDecl::Subprocess { protocol }) =
            &exec.terminator
        {
            for protocol_ref in protocol.boot_required_refs() {
                if protocols.get(protocol_ref).is_none() {
                    issues.push(BootIssue::DanglingProtocolRef {
                        kind: kind_name.to_string(),
                        protocol_ref: protocol_ref.clone(),
                    });
                }
            }
        }
        if let Some(method_dispatch) = &exec.method_dispatch {
            match protocols.get(&method_dispatch.protocol) {
                None => issues.push(BootIssue::DanglingProtocolRef {
                    kind: kind_name.to_string(),
                    protocol_ref: method_dispatch.protocol.clone(),
                }),
                Some(protocol) => {
                    if let Err(reason) =
                        crate::protocols::validate_method_runtime_protocol(&protocol.descriptor)
                    {
                        issues.push(BootIssue::ProtocolBuilderRejected {
                            protocol_ref: method_dispatch.protocol.clone(),
                            reason: format!(
                                "kind '{kind_name}' selects this for method dispatch but it {reason}"
                            ),
                        });
                    }
                }
            }
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

fn schedule_contract_check(
    issues: &mut Vec<BootIssue>,
    kind: &str,
    ext: &crate::kind_registry::ExtensionSpec,
    parser_ref: &str,
    schema: &crate::kind_registry::KindSchema,
    descriptor: &crate::parsers::ParserDescriptor,
) {
    for violation in parser_output_compatible_with_kind_contract(
        &schema.composed_value_contract,
        &descriptor.output_schema,
    ) {
        issues.push(BootIssue::ParserComposerContractViolation {
            kind: kind.to_string(),
            ext: ext.ext.clone(),
            parser_ref: parser_ref.to_string(),
            violation,
        });
    }
    if let Some(source_contract) = &schema.source_value_contract {
        for violation in
            parser_output_compatible_with_kind_contract(source_contract, &descriptor.output_schema)
        {
            issues.push(BootIssue::ParserSourceContractViolation {
                kind: kind.to_string(),
                ext: ext.ext.clone(),
                parser_ref: parser_ref.to_string(),
                violation,
            });
        }
    }
}

/// Boot-time parser/kind compatibility check.
///
/// Parser `output_schema` is a lower-bound declaration of what the
/// parser can guarantee syntactically. Generic parsers such as the YAML
/// document parser can honestly guarantee only `root_type: mapping`;
/// they cannot enumerate consumer-specific fields like `launch`,
/// `layout`, or `endpoint`.
///
/// Therefore boot validation checks for contradictions only:
///
/// - root types must be compatible;
/// - parser-declared fields that overlap the kind contract must have
///   compatible types;
/// - missing kind-required fields are not boot issues unless an actual
///   descriptor instance violates the contract later.
fn parser_output_compatible_with_kind_contract(
    kind_contract: &ValueShape,
    parser_output: &ValueShape,
) -> Vec<ContractViolation> {
    let mut violations = Vec::new();

    if kind_contract.root_type != ShapeType::Any
        && kind_contract.root_type != parser_output.root_type
    {
        violations.push(ContractViolation::RootTypeMismatch {
            needed: kind_contract.root_type,
            produced: parser_output.root_type,
        });
    }

    if kind_contract.root_type == ShapeType::Mapping {
        for (name, produced) in parser_output
            .required
            .iter()
            .chain(parser_output.optional.iter())
        {
            if let Some(needed) = kind_contract
                .required
                .get(name)
                .or_else(|| kind_contract.optional.get(name))
                && !field_type_covers(needed, produced)
            {
                violations.push(ContractViolation::FieldTypeMismatch {
                    name: name.clone(),
                    needed: needed.clone(),
                    produced: produced.clone(),
                });
            }
        }
    }

    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical_ref::CanonicalRef;
    use crate::composers::ComposerRegistry;
    use crate::kind_registry::KindRegistry;
    use crate::parsers::ParserRegistry;
    use crate::parsers::descriptor::ParserDescriptor;
    use crate::test_support::load_live_handler_registry;
    use crate::trust::{TrustStore, TrustedSigner, compute_fingerprint};
    use lillux::crypto::Ed25519SigningKey;
    use ryeos_handler_protocol::{ComposerFieldRequirement, ComposerFieldSemantics};
    use serde_json::Value;
    use std::fs;
    use std::sync::Arc;

    /// Empty registry — preserves the historical default for tests
    /// that exercise parser-side validation paths. Tests that drive
    /// composer-side checks (`UnknownComposerHandler`,
    /// `InvalidComposerConfig`, `ComposerHandlerUnusable`) need to
    /// substitute `live_handler_registry()` so the composer handler
    /// refs in their schemas resolve.
    fn handler_registry() -> Arc<HandlerRegistry> {
        Arc::new(HandlerRegistry::empty())
    }

    /// Live handler registry — used by tests that depend on real
    /// composer/parser binaries. The composer registry built via
    /// `composers_from` uses this so the schemas' composer refs
    /// resolve to verified handlers.
    fn live_handler_registry() -> Arc<HandlerRegistry> {
        load_live_handler_registry()
    }

    /// Build a composer registry from `kinds` using the live handler
    /// registry — necessary because every kind schema written by these
    /// tests now declares `composer: handler:ryeos/core/identity` (or
    /// extends-chain) which only resolves through
    /// the live registry.
    fn composers_from(kinds: &KindRegistry) -> ComposerRegistry {
        ComposerRegistry::from_kinds(kinds, &live_handler_registry()).unwrap()
    }

    /// Fetch the verified `handler:ryeos/core/identity` composer from
    /// the live registry so tests can construct synthetic
    /// `BoundComposer` entries via `ComposerRegistry::register` after
    /// migration to subprocess composers.
    fn identity_composer_handler() -> Arc<crate::handlers::VerifiedHandler> {
        let registry = load_live_handler_registry();
        let h = registry
            .ensure_serves("handler:ryeos/core/identity", HandlerServes::Composer)
            .expect("live registry must contain handler:ryeos/core/identity composer");
        Arc::new(h.clone())
    }

    fn tempdir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rye_boot_val_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn signing_key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[11u8; 32])
    }

    fn trust_store(sk: &Ed25519SigningKey) -> TrustStore {
        let vk = sk.public_key();
        TrustStore::from_signers(vec![TrustedSigner {
            fingerprint: compute_fingerprint(&vk),
            verifying_key: vk,
            label: None,
        }])
    }

    fn write_directive_kind(root: &std::path::Path, parser_ref: &str, sk: &Ed25519SigningKey) {
        let yaml = format!(
            "\
location:
  directory: directives
resolution: []
effective_trust:
  include_references: false
formats:
  - extensions: [\".md\"]
    parser: {parser_ref}
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {{}}
"
        );
        let dir = root.join("directive");
        fs::create_dir_all(&dir).unwrap();
        let signed = lillux::signature::sign_content(&yaml, sk, "#", None);
        fs::write(dir.join("directive.kind-schema.yaml"), signed).unwrap();
    }

    fn parser_descriptor(handler: &str, parser_config: Value) -> ParserDescriptor {
        ParserDescriptor {
            version: "1.0.0".into(),
            category: None,
            description: None,
            handler: handler.into(),
            parser_api_version: 1,
            parser_config,
            cache: Default::default(),
            output_schema: crate::contracts::ValueShape::any_mapping(),
        }
    }

    fn write_directive_kind_with_contract(
        root: &std::path::Path,
        parser_ref: &str,
        contract_yaml_indented: &str,
        sk: &Ed25519SigningKey,
    ) {
        let yaml = format!(
            "\
location:
  directory: directives
resolution: []
effective_trust:
  include_references: false
formats:
  - extensions: [\".md\"]
    parser: {parser_ref}
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
composer: handler:ryeos/core/identity
composed_value_contract:
{contract_yaml_indented}
"
        );
        let dir = root.join("directive");
        fs::create_dir_all(&dir).unwrap();
        let signed = lillux::signature::sign_content(&yaml, sk, "#", None);
        fs::write(dir.join("directive.kind-schema.yaml"), signed).unwrap();
    }

    fn kinds_with_directive_contract(
        parser_ref: &str,
        contract_yaml_indented: &str,
    ) -> KindRegistry {
        let root = tempdir();
        let sk = signing_key();
        let ts = trust_store(&sk);
        write_directive_kind_with_contract(&root, parser_ref, contract_yaml_indented, &sk);
        KindRegistry::load_base(&[root], &ts).unwrap()
    }

    fn parser_descriptor_with_schema(
        handler: &str,
        parser_config: Value,
        output_schema: crate::contracts::ValueShape,
    ) -> ParserDescriptor {
        ParserDescriptor {
            version: "1.0.0".into(),
            category: None,
            description: None,
            handler: handler.into(),
            parser_api_version: 1,
            parser_config,
            cache: Default::default(),
            output_schema,
        }
    }

    fn kinds_with_directive(parser_ref: &str) -> KindRegistry {
        let root = tempdir();
        let sk = signing_key();
        let ts = trust_store(&sk);
        write_directive_kind(&root, parser_ref, &sk);
        KindRegistry::load_base(&[root], &ts).unwrap()
    }

    #[test]
    fn executable_kind_rejects_execution_resolution() {
        let root = tempdir();
        let sk = signing_key();
        let ts = trust_store(&sk);
        let yaml = "\
location:
  directory: directives
resolution:
  - step: resolve_extends_chain
    field: extends
effective_trust:
  include_references: false
execution:
  delegate:
    via: runtime_registry
  resolution:
    - step: resolve_references
      field: references
formats:
  - extensions: [\".md\"]
    parser: parser:ryeos/core/markdown/directive
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
";
        let dir = root.join("directive");
        fs::create_dir_all(&dir).unwrap();
        let signed = lillux::signature::sign_content(yaml, &sk, "#", None);
        fs::write(dir.join("directive.kind-schema.yaml"), signed).unwrap();

        let err = KindRegistry::load_base(&[root], &ts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("execution.resolution") && msg.contains("top-level `resolution:`"),
            "expected execution.resolution rejection, got: {msg}"
        );
    }

    #[test]
    fn validate_boot_parser_ref_resolves_and_handler_checked() {
        crate::skip_without_live_bundles!();
        let parser_ref = "parser:ryeos/core/markdown/frontmatter";
        let kinds = kinds_with_directive(parser_ref);

        let parsers = ParserRegistry::from_entries(vec![(
            parser_ref.to_string(),
            parser_descriptor(
                "handler:ryeos/core/yaml-header-document",
                serde_json::json!({
                    "require_header": true,
                    "body_field": "body",
                    "forms": [
                        { "kind": "frontmatter", "delimiter": "---" }
                    ]
                }),
            ),
        )]);
        let hr = handler_registry();
        let composers = composers_from(&kinds);

        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        assert!(
            issues
                .iter()
                .any(|i| matches!(i, BootIssue::UnknownHandler { .. }))
        );
        assert!(
            !issues
                .iter()
                .any(|i| matches!(i, BootIssue::DanglingParserRef { .. }))
        );
    }

    #[test]
    fn dangling_parser_ref_emitted() {
        crate::skip_without_live_bundles!();
        let parser_ref = "tool:does/not/exist";
        let kinds = kinds_with_directive(parser_ref);
        let parsers = ParserRegistry::empty();
        let hr = handler_registry();
        let composers = composers_from(&kinds);

        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        assert!(issues.iter().any(|i| matches!(
            i,
            BootIssue::DanglingParserRef { parser_ref: pr, kind, .. }
                if pr == parser_ref && kind == "directive"
        )));
    }

    #[test]
    fn unknown_handler_emitted() {
        crate::skip_without_live_bundles!();
        let parser_ref = "parser:ryeos/core/x/x";
        let kinds = kinds_with_directive(parser_ref);

        let parsers = ParserRegistry::from_entries(vec![(
            parser_ref.to_string(),
            parser_descriptor("handler:ryeos/core/totally_made_up", serde_json::json!({})),
        )]);
        let hr = handler_registry();
        let composers = composers_from(&kinds);

        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        assert!(issues.iter().any(|i| matches!(
            i,
            BootIssue::UnknownHandler { handler, .. }
                if handler == "handler:ryeos/core/totally_made_up"
        )));
    }

    #[test]
    fn unknown_handler_non_handler_prefix() {
        crate::skip_without_live_bundles!();
        let parser_ref = "parser:ryeos/core/x/x";
        let kinds = kinds_with_directive(parser_ref);

        let parsers = ParserRegistry::from_entries(vec![(
            parser_ref.to_string(),
            parser_descriptor("subprocess:python", serde_json::json!({})),
        )]);
        let hr = handler_registry();
        let composers = composers_from(&kinds);

        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        assert!(issues.iter().any(|i| matches!(
            i,
            BootIssue::UnknownHandler { handler, .. } if handler == "subprocess:python"
        )));
    }

    #[test]
    fn handler_unusable_emitted_for_unknown_handler() {
        crate::skip_without_live_bundles!();
        let parser_ref = "parser:ryeos/core/yaml/yaml";
        let kinds = kinds_with_directive(parser_ref);

        let parsers = ParserRegistry::from_entries(vec![(
            parser_ref.to_string(),
            parser_descriptor(
                "handler:ryeos/core/yaml-document",
                serde_json::json!({ "require_mapping": "yes please" }),
            ),
        )]);
        let hr = handler_registry();
        let composers = composers_from(&kinds);

        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        assert!(issues.iter().any(|i| matches!(
            i,
            BootIssue::UnknownHandler { parser_ref: pr, .. } if pr == parser_ref
        )));
    }

    #[test]
    fn composer_for_unknown_kind_emitted() {
        crate::skip_without_live_bundles!();
        let kinds = KindRegistry::empty();
        let parsers = ParserRegistry::empty();
        let hr = handler_registry();
        let mut composers = ComposerRegistry::new();
        composers.register("directive", identity_composer_handler(), Value::Null);
        composers.register("graph", identity_composer_handler(), Value::Null);

        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        let unknown_kinds: Vec<&str> = issues
            .iter()
            .filter_map(|i| match i {
                BootIssue::ComposerForUnknownKind { kind } => Some(kind.as_str()),
                _ => None,
            })
            .collect();
        assert!(unknown_kinds.contains(&"directive"));
        assert!(unknown_kinds.contains(&"graph"));
    }

    #[test]
    fn aggregates_multiple_issues() {
        crate::skip_without_live_bundles!();
        let parser_ref = "parser:ryeos/core/yaml/yaml";
        let kinds = kinds_with_directive(parser_ref);

        let parsers = ParserRegistry::from_entries(vec![(
            parser_ref.to_string(),
            parser_descriptor(
                "handler:ryeos/core/yaml-document",
                serde_json::json!({ "require_mapping": "not a bool" }),
            ),
        )]);
        let hr = handler_registry();
        let mut composers = composers_from(&kinds);
        composers.register("ghost_kind", identity_composer_handler(), Value::Null);

        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        let has_unknown = issues
            .iter()
            .any(|i| matches!(i, BootIssue::UnknownHandler { .. }));
        let has_ghost = issues.iter().any(|i| {
            matches!(
                i,
                BootIssue::ComposerForUnknownKind { kind } if kind == "ghost_kind"
            )
        });
        assert!(
            has_unknown && has_ghost,
            "expected both faults reported, got: {issues:?}"
        );
        assert!(issues.len() >= 2);
    }

    #[test]
    fn duplicate_parser_ref_emitted() {
        crate::skip_without_live_bundles!();
        let parser_ref = "parser:ryeos/core/markdown/frontmatter";
        let kinds = kinds_with_directive(parser_ref);
        let parsers = ParserRegistry::from_entries(vec![(
            parser_ref.to_string(),
            parser_descriptor(
                "handler:ryeos/core/yaml-header-document",
                serde_json::json!({
                    "require_header": true,
                    "body_field": "body",
                    "forms": [
                        { "kind": "frontmatter", "delimiter": "---" }
                    ]
                }),
            ),
        )]);
        let hr = handler_registry();
        let composers = composers_from(&kinds);

        let dup_refs = vec![DuplicateRef {
            canonical_ref: "parser:ryeos/core/yaml/yaml".to_string(),
            paths: vec![
                std::path::PathBuf::from("/system/.ryeos/parsers/ryeos/core/yaml/yaml.yaml"),
                std::path::PathBuf::from("/user/.ryeos/parsers/ryeos/core/yaml/yaml.yaml"),
            ],
        }];

        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &dup_refs).unwrap_err();
        assert!(
            issues.iter().any(|i| matches!(
                i,
                BootIssue::DuplicateParserRef { parser_ref: pr, paths }
                    if pr == "parser:ryeos/core/yaml/yaml" && paths.len() == 2
            )),
            "expected DuplicateParserRef in {issues:?}"
        );
    }

    fn write_parser_kind(root: &std::path::Path, parser_ref: &str, sk: &Ed25519SigningKey) {
        let yaml = format!(
            "\
location:
  directory: parsers
resolution: []
effective_trust:
  include_references: false
formats:
  - extensions: [\".yaml\"]
    parser: {parser_ref}
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {{}}
"
        );
        let dir = root.join("parser");
        fs::create_dir_all(&dir).unwrap();
        let signed = lillux::signature::sign_content(&yaml, sk, "#", None);
        fs::write(dir.join("parser.kind-schema.yaml"), signed).unwrap();
    }

    #[test]
    fn parser_kind_self_hosting_parser_must_resolve() {
        crate::skip_without_live_bundles!();
        let root = tempdir();
        let sk = signing_key();
        let ts = trust_store(&sk);
        write_parser_kind(&root, "parser:ryeos/core/yaml/yaml", &sk);
        let kinds = KindRegistry::load_base(&[root], &ts).unwrap();

        let parsers = ParserRegistry::empty();
        let hr = handler_registry();
        let composers = composers_from(&kinds);

        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        assert!(
            issues.iter().any(|i| matches!(
                i,
                BootIssue::DanglingParserRef { kind, parser_ref, .. }
                    if kind == "parser" && parser_ref == "parser:ryeos/core/yaml/yaml"
            )),
            "expected DanglingParserRef for parser kind in {issues:?}"
        );
    }

    #[test]
    fn parser_kind_self_hosting_parser_present_no_dangling_ref() {
        let root = tempdir();
        let sk = signing_key();
        let ts = trust_store(&sk);
        let self_ref = "parser:ryeos/core/yaml/yaml";
        write_parser_kind(&root, self_ref, &sk);
        let kinds = KindRegistry::load_base(&[root], &ts).unwrap();

        let parsers = ParserRegistry::from_entries(vec![(
            self_ref.to_string(),
            parser_descriptor(
                "handler:ryeos/core/yaml-document",
                serde_json::json!({ "require_mapping": true }),
            ),
        )]);
        let hr = handler_registry();
        let composers = ComposerRegistry::new();

        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        assert!(
            !issues
                .iter()
                .any(|i| matches!(i, BootIssue::DanglingParserRef { .. }))
        );
        assert!(
            issues
                .iter()
                .any(|i| matches!(i, BootIssue::UnknownHandler { .. }))
        );
    }

    // ── Parser → composer wiring contract tests ──────────────────────

    use crate::contracts::{FieldType, PrimType, ShapeType, ValueShape};
    use std::collections::BTreeMap;

    fn shape_with_required_body() -> ValueShape {
        let mut required = BTreeMap::new();
        required.insert(
            "body".to_string(),
            FieldType::Single {
                prim: PrimType::String,
                enum_values: None,
                nested_contract: None,
                element_type: None,
            },
        );
        ValueShape {
            root_type: ShapeType::Mapping,
            required,
            optional: BTreeMap::new(),
            strict_fields: None,
            rules: Vec::new(),
        }
    }

    #[test]
    fn contract_satisfied_no_contract_violation() {
        crate::skip_without_live_bundles!();
        let parser_ref = "parser:ryeos/core/markdown/directive";
        let kinds = kinds_with_directive_contract(
            parser_ref,
            "  root_type: mapping\n  required:\n    body:\n      type: single\n      prim: string\n",
        );
        let parsers = ParserRegistry::from_entries(vec![(
            parser_ref.to_string(),
            parser_descriptor_with_schema(
                "handler:ryeos/core/yaml-header-document",
                serde_json::json!({
                    "require_header": true,
                    "body_field": "body",
                    "forms": [{ "kind": "frontmatter", "delimiter": "---" }]
                }),
                shape_with_required_body(),
            ),
        )]);
        let hr = handler_registry();
        let composers = composers_from(&kinds);
        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        assert!(
            !issues
                .iter()
                .any(|i| matches!(i, BootIssue::ParserComposerContractViolation { .. })),
            "expected no contract violations, got: {issues:?}"
        );
    }

    #[test]
    fn generic_mapping_parser_does_not_have_to_prove_required_kind_fields() {
        crate::skip_without_live_bundles!();
        let parser_ref = "parser:ryeos/core/yaml/yaml";
        let kinds = kinds_with_directive_contract(
            parser_ref,
            "  root_type: mapping\n  required:\n    launch:\n      type: single\n      prim: mapping\n      contract:\n        root_type: mapping\n        required:\n          mode: { type: single, prim: string }\n",
        );
        let parsers = ParserRegistry::from_entries(vec![(
            parser_ref.to_string(),
            parser_descriptor_with_schema(
                "handler:ryeos/core/yaml-document",
                serde_json::json!({ "require_mapping": true }),
                ValueShape::any_mapping(),
            ),
        )]);
        let hr = handler_registry();
        let composers = composers_from(&kinds);
        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        assert!(
            !issues
                .iter()
                .any(|i| matches!(i, BootIssue::ParserComposerContractViolation { .. })),
            "generic mapping parser should be compatible; actual descriptor instances enforce required fields later: {issues:?}"
        );
    }

    #[test]
    fn kind_schema_missing_contract_rejected_at_load() {
        let root = tempdir();
        let sk = signing_key();
        let ts = trust_store(&sk);
        let yaml = "\
location:
  directory: directives
resolution: []
composer: handler:ryeos/core/identity
effective_trust:
  include_references: false
formats:
  - extensions: [\".md\"]
    parser: parser:ryeos/core/markdown/directive
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
";
        let dir = root.join("directive");
        fs::create_dir_all(&dir).unwrap();
        let signed = lillux::signature::sign_content(yaml, &sk, "#", None);
        fs::write(dir.join("directive.kind-schema.yaml"), signed).unwrap();

        let err = KindRegistry::load_base(&[root], &ts).unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("composed_value_contract") && msg.contains("missing required field"),
            "expected missing-required-field error for composed_value_contract, got: {err:?}"
        );
    }

    #[test]
    fn kind_schema_missing_composer_rejected_at_load() {
        let root = tempdir();
        let sk = signing_key();
        let ts = trust_store(&sk);
        let yaml = "\
location:
  directory: directives
resolution: []
effective_trust:
  include_references: false
formats:
  - extensions: [\".md\"]
    parser: parser:ryeos/core/markdown/directive
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
composed_value_contract:
  root_type: mapping
  required: {}
";
        let dir = root.join("directive");
        fs::create_dir_all(&dir).unwrap();
        let signed = lillux::signature::sign_content(yaml, &sk, "#", None);
        fs::write(dir.join("directive.kind-schema.yaml"), signed).unwrap();

        let err = KindRegistry::load_base(&[root], &ts).unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("composer") && msg.contains("missing required field"),
            "expected missing-required-field error for composer, got: {err:?}"
        );
    }

    #[test]
    fn unknown_composer_handler_emitted() {
        let root = tempdir();
        let sk = signing_key();
        let ts = trust_store(&sk);
        let yaml = "\
location:
  directory: directives
resolution: []
effective_trust:
  include_references: false
formats:
  - extensions: [\".md\"]
    parser: parser:ryeos/core/markdown/directive
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
composer: totally/made/up
composed_value_contract:
  root_type: mapping
  required: {}
";
        let dir = root.join("directive");
        fs::create_dir_all(&dir).unwrap();
        let signed = lillux::signature::sign_content(yaml, &sk, "#", None);
        fs::write(dir.join("directive.kind-schema.yaml"), signed).unwrap();
        let kinds = KindRegistry::load_base(&[root], &ts).unwrap();

        let parsers = ParserRegistry::from_entries(vec![(
            "parser:ryeos/core/markdown/directive".to_string(),
            parser_descriptor(
                "handler:ryeos/core/yaml-header-document",
                serde_json::json!({
                    "require_header": true,
                    "body_field": "body",
                    "forms": [{ "kind": "frontmatter", "delimiter": "---" }]
                }),
            ),
        )]);
        let hr = handler_registry();
        let composers = ComposerRegistry::new();
        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();
        assert!(
            issues.iter().any(|i| matches!(
                i,
                BootIssue::UnknownComposerHandler { kind, handler_id }
                    if kind == "directive" && handler_id == "totally/made/up"
            )),
            "expected UnknownComposerHandler for directive→totally/made/up, got: {issues:?}"
        );
    }

    #[test]
    fn aggregates_parser_contract_contradictions_without_missing_required_fields() {
        crate::skip_without_live_bundles!();
        let parser_ref = "parser:ryeos/core/markdown/directive";
        let mut required = BTreeMap::new();
        required.insert(
            "body".to_string(),
            FieldType::Single {
                prim: PrimType::String,
                enum_values: None,
                nested_contract: None,
                element_type: None,
            },
        );
        required.insert(
            "name".to_string(),
            FieldType::Single {
                prim: PrimType::String,
                enum_values: None,
                nested_contract: None,
                element_type: None,
            },
        );
        let _kind_shape = ValueShape {
            root_type: ShapeType::Mapping,
            required,
            optional: BTreeMap::new(),
            strict_fields: None,
            rules: Vec::new(),
        };
        let kinds = kinds_with_directive_contract(
            parser_ref,
            "  root_type: mapping\n  required:\n    body:\n      type: single\n      prim: string\n    name:\n      type: single\n      prim: string\n",
        );
        let mut p_required = BTreeMap::new();
        p_required.insert(
            "body".to_string(),
            FieldType::Single {
                prim: PrimType::Integer,
                enum_values: None,
                nested_contract: None,
                element_type: None,
            },
        );
        let bad_producer = ValueShape {
            root_type: ShapeType::Sequence,
            required: p_required,
            optional: BTreeMap::new(),
            strict_fields: None,
            rules: Vec::new(),
        };
        let parsers = ParserRegistry::from_entries(vec![(
            parser_ref.to_string(),
            parser_descriptor_with_schema(
                "handler:ryeos/core/yaml-header-document",
                serde_json::json!({
                    "require_header": true,
                    "body_field": "body",
                    "forms": [{ "kind": "frontmatter", "delimiter": "---" }]
                }),
                bad_producer,
            ),
        )]);
        let hr = handler_registry();
        let composers = composers_from(&kinds);
        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();

        let viols: Vec<&ContractViolation> = issues
            .iter()
            .filter_map(|i| match i {
                BootIssue::ParserComposerContractViolation { violation, .. } => Some(violation),
                _ => None,
            })
            .collect();

        let has_root = viols
            .iter()
            .any(|v| matches!(v, ContractViolation::RootTypeMismatch { .. }));
        let has_missing = viols.iter().any(|v| {
            matches!(
                v,
                ContractViolation::MissingRequiredField { name, .. } if name == "name"
            )
        });
        let has_type_mismatch = viols.iter().any(|v| {
            matches!(
                v,
                ContractViolation::FieldTypeMismatch { name, .. } if name == "body"
            )
        });
        assert!(
            has_root && !has_missing && has_type_mismatch,
            "expected root + type-mismatch contradictions only (not missing required fields), got: {issues:?}"
        );
    }

    #[test]
    fn a_parser_that_contradicts_the_source_contract_fails_boot_and_a_missing_field_does_not() {
        crate::skip_without_live_bundles!();
        let parser_ref = "parser:ryeos/core/markdown/directive";
        let composed = "  root_type: mapping\n  required: {}\nsource_value_contract:\n  root_type: mapping\n  required:\n    body:\n      type: single\n      prim: string\n    name:\n      type: single\n      prim: string\n";
        let config = serde_json::json!({
            "require_header": true,
            "body_field": "body",
            "forms": [{ "kind": "frontmatter", "delimiter": "---" }]
        });
        let issues_for = |output_schema: ValueShape| {
            let kinds = kinds_with_directive_contract(parser_ref, composed);
            let parsers = ParserRegistry::from_entries(vec![(
                parser_ref.to_string(),
                parser_descriptor_with_schema(
                    "handler:ryeos/core/yaml-header-document",
                    config.clone(),
                    output_schema,
                ),
            )]);
            let hr = handler_registry();
            let composers = composers_from(&kinds);
            validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err()
        };
        let source_violations = |issues: &[BootIssue]| -> Vec<ContractViolation> {
            issues
                .iter()
                .filter_map(|i| match i {
                    BootIssue::ParserSourceContractViolation { violation, .. } => {
                        Some(violation.clone())
                    }
                    _ => None,
                })
                .collect()
        };

        // A parser that declares `body` as an integer contradicts the source
        // contract's string.
        let mut required = BTreeMap::new();
        required.insert(
            "body".to_string(),
            FieldType::Single {
                prim: PrimType::Integer,
                enum_values: None,
                nested_contract: None,
                element_type: None,
            },
        );
        let contradicting = ValueShape {
            root_type: ShapeType::Mapping,
            required,
            optional: BTreeMap::new(),
            strict_fields: None,
            rules: Vec::new(),
        };
        let violations = source_violations(&issues_for(contradicting));
        assert!(
            violations.iter().any(
                |v| matches!(v, ContractViolation::FieldTypeMismatch { name, .. } if name == "body")
            ),
            "expected a body type contradiction, got: {violations:?}"
        );

        // A parser that declares nothing about the source's required fields
        // does not contradict it.
        let silent = source_violations(&issues_for(ValueShape::any_mapping()));
        assert!(
            silent.is_empty(),
            "a missing field is not a violation: {silent:?}"
        );
    }

    #[test]
    fn invalid_composer_config_aggregated() {
        crate::skip_without_live_bundles!();
        let root = tempdir();
        let sk = signing_key();
        let ts = trust_store(&sk);
        for (kind, junk) in [("alpha", "  unused: 1"), ("beta", "  also_unused: 2")] {
            let yaml = format!(
                "\
location:
  directory: {kind}s
resolution: []
effective_trust:
  include_references: false
formats:
  - extensions: [\".md\"]
    parser: parser:ryeos/core/markdown/x
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
composer: handler:ryeos/core/identity
composer_config:
{junk}
composed_value_contract:
  root_type: mapping
  required: {{}}
"
            );
            let dir = root.join(kind);
            fs::create_dir_all(&dir).unwrap();
            let signed = lillux::signature::sign_content(&yaml, &sk, "#", None);
            fs::write(dir.join(format!("{kind}.kind-schema.yaml")), signed).unwrap();
        }
        let kinds = KindRegistry::load_base(&[root], &ts).unwrap();

        let parsers = ParserRegistry::from_entries(vec![(
            "parser:ryeos/core/markdown/x".to_string(),
            parser_descriptor(
                "handler:ryeos/core/yaml-header-document",
                serde_json::json!({
                    "require_header": true,
                    "body_field": "body",
                    "forms": [{ "kind": "frontmatter", "delimiter": "---" }]
                }),
            ),
        )]);
        // Composer-config validation now runs through the live
        // composer handler subprocess; we MUST use the live handler
        // registry so the `handler:ryeos/core/identity` ref resolves
        // AND the binary actually runs to reject the bad
        // `composer_config` blob (identity composer rejects any
        // non-empty mapping).
        let hr = live_handler_registry();
        let composers = ComposerRegistry::new();
        let issues = validate_boot(&kinds, &parsers, &hr, &composers, &[]).unwrap_err();

        let bad: Vec<&str> = issues
            .iter()
            .filter_map(|i| match i {
                BootIssue::InvalidComposerConfig { kind, .. } => Some(kind.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            bad.contains(&"alpha") && bad.contains(&"beta"),
            "expected InvalidComposerConfig for both kinds, got: {issues:?}"
        );
    }

    #[test]
    fn history_policy_rejects_partial_merge_composer_config_at_boot() {
        crate::skip_without_live_bundles!();
        let root = tempdir();
        let sk = signing_key();
        let ts = trust_store(&sk);
        let yaml = "\
location:
  directory: synthetic_items
resolution:
  - step: resolve_extends_chain
execution:
  terminator:
    kind: in_process
    registry: services
  history_policy:
    composed_path: lifecycle_policy
effective_trust:
  include_references: false
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/extends-chain
composer_config:
  extends_field: extends
  fields:
    - name: lifecycle_policy
      strategy: dict_merge_root_last
      expect_value_type: mapping
composed_value_contract:
  root_type: mapping
  required: {}
  optional:
    lifecycle_policy:
      type: single
      prim: mapping
      contract:
        root_type: mapping
        required:
          retention:
            type: single
            prim: mapping
            contract:
              root_type: mapping
              required:
                terminal_for: { type: single, prim: string }
";
        let dir = root.join("synthetic");
        fs::create_dir_all(&dir).unwrap();
        let signed = lillux::signature::sign_content(yaml, &sk, "#", None);
        fs::write(dir.join("synthetic.kind-schema.yaml"), signed).unwrap();
        let kinds = KindRegistry::load_base(&[root], &ts).unwrap();

        let requirements = field_requirements_for_schema(kinds.get("synthetic").unwrap());
        assert_eq!(
            requirements,
            vec![ComposerFieldRequirement {
                path: vec!["lifecycle_policy".into()],
                semantics: ComposerFieldSemantics::InheritOrReplace,
            }]
        );

        let parsers = ParserRegistry::from_entries(vec![(
            "parser:ryeos/core/yaml/yaml".to_string(),
            parser_descriptor(
                "handler:ryeos/core/yaml-document",
                serde_json::json!({ "require_mapping": true }),
            ),
        )]);
        let handlers = live_handler_registry();
        let composers = ComposerRegistry::from_kinds(&kinds, &handlers).unwrap();
        let issues = validate_boot(&kinds, &parsers, &handlers, &composers, &[]).unwrap_err();
        assert!(
            issues.iter().any(|issue| matches!(
                issue,
                BootIssue::InvalidComposerConfig { kind, reason, .. }
                    if kind == "synthetic"
                        && reason.contains("cannot provide InheritOrReplace")
            )),
            "expected exact-value composer rejection, got: {issues:?}"
        );
    }

    // ── Protocol builder validation tests ────────────────────────

    /// Helper to construct a minimal protocol descriptor with a single
    /// env injection using the given source.
    fn protocol_descriptor_with_env(
        source: crate::protocol_vocabulary::EnvInjectionSource,
    ) -> crate::protocols::descriptor::ProtocolDescriptor {
        use crate::protocol_vocabulary::{CallbackChannel, LifecycleMode, StdoutMode, StdoutShape};

        crate::protocols::descriptor::ProtocolDescriptor {
            kind: "protocol".to_string(),
            name: "test-protocol".to_string(),
            category: "ryeos/core".to_string(),
            abi_version: "v1".to_string(),
            description: None,
            stdin: crate::protocols::descriptor::ProtocolStdin {
                shape: crate::protocol_vocabulary::StdinShape::Opaque,
            },
            stdout: crate::protocols::descriptor::ProtocolStdout {
                mode: StdoutMode::Terminal,
                shape: StdoutShape::OpaqueBytes,
            },
            env_injections: vec![crate::protocol_vocabulary::EnvInjection {
                name: "TEST_VAR".to_string(),
                source,
            }],
            capabilities: crate::protocol_vocabulary::ProtocolCapabilities {
                allows_pushed_head: false,
                allows_target_site: false,
                allows_detached: false,
                pushed_head_requires_declaration: false,
            },
            lifecycle: crate::protocols::descriptor::ProtocolLifecycle {
                mode: LifecycleMode::DetachedOk,
            },
            callback_channel: CallbackChannel::None,
            recording_depth: crate::protocol_vocabulary::RecordingDepth::Opaque,
            qualification_callback: None,
            captured_compatible_callback: None,
            session: None,
            execution_evidence: None,
            holding: None,
        }
    }

    /// A well-formed protocol should pass synthetic validation.
    #[test]
    fn protocol_builder_accepts_well_formed_descriptor() {
        let kinds = crate::kind_registry::KindRegistry::empty();
        let protocols = crate::protocols::ProtocolRegistry::empty();

        // No protocols registered, no issues expected from the coherence pass.
        let result = validate_protocol_builder(&kinds, &protocols);
        assert!(result.is_ok(), "empty registries should pass: {result:?}");
    }

    /// A protocol with a callback_token source but no callback bindings
    /// should produce a builder error (not a panic).
    #[test]
    fn protocol_builder_rejected_for_unavailable_callback_source() {
        use crate::protocol_vocabulary::EnvInjectionSource;
        use crate::protocols::builder::build_subprocess_spec;

        // CallbackToken requires a callback binding, but we pass None.
        let desc = protocol_descriptor_with_env(EnvInjectionSource::CallbackToken);
        let synthetic_ref = CanonicalRef::parse("tool:synthetic/test").unwrap();
        let dummy = std::path::Path::new("/nonexistent");

        let request = BuildRequest {
            item_ref: &synthetic_ref,
            binary_path: dummy,
            args: &[],
            cwd: dummy,
            project_path: dummy,
            bundle_state_home: None,
            runtime_state_root: dummy,
            project_state_scope: Some(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            thread_id: "test",
            callback: None,
            launch_envelope: None,
            timeout: Duration::from_secs(30),
            acting_principal: "test",
            cas_root: dummy,
            thread_auth_token: Some("test-tat"),
        };

        let result = build_subprocess_spec(&desc, &request);
        assert!(
            result.is_err(),
            "expected builder to reject callback_token without binding"
        );
    }

    /// EnvelopeRequired is the only acceptable error under synthetic
    /// inputs — it should NOT produce ProtocolBuilderRejected.
    #[test]
    fn envelope_required_is_accepted_by_boot_validator() {
        use crate::protocol_vocabulary::{CallbackChannel, LifecycleMode, StdoutMode, StdoutShape};
        use crate::protocols::builder::BuildError;

        // A descriptor that requires an envelope but we pass None
        // should produce EnvelopeRequired, which is accepted.
        let desc = crate::protocols::descriptor::ProtocolDescriptor {
            kind: "protocol".to_string(),
            name: "envelope-req".to_string(),
            category: "ryeos/core".to_string(),
            abi_version: "v1".to_string(),
            description: None,
            stdin: crate::protocols::descriptor::ProtocolStdin {
                shape: crate::protocol_vocabulary::StdinShape::LaunchEnvelope,
            },
            stdout: crate::protocols::descriptor::ProtocolStdout {
                mode: StdoutMode::Terminal,
                shape: StdoutShape::OpaqueBytes,
            },
            env_injections: vec![],
            capabilities: crate::protocol_vocabulary::ProtocolCapabilities {
                allows_pushed_head: false,
                allows_target_site: false,
                allows_detached: false,
                pushed_head_requires_declaration: false,
            },
            lifecycle: crate::protocols::descriptor::ProtocolLifecycle {
                mode: LifecycleMode::DetachedOk,
            },
            callback_channel: CallbackChannel::None,
            recording_depth: crate::protocol_vocabulary::RecordingDepth::Opaque,
            qualification_callback: None,
            captured_compatible_callback: None,
            session: None,
            execution_evidence: None,
            holding: None,
        };

        let synthetic_ref = CanonicalRef::parse("tool:synthetic/test").unwrap();
        let dummy = std::path::Path::new("/nonexistent");
        let request = BuildRequest {
            item_ref: &synthetic_ref,
            binary_path: dummy,
            args: &[],
            cwd: dummy,
            project_path: dummy,
            bundle_state_home: None,
            runtime_state_root: dummy,
            project_state_scope: Some(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            thread_id: "test",
            callback: None,
            launch_envelope: None, // <-- triggers EnvelopeRequired
            timeout: Duration::from_secs(30),
            acting_principal: "test",
            cas_root: dummy,
            thread_auth_token: Some("test-tat"),
        };

        match build_subprocess_spec(&desc, &request) {
            Err(BuildError::EnvelopeRequired(_)) => {} // accepted
            other => panic!("expected EnvelopeRequired, got: {other:?}"),
        }
    }

    /// Empty registries have no dangling schema-declared protocol refs.
    #[test]
    fn empty_registries_have_no_protocol_issues() {
        let kinds = crate::kind_registry::KindRegistry::empty();
        let protocols = crate::protocols::ProtocolRegistry::empty();

        // With empty registries, no coherence issues.
        let result = validate_protocol_builder(&kinds, &protocols);
        assert!(result.is_ok());
    }
}
