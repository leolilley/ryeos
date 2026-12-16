//! Immutable effective-program finalization boundary.

use serde::Serialize;
use std::sync::Arc;

use crate::error::EngineError;
use crate::item_resolution::ResolutionRoots;
use crate::launch_config::{LaunchConfigDependencyProof, LaunchConfigProofStatus};
use crate::project_content::AuthoritativeProjectContent;
use crate::resolution::{EffectiveDefinitionDigest, ResolutionOutput};

/// The only production value from which a managed launch or sealed root
/// request may be constructed.
#[derive(Debug, Clone)]
pub struct FinalizedEffectiveProgram {
    resolution: ResolutionOutput,
    effective_definition_digest: EffectiveDefinitionDigest,
}

impl FinalizedEffectiveProgram {
    pub fn resolution(&self) -> &ResolutionOutput {
        &self.resolution
    }

    pub fn effective_definition_digest(&self) -> &EffectiveDefinitionDigest {
        &self.effective_definition_digest
    }

    pub fn into_parts(self) -> (ResolutionOutput, EffectiveDefinitionDigest) {
        (self.resolution, self.effective_definition_digest)
    }
}

#[cfg(test)]
pub(crate) fn finalized_test_fixture(
    resolution: ResolutionOutput,
) -> Result<FinalizedEffectiveProgram, EngineError> {
    let effective_definition_digest = resolution
        .effective_definition_digest()
        .map_err(|error| EngineError::Internal(error.to_string()))?;
    Ok(FinalizedEffectiveProgram {
        resolution,
        effective_definition_digest,
    })
}

/// Immutable, engine-locked output of kind-declared semantic validation.
/// Fields and construction remain private so downstream crates cannot mutate
/// or fabricate a validated resolution.
#[derive(Debug)]
pub struct ValidatedEffectiveProgramCandidate {
    resolution: ResolutionOutput,
    binding: String,
    instance: Arc<()>,
}

/// Candidate-bound proof that all mutable capture dependencies were current
/// after semantic validation and before hashing/sealing.
#[derive(Debug)]
pub struct FinalizationAuthorityProof {
    candidate_instance: Arc<()>,
    candidate_binding: String,
    authority_binding: String,
}

/// Engine-owned semantic-validation success token. Effective-validator
/// dispatch constructs this only after a strict `valid` response.
#[derive(Debug)]
pub struct EffectiveValidationSuccess {
    normalized_digest: String,
    effect_authorizations: Vec<ryeos_effect_contract::EffectAuthorizationProjection>,
    /// Callees the validator named for recorded nodes. Not part of the digest.
    recorded_callees: Vec<ryeos_handler_protocol::RecordedCallee>,
}

/// Engine-owned capture of the reserved derived projection carried by an
/// admitted program during recovery. Construction removes that projection
/// before the effective validator runs; relocking succeeds only when the
/// validator reconstructs the byte-identical value.
#[derive(Debug)]
pub struct RecoveredEffectiveProgramDerived {
    effect_authorizations: Option<serde_json::Value>,
}

pub fn take_recovered_effective_program_derived(
    resolution: &mut ResolutionOutput,
) -> RecoveredEffectiveProgramDerived {
    RecoveredEffectiveProgramDerived {
        effect_authorizations: resolution
            .composed
            .derived
            .remove(ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY),
    }
}

impl EffectiveValidationSuccess {
    pub(crate) fn from_normalized(
        normalized: &serde_json::Value,
        effect_authorizations: Vec<ryeos_effect_contract::EffectAuthorizationProjection>,
        recorded_callees: Vec<ryeos_handler_protocol::RecordedCallee>,
    ) -> Result<Self, EngineError> {
        ryeos_effect_contract::validate_authorization_projections(&effect_authorizations).map_err(
            |error| {
                EngineError::Internal(format!("invalid effect authorization projection: {error}"))
            },
        )?;
        let validation = serde_json::json!({
            "normalized": normalized,
            "effect_authorizations": &effect_authorizations,
        });
        let canonical = lillux::cas::canonical_json(&validation).map_err(|error| {
            EngineError::Internal(format!("canonicalize validation result: {error}"))
        })?;
        Ok(Self {
            normalized_digest: lillux::cas::sha256_hex(canonical.as_bytes()),
            effect_authorizations,
            recorded_callees,
        })
    }

    /// Kinds with no declared semantic validator still pass through the same
    /// engine gate using a fixed, explicit validation result.
    pub(crate) fn no_declared_validator() -> Self {
        Self {
            normalized_digest: lillux::cas::sha256_hex(b"ryeos.no_declared_effective_validator.v1"),
            effect_authorizations: Vec::new(),
            recorded_callees: Vec::new(),
        }
    }

    /// The recorded nodes' statically named callees, as the validator listed them.
    pub fn recorded_callees(&self) -> &[ryeos_handler_protocol::RecordedCallee] {
        &self.recorded_callees
    }
}

/// Lock a fully augmented resolution after its kind-declared semantic
/// validator has succeeded.
pub fn lock_validated_effective_program(
    mut resolution: ResolutionOutput,
    validation: EffectiveValidationSuccess,
) -> Result<ValidatedEffectiveProgramCandidate, EngineError> {
    if resolution
        .composed
        .derived
        .contains_key(ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY)
    {
        return Err(EngineError::Internal(format!(
            "composed view attempted to pre-populate reserved derived value `{}`",
            ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY
        )));
    }
    if !validation.effect_authorizations.is_empty() {
        resolution.composed.derived.insert(
            ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY.to_string(),
            serde_json::to_value(&validation.effect_authorizations)
                .map_err(|error| EngineError::Internal(error.to_string()))?,
        );
    }
    let binding = candidate_binding(&resolution, &validation.normalized_digest)?;
    Ok(ValidatedEffectiveProgramCandidate {
        resolution,
        binding,
        instance: Arc::new(()),
    })
}

/// Capture the validated derived projection before product selection binds D0.
pub fn capture_validated_effective_program_derived(
    resolution: ResolutionOutput,
    validation: EffectiveValidationSuccess,
) -> Result<ResolutionOutput, EngineError> {
    Ok(lock_validated_effective_program(resolution, validation)?.resolution)
}

/// Relock a recovered admitted program after recomputing its semantic
/// validation against a view with no pre-populated engine-owned projection.
/// Missing, malformed, stale, or divergent captured authority fails before
/// the program can be finalized or launched.
pub fn relock_recovered_effective_program(
    resolution: ResolutionOutput,
    validation: EffectiveValidationSuccess,
    recovered: RecoveredEffectiveProgramDerived,
) -> Result<ValidatedEffectiveProgramCandidate, EngineError> {
    let candidate = lock_validated_effective_program(resolution, validation)?;
    let recomputed = candidate
        .resolution
        .composed
        .derived
        .get(ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY)
        .cloned();
    if recomputed != recovered.effect_authorizations {
        return Err(EngineError::Internal(
            "recovered admitted effect authorizations differ from current semantic validation"
                .to_string(),
        ));
    }
    Ok(candidate)
}

/// Revalidate every mutable launch-config proof against the same resolution
/// roots and project authority, then bind that proof to the immutable
/// candidate. A changed dependency never produces a finalization token.
pub fn prove_finalization_authority(
    candidate: &ValidatedEffectiveProgramCandidate,
    external_content_contract: Option<&crate::kind_registry::KindExternalContentDecl>,
    proofs: &[LaunchConfigDependencyProof],
    roots: &ResolutionRoots,
    project: Option<(&std::path::Path, &dyn AuthoritativeProjectContent)>,
    external_realization: Option<(
        &crate::external_realization::ExternalRealizationProof,
        &dyn crate::external_realization::RealizationStore,
    )>,
    source_closure: Option<(
        &crate::source_closure::SourceClosureProof,
        &dyn crate::source_closure::SourceClosureStore,
    )>,
) -> Result<FinalizationAuthorityProof, EngineError> {
    let has_product_selection = candidate
        .resolution
        .composed
        .composed
        .get("external_product_slots")
        .is_some()
        || candidate
            .resolution
            .composed
            .derived
            .contains_key(crate::external_content::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY);
    let selected_declarations = if has_product_selection {
        // Validate the exact signed slots at D1. Only the separately proved
        // realization projection is removed; source, hooks, and semantic
        // validator projections all remain part of the selection's D0.
        let mut selected = candidate.resolution.clone();
        selected
            .composed
            .derived
            .remove(crate::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY);
        Some(
            crate::external_content::effective_external_content_declarations(
                &selected,
                external_content_contract,
                crate::external_content::declaring_authority(&selected)
                    .map_err(|error| EngineError::Internal(error.to_string()))?,
            )
            .map_err(|error| EngineError::Internal(error.to_string()))?
            .unwrap_or_default(),
        )
    } else {
        None
    };
    let mut identities = Vec::with_capacity(proofs.len());
    for proof in proofs {
        match proof.revalidate_under_authority_status(roots, project) {
            LaunchConfigProofStatus::Current => identities.push(proof.identity_digest()?),
            LaunchConfigProofStatus::MutableAuthorityChanged => {
                return Err(EngineError::MutableEffectiveProgramAuthorityChanged);
            }
            LaunchConfigProofStatus::ImmutableAuthorityMismatch => {
                return Err(EngineError::Internal(
                    "immutable effective-program authority mismatched during finalization"
                        .to_string(),
                ));
            }
        }
    }
    let captured = candidate
        .resolution
        .composed
        .derived
        .get(crate::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY)
        .map(ryeos_state::objects::ExternalContentRealizationSet::from_value)
        .transpose()
        .map_err(|error| {
            EngineError::Internal(format!(
                "invalid external realization set at finalization: {error}"
            ))
        })?;
    // A composed view that declares external content commits that declaration
    // into identity. Finalizing without a realization would admit a program
    // whose identity names dependencies it never captured — the launch path
    // must realize the declaration or refuse, never silently read live.
    let declared_external = candidate
        .resolution
        .composed
        .composed
        .get("external_content")
        .and_then(|value| value.as_array())
        .is_some_and(|entries| !entries.is_empty());
    if (declared_external
        || selected_declarations
            .as_ref()
            .is_some_and(|entries| !entries.is_empty()))
        && captured.is_none()
    {
        return Err(EngineError::Internal(
            "effective program declares external content that was never realized; \
             this launch path cannot execute external declarations"
                .to_string(),
        ));
    }
    if let (Some(declarations), Some(realized)) =
        (selected_declarations.as_ref(), captured.as_ref())
    {
        for declaration in declarations {
            if !realized.iter().any(|entry| {
                entry.id == declaration.id
                    && entry.kind == declaration.kind
                    && entry.mode == declaration.mode
                    && declaration
                        .digest
                        .as_deref()
                        .is_none_or(|digest| digest == entry.manifest_hash)
                    && entry.mount_root == declaration.mount_root
                    && entry.mount == declaration.mount
            }) {
                return Err(EngineError::Internal(format!(
                    "selected declaration `{}` differs from its admitted realization",
                    declaration.id
                )));
            }
        }
        // Additional entries can be inherited from an admitted parent. Their
        // origin is checked by admission; the proof below must cover the whole
        // captured set, never just the selected declaration subset.
    }
    match (captured.as_ref(), external_realization) {
        (None, None) => {}
        (Some(_), None) => {
            return Err(EngineError::Internal(
                "effective program carries external realizations without a realization proof"
                    .to_string(),
            ));
        }
        (None, Some(_)) => {
            return Err(EngineError::Internal(
                "external realization proof does not belong to this effective program".to_string(),
            ));
        }
        (Some(captured), Some((proof, store))) => {
            if proof.realized() != captured {
                return Err(EngineError::Internal(
                    "external realization proof belongs to a different effective program"
                        .to_string(),
                ));
            }
            if proof.revalidate(store)
                != crate::external_realization::RealizationProofStatus::Current
            {
                return Err(EngineError::MutableEffectiveProgramAuthorityChanged);
            }
            identities.push(format!("external:{}", proof.identity_digest()?));
        }
    }
    let captured_source = candidate
        .resolution
        .composed
        .derived
        .get(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY)
        .map(ryeos_state::objects::EffectiveSourceClosureProjection::from_value)
        .transpose()
        .map_err(|error| {
            EngineError::Internal(format!(
                "invalid effective source closure at finalization: {error}"
            ))
        })?;
    match (captured_source.as_ref(), source_closure) {
        (None, None) => {}
        (Some(_), None) => {
            return Err(EngineError::Internal(
                "effective program carries an admitted source closure without a source proof"
                    .to_owned(),
            ));
        }
        (None, Some(_)) => {
            return Err(EngineError::Internal(
                "source closure proof does not belong to this effective program".to_owned(),
            ));
        }
        (Some(captured), Some((proof, store))) => {
            if proof.projection() != captured {
                return Err(EngineError::Internal(
                    "source closure proof belongs to a different effective program".to_owned(),
                ));
            }
            if proof.revalidate(store) != crate::source_closure::SourceClosureProofStatus::Current {
                return Err(EngineError::MutableEffectiveProgramAuthorityChanged);
            }
            identities.push(format!("source:{}", proof.identity_digest()?));
        }
    }
    identities.sort();
    let authority_binding = lillux::cas::sha256_hex(
        format!("ryeos.finalization_authority.v1\n{}", identities.join("\n")).as_bytes(),
    );
    Ok(FinalizationAuthorityProof {
        candidate_instance: Arc::clone(&candidate.instance),
        candidate_binding: candidate.binding.clone(),
        authority_binding,
    })
}

/// Consume the candidate and its exact proof. This is the one production
/// constructor for `FinalizedEffectiveProgram` and the one call site that
/// computes the effective-definition digest.
pub fn finalize_effective_program(
    candidate: ValidatedEffectiveProgramCandidate,
    proof: FinalizationAuthorityProof,
) -> Result<FinalizedEffectiveProgram, EngineError> {
    if !Arc::ptr_eq(&candidate.instance, &proof.candidate_instance)
        || candidate.binding != proof.candidate_binding
        || proof.authority_binding.is_empty()
    {
        return Err(EngineError::Internal(
            "finalization authority proof is forged or belongs to another candidate".to_string(),
        ));
    }
    let effective_definition_digest = candidate
        .resolution
        .effective_definition_digest()
        .map_err(|error| EngineError::Internal(error.to_string()))?;
    Ok(FinalizedEffectiveProgram {
        resolution: candidate.resolution,
        effective_definition_digest,
    })
}

fn candidate_binding(
    resolution: &ResolutionOutput,
    validation_digest: &str,
) -> Result<String, EngineError> {
    #[derive(Serialize)]
    struct CandidateSeed<'a> {
        schema: &'static str,
        resolution: &'a ResolutionOutput,
        validation_digest: &'a str,
    }
    let value = serde_json::to_value(CandidateSeed {
        schema: "ryeos.validated_effective_program_candidate.v1",
        resolution,
        validation_digest,
    })
    .map_err(|error| EngineError::Internal(format!("encode validation candidate: {error}")))?;
    let canonical = lillux::cas::canonical_json(&value).map_err(|error| {
        EngineError::Internal(format!("canonicalize validation candidate: {error}"))
    })?;
    Ok(lillux::cas::sha256_hex(canonical.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::ItemSpace;
    use crate::contracts::{LogicalProject, LogicalProjectAbsence};
    use crate::resolution::{KindComposedView, ResolutionStepName, ResolvedAncestor, TrustClass};
    use std::collections::HashMap;
    use std::path::PathBuf;

    fn resolution(start: &str) -> ResolutionOutput {
        ResolutionOutput {
            root: ResolvedAncestor {
                requested_id: "test/program".to_string(),
                resolved_ref: "graph:test/program".to_string(),
                source_path: PathBuf::from("/diagnostic/program.yaml"),
                source_space: ItemSpace::Bundle,
                source_root: crate::contracts::ItemSourceRoot::Bundle {
                    name: "fixture".to_string(),
                },
                trust_class: TrustClass::TrustedBundle,
                signer_fingerprint: Some("f".repeat(64)),
                alias_resolution: None,
                added_by: ResolutionStepName::PipelineInit,
                raw_content: "fixture".to_string(),
                source_content_digest: "b".repeat(64),
                raw_content_digest: "a".repeat(64),
            },
            ancestors: Vec::new(),
            references_edges: Vec::new(),
            referenced_items: Vec::new(),
            step_outputs: HashMap::new(),
            effective_trust_class: TrustClass::TrustedBundle,
            composed: KindComposedView {
                composed: serde_json::json!({"config": {"start": start}}),
                derived: HashMap::new(),
                policy_facts: HashMap::new(),
            },
        }
    }

    #[test]
    fn recorded_callees_never_change_the_validation_digest() {
        let normalized = serde_json::json!({"kind": "fixture"});
        let callee = |item: &str| ryeos_handler_protocol::RecordedCallee {
            node: "call".to_string(),
            callee_ref: item.to_string(),
        };
        let none = EffectiveValidationSuccess::from_normalized(&normalized, Vec::new(), Vec::new())
            .unwrap();
        let one = EffectiveValidationSuccess::from_normalized(
            &normalized,
            Vec::new(),
            vec![callee("tool:a/one")],
        )
        .unwrap();
        let other = EffectiveValidationSuccess::from_normalized(
            &normalized,
            Vec::new(),
            vec![callee("tool:a/two")],
        )
        .unwrap();
        assert_eq!(none.normalized_digest, one.normalized_digest);
        assert_eq!(one.normalized_digest, other.normalized_digest);
        assert_eq!(one.effect_authorizations, other.effect_authorizations);
    }

    fn effect_validation(authorization_id: &str, policy_seed: char) -> EffectiveValidationSuccess {
        EffectiveValidationSuccess::from_normalized(
            &serde_json::json!({"kind": "fixture"}),
            vec![ryeos_effect_contract::EffectAuthorizationProjection {
                authorization_id: authorization_id.to_string(),
                policy_digest: policy_seed.to_string().repeat(64),
                action_contract_digest: "c".repeat(64),
                class: ryeos_effect_contract::EffectClass::Recorded,
            }],
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn recovered_effect_authority_is_removed_recomputed_and_matched() {
        let mut admitted = resolution("recover");
        admitted.composed.derived.insert(
            ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY.to_string(),
            serde_json::to_value(vec![ryeos_effect_contract::EffectAuthorizationProjection {
                authorization_id: "node".to_string(),
                policy_digest: "a".repeat(64),
                action_contract_digest: "c".repeat(64),
                class: ryeos_effect_contract::EffectClass::Recorded,
            }])
            .unwrap(),
        );

        let recovered = take_recovered_effective_program_derived(&mut admitted);
        assert!(
            !admitted
                .composed
                .derived
                .contains_key(ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY)
        );
        let candidate =
            relock_recovered_effective_program(admitted, effect_validation("node", 'a'), recovered)
                .unwrap();
        assert!(
            candidate
                .resolution
                .composed
                .derived
                .contains_key(ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY)
        );
    }

    #[test]
    fn recovered_effect_authority_divergence_fails_closed() {
        let mut admitted = resolution("recover");
        admitted.composed.derived.insert(
            ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY.to_string(),
            serde_json::to_value(vec![ryeos_effect_contract::EffectAuthorizationProjection {
                authorization_id: "node".to_string(),
                policy_digest: "a".repeat(64),
                action_contract_digest: "c".repeat(64),
                class: ryeos_effect_contract::EffectClass::Recorded,
            }])
            .unwrap(),
        );

        let recovered = take_recovered_effective_program_derived(&mut admitted);
        let error =
            relock_recovered_effective_program(admitted, effect_validation("node", 'b'), recovered)
                .unwrap_err();
        assert!(error.to_string().contains("effect authorizations differ"));
    }

    #[test]
    fn preselection_effect_projection_survives_revalidation_without_identity_drift() {
        let mut prepared = capture_validated_effective_program_derived(
            resolution("preselection"),
            effect_validation("node", 'a'),
        )
        .unwrap();
        let original_digest = prepared.effective_definition_digest().unwrap();
        let recovered = take_recovered_effective_program_derived(&mut prepared);
        let candidate =
            relock_recovered_effective_program(prepared, effect_validation("node", 'a'), recovered)
                .unwrap();
        assert_eq!(
            original_digest,
            candidate.resolution.effective_definition_digest().unwrap()
        );
    }

    #[test]
    fn finalization_proof_is_bound_to_the_exact_validated_candidate() {
        let candidate_a = lock_validated_effective_program(
            resolution("a"),
            EffectiveValidationSuccess::no_declared_validator(),
        )
        .unwrap();
        let proof_a = prove_finalization_authority(
            &candidate_a,
            None,
            &[],
            &ResolutionRoots::from_flat(
                None,
                Vec::new(),
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            ),
            None,
            None,
            None,
        )
        .unwrap();
        let candidate_b = lock_validated_effective_program(
            resolution("b"),
            EffectiveValidationSuccess::no_declared_validator(),
        )
        .unwrap();

        let error = finalize_effective_program(candidate_b, proof_a).unwrap_err();
        assert!(error.to_string().contains("belongs to another candidate"));
    }

    #[test]
    fn identical_content_does_not_make_proofs_cross_candidate_reusable() {
        let candidate_a = lock_validated_effective_program(
            resolution("same"),
            EffectiveValidationSuccess::no_declared_validator(),
        )
        .unwrap();
        let proof_a = prove_finalization_authority(
            &candidate_a,
            None,
            &[],
            &ResolutionRoots::from_flat(
                None,
                Vec::new(),
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            ),
            None,
            None,
            None,
        )
        .unwrap();
        let candidate_b = lock_validated_effective_program(
            resolution("same"),
            EffectiveValidationSuccess::no_declared_validator(),
        )
        .unwrap();

        let error = finalize_effective_program(candidate_b, proof_a).unwrap_err();
        assert!(error.to_string().contains("belongs to another candidate"));
    }

    #[test]
    fn finalized_program_exposes_the_digest_of_its_exact_resolution() {
        let candidate = lock_validated_effective_program(
            resolution("a"),
            EffectiveValidationSuccess::no_declared_validator(),
        )
        .unwrap();
        let proof = prove_finalization_authority(
            &candidate,
            None,
            &[],
            &ResolutionRoots::from_flat(
                None,
                Vec::new(),
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            ),
            None,
            None,
            None,
        )
        .unwrap();
        let finalized = finalize_effective_program(candidate, proof).unwrap();

        assert_eq!(
            finalized.effective_definition_digest(),
            &finalized
                .resolution()
                .effective_definition_digest()
                .unwrap()
        );
    }

    #[test]
    fn finalization_refuses_a_stale_mutable_capture_proof() {
        let temp = tempfile::tempdir().unwrap();
        let node_root = crate::item_resolution::ResolutionRoot {
            space: ItemSpace::Node,
            identity: crate::contracts::ItemSourceRoot::Node,
            label: "node".to_string(),
            ai_root: temp.path().join(".ryeos"),
            content_root: Some(temp.path().to_path_buf()),
        };
        let roots = ResolutionRoots {
            logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            owned_namespaces: Vec::new(),
            ordered: vec![node_root.clone()],
        };
        let proof = crate::launch_config::node_dependency_proof_test_fixture(
            0,
            &node_root,
            "config/ryeos-runtime/hooks/operator.yaml",
        )
        .unwrap();
        std::fs::create_dir_all(node_root.ai_root.join("config/ryeos-runtime/hooks")).unwrap();
        std::fs::write(
            node_root
                .ai_root
                .join("config/ryeos-runtime/hooks/operator.yaml"),
            "changed after capture\n",
        )
        .unwrap();
        let candidate = lock_validated_effective_program(
            resolution("a"),
            EffectiveValidationSuccess::no_declared_validator(),
        )
        .unwrap();

        let error =
            prove_finalization_authority(&candidate, None, &[proof], &roots, None, None, None)
                .unwrap_err();
        assert!(error.to_string().contains("authority changed"));
    }

    #[test]
    fn root_product_slots_cannot_skip_signed_contract_and_selection_validation() {
        for derived in [false, true] {
            let mut declaring = resolution("unsupported-root-product");
            if derived {
                declaring.composed.derived.insert(
                    crate::external_content::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY.to_owned(),
                    serde_json::json!({"caller":"not-authority"}),
                );
            } else {
                declaring.composed.composed["external_product_slots"] = serde_json::json!([]);
            }
            let candidate = lock_validated_effective_program(
                declaring,
                EffectiveValidationSuccess::no_declared_validator(),
            )
            .unwrap();
            let error = prove_finalization_authority(
                &candidate,
                None,
                &[],
                &ResolutionRoots::from_flat(
                    None,
                    Vec::new(),
                    LogicalProject::Absent(LogicalProjectAbsence::Projectless),
                ),
                None,
                None,
                None,
            )
            .unwrap_err();
            let expected = if derived {
                "invalid product selections"
            } else {
                "product slots require a signed external-content kind contract"
            };
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn a_declared_but_unrealized_external_set_cannot_finalize() {
        // A non-empty declaration with no captured realization must refuse on
        // every launch path — silently reading live content while identity
        // commits to the declaration is the state this layer exists to remove.
        let mut declaring = resolution("declares-external");
        declaring.composed.composed = serde_json::json!({
            "config": {"start": "declares-external"},
            "external_content": [{"id": "sim", "kind": "tree"}],
        });
        let candidate = lock_validated_effective_program(
            declaring,
            EffectiveValidationSuccess::no_declared_validator(),
        )
        .unwrap();
        let error = prove_finalization_authority(
            &candidate,
            None,
            &[],
            &ResolutionRoots::from_flat(
                None,
                Vec::new(),
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            ),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("never realized"));

        // An explicit empty declaration means "captures nothing" and needs no
        // realization to finalize.
        let mut declares_none = resolution("declares-none");
        declares_none.composed.composed = serde_json::json!({
            "config": {"start": "declares-none"},
            "external_content": [],
        });
        let candidate = lock_validated_effective_program(
            declares_none,
            EffectiveValidationSuccess::no_declared_validator(),
        )
        .unwrap();
        prove_finalization_authority(
            &candidate,
            None,
            &[],
            &ResolutionRoots::from_flat(
                None,
                Vec::new(),
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            ),
            None,
            None,
            None,
        )
        .unwrap();
    }

    struct PresentSource;

    impl crate::source_closure::SourceClosureStore for PresentSource {
        fn source_closure_available(
            &self,
            _binding_hash: &str,
            _manifest_hash: &str,
        ) -> anyhow::Result<bool> {
            Ok(true)
        }
    }

    fn source_projection(seed: char) -> ryeos_state::objects::EffectiveSourceClosureProjection {
        ryeos_state::objects::EffectiveSourceClosureProjection {
            schema: ryeos_state::objects::EFFECTIVE_SOURCE_BINDING_SCHEMA,
            binding_hash: seed.to_string().repeat(64),
            content_manifest_hash: "b".repeat(64),
            owner_key: "c".repeat(64),
            file_count: 1,
            total_bytes: 1,
        }
    }

    #[test]
    fn source_finalization_proof_is_required_and_candidate_bound() {
        let projection = source_projection('a');
        let source_proof =
            crate::source_closure::prove_source_closure(projection.clone(), &PresentSource)
                .unwrap();
        let mut resolution = resolution("source");
        resolution.composed.derived.insert(
            ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY.to_owned(),
            projection.to_value().unwrap(),
        );
        let candidate = lock_validated_effective_program(
            resolution,
            EffectiveValidationSuccess::no_declared_validator(),
        )
        .unwrap();
        let missing = prove_finalization_authority(
            &candidate,
            None,
            &[],
            &ResolutionRoots::from_flat(
                None,
                Vec::new(),
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            ),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(missing.to_string().contains("without a source proof"));

        let wrong =
            crate::source_closure::prove_source_closure(source_projection('d'), &PresentSource)
                .unwrap();
        let mismatch = prove_finalization_authority(
            &candidate,
            None,
            &[],
            &ResolutionRoots::from_flat(
                None,
                Vec::new(),
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            ),
            None,
            None,
            Some((&wrong, &PresentSource)),
        )
        .unwrap_err();
        assert!(mismatch.to_string().contains("different effective program"));

        prove_finalization_authority(
            &candidate,
            None,
            &[],
            &ResolutionRoots::from_flat(
                None,
                Vec::new(),
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            ),
            None,
            None,
            Some((&source_proof, &PresentSource)),
        )
        .unwrap();
    }
}
