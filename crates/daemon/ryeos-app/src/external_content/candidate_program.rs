//! Read-only emission of the admitted external candidate program and the
//! runtime content qualification binding that selects its proof.
//!
//! A signed placement binding must carry a program that is bit-identical to the
//! one a launch later re-derives, and a selection of the published content
//! qualification that launch will re-authenticate. Both are derived here from
//! the same current published testimony and consumer inputs launch uses, and
//! emitted as data. Nothing is published or written: the staged consumer
//! inputs are dropped unpublished.

use std::sync::Arc;

use anyhow::{Context as _, bail, ensure};
use ryeos_state::external_content::products::qualification::MAX_PRODUCT_QUALIFICATION_CLAIMS;
use ryeos_state::external_content::qualification_evidence::ContentQualificationEvidence;
use ryeos_state::external_content::qualification_purpose::QualificationSubject;
use ryeos_state::external_execution::admission::{
    AdmittedExternalCandidateProgram, ExternalCandidateQualificationUse,
    ExternalCandidateRequirement, QUALIFICATION_CONTEXT_PARAMETER,
};
use serde::{Deserialize, Serialize};

use super::content_qualification::{load_current_qualified_content, prepare_source};
use super::product_qualification::prepare_activated_bundle_consumer_content_inputs;
use crate::handler_context::HandlerContext;
use crate::managed_external_content_operation::AcquisitionMode;
use crate::node_config::sections::external_execution::{
    ExternalRemoteQualificationTestimonyBinding, ExternalRuntimeContentQualificationBinding,
};
use crate::state::AppState;

/// Selects a remote content testimony instead of a local publication: the
/// local acceptance of it, the policy it was accepted under, and the
/// attesting operator that owns it. The coordinate and attestation hash in the
/// request are then the origin's.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateRemoteTestimony {
    pub acceptance_hash: String,
    pub acceptance_policy_ref: String,
    pub owner_principal: String,
}

impl CandidateRemoteTestimony {
    fn acceptance(&self) -> ExternalRemoteQualificationTestimonyBinding {
        ExternalRemoteQualificationTestimonyBinding {
            acceptance_hash: self.acceptance_hash.clone(),
            acceptance_policy_ref: self.acceptance_policy_ref.clone(),
        }
    }
}

/// Inputs name the exact published content qualification, the manifest of the
/// runtime it qualifies, and the claims the binding will require of it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateProgramRequest {
    pub activation_ref: String,
    pub coordinate_id: String,
    pub attestation_hash: String,
    pub runtime_manifest_hash: String,
    pub required_claims: Vec<String>,
    /// Required nullable: `null` selects the local qualification.
    #[serde(
        deserialize_with = "crate::node_config::sections::external_execution::deserialize_required_nullable"
    )]
    pub remote_testimony: Option<CandidateRemoteTestimony>,
}

impl CandidateProgramRequest {
    fn validate(&self) -> anyhow::Result<()> {
        let reference = ryeos_engine::canonical_ref::CanonicalRef::parse(&self.activation_ref)?;
        ensure!(
            reference.kind == "config"
                && reference.to_string() == self.activation_ref
                && !self.activation_ref.contains('@')
                && self.activation_ref.len() <= 2048,
            "activation_ref must be an exact activation config ref"
        );
        for (field, value) in [
            ("coordinate_id", &self.coordinate_id),
            ("attestation_hash", &self.attestation_hash),
            ("runtime_manifest_hash", &self.runtime_manifest_hash),
        ] {
            if !lillux::valid_hash(value) {
                bail!("{field} must be a 64-character lowercase hex digest");
            }
        }
        ensure!(
            !self.required_claims.is_empty()
                && self.required_claims.len() <= MAX_PRODUCT_QUALIFICATION_CLAIMS
                && self
                    .required_claims
                    .windows(2)
                    .all(|pair| pair[0] < pair[1]),
            "required_claims must be non-empty, bounded, sorted and unique"
        );
        for claim in &self.required_claims {
            ryeos_state::external_content::products::validate_name(claim)?;
        }
        if let Some(remote) = &self.remote_testimony {
            remote.acceptance().validate()?;
            let owner = remote
                .owner_principal
                .strip_prefix("fp:")
                .unwrap_or_default();
            if let Err(error) = lillux::crypto::Fingerprint::parse(owner) {
                bail!("remote testimony owner must be a fingerprint principal: {error}");
            }
        }
        Ok(())
    }
}

/// The emitted document: the program `compose` reads and the matching binding
/// selection of the content qualification.
#[derive(Debug, Clone, Serialize)]
pub struct CandidateProgramResponse {
    pub program: AdmittedExternalCandidateProgram,
    pub runtime_content_qualification: serde_json::Value,
}

pub async fn admit(
    state: Arc<AppState>,
    context: HandlerContext,
    request: CandidateProgramRequest,
) -> anyhow::Result<CandidateProgramResponse> {
    context
        .require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    request.validate()?;
    // A local qualification is read under the key its own attestation names
    // as owner; whether this caller may use it was judged at the gate against
    // that record. A remote testimony's owner is the attester it names, whose
    // current authority `verify_remote_selection` checks.
    let owner_principal = match &request.remote_testimony {
        Some(remote) => remote.owner_principal.clone(),
        None => {
            let state = Arc::clone(&state);
            let hash = request.attestation_hash.clone();
            tokio::task::spawn_blocking(move || {
                super::qualification_owner::qualification_owner_key(&state, &hash)
            })
            .await
            .context("qualification owner lookup stopped")??
            .ok_or_else(|| {
                crate::handler_error::typed_refusal(
                    "qualification_absent",
                    404,
                    "the attestation names no qualification published on this node",
                )
            })?
        }
    };
    tokio::task::spawn_blocking(move || admit_blocking(&state, &context, &request, owner_principal))
        .await
        .context("candidate program admission task stopped")?
}

fn admit_blocking(
    state: &AppState,
    context: &HandlerContext,
    request: &CandidateProgramRequest,
    owner_principal: String,
) -> anyhow::Result<CandidateProgramResponse> {
    // A local selection loads the published qualification under the caller's
    // own node key. A remote selection loads this node's acceptance of the
    // origin's testimony instead, owned by the attesting operator, and
    // yields the origin's evidence; it is never read as a local publication.
    let (evidence, owner_principal, remote_testimony, receiver_source) =
        match &request.remote_testimony {
            None => {
                let published = load_current_qualified_content(
                    state,
                    context,
                    &owner_principal,
                    &request.activation_ref,
                    &request.coordinate_id,
                    &request.attestation_hash,
                    &request.runtime_manifest_hash,
                )?;
                ensure!(
                    published.coordinate_id == request.coordinate_id
                        && published.attestation_hash == request.attestation_hash,
                    "published content qualification differs from the requested coordinate"
                );
                (published.evidence, owner_principal, None, None)
            }
            Some(remote) => {
                let verified = verify_remote_selection(state, request, remote)?;
                // The check prepared this node's own activation; it is the source
                // the program is derived from, not the origin's realization.
                (
                    verified.evidence,
                    remote.owner_principal.clone(),
                    Some(remote.acceptance()),
                    Some(verified.receiver_source),
                )
            }
        };
    let source = match receiver_source {
        Some(source) => source,
        None => {
            let QualificationSubject::ActivatedContent { content } = &evidence.purpose.subject
            else {
                bail!("content qualification has no acquired subject");
            };
            prepare_source(
                state,
                context,
                &request.activation_ref,
                AcquisitionMode::Offline,
                &content.realization,
            )?
        }
    };
    // The staged inputs are dropped unpublished: node state is untouched.
    let inputs = prepare_activated_bundle_consumer_content_inputs(
        state,
        context,
        &source,
        AcquisitionMode::Offline,
    )?;
    let requirement = inputs
        .worker_source
        .profile
        .external_candidate_requirement()?
        .context("activated consumer has no external candidate requirement")?;
    let qualification_use = ExternalCandidateQualificationUse::from_value(
        evidence
            .purpose
            .policy_source
            .policy
            .verifier_parameters
            .get(QUALIFICATION_CONTEXT_PARAMETER)
            .context("content qualification policy has no sealed use context")?,
    )?;
    let placement = ryeos_engine::structured_session_profile::external_program_placement(
        &inputs.worker_source.profile.contract,
        crate::source_closure_admission::worker_ready_timeout_ms(&state.engine)?,
    )?;
    assemble(
        &requirement,
        &qualification_use,
        placement,
        &evidence,
        request,
        owner_principal,
        remote_testimony,
    )
}

/// The remote-testimony check the emitter shares with launch. The check runs
/// under the attesting operator's current admitted authority on this node,
/// whatever the caller's own, so a testimony another identity's operator
/// attested is checked against that operator's grant, not the caller's.
fn verify_remote_selection(
    state: &AppState,
    request: &CandidateProgramRequest,
    remote: &CandidateRemoteTestimony,
) -> anyhow::Result<super::qualification_testimony::VerifiedRemoteRuntimeContentTestimony> {
    // The attester's own grant is judged exactly as an acceptance judges it.
    // The receiver step below is what this node's external-content checks
    // still require of the owner they name: it only narrows.
    super::qualification_testimony::current_attester_grant(state, &remote.owner_principal)?;
    let attester = crate::owned_operation::owner_authority(
        state,
        &remote.owner_principal,
        crate::owned_operation::OwnedOperation::ContentQualification,
    )?;
    let selection = ExternalRuntimeContentQualificationBinding {
        activation_ref: request.activation_ref.clone(),
        coordinate_id: request.coordinate_id.clone(),
        attestation_hash: request.attestation_hash.clone(),
        owner_principal: remote.owner_principal.clone(),
        required_claims: request.required_claims.clone(),
        remote_testimony: Some(remote.acceptance()),
    };
    super::qualification_testimony::verify_current_remote_runtime_content_testimony(
        state,
        &attester.handler_context(),
        &selection,
        &request.runtime_manifest_hash,
    )
}

/// What the emitter's remote-testimony check established, for composed tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
pub struct RemoteContentTestimonyUse {
    pub acceptance_hash: String,
    /// The origin's subject, from its signed evidence.
    pub origin_subject:
        ryeos_state::external_content::qualification_subject::ContentQualificationSubject,
    /// This node's own freshly prepared subject.
    pub receiver_subject:
        ryeos_state::external_content::qualification_subject::ContentQualificationSubject,
}

/// Run exactly the emitter's remote-testimony check, which launch runs too,
/// and stop before the candidate Worker's requirement is read. A composed test
/// whose activated consumer is not a candidate Worker drives the check this
/// way; nothing here is reachable from a production build.
#[cfg(any(test, feature = "test-support"))]
pub fn check_remote_testimony(
    state: &AppState,
    context: &HandlerContext,
    request: &CandidateProgramRequest,
) -> anyhow::Result<RemoteContentTestimonyUse> {
    context
        .require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    request.validate()?;
    let remote = request
        .remote_testimony
        .as_ref()
        .context("the request selects no remote testimony")?;
    let verified = verify_remote_selection(state, request, remote)?;
    let QualificationSubject::ActivatedContent { content } = &verified.evidence.purpose.subject
    else {
        bail!("remote content qualification has no activated content subject");
    };
    Ok(RemoteContentTestimonyUse {
        acceptance_hash: verified.acceptance_hash,
        origin_subject: content.clone(),
        receiver_subject: verified.receiver_source.subject,
    })
}

/// Derive the program and binding from already authenticated evidence. The
/// claim vocabulary is whatever the signed policy and the testimony carry;
/// nothing is named here.
fn assemble(
    requirement: &ExternalCandidateRequirement,
    qualification_use: &ExternalCandidateQualificationUse,
    placement: ryeos_state::external_execution::admission::ExternalProgramPlacement,
    evidence: &ContentQualificationEvidence,
    request: &CandidateProgramRequest,
    owner_principal: String,
    remote_testimony: Option<ExternalRemoteQualificationTestimonyBinding>,
) -> anyhow::Result<CandidateProgramResponse> {
    evidence.result.validate_claims_for(
        &evidence.purpose.policy_source.policy,
        &request.required_claims,
    )?;
    let program = requirement.resolve_for_content_evidence(
        &request.activation_ref,
        &request.coordinate_id,
        &request.attestation_hash,
        evidence,
        qualification_use,
        placement,
    )?;
    program.validate()?;
    ensure!(
        program.runtime_manifest_hash == request.runtime_manifest_hash,
        "admitted program runtime differs from the requested runtime manifest"
    );
    let binding = ExternalRuntimeContentQualificationBinding {
        activation_ref: request.activation_ref.clone(),
        coordinate_id: request.coordinate_id.clone(),
        attestation_hash: request.attestation_hash.clone(),
        owner_principal,
        required_claims: request.required_claims.clone(),
        remote_testimony,
    };
    Ok(CandidateProgramResponse {
        program,
        runtime_content_qualification: serde_json::to_value(&binding)?,
    })
}

#[cfg(test)]
mod tests {
    use anyhow::{Result, ensure};
    use ryeos_state::external_execution::admission::test_support;
    use ryeos_state::objects::RetainedExternalRuntimeContentQualification;

    use super::*;

    struct Fixture {
        requirement: ExternalCandidateRequirement,
        qualification_use: ExternalCandidateQualificationUse,
        retained: RetainedExternalRuntimeContentQualification,
        program: AdmittedExternalCandidateProgram,
    }

    fn fixture() -> Result<Fixture> {
        let capsule = test_support::content_candidate_capsule(&"a".repeat(64))?;
        let program = capsule
            .external_candidate
            .context("fixture has no admitted program")?;
        let retained = capsule
            .retained_external_runtime_content_qualification
            .context("fixture has no retained content qualification")?;
        Ok(Fixture {
            requirement: program.requirement.clone(),
            qualification_use: program.qualification_use.clone(),
            retained,
            program,
        })
    }

    fn request(fixture: &Fixture, claims: Vec<String>) -> CandidateProgramRequest {
        CandidateProgramRequest {
            activation_ref: fixture.retained.activation_ref.clone(),
            coordinate_id: fixture.retained.coordinate_id.clone(),
            attestation_hash: fixture.retained.attestation_hash.clone(),
            runtime_manifest_hash: fixture.retained.runtime_manifest_hash.clone(),
            required_claims: claims,
            remote_testimony: None,
        }
    }

    fn owner() -> String {
        format!("fp:{}", "9".repeat(64))
    }

    #[test]
    fn emitted_program_equals_the_launch_derivation_for_the_same_evidence() -> Result<()> {
        let fixture = fixture()?;
        let claims = fixture.retained.evidence.result.claims.clone();
        let response = assemble(
            &fixture.requirement,
            &fixture.qualification_use,
            fixture.program.placement.clone(),
            &fixture.retained.evidence,
            &request(&fixture, claims.clone()),
            owner(),
            None,
        )?;
        let launch = fixture.requirement.resolve_for_content(
            &fixture.retained,
            &fixture.qualification_use,
            fixture.program.placement.clone(),
        )?;
        ensure!(
            response.program == launch && response.program == fixture.program,
            "emitted program differs from the launch derivation"
        );
        let binding = &response.runtime_content_qualification;
        ensure!(
            binding["activation_ref"] == fixture.retained.activation_ref.as_str()
                && binding["coordinate_id"] == fixture.retained.coordinate_id.as_str()
                && binding["attestation_hash"] == fixture.retained.attestation_hash.as_str()
                && binding["owner_principal"] == owner().as_str()
                && binding["required_claims"] == serde_json::json!(claims),
            "binding does not carry the published coordinate and requested claims"
        );
        Ok(())
    }

    #[test]
    fn a_remote_selection_is_carried_into_the_emitted_binding() -> Result<()> {
        let fixture = fixture()?;
        let claims = fixture.retained.evidence.result.claims.clone();
        let local = assemble(
            &fixture.requirement,
            &fixture.qualification_use,
            fixture.program.placement.clone(),
            &fixture.retained.evidence,
            &request(&fixture, claims.clone()),
            owner(),
            None,
        )?;
        ensure!(
            local.runtime_content_qualification["remote_testimony"].is_null(),
            "a local selection must state a null remote testimony"
        );
        let remote = assemble(
            &fixture.requirement,
            &fixture.qualification_use,
            fixture.program.placement.clone(),
            &fixture.retained.evidence,
            &request(&fixture, claims),
            owner(),
            Some(ExternalRemoteQualificationTestimonyBinding {
                acceptance_hash: "8".repeat(64),
                acceptance_policy_ref: "config:fixtures/content-acceptance".into(),
            }),
        )?;
        ensure!(
            remote.program == local.program
                && remote.runtime_content_qualification["remote_testimony"]["acceptance_hash"]
                    == "8".repeat(64).as_str(),
            "a remote selection changed the program or was not carried into the binding"
        );
        Ok(())
    }

    #[test]
    fn remote_selection_is_validated_exactly() -> Result<()> {
        let fixture = fixture()?;
        let mut good = request(&fixture, vec!["alpha".into()]);
        good.remote_testimony = Some(CandidateRemoteTestimony {
            acceptance_hash: "8".repeat(64),
            acceptance_policy_ref: "config:fixtures/content-acceptance".into(),
            owner_principal: owner(),
        });
        good.validate()?;
        for mutate in [
            (|r: &mut CandidateProgramRequest| {
                r.remote_testimony.as_mut().unwrap().acceptance_hash = "short".into()
            }) as fn(&mut CandidateProgramRequest),
            |r| {
                r.remote_testimony.as_mut().unwrap().acceptance_policy_ref =
                    "tool:fixtures/content-acceptance".into()
            },
            |r| r.remote_testimony.as_mut().unwrap().owner_principal = "9".repeat(64),
        ] {
            let mut bad = good.clone();
            mutate(&mut bad);
            ensure!(
                bad.validate().is_err(),
                "a malformed remote selection was admitted"
            );
        }
        Ok(())
    }

    #[test]
    fn claim_absent_from_the_evidence_is_refused() -> Result<()> {
        let fixture = fixture()?;
        let absent = "claim_the_testimony_does_not_carry".to_owned();
        ensure!(
            !fixture.retained.evidence.result.claims.contains(&absent),
            "fixture unexpectedly carries the absent claim"
        );
        ensure!(
            assemble(
                &fixture.requirement,
                &fixture.qualification_use,
                fixture.program.placement.clone(),
                &fixture.retained.evidence,
                &request(&fixture, vec![absent]),
                owner(),
                None,
            )
            .is_err(),
            "a claim absent from the evidence was admitted"
        );
        Ok(())
    }

    #[test]
    fn coordinate_that_is_not_the_testimony_is_refused() -> Result<()> {
        let fixture = fixture()?;
        let mut other = request(&fixture, fixture.retained.evidence.result.claims.clone());
        other.coordinate_id = "8".repeat(64);
        ensure!(
            assemble(
                &fixture.requirement,
                &fixture.qualification_use,
                fixture.program.placement.clone(),
                &fixture.retained.evidence,
                &other,
                owner(),
                None,
            )
            .is_err(),
            "a coordinate that differs from the testimony was admitted"
        );
        Ok(())
    }

    #[test]
    fn manifest_that_is_not_the_published_runtime_is_refused() -> Result<()> {
        let fixture = fixture()?;
        let mut other = request(&fixture, fixture.retained.evidence.result.claims.clone());
        other.runtime_manifest_hash = "8".repeat(64);
        ensure!(
            assemble(
                &fixture.requirement,
                &fixture.qualification_use,
                fixture.program.placement.clone(),
                &fixture.retained.evidence,
                &other,
                owner(),
                None,
            )
            .is_err(),
            "a manifest that differs from the published runtime was admitted"
        );
        Ok(())
    }

    #[test]
    fn request_refuses_malformed_fields() -> Result<()> {
        let fixture = fixture()?;
        let good = request(&fixture, vec!["alpha".into(), "beta".into()]);
        good.validate()?;
        for mutate in [
            (|r: &mut CandidateProgramRequest| r.coordinate_id = "short".into())
                as fn(&mut CandidateProgramRequest),
            |r| r.attestation_hash = "short".into(),
            |r| r.runtime_manifest_hash = "short".into(),
            |r| r.activation_ref.clear(),
            |r| r.required_claims.clear(),
            |r| r.required_claims = vec!["beta".into(), "alpha".into()],
            |r| r.required_claims = vec!["alpha".into(), "alpha".into()],
        ] {
            let mut bad = good.clone();
            mutate(&mut bad);
            ensure!(bad.validate().is_err(), "a malformed request was admitted");
        }
        Ok(())
    }

    #[test]
    fn request_requires_the_remote_testimony_field_even_when_null() -> Result<()> {
        let fixture = fixture()?;
        let mut value = serde_json::json!({
            "activation_ref": fixture.retained.activation_ref,
            "coordinate_id": fixture.retained.coordinate_id,
            "attestation_hash": fixture.retained.attestation_hash,
            "runtime_manifest_hash": fixture.retained.runtime_manifest_hash,
            "required_claims": ["alpha"],
        });
        ensure!(
            serde_json::from_value::<CandidateProgramRequest>(value.clone()).is_err(),
            "a request without remote_testimony was accepted"
        );
        value["remote_testimony"] = serde_json::Value::Null;
        let parsed: CandidateProgramRequest = serde_json::from_value(value)?;
        ensure!(
            parsed.remote_testimony.is_none(),
            "null did not select local"
        );
        Ok(())
    }

    #[test]
    fn remote_branch_refuses_an_attester_with_no_live_grant_as_an_acceptance_does() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (_state_owner, state) = crate::state::test_support::build(root.path())?;
        let fixture = fixture()?;
        let context = HandlerContext::new(owner(), vec![], true);
        let mut remote = request(&fixture, fixture.retained.evidence.result.claims.clone());
        remote.remote_testimony = Some(CandidateRemoteTestimony {
            acceptance_hash: "a".repeat(64),
            acceptance_policy_ref: "config:policy/remote".into(),
            owner_principal: format!("fp:{}", "8".repeat(64)),
        });
        let refusal = admit_blocking(&state, &context, &remote, owner())
            .err()
            .context("a testimony from a key with no live grant was emitted")?;
        // The shared attester check speaks first, with the acceptance's own
        // text, before this node's receiver step is reached.
        ensure!(
            refusal
                .to_string()
                .contains("no grant file for the remote qualification attester key"),
            "unexpected refusal: {refusal}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn non_operator_is_refused() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (_state_owner, state) = crate::state::test_support::build(root.path())?;
        let fixture = fixture()?;
        let context = HandlerContext::new(format!("fp:{}", "9".repeat(64)), vec![], false);
        let refusal = admit(
            Arc::new(state),
            context,
            request(&fixture, fixture.retained.evidence.result.claims.clone()),
        )
        .await
        .err()
        .context("a non-operator was admitted")?;
        ensure!(!refusal.to_string().is_empty(), "refusal carries no reason");
        Ok(())
    }

    #[tokio::test]
    async fn unpublished_qualification_is_refused() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (_state_owner, state) = crate::state::test_support::build(root.path())?;
        let fixture = fixture()?;
        let context = HandlerContext::new(format!("fp:{}", "9".repeat(64)), vec![], true);
        ensure!(
            admit_blocking(
                &state,
                &context,
                &request(&fixture, fixture.retained.evidence.result.claims.clone()),
                owner(),
            )
            .is_err(),
            "an unpublished or unauthenticated qualification was admitted"
        );
        Ok(())
    }
}
