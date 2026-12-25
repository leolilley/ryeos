//! A self-enrolment's grant, written with its authority log entry by the act
//! applier under the enrolment admission: the applier judges the key's own
//! signed request against the policy, the owner's grants and the log, inside
//! its lock, and the entry records what it rested on.

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::act_applier::{
    Act, Admission, EnrolmentFacts, EnrolmentJudge, EnrolmentRefusal, FileWrite, OwnerGrant,
};
use ryeos_node_runtime::identity::{GrantExpiry, PrincipalId};
use ryeos_node_runtime::node_policy::sections::self_enrolment::AdmittedSelfEnrolment;

use super::grant_acts::GrantWrite;
use super::self_enrol::NOT_ELIGIBLE;
use crate::handler_error::HandlerError;

/// What the node holds about an enrolment now: its policy, the key's owner
/// and the owner's grants.
struct NodeJudge<'a> {
    state: &'a AppState,
}

impl EnrolmentJudge for NodeJudge<'_> {
    fn read(
        &self,
        signer: &str,
        scopes: &[String],
        bound_by: &str,
    ) -> Result<EnrolmentFacts, EnrolmentRefusal> {
        let state = self.state;
        let not_eligible = |detail: &str| EnrolmentRefusal::Refused {
            code: NOT_ELIGIBLE,
            detail: detail.to_owned(),
        };
        let admitted = state
            .extensions
            .get::<AdmittedSelfEnrolment>()
            .ok_or_else(|| not_eligible("self-enrolment is off on this node"))?;
        let owner = state
            .engine
            .trust_store
            .owner_for(signer)
            .map_err(|error| not_eligible(error.code()))?;
        let principal = owner.principal.to_string();
        if !admitted.policy().lists_principal(&principal) {
            return Err(not_eligible("the key's owner is not a listed principal"));
        }
        if !ryeos_app::launch_authority::key_holds(state, &owner.principal, bound_by, scopes) {
            let missing = scopes
                .iter()
                .find(|scope| {
                    !ryeos_app::launch_authority::key_holds(
                        state,
                        &owner.principal,
                        bound_by,
                        std::slice::from_ref(*scope),
                    )
                })
                .map(String::as_str)
                .unwrap_or("a scope");
            return Err(EnrolmentRefusal::Refused {
                code: "issuer_not_holding",
                detail: format!("{missing} is not held by the owner's grant now"),
            });
        }
        let path = state
            .config
            .authorized_keys_dir
            .join(format!("{bound_by}.toml"));
        let bytes = std::fs::read(&path).map_err(|error| {
            EnrolmentRefusal::Unavailable(format!("{}: {error}", path.display()))
        })?;
        let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
            bound_by,
            &state.config.authorized_keys_dir,
            &state.identity,
        )
        .map_err(|error| EnrolmentRefusal::Unavailable(format!("{error:#}")))?
        .ok_or_else(|| not_eligible("the owner's bounding grant is gone"))?;
        // An enrolled key is no source of further enrolments.
        if ryeos_node_runtime::node_policy::sections::self_enrolment::EnrolmentEvidence::parse(
            grant.evidence(),
        )
        .is_some()
        {
            return Err(EnrolmentRefusal::Refused {
                code: "issuer_not_holding",
                detail: "a self-enrolled grant cannot bound another enrolment".to_owned(),
            });
        }
        Ok(EnrolmentFacts {
            owner: owner.principal,
            via: serde_json::to_string(&owner.via).unwrap_or_else(|_| "unrepresentable".to_owned()),
            policy_generation: state.node_policy.generation_digest().to_owned(),
            profile_digest: ryeos_node::load_policy_profile_identity(&state.config.app_root)
                .ok()
                .flatten()
                .map(|identity| identity.profile_digest),
            enrollable: admitted.policy().scopes.clone(),
            lifetime_secs: admitted.policy().grant_lifetime_secs,
            owner_grant: OwnerGrant {
                key: bound_by.to_owned(),
                digest: lillux::cas::sha256_hex(&bytes),
                expires_at: match grant.expires_at {
                    GrantExpiry::At(at) => Some(at),
                    GrantExpiry::None => None,
                },
            },
        })
    }
}

/// What the enrolment gives, as the entry records it.
pub(super) struct Enrolled<'a> {
    /// `grant_issue` or `grant_renew`.
    pub kind: &'a str,
    /// The identity the key resolved to.
    pub owner: PrincipalId,
    pub scopes: &'a [String],
    pub expires_at: u64,
    /// Bare fingerprint of the owner's key whose grant bounds it.
    pub bound_by: &'a str,
    pub fingerprint: &'a str,
    pub service: &'a str,
}

/// Apply the enrolment's grant by the key that signed the call of `ctx`.
pub(super) fn apply(
    state: &AppState,
    ctx: &HandlerContext,
    enrolled: Enrolled<'_>,
    write: GrantWrite,
) -> Result<(), HandlerError> {
    let target = super::grant_acts::grant_target(state, &write.fingerprint)?;
    let judge = NodeJudge { state };
    let admission = Admission::Enrolment(ryeos_app::live_act::enrolment_act(ctx, &judge));
    super::grant_acts::run(
        state,
        admission,
        vec![Act {
            kind: enrolled.kind.to_owned(),
            actor: enrolled.owner.clone(),
            subject: Some(enrolled.owner),
            act: serde_json::json!({
                "service": enrolled.service,
                "key": format!("fp:{}", enrolled.fingerprint),
                "scopes": enrolled.scopes,
                "expires_at": enrolled.expires_at,
                "grant_digest": lillux::cas::sha256_hex(&write.bytes),
                "bound_by": format!("fp:{}", enrolled.bound_by),
            }),
            writes: vec![FileWrite::put(target, write.bytes, write.replaces)],
        }],
    )?;
    Ok(())
}
