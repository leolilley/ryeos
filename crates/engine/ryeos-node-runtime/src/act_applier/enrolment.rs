//! A self-enrolment's admission: a key that holds no grant enrols itself, or
//! renews its own enrolment, under the node's signed policy. The caller has
//! no stored grant for the applier to judge, so the applier judges the act
//! against what the log and the node hold now, inside its lock:
//! 1. the call is a fresh act, the key's own signed request
//!    (`fresh_request_required`);
//! 2. the key the act is for is the key that signed the request, and the
//!    act's actor is the identity that key resolves to now
//!    (`enrolment_owner_mismatch`);
//! 3. every capability the grant gives is a capability of the listed role as
//!    the node holds it now, and the owner's grant that bounds it holds each
//!    with leave to pass it on, by the check a live request is judged by
//!    (`scope_not_enrollable`, `issuer_not_holding`);
//! 4. the grant ends no later than the policy's lifetime from now and no
//!    later than the owner's bounding grant (`enrolment_expiry_too_long`,
//!    `grant_outlives_issuer`).
//!
//! The entry records the signed request, the key, how the owner resolved,
//! the policy generation that listed the role with its place in the log,
//! the capabilities judged, and the owner's grant that bounds the enrolment
//! with its place too.
//! None of it is the handler's word.

use serde_json::{Value, json};

use super::{Act, ActRefusal, GRANT_ISSUE_KIND, GRANT_RENEW_KIND};
use crate::authority_log::AuthorityLog;
use crate::grant_body::PrincipalId;

/// The owner's grant that bounds an enrolment.
#[derive(Debug, Clone)]
pub struct OwnerGrant {
    /// Bare fingerprint of the key the grant is of.
    pub key: String,
    /// Digest of the grant file as it stands now.
    pub digest: String,
    /// When it stops authenticating; none: it does not.
    pub expires_at: Option<u64>,
}

/// What the node holds now about an enrolment, read inside the applier's
/// lock.
#[derive(Debug, Clone)]
pub struct EnrolmentFacts {
    /// The identity the enrolling key resolves to.
    pub owner: PrincipalId,
    /// How it resolved, as the owner graph's tagged text.
    pub via: String,
    /// Digest of the node-policy generation that is in force.
    pub policy_generation: String,
    /// The digest of the profile file initialization wrote the generation
    /// from, when the node pinned one: what opened the door for a generation
    /// no log entry wrote.
    pub profile_digest: Option<String>,
    /// The listed role the grant names.
    pub role: String,
    /// The capabilities of the listed role, as the node holds them now.
    pub enrollable: Vec<String>,
    /// What the bounding grant holds now, judged live through its own chain:
    /// the ceiling the enrolment is judged against, and the one a request
    /// by the enrolled key is judged against later.
    pub holdings: Vec<crate::issuer_chain::Holding>,
    /// The lifetime the policy gives an enrolled grant.
    pub lifetime_secs: u64,
    /// The owner's grant, not itself enrolled, that bounds the enrolment.
    pub owner_grant: OwnerGrant,
}

/// Why the node cannot give the facts.
#[derive(Debug)]
pub enum EnrolmentRefusal {
    /// The owner holds none of its grants wide enough, or the key has no
    /// owner, or the policy is off.
    Refused { code: &'static str, detail: String },
    /// The node could not read what it needed.
    Unavailable(String),
}

/// Reads what the node holds about an enrolment. The node supplies it,
/// because the policy, the owner graph and the grants are judged with its
/// trust store.
pub trait EnrolmentJudge {
    /// The facts for the key `signer`, asking for `scopes`, bounded by the
    /// grant of the owner's key `bound_by` (bare fingerprint), which must
    /// hold every scope now.
    fn read(
        &self,
        signer: &str,
        scopes: &[String],
        bound_by: &str,
    ) -> Result<EnrolmentFacts, EnrolmentRefusal>;
}

/// The caller of a self-enrolment, as the handler context recorded the call.
pub struct EnrolmentAct<'a> {
    fresh_act: bool,
    request_digest: Option<String>,
    signer: String,
    judge: &'a dyn EnrolmentJudge,
}

impl<'a> EnrolmentAct<'a> {
    /// The call as the gate recorded it: whether it is a fresh act, the
    /// signed request's digest, and the bare fingerprint of the key that
    /// signed it. Only the handler context makes one.
    pub fn from_gate(
        fresh_act: bool,
        request_digest: Option<String>,
        signer: String,
        judge: &'a dyn EnrolmentJudge,
    ) -> Self {
        Self {
            fresh_act,
            request_digest,
            signer,
            judge,
        }
    }
}

fn refused(code: &'static str, detail: impl Into<String>) -> ActRefusal {
    ActRefusal::Refused {
        code,
        detail: detail.into(),
    }
}

/// Judge `enrolment` for `acts` and seal the act with what it rests on.
pub(super) fn judge(
    enrolment: &EnrolmentAct<'_>,
    log: &AuthorityLog,
    now: u64,
    acts: &mut [Act],
) -> Result<(), ActRefusal> {
    if !enrolment.fresh_act {
        return Err(refused(
            "fresh_request_required",
            "a self-enrolment is applied only for the key's own signed request",
        ));
    }
    let Some(request_digest) = enrolment.request_digest.as_deref() else {
        return Err(refused(
            "fresh_request_required",
            "the call carries no signed request to seal the act with",
        ));
    };
    let [act] = acts else {
        return Err(ActRefusal::Failed(anyhow::anyhow!(
            "a self-enrolment is one act"
        )));
    };
    if act.kind != GRANT_ISSUE_KIND && act.kind != GRANT_RENEW_KIND {
        return Err(ActRefusal::Failed(anyhow::anyhow!(
            "a self-enrolment writes a grant issue or renew, not {}",
            act.kind
        )));
    }
    let scopes: Vec<String> = act
        .act
        .get("scopes")
        .and_then(Value::as_array)
        .and_then(|scopes| {
            scopes
                .iter()
                .map(|scope| scope.as_str().map(str::to_owned))
                .collect::<Option<Vec<String>>>()
        })
        .filter(|scopes| !scopes.is_empty())
        .ok_or_else(|| {
            ActRefusal::Failed(anyhow::anyhow!(
                "a self-enrolment names the scopes it gives"
            ))
        })?;
    let key = act.act.get("key").and_then(Value::as_str).unwrap_or("");
    if key != format!("fp:{}", enrolment.signer) {
        return Err(refused(
            "enrolment_owner_mismatch",
            "the grant is not for the key that signed the request",
        ));
    }
    let bound_by = act
        .act
        .get("bound_by")
        .and_then(Value::as_str)
        .map(|key| key.strip_prefix("fp:").unwrap_or(key).to_owned())
        .ok_or_else(|| {
            ActRefusal::Failed(anyhow::anyhow!(
                "a self-enrolment names the owner's key that bounds it"
            ))
        })?;
    let facts = enrolment
        .judge
        .read(&enrolment.signer, &scopes, &bound_by)
        .map_err(|refusal| match refusal {
            EnrolmentRefusal::Refused { code, detail } => refused(code, detail),
            EnrolmentRefusal::Unavailable(detail) => ActRefusal::Failed(anyhow::anyhow!(
                "authority_unavailable: what the node holds for the enrolment cannot be read: \
                 {detail}"
            )),
        })?;
    if act.actor != facts.owner {
        return Err(refused(
            "enrolment_owner_mismatch",
            "the act's actor is not the identity the key resolves to now",
        ));
    }
    if let Err(not_passable) =
        crate::issuer_chain::pass_on_bound(&facts.owner, &facts.holdings, &scopes)
    {
        let name = &not_passable.name;
        return Err(refused(
            not_passable.code(),
            format!("{name} is not held, with leave to pass it on, by the owner's grant now"),
        ));
    }
    if let Some(scope) = scopes
        .iter()
        .find(|scope| !facts.enrollable.contains(scope))
    {
        return Err(refused(
            "scope_not_enrollable",
            format!("{scope} is not a capability of the listed role now"),
        ));
    }
    if let Some(scope) = facts
        .enrollable
        .iter()
        .find(|scope| !scopes.contains(scope))
    {
        return Err(refused(
            "scope_not_enrollable",
            format!("{scope} is now a capability of the listed role and was not judged"),
        ));
    }
    let expires_at = act.act.get("expires_at").and_then(Value::as_u64);
    let Some(expires_at) = expires_at else {
        return Err(refused(
            "enrolment_expiry_too_long",
            "an enrolled grant always expires",
        ));
    };
    if expires_at > now.saturating_add(facts.lifetime_secs) {
        return Err(refused(
            "enrolment_expiry_too_long",
            format!(
                "the grant would outlast the policy's lifetime of {} seconds",
                facts.lifetime_secs
            ),
        ));
    }
    if let Some(bound) = facts.owner_grant.expires_at
        && expires_at > bound
    {
        return Err(refused(
            "grant_outlives_issuer",
            format!("the grant would outlive the owner's own, which ends at {bound}"),
        ));
    }
    let position = |digest: &str| -> Result<Value, ActRefusal> {
        Ok(match log.grant_position(digest)? {
            Some((seq, hash)) => json!({ "seq": seq, "envelope_hash": hash }),
            None => Value::Null,
        })
    };
    let Value::Object(map) = &mut act.act else {
        return Err(ActRefusal::Failed(anyhow::anyhow!(
            "an enrolment records its act as an object"
        )));
    };
    map.insert("via".to_owned(), json!("self_enrolment"));
    map.insert("request_digest".to_owned(), json!(request_digest));
    map.insert(
        "signer".to_owned(),
        json!(format!("fp:{}", enrolment.signer)),
    );
    map.insert("owner_via".to_owned(), json!(facts.via));
    map.insert(
        "policy".to_owned(),
        json!({
            "generation": facts.policy_generation,
            // A generation no entry wrote (or whose body was trimmed) has no
            // position; the profile digest initialization pinned then names
            // what opened the door.
            "position": match log.policy_position(&facts.policy_generation) {
                Some((seq, hash)) => json!({ "seq": seq, "envelope_hash": hash }),
                None => Value::Null,
            },
            "profile_digest": facts.profile_digest,
        }),
    );
    map.insert("role".to_owned(), json!(facts.role));
    map.insert(
        "bound_by".to_owned(),
        json!({
            "key": format!("fp:{}", facts.owner_grant.key),
            "grant_digest": facts.owner_grant.digest,
            "position": position(&facts.owner_grant.digest)?,
        }),
    );
    Ok(())
}
