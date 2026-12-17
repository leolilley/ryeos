//! Membership judgement of a key admitted through an admission token.
//!
//! Request authentication derives a member's class and effective scopes
//! here. Launches are judged by the one check of the acting key's live grant
//! (`launch_authority`), not here.

use crate::state::AppState;
use ryeos_node_runtime::identity::{AuthorizedKeyPrincipalClass, VerifiedAuthorizedKeyGrant};
use ryeos_node_runtime::node_policy::sections::membership::{
    MembershipPolicy, names_launch_capability,
};

/// Why the membership judgement refuses a token-admitted key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MembershipRefusal {
    /// The grant names no class the node's membership policy holds: the
    /// retained admission token record is missing, altered or classless, or
    /// its class is not in the policy.
    ClassUnknown { reason: String },
    /// The member's effective scopes hold a launch capability on a node whose
    /// running class does not enforce what a member's tool needs.
    LaunchCapabilityRefused { class: String, scope: String },
}

impl MembershipRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ClassUnknown { .. } => "membership_class_unknown",
            Self::LaunchCapabilityRefused { .. } => "membership_launch_capability_refused",
        }
    }
}

impl std::fmt::Display for MembershipRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClassUnknown { reason } => write!(
                formatter,
                "this key was admitted through an admission token whose membership class this node does not hold: {reason}; ask the operator to mint a new admission token with a membership class the node's membership policy names"
            ),
            Self::LaunchCapabilityRefused { class, scope } => write!(
                formatter,
                "membership class `{class}` would give this key the launch capability `{scope}`, which a member holds only on a node whose host class enforces what a member's tool needs; ask the operator to remove it from the class scope ceiling"
            ),
        }
    }
}

/// The judgement refused the key, or could not be made.
#[derive(Debug)]
pub enum MembershipJudgementError {
    Refused(MembershipRefusal),
    /// A node fact the judgement needs could not be read (the membership
    /// policy). Nothing is admitted.
    Unavailable(String),
}

impl std::fmt::Display for MembershipJudgementError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => write!(formatter, "{}: {refusal}", refusal.code()),
            Self::Unavailable(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for MembershipJudgementError {}

/// Whether the node's running host class enforces what a member's tool
/// needs, judged from the isolation policy the node booted under.
pub fn running_class_enforces_member_tools(
    inspection: &ryeos_engine::isolation::IsolationInspection,
) -> bool {
    ryeos_engine::isolation::member_tool_enforcement_gap(
        inspection.mode,
        inspection.backend.selection.is_some(),
        &inspection.process_scopes,
        inspection
            .process_scope_readiness
            .descendant_containment
            .trusted_process_group,
        &inspection.requires_capabilities,
    )
    .is_none()
}

/// Refuse a member's effective scopes that hold a launch capability unless
/// the node's running host class enforces what a member's tool needs.
pub fn refuse_member_launch_capability(
    enforces_member_tools: bool,
    class: &str,
    scopes: &[String],
) -> Result<(), MembershipRefusal> {
    if enforces_member_tools {
        return Ok(());
    }
    match scopes.iter().find(|scope| names_launch_capability(scope)) {
        Some(scope) => Err(MembershipRefusal::LaunchCapabilityRefused {
            class: class.to_owned(),
            scope: scope.clone(),
        }),
        None => Ok(()),
    }
}

/// Whether `grant` is judged by membership: issued by an admission token, not
/// a peer node's, and not the operator's own key. Another key of the
/// operator's principal is judged by membership like any other.
fn judged_by_membership(
    state: &AppState,
    grant: &VerifiedAuthorizedKeyGrant,
    fingerprint: &str,
) -> bool {
    grant.evidence().starts_with("admission:")
        && grant.principal_class != AuthorizedKeyPrincipalClass::RemoteNode
        && !crate::operator_authority::is_operator_key(
            &state.config.app_root,
            &state.engine.trust_store,
            fingerprint,
        )
}

/// The membership class a token-admitted grant sits in and that class's scope
/// ceiling, for a read that reports them. A grant carries no ceiling: the
/// class comes from the node-signed retained admission token record the
/// grant's issuer names, and the ceiling from the applied membership policy.
/// `None` for a grant membership does not judge, or whose retained record
/// names no class; the ceiling is `None` when the policy cannot be read or
/// does not hold the class.
pub fn member_class_and_ceiling(
    state: &AppState,
    grant: &VerifiedAuthorizedKeyGrant,
) -> Option<(String, Option<Vec<String>>)> {
    let bare = grant
        .fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&grant.fingerprint);
    if !judged_by_membership(state, grant, &format!("fp:{bare}")) {
        return None;
    }
    let class_id = ryeos_node_runtime::admission_token::retained_membership_class(
        &state.config.app_root,
        grant.evidence(),
        &state.identity,
    )
    .ok()?;
    let ceiling = state
        .node_policy
        .require::<MembershipPolicy>()
        .ok()
        .and_then(|policy| {
            policy
                .classes
                .get(&class_id)
                .map(|class| class.scope_ceiling.clone())
        });
    Some((class_id, ceiling))
}

/// The class and effective scopes of a member: the grant's scopes narrowed by
/// the class ceiling, refused when they would hold a launch capability on a
/// node whose running class does not enforce member tools.
fn member_class_and_scopes(
    state: &AppState,
    grant: &VerifiedAuthorizedKeyGrant,
    scopes: &[String],
) -> Result<(String, Vec<String>), MembershipJudgementError> {
    let policy = state
        .node_policy
        .require::<MembershipPolicy>()
        .map_err(|error| {
            MembershipJudgementError::Unavailable(format!("load membership policy: {error:#}"))
        })?;
    let unknown = |reason: String| {
        MembershipJudgementError::Refused(MembershipRefusal::ClassUnknown { reason })
    };
    let class_id = ryeos_node_runtime::admission_token::retained_membership_class(
        &state.config.app_root,
        grant.evidence(),
        &state.identity,
    )
    .map_err(unknown)?;
    let class = policy.classes.get(&class_id).ok_or_else(|| {
        unknown(format!(
            "class `{class_id}` is not a class of the membership policy"
        ))
    })?;
    let effective =
        ryeos_node_runtime::remote_delegation::intersect_scopes(scopes, &class.scope_ceiling);
    refuse_member_launch_capability(
        running_class_enforces_member_tools(state.isolation.inspection()),
        &class_id,
        &effective,
    )
    .map_err(MembershipJudgementError::Refused)?;
    Ok((class_id, effective))
}

/// Judge a grant at request authentication. Returns the member class and the
/// effective scopes. A grant not issued by an admission token, a peer node's
/// grant, and the operator by key are never judged by membership and keep
/// their scopes exactly.
pub fn judge_membership(
    state: &AppState,
    grant: &VerifiedAuthorizedKeyGrant,
    fingerprint: &str,
    scopes: Vec<String>,
) -> Result<(Option<String>, Vec<String>), MembershipJudgementError> {
    if !judged_by_membership(state, grant, fingerprint) {
        return Ok((None, scopes));
    }
    let (class, effective) = member_class_and_scopes(state, grant, &scopes)?;
    Ok((Some(class), effective))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_launch_capability_is_refused_only_on_a_non_enforcing_class() {
        let scopes = [
            "ryeos.fetch.item.read".to_owned(),
            "ryeos.execute.tool.x".to_owned(),
        ];
        let refusal = refuse_member_launch_capability(false, "guest", &scopes).unwrap_err();
        assert_eq!(refusal.code(), "membership_launch_capability_refused");
        assert!(refusal.to_string().contains("ryeos.execute.tool.x"));
        assert!(refuse_member_launch_capability(true, "guest", &scopes).is_ok());
        assert!(
            refuse_member_launch_capability(false, "guest", &scopes[..1]).is_ok(),
            "a scope that launches nothing is never refused"
        );
    }

    #[test]
    fn every_refusal_has_its_own_code() {
        let codes: std::collections::BTreeSet<_> = [
            MembershipRefusal::ClassUnknown { reason: "r".into() },
            MembershipRefusal::LaunchCapabilityRefused {
                class: "c".into(),
                scope: "s".into(),
            },
        ]
        .iter()
        .map(MembershipRefusal::code)
        .collect();
        assert_eq!(codes.len(), 2);
    }
}
