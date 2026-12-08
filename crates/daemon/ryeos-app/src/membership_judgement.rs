//! Membership judgement of a key admitted through an admission token.
//!
//! One judgement serves request authentication and every launch path: a
//! request derives the member's class and effective scopes here, and every
//! launch, whatever path reaches it (a request, a schedule fire, a resume
//! after restart, a continuation, a child launched through a job's callback
//! token), is admitted here again against the current grant, the current
//! membership policy and the node's running isolation class. Authority comes
//! from the key's grant and the signed policy only: a class recorded in a
//! sealed launch can demand this judgement but never stands in for it.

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
    /// A launch by a member whose grant is gone, revoked or expired.
    GrantNotLive { reason: String },
    /// A launch whose sealed capability the member's current class ceiling
    /// and grant no longer cover.
    SealedCapabilityNotCovered { class: String, capability: String },
    /// A launch whose acting principal is neither a key's fingerprint nor one
    /// of the route invokers' principal forms ([`ROUTE_INVOKER_PRINCIPAL_FORMS`]).
    PrincipalUnrecognised { principal: String },
}

impl MembershipRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ClassUnknown { .. } => "membership_class_unknown",
            Self::LaunchCapabilityRefused { .. } => "membership_launch_capability_refused",
            Self::GrantNotLive { .. } => "member_grant_not_live",
            Self::SealedCapabilityNotCovered { .. } => "member_sealed_capability_not_covered",
            Self::PrincipalUnrecognised { .. } => "membership_principal_unrecognised",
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
            Self::GrantNotLive { reason } => write!(
                formatter,
                "this member's grant no longer admits a launch: {reason}"
            ),
            Self::SealedCapabilityNotCovered { class, capability } => write!(
                formatter,
                "this launch was admitted with `{capability}`, which membership class `{class}` and this key's grant no longer cover"
            ),
            Self::PrincipalUnrecognised { principal } => write!(
                formatter,
                "this launch acts for `{principal}`, which is neither a key's fingerprint nor a route invoker's principal, so the launch gate cannot judge it"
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
    grant.granted_by.starts_with("admission:")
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
        &grant.granted_by,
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
        &grant.granted_by,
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

/// The principal forms a route invoker gives a launch it makes as the route
/// itself, each with its producer. Such a principal names no key and holds no
/// grant: its authority is the route's own signed `authority.capabilities`,
/// bounded by its bundle's manifest and judged at the route, so membership has
/// nothing to judge. The list is closed: any other principal that is not a
/// key's fingerprint is refused, never passed unjudged.
pub const ROUTE_INVOKER_PRINCIPAL_FORMS: &[(&str, &[&str])] = &[
    // `auth: none` launch and handler routes (`route:<route id>`) and the
    // anonymous service route (`route:anonymous`).
    (
        "route:",
        &[
            "ryeos-api/src/routes/invokers/none_invocation.rs",
            "ryeos-api/src/routes/invokers/service_invocation.rs",
        ],
    ),
    // `auth: hmac` webhook routes (`webhook:hmac:<route id>`).
    (
        "webhook:hmac:",
        &["ryeos-api/src/routes/invokers/hmac_invocation.rs"],
    ),
    // Handler routes, which run their handler as the route's own fixed
    // principal (`route-handler:<bundle>:<route id>`), built only by
    // `RouteHandlerPrincipal`.
    (
        crate::route_handler_principal::ROUTE_HANDLER_PRINCIPAL_PREFIX,
        &["ryeos-app/src/route_handler_principal.rs"],
    ),
];

/// Whether `principal` is one of [`ROUTE_INVOKER_PRINCIPAL_FORMS`] with a
/// non-empty route id.
fn is_route_invoker_principal(principal: &str) -> bool {
    ROUTE_INVOKER_PRINCIPAL_FORMS.iter().any(|(prefix, _)| {
        principal
            .strip_prefix(prefix)
            .is_some_and(|id| !id.is_empty())
    })
}

/// The outcome for a principal whose bare form is not a canonical key
/// fingerprint (an uppercase fingerprint is not one), or `None` when it is
/// one and its grant must be judged. A route invoker's principal holds no
/// grant, so membership has nothing to judge, but a launch sealed for a
/// member must still act for a key. Any other principal is refused.
fn judge_principal_naming_no_key(
    acting_fingerprint: &str,
    sealed_member_class: Option<&str>,
) -> Option<Result<Option<MemberLaunch>, MembershipJudgementError>> {
    let fingerprint = acting_fingerprint
        .strip_prefix("fp:")
        .unwrap_or(acting_fingerprint);
    if lillux::crypto::Fingerprint::parse(fingerprint).is_ok() {
        return None;
    }
    if !is_route_invoker_principal(acting_fingerprint) {
        return Some(Err(MembershipJudgementError::Refused(
            MembershipRefusal::PrincipalUnrecognised {
                principal: acting_fingerprint.to_owned(),
            },
        )));
    }
    Some(match sealed_member_class {
        None => Ok(None),
        Some(_) => Err(MembershipJudgementError::Refused(
            MembershipRefusal::GrantNotLive {
                reason: "the launch was admitted for a member, and its principal names no key"
                    .into(),
            },
        )),
    })
}

/// A member launch the gate admitted: its current class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberLaunch {
    pub class: String,
}

/// Admit a launch by `acting_fingerprint` again, whatever path reached it.
///
/// A key is judged when its live grant was issued by an admission token, or
/// when the sealed launch recorded a member class for it (so a member whose
/// grant has since gone is refused, never mistaken for a non-member). A
/// judged key is refused unless its grant is current and unexpired, its class
/// is in the current policy, its effective scopes hold no launch capability on
/// a non-enforcing running class, and every sealed capability is covered by
/// those effective scopes. Returns `None` for a key membership does not judge.
pub fn admit_member_launch(
    state: &AppState,
    acting_fingerprint: &str,
    sealed_member_class: Option<&str>,
    sealed_capabilities: &[String],
) -> Result<Option<MemberLaunch>, MembershipJudgementError> {
    let fingerprint = acting_fingerprint
        .strip_prefix("fp:")
        .unwrap_or(acting_fingerprint);
    let not_live = |reason: String| {
        MembershipJudgementError::Refused(MembershipRefusal::GrantNotLive { reason })
    };
    // Only a key's fingerprint can name a grant. A route invoker's principal
    // holds no grant, so membership has nothing to judge, but a launch sealed
    // for a member must still act for a key. Any other principal is refused.
    if let Some(outcome) = judge_principal_naming_no_key(acting_fingerprint, sealed_member_class) {
        return outcome;
    }
    let grant = match ryeos_node_runtime::identity::load_verified_authorized_key(
        fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    ) {
        Ok(Some(grant)) => grant,
        Ok(None) if sealed_member_class.is_none() => return Ok(None),
        Ok(None) => {
            return Err(not_live(
                "the member's grant is no longer on this node".into(),
            ));
        }
        Err(error) if sealed_member_class.is_some() => {
            return Err(not_live(format!("{error:#}")));
        }
        Err(error) => {
            match error.downcast_ref::<ryeos_node_runtime::identity::AuthorizedKeyError>() {
                // An expired or revoked grant of a key no sealed launch records as
                // a member is read once more without judging it, to learn whether
                // it was a member's.
                Some(_) => {
                    match ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
                        fingerprint,
                        &state.config.authorized_keys_dir,
                        &state.identity,
                    ) {
                        Ok(Some(grant)) if !judged_by_membership(state, &grant, fingerprint) => {
                            return Ok(None);
                        }
                        Ok(None) => return Ok(None),
                        _ => return Err(not_live(format!("{error:#}"))),
                    }
                }
                None => return Err(MembershipJudgementError::Unavailable(format!("{error:#}"))),
            }
        }
    };
    if !judged_by_membership(state, &grant, fingerprint) {
        if sealed_member_class.is_some() {
            return Err(not_live(
                "the launch was admitted for a member, and this key's grant is no longer a member's"
                    .into(),
            ));
        }
        return Ok(None);
    }
    let (class, effective) = member_class_and_scopes(state, &grant, &grant.scopes)?;
    let authorizer = ryeos_runtime::authorizer::Authorizer::new();
    if let Some(capability) = sealed_capabilities.iter().find(|capability| {
        authorizer
            .authorize(
                &effective,
                &ryeos_runtime::authorizer::AuthorizationPolicy::require(capability),
            )
            .is_err()
    }) {
        return Err(MembershipJudgementError::Refused(
            MembershipRefusal::SealedCapabilityNotCovered {
                class,
                capability: capability.clone(),
            },
        ));
    }
    Ok(Some(MemberLaunch { class }))
}

/// The delegated part of a launch's capabilities: every capability except the
/// runtime authority a signed manifest mints, which no caller lends and a
/// composed item can never declare.
pub fn delegated_capabilities(capabilities: &[String]) -> Vec<String> {
    capabilities
        .iter()
        .filter(|capability| {
            ryeos_bundle::runtime_authority::reject_disallowed_composed_grants(
                std::slice::from_ref(*capability),
            )
            .is_ok()
        })
        .cloned()
        .collect()
}

/// What the launch gate judges for one launch: the key the launch acts for,
/// the member class a sealed launch recorded, and the capabilities judged
/// again. Every launch path builds these through [`MemberLaunchInputs::for_launch`]
/// from its own state, so no path assembles them its own way. The sealed
/// class can only demand the judgement (a launch sealed for a member whose
/// grant is gone is refused); it never admits, and the class judged is always
/// the one the live grant's retained admission names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberLaunchInputs {
    pub acting_fingerprint: String,
    pub sealed_member_class: Option<String>,
    pub capabilities: Vec<String>,
}

impl MemberLaunchInputs {
    /// The inputs for a launch acting for `acting_principal`: the delegated
    /// part of `capabilities` and, when an item is launched, that item's own
    /// execute capability.
    pub fn for_launch(
        acting_principal: &str,
        handler_context: Option<&crate::handler_context::HandlerContext>,
        launched: Option<&ryeos_engine::canonical_ref::CanonicalRef>,
        capabilities: &[String],
    ) -> Self {
        let mut judged = delegated_capabilities(capabilities);
        if let Some(launched) = launched {
            judged.push(ryeos_runtime::authorizer::canonical_cap(
                &launched.kind,
                &launched.bare_id,
                "execute",
            ));
        }
        Self {
            acting_fingerprint: acting_principal.to_owned(),
            sealed_member_class: handler_context.and_then(|context| context.member_class.clone()),
            capabilities: judged,
        }
    }
}

/// [`admit_member_launch`] over the inputs a launch path built.
pub fn admit_member_launch_inputs(
    state: &AppState,
    inputs: &MemberLaunchInputs,
) -> Result<Option<MemberLaunch>, MembershipJudgementError> {
    admit_member_launch(
        state,
        &inputs.acting_fingerprint,
        inputs.sealed_member_class.as_deref(),
        &inputs.capabilities,
    )
}

/// Admit, through the launch gate, a process a running job starts through
/// its callback capability (a dedicated session worker, a local model
/// worker stream). The key judged is the one the job acts for, read from the
/// job's own thread row, never another key of its owner's and never the
/// operator's; the capabilities judged are the job's delegated ones.
pub fn admit_member_callback_start(
    state: &AppState,
    thread_id: &str,
    capabilities: &[String],
) -> Result<Option<MemberLaunch>, MembershipJudgementError> {
    let thread = state
        .state_store
        .get_thread(thread_id)
        .map_err(|error| {
            MembershipJudgementError::Unavailable(format!("read thread {thread_id}: {error:#}"))
        })?
        .ok_or_else(|| {
            MembershipJudgementError::Unavailable(format!("thread {thread_id} is not recorded"))
        })?;
    let Some(acting) = thread.requested_by.as_deref() else {
        return Ok(None);
    };
    admit_member_launch_inputs(
        state,
        &MemberLaunchInputs::for_launch(acting, None, None, capabilities),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_uppercase_key_fingerprint_falls_into_the_non_key_branch() {
        let upper = format!("fp:{}", "AB".repeat(32));
        match judge_principal_naming_no_key(&upper, None) {
            Some(Err(MembershipJudgementError::Refused(
                MembershipRefusal::PrincipalUnrecognised { principal },
            ))) => assert_eq!(principal, upper),
            other => panic!("an uppercase fingerprint is not a key: {other:?}"),
        }
        assert!(
            judge_principal_naming_no_key(&format!("fp:{}", "ab".repeat(32)), None).is_none(),
            "a lowercase fingerprint is a key and its grant is judged"
        );
    }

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
            MembershipRefusal::GrantNotLive { reason: "r".into() },
            MembershipRefusal::SealedCapabilityNotCovered {
                class: "c".into(),
                capability: "k".into(),
            },
            MembershipRefusal::PrincipalUnrecognised {
                principal: "p".into(),
            },
        ]
        .iter()
        .map(MembershipRefusal::code)
        .collect();
        assert_eq!(codes.len(), 5);
    }

    #[test]
    fn every_route_invoker_form_is_still_made_by_its_producer() {
        // A form whose producer no longer makes it must leave the list, so the
        // gate never passes a principal nothing produces.
        let daemon = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for (prefix, producers) in ROUTE_INVOKER_PRINCIPAL_FORMS {
            for producer in *producers {
                let source = std::fs::read_to_string(daemon.join(producer)).unwrap();
                assert!(
                    source.contains(&format!("\"{prefix}")),
                    "{producer} no longer makes a `{prefix}` principal"
                );
            }
        }
    }
}
