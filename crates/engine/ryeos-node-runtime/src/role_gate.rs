//! The service gate's input from a grant's named roles, read live.
//!
//! The one authority check reads a [`CallerGrant`]: every capability the
//! grant gives directly and through each role it names, with its scope. A
//! role is read from its signed item at this check and never kept, so a
//! changed role changes the holder's next request. A role capability's
//! conditions are judged against the request's facts by
//! [`Condition::judge`](crate::condition::Condition::judge) and the result
//! rides on its entry, so a refusal can name an unmet one. A named role that
//! cannot be read refuses the request with its typed code.

use ryeos_engine::engine::Engine;
use ryeos_engine::role_source::RoleSourceRefusal;

use ryeos_runtime::grant_check::{CallerGrant, EntrySource, GrantEntry, Judged, Scope};
use ryeos_state::principal_id::PrincipalId;

use crate::condition::{ConditionUnmet, RequestFacts, judge_all};
use crate::grant_body::{GrantContent, GrantScope};
use crate::role::{Role, RoleFieldError};

/// A role a grant names that cannot be used at this check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoleRefusal {
    /// The role's item is missing, ambiguous, untrusted or unreadable.
    #[error("{0}")]
    Source(RoleSourceRefusal),
    /// The role's item is trusted but a field is malformed.
    #[error("role `{role}`: {error}")]
    Field { role: String, error: RoleFieldError },
}

impl RoleRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Source(refusal) => refusal.code(),
            Self::Field { error, .. } => error.code(),
        }
    }

    /// The role the refusal is about.
    pub fn role(&self) -> &str {
        match self {
            Self::Source(refusal) => refusal.role(),
            Self::Field { role, .. } => role,
        }
    }
}

impl Role {
    /// Read the role named `name` from its signed item now.
    pub fn read_live(
        engine: &Engine,
        name: &str,
        node_fingerprint: &str,
    ) -> Result<Self, RoleRefusal> {
        Self::read_through(name, |role| {
            engine
                .read_role(role, node_fingerprint)
                .map(|source| source.body)
        })
    }

    /// [`Role::read_live`] over any reader of a role's body.
    pub(crate) fn read_through(
        name: &str,
        read: impl Fn(&str) -> Result<serde_yaml::Value, RoleSourceRefusal>,
    ) -> Result<Self, RoleRefusal> {
        let body = read(name).map_err(RoleRefusal::Source)?;
        let role = Self::parse(name, &body).map_err(|error| RoleRefusal::Field {
            role: name.to_owned(),
            error,
        })?;
        role.refuse_undeclared_limits()
            .map_err(|error| RoleRefusal::Field {
                role: name.to_owned(),
                error,
            })?;
        // A named leaver role must exist and must not name one of its own, so
        // leaver roles never chain.
        if let crate::role::LeaverRole::Named(leaver) = &role.leaver_role {
            let field = |reason: String| RoleRefusal::Field {
                role: name.to_owned(),
                error: RoleFieldError::new("leaver_role", reason),
            };
            let body = read(leaver).map_err(|refused| {
                field(format!("names `{leaver}`, which cannot be read: {refused}"))
            })?;
            let leaver_role = Self::parse(leaver, &body).map_err(|error| RoleRefusal::Field {
                role: leaver.clone(),
                error,
            })?;
            if leaver_role.leaver_role != crate::role::LeaverRole::None {
                return Err(field(format!(
                    "names `{leaver}`, which names a leaver role of its own"
                )));
            }
        }
        Ok(role)
    }

    /// Whether any capability of this role requires a custody fact.
    pub fn names_custody(&self) -> bool {
        self.capabilities
            .iter()
            .any(|capability| crate::condition::names_custody(&capability.conditions))
    }
}

/// The capability names the node's no-key role holds at a scope that reaches
/// every owner: what a keyless caller holds, read from the live role now.
pub fn no_key_holds(
    engine: &Engine,
    policy: &crate::node_policy::sections::caller_roles::CallerRolesPolicy,
    node_fingerprint: &str,
) -> Result<Vec<String>, RoleRefusal> {
    Ok(no_key_grant(engine, policy, node_fingerprint)?.unnarrowed_names())
}

/// What a caller with no key holds: the role the live `caller_roles` policy
/// names for it, read now, each capability at the role's scope. The anonymous
/// identity is no identity: it owns no record and no owner check names it, so
/// a scope-own entry reaches nothing and only scope any reaches a service that
/// acts on no owner's record. No other fact is known of such a caller, so a
/// condition is judged on none.
pub fn no_key_grant(
    engine: &Engine,
    policy: &crate::node_policy::sections::caller_roles::CallerRolesPolicy,
    node_fingerprint: &str,
) -> Result<ryeos_runtime::grant_check::CallerGrant, RoleRefusal> {
    let role = Role::read_live(engine, &policy.no_key, node_fingerprint)?;
    Ok(keyless_grant_of(&policy.no_key, &role))
}

/// The grant of a caller that carries no key and holds the role `name`:
/// no identity, the role's entries judged on no request facts. Product code
/// reaches it only through [`no_key_grant`], which reads the role the live
/// policy names.
fn keyless_grant_of(name: &str, role: &Role) -> CallerGrant {
    CallerGrant {
        identity: None,
        entries: role_entries(name, role, &RequestFacts::default()).collect(),
    }
}

/// The entries `role`, named `name`, gives a grant that names it.
fn role_entries<'a>(
    name: &'a str,
    role: &'a Role,
    facts: &'a RequestFacts,
) -> impl Iterator<Item = GrantEntry> + 'a {
    role.capabilities.iter().map(move |capability| GrantEntry {
        capability: capability.name.clone(),
        scope: capability.scope.for_check(),
        resources: None,
        conditions: judged(judge_all(&capability.conditions, facts)),
        source: EntrySource::Role {
            name: name.to_owned(),
        },
    })
}

/// [`keyless_grant_of`] for a test fixture that holds a shipped role's item
/// without an engine that installs it.
#[cfg(any(test, feature = "test-support"))]
pub fn keyless_grant_for_test(name: &str, role: &Role) -> CallerGrant {
    keyless_grant_of(name, role)
}

/// The refusal for a `caller_roles` field naming a role the node does not
/// install, or one whose item does not read.
pub const CALLER_ROLE_UNKNOWN: &str = "caller_role_unknown";

/// Every role the node's `caller_roles` policy names, read now: a role a
/// field names that the node does not install, or whose item does not read,
/// is refused `caller_role_unknown`, naming the field and the role, so a node
/// never runs with a caller role it cannot judge.
pub fn require_caller_roles_installed(
    engine: &Engine,
    policy: &crate::node_policy::sections::caller_roles::CallerRolesPolicy,
    node_fingerprint: &str,
) -> anyhow::Result<()> {
    for (field, name) in policy.named_roles() {
        Role::read_live(engine, name, node_fingerprint).map_err(|refusal| {
            anyhow::anyhow!(
                "{CALLER_ROLE_UNKNOWN}: node caller_roles policy `{field}` names role \
                 `{name}`, which this node cannot read: {}: {refusal}",
                refusal.code()
            )
        })?;
    }
    Ok(())
}

impl GrantScope {
    /// The scope as the one authority check reads it.
    pub fn for_check(&self) -> Scope {
        match self {
            Self::Any => Scope::Any,
            Self::Own => Scope::Own,
            Self::NamedOwners(owners) => Scope::NamedOwners(owners.clone()),
        }
    }
}

fn judged(result: Result<(), ConditionUnmet>) -> Judged {
    match result {
        Ok(()) => Judged::Met,
        Err(unmet) => Judged::Unmet {
            fact: unmet.fact.to_owned(),
            wanted: unmet.wanted,
            found: unmet.found,
        },
    }
}

/// What a grant gives at an instant, given its recorded end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// Before the end, or no end recorded: the grant as itself.
    Whole,
    /// From the end, inside a role's data period: the grant holds only the
    /// leaver roles of the roles it names, in place of everything it gave.
    Leaver(GrantContent),
    /// Past every data period: the grant gives nothing.
    Over,
}

/// The one place a grant's recorded end is judged. `ends_at` is the grant's
/// recorded end (Unix seconds) and `read` reads a role by name. From the end,
/// each role the grant names keeps its leaver role for that role's own data
/// period (the union over roles); the grant's direct capabilities and roles
/// stop at the end. The grant's conditions still hold.
pub fn standing_at(
    grant: &GrantContent,
    ends_at: Option<u64>,
    now: u64,
    mut read: impl FnMut(&str) -> Result<Role, RoleRefusal>,
) -> Result<Standing, RoleRefusal> {
    let Some(ends_at) = ends_at.filter(|ends| now >= *ends) else {
        return Ok(Standing::Whole);
    };
    let mut leavers: Vec<String> = Vec::new();
    for name in &grant.roles {
        let role = read(name)?;
        let kept_until = ends_at.saturating_add(role.data_period_secs());
        if now < kept_until
            && let crate::role::LeaverRole::Named(leaver) = &role.leaver_role
        {
            leavers.push(leaver.clone());
        }
    }
    leavers.sort();
    leavers.dedup();
    if leavers.is_empty() {
        return Ok(Standing::Over);
    }
    let mut content = grant.clone();
    content.roles = leavers;
    content.capabilities.clear();
    Ok(Standing::Leaver(content))
}

/// Refuse a recorded end that gives less notice than a role the grant names
/// requires. `roles` are the grant's roles as read now; a role whose
/// `allow_short_notice_end` is true never refuses. Zero days of notice means
/// no notice is needed.
pub fn ensure_end_notice(
    roles: &[Role],
    ends_at: u64,
    now: u64,
) -> Result<(), crate::identity::AuthorizedKeyEndError> {
    let away = ends_at.saturating_sub(now);
    for role in roles {
        if role.allow_short_notice_end {
            continue;
        }
        if away < role.notice_before_end_days.saturating_mul(86_400) {
            return Err(crate::identity::AuthorizedKeyEndError::NoticeTooShort {
                role: role.name.clone(),
                notice_days: role.notice_before_end_days,
                days_away: away / 86_400,
            });
        }
    }
    Ok(())
}

/// Why a grant's content at an instant cannot be had.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StandingRefusal {
    #[error("{0}")]
    Role(RoleRefusal),
    #[error("{0}")]
    Ended(crate::identity::AuthorizedKeyError),
}

/// What the verified `grant` gives at `now`: its own content before a
/// recorded end, only its roles' leaver roles inside their data periods, and
/// a typed refusal once every data period is over. Every reader that turns a
/// grant into a caller's entries passes through here.
pub fn content_at(
    grant: &crate::identity::VerifiedAuthorizedKeyGrant,
    now: u64,
    read: impl FnMut(&str) -> Result<Role, RoleRefusal>,
) -> Result<GrantContent, StandingRefusal> {
    match standing_at(&grant.content, grant.ends_at, now, read).map_err(StandingRefusal::Role)? {
        Standing::Whole => Ok(grant.content.clone()),
        Standing::Leaver(content) => Ok(content),
        Standing::Over => Err(StandingRefusal::Ended(
            crate::identity::AuthorizedKeyError::Ended {
                fingerprint: grant.fingerprint.clone(),
                ended_at: lillux::time::iso8601_from_unix_secs(grant.ends_at.unwrap_or(now)),
            },
        )),
    }
}

/// The caller's grant as the one check reads it, with each role the grant
/// names read live from its signed item.
pub fn caller_grant_with_roles(
    grant: &GrantContent,
    engine: &Engine,
    node_fingerprint: &str,
    identity: Option<PrincipalId>,
    facts: &RequestFacts,
) -> Result<CallerGrant, RoleRefusal> {
    caller_grant_from(grant, identity, facts, |name| {
        Role::read_live(engine, name, node_fingerprint)
    })
}

/// [`caller_grant_with_roles`] with the role reader given, so the rule is
/// tested without a node. Every direct capability becomes an entry with its
/// scope and resources (the grant's own conditions were judged at admission,
/// which refuses the request when one is unmet); every capability of every
/// named role becomes an entry with its scope and its conditions judged
/// against the request's facts. Nothing is dropped: an entry whose
/// condition is unmet stays, so the check can name the condition.
pub fn caller_grant_from(
    grant: &GrantContent,
    identity: Option<PrincipalId>,
    facts: &RequestFacts,
    mut read: impl FnMut(&str) -> Result<Role, RoleRefusal>,
) -> Result<CallerGrant, RoleRefusal> {
    let mut entries: Vec<GrantEntry> = grant
        .capabilities
        .iter()
        .map(|capability| GrantEntry {
            capability: capability.name.clone(),
            scope: capability.scope.for_check(),
            resources: capability.resources.clone(),
            conditions: judged(judge_all(&capability.conditions, facts)),
            source: EntrySource::Direct,
        })
        .collect();
    for name in &grant.roles {
        let role = read(name)?;
        entries.extend(role_entries(name, &role, facts));
    }
    Ok(CallerGrant { identity, entries })
}

#[cfg(test)]
#[path = "role_gate_tests.rs"]
mod tests;
