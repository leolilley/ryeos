//! The one authority check: a caller's grant, with the scope and conditions
//! of each capability, against what a service requires and whose object it
//! acts on.
//!
//! [`Authorizer::check`] takes a [`CallerGrant`] (the caller's identity and
//! every capability its grant gives, directly or through a named role, each
//! with its conditions already judged against the request's facts), the
//! service's [`AuthorizationPolicy`] and the [`Target`] it acts on. It
//! returns a [`Proof`] naming the entry that admitted each required clause,
//! or a [`Refusal`] that is either the grant's ([`Refusal::Grant`], 403) or
//! the node's ([`Refusal::Machine`], the node could not tell).
//!
//! # Combining entries
//!
//! For one required capability, only the most specific entries whose
//! pattern matches it apply. Specificity is a total order on the granted
//! pattern:
//!
//! 1. an exact name (no `*`) is the most specific;
//! 2. then a pattern with a wildcard, the longer its literal text before the
//!    first `*` the more specific (`ryeos.execute.service.*` over
//!    `ryeos.execute.*`);
//! 3. the bare `*` is the least specific.
//!
//! The order runs across every entry of the grant, direct and role alike.
//! Entries of equal specificity all apply, and any one admitting is enough.
//! When every most specific entry refuses, that refusal is the answer: a
//! less specific entry never stands in for a more specific one, so a broad
//! wildcard cannot widen what a narrower entry says about the same
//! capability.

use ryeos_state::principal_id::PrincipalId;
use serde::{Deserialize, Serialize};

use crate::authorizer::{AuthorizationPolicy, Authorizer, RequiredPattern};

/// Whose objects a capability reaches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Objects of every owner.
    Any,
    /// Objects the caller's own identity owns.
    Own,
    /// Objects these identities own.
    NamedOwners(Vec<PrincipalId>),
}

impl Scope {
    /// The scope's name in a refusal.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Own => "own",
            Self::NamedOwners(_) => "named_owners",
        }
    }
}

/// Whether the request's facts meet an entry's conditions, judged before the
/// check by the node's one condition judge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Judged {
    Met,
    /// A condition is unmet: the fact it names, what it wants and what the
    /// request carried.
    Unmet {
        fact: String,
        wanted: String,
        found: String,
    },
    /// The entry was passed on and its issuer no longer holds it: the link
    /// that broke and the capability.
    IssuerBroken {
        cause: IssuerBreak,
        link: Option<String>,
        capability: String,
    },
}

/// How a passed-on capability's chain broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuerBreak {
    /// The issuer holds no live grant.
    Missing,
    /// The chain returns to an identity already on it.
    Cycle,
    /// The issuer no longer holds the capability at a covering scope.
    NotHolding,
    /// The chain is longer than its role allows the capability to be passed on.
    HopCap,
}

impl IssuerBreak {
    /// The refusal's stable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Missing => "issuer_missing",
            Self::Cycle => "issuer_cycle",
            Self::NotHolding => "issuer_not_holding",
            Self::HopCap => "pass_on_hop_cap_exceeded",
        }
    }
}

/// Where an entry of a caller's grant comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntrySource {
    /// Given directly by the grant.
    Direct,
    /// A capability of the role the grant names.
    Role { name: String },
    /// Carried by a context with no grant behind it (node-internal work),
    /// whose capabilities were judged where they were sealed.
    Carried,
}

/// One capability a caller holds, with its scope and judged conditions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantEntry {
    /// The capability's pattern, as service items require it.
    pub capability: String,
    pub scope: Scope,
    /// When present, the capability reaches only these resources.
    pub resources: Option<Vec<String>>,
    pub conditions: Judged,
    pub source: EntrySource,
}

impl GrantEntry {
    /// `capability` at scope any, not narrowed, conditions met.
    pub fn any(capability: impl Into<String>, source: EntrySource) -> Self {
        Self {
            capability: capability.into(),
            scope: Scope::Any,
            resources: None,
            conditions: Judged::Met,
            source,
        }
    }

    /// Whether this entry reaches every object of the capability for any
    /// owner: scope any, not narrowed, conditions met. Only such an entry
    /// may be handed on as a bare capability name.
    pub fn is_unnarrowed(&self) -> bool {
        self.scope == Scope::Any && self.resources.is_none() && self.conditions == Judged::Met
    }
}

/// The caller's identity and every capability its grant gives.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CallerGrant {
    /// The identity the caller's key speaks for; none when the node could
    /// not name one.
    pub identity: Option<PrincipalId>,
    pub entries: Vec<GrantEntry>,
}

impl CallerGrant {
    /// A context with no grant behind it: its capability names at scope any,
    /// conditions met.
    pub(crate) fn carried(scopes: &[String]) -> Self {
        Self {
            identity: None,
            entries: scopes
                .iter()
                .map(|scope| GrantEntry::any(scope.clone(), EntrySource::Carried))
                .collect(),
        }
    }

    /// What the gate judges for a context holding `scopes`, the unnarrowed
    /// capability names it may hand on, and `grant`, the grant behind it when
    /// it has one. The scope-any part is `scopes` exactly, so whatever
    /// narrowed that list (a forwarding node's own grant) narrows the gate too; the grant adds only its entries that are
    /// not unnarrowed (scope own or named owners, narrowed to resources, or
    /// with an unmet condition), each judged by its own scope.
    pub fn at_gate(grant: Option<&CallerGrant>, scopes: &[String]) -> Self {
        let mut at_gate = Self::carried(scopes);
        if let Some(grant) = grant {
            at_gate.identity = grant.identity.clone();
            at_gate.entries.extend(
                grant
                    .entries
                    .iter()
                    .filter(|entry| !entry.is_unnarrowed())
                    .cloned(),
            );
        }
        at_gate
    }

    /// The capability names that may be handed on as bare names: those of
    /// entries that reach any owner, unnarrowed, with conditions met.
    pub fn unnarrowed_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for entry in &self.entries {
            if entry.is_unnarrowed() && !names.contains(&entry.capability) {
                names.push(entry.capability.clone());
            }
        }
        names
    }

    /// Why `required` is refused when a passed-on entry for it broke: the
    /// first entry whose pattern `matches` accepts and whose issuer chain
    /// broke, as the refusal naming the link. `None` when no such entry
    /// exists, so the caller keeps its own refusal.
    pub fn issuer_broken(&self, required: &str, matches: impl Fn(&str) -> bool) -> Option<Refusal> {
        self.entries
            .iter()
            .find_map(|entry| match &entry.conditions {
                Judged::IssuerBroken { cause, link, .. } if matches(&entry.capability) => {
                    Some(Refusal::Grant(GrantRefusal {
                        required: vec![required.to_owned()],
                        reason: GrantRefusalReason::IssuerBroken {
                            cause: *cause,
                            link: link.clone(),
                        },
                    }))
                }
                _ => None,
            })
    }
}

/// The capability names a thread was minted with when it launched, sealed
/// then and read back from the thread's own record. They hold at scope any,
/// because they were judged where they were sealed. Built only at the sites
/// that read a thread's minted list (pinned by `thread_caps_sites_guard`),
/// never from a request.
#[derive(Debug, Clone, Copy)]
pub struct ThreadCaps<'a>(&'a [String]);

impl<'a> ThreadCaps<'a> {
    /// The thread's minted capability names, as its record holds them.
    pub fn from_minted(names: &'a [String]) -> Self {
        Self(names)
    }
}

/// Whether the capability name `pattern` covers `required`. It only words a
/// refusal (which broken link to name); it admits nothing.
pub fn name_covers(pattern: &str, required: &str) -> bool {
    crate::authorizer::cap_matches(pattern, required)
}

/// Whose object a service acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    Known(PrincipalId),
    /// The service names no owner for what it acts on.
    NoneDeclared,
    /// Whichever owners the caller's entry reaches: a collection read, or a
    /// call judged again at its record's owner further on. An entry at any
    /// scope that can name an owner admits it (scope own only for a caller
    /// with an identity); what the call then returns is narrowed to that
    /// entry's scope.
    Reachable,
    /// The node could not work out the owner.
    Unresolved {
        cause: String,
    },
}

/// What a service acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub owner: Owner,
    /// The resource id the service acts on, when it names one.
    pub resource: Option<String>,
}

impl Target {
    /// What launching an item acts on: a new thread owned by the caller's own
    /// identity. A grant that names no identity (or no grant) acts on no
    /// declared owner, so only a scope-any entry reaches it.
    pub fn caller_owned(grant: Option<&CallerGrant>) -> Self {
        Self {
            owner: grant
                .and_then(|grant| grant.identity.clone())
                .map_or(Owner::NoneDeclared, Owner::Known),
            resource: None,
        }
    }

    /// A target whose owner is whichever owners the caller's entry reaches.
    pub fn reachable() -> Self {
        Self {
            owner: Owner::Reachable,
            resource: None,
        }
    }

    /// A target that names no owner and no resource.
    pub fn undeclared() -> Self {
        Self {
            owner: Owner::NoneDeclared,
            resource: None,
        }
    }
}

/// What admitted one required clause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClauseProof {
    /// The required capability that was met.
    pub required: String,
    /// The granted pattern of the entry that met it.
    pub capability: String,
    pub scope: Scope,
    pub source: EntrySource,
}

/// Why the check admitted: one proof per required clause, empty for a
/// public service.
///
/// Only [`Authorizer::check`] makes one and [`Proof::join`] combines the proofs
/// of one call's targets; it has no `Default` and does not serialize, so no
/// other code can make or read one back in from data. A service handler
/// receives the proof the gate produced as a required argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    clauses: Vec<ClauseProof>,
}

impl Proof {
    /// The proof of a policy that requires nothing.
    fn empty() -> Self {
        Self {
            clauses: Vec::new(),
        }
    }

    /// The proofs of one call's targets, as one proof.
    pub fn join(proofs: impl IntoIterator<Item = Proof>) -> Self {
        Self {
            clauses: proofs.into_iter().flat_map(|proof| proof.clauses).collect(),
        }
    }

    /// What admitted each required clause.
    pub fn clauses(&self) -> &[ClauseProof] {
        &self.clauses
    }

    /// The scope that admitted `required`, when a clause met it.
    pub fn scope_of(&self, required: &str) -> Option<&Scope> {
        self.clauses
            .iter()
            .find(|clause| clause.required == required)
            .map(|clause| &clause.scope)
    }
}

/// Why the grant does not allow a required capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantRefusalReason {
    /// No entry of the grant matches it.
    NoCapability,
    /// The capability is met only by an entry that names it exactly, and
    /// the grant has none (a wildcard entry does not cover it).
    NoExactEntry,
    /// The matching entry's scope does not reach the target's owner.
    ScopeOutside { scope: Scope },
    /// The matching entry is narrowed to other resources.
    ResourceOutside { resources: Vec<String> },
    /// The matching entry's condition is unmet.
    ConditionUnmet {
        fact: String,
        wanted: String,
        found: String,
    },
    /// The matching entry was passed on and its issuer no longer holds it.
    IssuerBroken {
        cause: IssuerBreak,
        link: Option<String>,
    },
}

/// The grant does not allow what the service requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRefusal {
    /// The capabilities that would have met the clause.
    pub required: Vec<String>,
    pub reason: GrantRefusalReason,
}

/// The node cannot tell whether the grant allows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineRefusal {
    pub cause: String,
}

/// The check's refusal: the grant's or the node's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("{}", grant_message(.0))]
    Grant(GrantRefusal),
    #[error("authority unavailable: {}", .0.cause)]
    Machine(MachineRefusal),
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Grant(refusal) => match refusal.reason {
                GrantRefusalReason::NoCapability | GrantRefusalReason::NoExactEntry => {
                    "capability_missing"
                }
                GrantRefusalReason::ScopeOutside { .. } => "scope_outside",
                GrantRefusalReason::ResourceOutside { .. } => "resource_outside",
                GrantRefusalReason::ConditionUnmet { .. } => "condition_unmet",
                GrantRefusalReason::IssuerBroken { cause, .. } => cause.code(),
            },
            Self::Machine(_) => "authority_unavailable",
        }
    }
}

fn grant_message(refusal: &GrantRefusal) -> String {
    let need = refusal.required.join(", ");
    match &refusal.reason {
        GrantRefusalReason::NoCapability => {
            format!("unauthorized: caller is missing a required capability (need one of: {need})")
        }
        GrantRefusalReason::NoExactEntry => format!(
            "unauthorized: {need} is met only by a grant entry that names it exactly; a wildcard entry does not cover it"
        ),
        GrantRefusalReason::ScopeOutside { scope } => format!(
            "unauthorized: the caller holds {need} at scope {}, which does not reach this owner",
            scope.label()
        ),
        GrantRefusalReason::ResourceOutside { resources } => format!(
            "unauthorized: the caller holds {need} only for resources [{}]",
            resources.join(", ")
        ),
        GrantRefusalReason::ConditionUnmet {
            fact,
            wanted,
            found,
        } => format!("unauthorized: {need} requires {fact} {wanted}; the request carried {found}"),
        GrantRefusalReason::IssuerBroken { cause, link } => match link {
            Some(link) => format!(
                "unauthorized: {need} was passed on and {link} no longer holds it ({})",
                cause.code()
            ),
            None => format!(
                "unauthorized: {need} was passed on and its chain is broken ({})",
                cause.code()
            ),
        },
    }
}

/// How specific a granted pattern is: higher is more specific.
fn specificity(pattern: &str) -> (u8, usize) {
    match pattern.find('*') {
        None => (1, pattern.len()),
        Some(prefix) => (0, prefix),
    }
}

impl Authorizer {
    /// Judge a thread's minted capabilities against `policy`: the one check,
    /// over the names at scope any, on a target that names no owner.
    pub fn check_thread(
        &self,
        caps: &ThreadCaps<'_>,
        policy: &AuthorizationPolicy,
    ) -> Result<Proof, Refusal> {
        self.check(&CallerGrant::carried(caps.0), policy, &Target::undeclared())
    }

    /// Judge `grant` against `policy` for `target`.
    pub fn check(
        &self,
        grant: &CallerGrant,
        policy: &AuthorizationPolicy,
        target: &Target,
    ) -> Result<Proof, Refusal> {
        let AuthorizationPolicy::Protected { all_of } = policy;
        let mut proof = Proof::empty();
        for clause in all_of {
            let mut refusal: Option<Refusal> = None;
            let mut admitted = None;
            for required in &clause.any_of {
                match judge_required(grant, required, clause.exact, target) {
                    Ok(clause_proof) => {
                        admitted = Some(clause_proof);
                        break;
                    }
                    Err(found) => refusal = Some(stronger(refusal, found)),
                }
            }
            match admitted {
                Some(clause_proof) => proof.clauses.push(clause_proof),
                None => {
                    return Err(match refusal {
                        Some(Refusal::Grant(mut grant_refusal)) => {
                            grant_refusal.required = clause.any_of.clone();
                            if clause.exact
                                && grant_refusal.reason == GrantRefusalReason::NoCapability
                            {
                                grant_refusal.reason = GrantRefusalReason::NoExactEntry;
                            }
                            Refusal::Grant(grant_refusal)
                        }
                        Some(machine) => machine,
                        None => Refusal::Grant(GrantRefusal {
                            required: clause.any_of.clone(),
                            reason: GrantRefusalReason::NoCapability,
                        }),
                    });
                }
            }
        }
        Ok(proof)
    }
}

/// Between two alternatives' refusals, keep the one that says more: the
/// node's over the grant's, and a matched entry's reason over "no entry".
fn stronger(kept: Option<Refusal>, found: Refusal) -> Refusal {
    match (kept, found) {
        (None, found) => found,
        (Some(Refusal::Machine(kept)), _) => Refusal::Machine(kept),
        (Some(_), Refusal::Machine(found)) => Refusal::Machine(found),
        (Some(Refusal::Grant(kept)), Refusal::Grant(found)) => {
            if kept.reason == GrantRefusalReason::NoCapability {
                Refusal::Grant(found)
            } else {
                Refusal::Grant(kept)
            }
        }
    }
}

fn judge_required(
    grant: &CallerGrant,
    required: &str,
    exact: bool,
    target: &Target,
) -> Result<ClauseProof, Refusal> {
    let pattern = RequiredPattern::parse(required);
    let matching: Vec<&GrantEntry> = grant
        .entries
        .iter()
        .filter(|entry| {
            if exact {
                entry.capability == required
            } else {
                pattern.matches(&entry.capability)
            }
        })
        .collect();
    let Some(top) = matching
        .iter()
        .map(|entry| specificity(&entry.capability))
        .max()
    else {
        return Err(Refusal::Grant(GrantRefusal {
            required: vec![required.to_owned()],
            reason: GrantRefusalReason::NoCapability,
        }));
    };
    let mut refusal: Option<Refusal> = None;
    for entry in matching
        .into_iter()
        .filter(|entry| specificity(&entry.capability) == top)
    {
        match judge_entry(grant.identity.as_ref(), entry, target) {
            Ok(()) => {
                return Ok(ClauseProof {
                    required: required.to_owned(),
                    capability: entry.capability.clone(),
                    scope: entry.scope.clone(),
                    source: entry.source.clone(),
                });
            }
            Err(reason) => {
                let found = match reason {
                    EntryRefusal::Grant(reason) => Refusal::Grant(GrantRefusal {
                        required: vec![required.to_owned()],
                        reason,
                    }),
                    EntryRefusal::Machine(cause) => Refusal::Machine(MachineRefusal { cause }),
                };
                refusal = Some(stronger(refusal, found));
            }
        }
    }
    Err(refusal.unwrap_or_else(|| {
        Refusal::Grant(GrantRefusal {
            required: vec![required.to_owned()],
            reason: GrantRefusalReason::NoCapability,
        })
    }))
}

enum EntryRefusal {
    Grant(GrantRefusalReason),
    Machine(String),
}

fn judge_entry(
    identity: Option<&PrincipalId>,
    entry: &GrantEntry,
    target: &Target,
) -> Result<(), EntryRefusal> {
    match &entry.conditions {
        Judged::Met => {}
        Judged::Unmet {
            fact,
            wanted,
            found,
        } => {
            return Err(EntryRefusal::Grant(GrantRefusalReason::ConditionUnmet {
                fact: fact.clone(),
                wanted: wanted.clone(),
                found: found.clone(),
            }));
        }
        Judged::IssuerBroken { cause, link, .. } => {
            return Err(EntryRefusal::Grant(GrantRefusalReason::IssuerBroken {
                cause: *cause,
                link: link.clone(),
            }));
        }
    }
    if let Some(resources) = &entry.resources {
        let inside = target
            .resource
            .as_ref()
            .is_some_and(|resource| resources.contains(resource));
        if !inside {
            return Err(EntryRefusal::Grant(GrantRefusalReason::ResourceOutside {
                resources: resources.clone(),
            }));
        }
    }
    let outside = || {
        EntryRefusal::Grant(GrantRefusalReason::ScopeOutside {
            scope: entry.scope.clone(),
        })
    };
    match &entry.scope {
        Scope::Any => Ok(()),
        Scope::Own => {
            if identity.is_none() {
                return Err(outside());
            }
            match &target.owner {
                Owner::Known(owner) if is_own(identity, Some(owner)) => Ok(()),
                Owner::Reachable => Ok(()),
                Owner::Known(_) | Owner::NoneDeclared => Err(outside()),
                Owner::Unresolved { cause } => Err(EntryRefusal::Machine(cause.clone())),
            }
        }
        Scope::NamedOwners(owners) => match &target.owner {
            Owner::Known(owner) if owners.contains(owner) => Ok(()),
            Owner::Reachable if !owners.is_empty() => Ok(()),
            Owner::Known(_) | Owner::NoneDeclared | Owner::Reachable => Err(outside()),
            Owner::Unresolved { cause } => Err(EntryRefusal::Machine(cause.clone())),
        },
    }
}

/// Whether a caller acting for `identity` owns what `owner` owns: both are
/// the same identity. A caller with no identity owns nothing, and nothing
/// with no owner is anyone's. The one comparison of a caller with an owner,
/// for scope own here and for a stored record's owner in handlers.
pub fn is_own(identity: Option<&PrincipalId>, owner: Option<&PrincipalId>) -> bool {
    matches!((identity, owner), (Some(identity), Some(owner)) if identity == owner)
}

#[cfg(test)]
#[path = "grant_check_tests.rs"]
mod tests;
