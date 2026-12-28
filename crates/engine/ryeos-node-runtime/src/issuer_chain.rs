//! A grant passed on is judged live against its issuer's holdings.
//!
//! A grant issued as [`IssueKind::PassedOn`] gives a capability the issuer
//! held when it was written. It works only while the issuer still holds that
//! capability at a scope that covers the grant's. This module walks that
//! chain: from the grant to its issuer's holdings, and when the issuer holds
//! the capability through a grant that was itself passed on, on to that
//! grant's issuer, until a grant that stands on its own (an admission or
//! genesis grant). Each link is judged now, so a capability the issuer lost
//! stops working at the next check and works again when the issuer regains it.
//!
//! The issuer's holdings are read raw: their conditions are data, never judged
//! against anyone's facts. A passed-on capability is covered only by an issuer
//! entry whose conditions all appear on the passed-on entry too, so passing a
//! capability on never sheds a condition. Which of the issuer's entries
//! governs a name is decided by the same combining rule the one check uses
//! (the most specific entries that match, [`specificity`]); an issuer that
//! holds `*` and a narrower entry for one name does not hold that name at the
//! scope of `*`.
//!
//! Sharing is passing a grant on, and what an issuer can share is its own
//! things: an issuer's scope `own` covers only named owners that are the
//! issuer, and never the receiver's own things.

use std::collections::BTreeSet;

use ryeos_runtime::authorizer::cap_matches;
use ryeos_runtime::grant_check::Scope;
use ryeos_state::principal_id::PrincipalId;

use crate::condition::Condition;
use crate::grant_body::Issuance;

/// One capability a grant holds, with its scope and conditions as data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    pub capability: String,
    pub scope: Scope,
    pub resources: Option<Vec<String>>,
    pub conditions: Vec<Condition>,
    /// Whether the holder may pass this capability on. A role entry says so
    /// in its item; a direct capability of a grant carries no such field and
    /// the caller supplies `true` for it.
    pub pass_on: bool,
    /// How many hops down a chain the capability may be passed on: the role
    /// entry's cap, and for a holding that was itself passed on, the smallest
    /// cap along its chain (a later link may only narrow). `None` is no cap.
    pub max_hops: Option<u64>,
    /// How many links lie between this holding and the grant that stands on
    /// its own: 0 for a role entry or direct capability, 1 for what one
    /// identity passed on, 2 for what that holder passed on in turn. A
    /// holding may be passed on only while `hops` is below `max_hops`.
    pub hops: u64,
}

/// A grant that gives holdings to `holder` and says how it was issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldGrant {
    pub holder: PrincipalId,
    pub issued: Issuance,
    pub holdings: Vec<Holding>,
}

/// The live grants of one identity, read now: unexpired, and whose key the
/// trust store still resolves to the identity. The node supplies them.
pub trait IssuerGrants {
    fn grants_of(&mut self, identity: &PrincipalId) -> Result<Vec<HeldGrant>, String>;
}

/// Why a passed-on holding is not live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerRefusal {
    /// The issuer holds no live grant at all.
    Missing { issuer: PrincipalId },
    /// The chain returns to an identity already on it.
    Cycle { issuer: PrincipalId },
    /// The issuer no longer holds the capability at a covering scope, or the
    /// link may not pass it on.
    NotHolding {
        link: PrincipalId,
        capability: String,
    },
    /// The chain is longer than the capability's entry lets it be passed on:
    /// the link that would pass it on, the capability and the cap that bit.
    HopCap {
        link: PrincipalId,
        capability: String,
        cap: u64,
    },
    /// The issuer's grants could not be read.
    Store(String),
}

impl IssuerRefusal {
    /// The refusal's stable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing { .. } => "issuer_missing",
            Self::Cycle { .. } => "issuer_cycle",
            Self::NotHolding { .. } => "issuer_not_holding",
            Self::HopCap { .. } => "pass_on_hop_cap_exceeded",
            Self::Store(_) => "issuer_unreadable",
        }
    }
}

/// How specific a pattern is: higher is more specific. The same order the one
/// check applies (`ryeos_runtime::grant_check`).
fn specificity(pattern: &str) -> (u8, usize) {
    match pattern.find('*') {
        None => (1, pattern.len()),
        Some(prefix) => (0, prefix),
    }
}

/// Whether `issuer` scope covers `passed` scope.
fn scope_covers(issuer: &Scope, issuer_identity: &PrincipalId, passed: &Scope) -> bool {
    match (issuer, passed) {
        (Scope::Any, _) => true,
        (Scope::NamedOwners(held), Scope::NamedOwners(wanted)) => {
            wanted.iter().all(|owner| held.contains(owner))
        }
        // Own: the issuer's own things, shareable only as the named owner.
        (Scope::Own, Scope::NamedOwners(wanted)) => {
            wanted.iter().all(|owner| owner == issuer_identity)
        }
        _ => false,
    }
}

fn resources_cover(issuer: &Option<Vec<String>>, passed: &Option<Vec<String>>) -> bool {
    match (issuer, passed) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(held), Some(wanted)) => wanted.iter().all(|resource| held.contains(resource)),
    }
}

/// Whether one issuer holding covers one passed-on holding, entry to entry:
/// its pattern reaches the passed pattern, its scope and resources cover, and
/// every condition it carries is also on the passed-on holding.
fn entry_covers(issuer_identity: &PrincipalId, issuer: &Holding, passed: &Holding) -> bool {
    covers_but_for_hops(issuer_identity, issuer, passed) && hops_allow(issuer)
}

/// Whether the entry's own chain still has a hop left to pass it on.
fn hops_allow(issuer: &Holding) -> bool {
    issuer.max_hops.is_none_or(|cap| issuer.hops < cap)
}

/// [`entry_covers`] with the hop cap left out, so a refusal can say whether
/// the cap is what refused.
fn covers_but_for_hops(issuer_identity: &PrincipalId, issuer: &Holding, passed: &Holding) -> bool {
    cap_matches(&issuer.capability, &passed.capability)
        && issuer.pass_on
        && scope_covers(&issuer.scope, issuer_identity, &passed.scope)
        && resources_cover(&issuer.resources, &passed.resources)
        && issuer
            .conditions
            .iter()
            .all(|condition| passed.conditions.contains(condition))
}

/// Whether the issuer, holding `issuer_holdings`, holds `passed` now.
///
/// For an exact name the issuer's most specific matching entries decide. For
/// a wildcard pattern a covering entry is not enough when the issuer holds a
/// more specific entry, inside the pattern, that does not itself cover: the
/// receiver's wildcard would reach that name with none of the issuer's
/// restriction.
pub fn issuer_holds(
    issuer_identity: &PrincipalId,
    issuer_holdings: &[Holding],
    passed: &Holding,
) -> bool {
    let matching: Vec<&Holding> = issuer_holdings
        .iter()
        .filter(|held| cap_matches(&held.capability, &passed.capability))
        .collect();
    let Some(top) = matching
        .iter()
        .map(|held| specificity(&held.capability))
        .max()
    else {
        return false;
    };
    let covered = matching
        .iter()
        .filter(|held| specificity(&held.capability) == top)
        .any(|held| entry_covers(issuer_identity, held, passed));
    if !covered {
        return false;
    }
    if !passed.capability.contains('*') {
        return true;
    }
    // A wildcard passed on: no narrower issuer entry inside its reach may
    // refuse to cover.
    let covering_specificity = top;
    !issuer_holdings.iter().any(|held| {
        specificity(&held.capability) > covering_specificity
            && cap_matches(&passed.capability, &held.capability)
            && !entry_covers(issuer_identity, held, passed)
    })
}

/// The holding `passed` as it stands once the issuer's entry that covers it
/// has passed it on: one hop further down the chain, capped by the smallest
/// cap along it.
fn stamped(
    issuer_identity: &PrincipalId,
    issuer_holdings: &[Holding],
    passed: &Holding,
) -> Holding {
    let mut held = passed.clone();
    let entry = issuer_holdings
        .iter()
        .filter(|entry| {
            cap_matches(&entry.capability, &passed.capability)
                && entry_covers(issuer_identity, entry, passed)
        })
        // The most generous covering entry: the fewest hops used, then the
        // widest cap, so the holding keeps the best standing the chain gives.
        .min_by_key(|entry| {
            (
                entry.hops,
                std::cmp::Reverse(entry.max_hops.unwrap_or(u64::MAX)),
            )
        });
    if let Some(entry) = entry {
        held.hops = entry.hops + 1;
        held.max_hops = match (entry.max_hops, passed.max_hops) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    held
}

/// The hop cap that refused `passed` when the issuer's entries would cover it
/// but for the cap: the capability and the cap that bit.
fn hop_cap_bite(
    issuer_identity: &PrincipalId,
    issuer_holdings: &[Holding],
    passed: &Holding,
) -> Option<(String, u64)> {
    if issuer_holds(issuer_identity, issuer_holdings, passed) {
        return None;
    }
    issuer_holdings
        .iter()
        .filter(|entry| {
            cap_matches(&entry.capability, &passed.capability)
                && covers_but_for_hops(issuer_identity, entry, passed)
                && !hops_allow(entry)
        })
        .find_map(|entry| Some((entry.capability.clone(), entry.max_hops?)))
}

/// Whether two holdings are the same grant of the same capability, whatever
/// their place on a chain.
pub fn same_holding(a: &Holding, b: &Holding) -> bool {
    a.capability == b.capability
        && a.scope == b.scope
        && a.resources == b.resources
        && a.conditions == b.conditions
}

/// The conditions a grant passing `name` on at scope any must carry so the
/// issuer, holding `issuer_holdings`, covers it: every condition of the
/// issuer's most specific matching entries that may be passed on. Passing a
/// capability on never sheds a condition, so these ride on the passed grant
/// and are judged against the receiver's own facts when it acts.
pub fn conditions_passed_on(issuer_holdings: &[Holding], name: &str) -> Vec<Condition> {
    let matching: Vec<&Holding> = issuer_holdings
        .iter()
        .filter(|held| held.pass_on && cap_matches(&held.capability, name))
        .collect();
    let Some(top) = matching
        .iter()
        .map(|held| specificity(&held.capability))
        .max()
    else {
        return Vec::new();
    };
    let mut carried = Vec::new();
    for held in matching
        .iter()
        .filter(|held| specificity(&held.capability) == top)
    {
        for condition in &held.conditions {
            if !carried.contains(condition) {
                carried.push(condition.clone());
            }
        }
    }
    carried
}

/// A capability the issuer may not pass on, and whether a hop cap is why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassOnRefused {
    pub name: String,
    /// The resources the pass-on asked to be narrowed to, when it asked.
    pub resources: Option<Vec<String>>,
    /// The smallest cap along the issuer's chain that already used up its
    /// hops, when that is what refused.
    pub hop_cap: Option<u64>,
}

impl PassOnRefused {
    /// The refusal's stable code.
    pub fn code(&self) -> &'static str {
        if self.hop_cap.is_some() {
            "pass_on_hop_cap_exceeded"
        } else {
            "issuer_not_holding"
        }
    }

    /// What the refusal says of the capability and the issuer.
    pub fn message(&self, issuer: &dyn std::fmt::Display) -> String {
        match self.hop_cap {
            Some(cap) => format!(
                "{} cannot be passed on: it reached the {cap}-hop cap its role sets on \
                 passing it on; {issuer} holds it at that depth",
                self.name
            ),
            None => match &self.resources {
                Some(resources) => format!(
                    "{} cannot be passed on for resources {}: {issuer} does not hold it now \
                     for all of them, or may not pass it on",
                    self.name,
                    resources.join(", ")
                ),
                None => format!(
                    "{} cannot be passed on: {issuer} does not hold it now at scope any, or \
                     may not pass it on",
                    self.name
                ),
            },
        }
    }
}

/// The pass-on bound of a grant that passes each of `names` on at scope any,
/// with no narrowing: the conditions it must carry (every condition
/// [`conditions_passed_on`] collects for any of them), or the first name the
/// issuer, holding `issuer_holdings`, does not hold now with `pass_on`. A
/// handler that issues a grant and the act applier that writes it judge it
/// by this one function.
pub fn pass_on_bound(
    issuer: &PrincipalId,
    issuer_holdings: &[Holding],
    names: &[String],
) -> Result<Vec<Condition>, PassOnRefused> {
    pass_on_bound_at(issuer, issuer_holdings, names, &Scope::Any, None)
}

/// [`pass_on_bound`] for a grant that passes `names` on at the objects the
/// issuer owns, narrowed to `resources` when given: what a passed-on grant
/// gives. The issuer must hold each name covering that scope and those
/// resources, so a pass-on only ever narrows. A handler that issues such a
/// grant and the act applier that writes it judge it by this one function.
pub fn pass_on_bound_owned(
    issuer: &PrincipalId,
    issuer_holdings: &[Holding],
    names: &[String],
    resources: Option<&[String]>,
) -> Result<Vec<Condition>, PassOnRefused> {
    pass_on_bound_at(
        issuer,
        issuer_holdings,
        names,
        &Scope::NamedOwners(vec![issuer.clone()]),
        resources,
    )
}

fn pass_on_bound_at(
    issuer: &PrincipalId,
    issuer_holdings: &[Holding],
    names: &[String],
    scope: &Scope,
    resources: Option<&[String]>,
) -> Result<Vec<Condition>, PassOnRefused> {
    let mut carried: Vec<Condition> = Vec::new();
    for name in names {
        for condition in conditions_passed_on(issuer_holdings, name) {
            if !carried.contains(&condition) {
                carried.push(condition);
            }
        }
    }
    for name in names {
        let passed = Holding {
            capability: name.clone(),
            scope: scope.clone(),
            resources: resources.map(<[String]>::to_vec),
            conditions: carried.clone(),
            pass_on: true,
            max_hops: None,
            hops: 0,
        };
        if !issuer_holds(issuer, issuer_holdings, &passed) {
            return Err(PassOnRefused {
                name: name.clone(),
                resources: resources.map(<[String]>::to_vec),
                hop_cap: hop_cap_bite(issuer, issuer_holdings, &passed).map(|(_, cap)| cap),
            });
        }
    }
    Ok(carried)
}

/// The holdings `identity` holds now, across its live grants, with every
/// passed-on holding judged against its own issuer in turn. A passed-on
/// holding that is not live is dropped from the result and listed in the
/// second part with why.
pub fn live_holdings(
    identity: &PrincipalId,
    source: &mut dyn IssuerGrants,
) -> Result<(Vec<Holding>, Vec<(Holding, IssuerRefusal)>), IssuerRefusal> {
    let mut path = BTreeSet::new();
    walk(identity, source, &mut path)
}

/// Judge the one grant a request presents: its holdings, with a passed-on
/// grant's holdings judged live against its issuer through the chain. The
/// holder's other grants are not read; a chain that returns to the holder is
/// a cycle.
pub fn judge_grant(
    grant: &HeldGrant,
    source: &mut dyn IssuerGrants,
) -> Result<(Vec<Holding>, Vec<(Holding, IssuerRefusal)>), IssuerRefusal> {
    struct One<'a> {
        grant: &'a HeldGrant,
        rest: &'a mut dyn IssuerGrants,
    }
    impl IssuerGrants for One<'_> {
        fn grants_of(&mut self, identity: &PrincipalId) -> Result<Vec<HeldGrant>, String> {
            if *identity != self.grant.holder {
                return self.rest.grants_of(identity);
            }
            // A grant its holder passed on to itself (one of its keys to
            // another) is judged against the holder's other grants.
            if self.grant.issued.kind.stands_on_issuer()
                && self.grant.issued.issuer == self.grant.holder
            {
                let mut grants = self.rest.grants_of(identity)?;
                grants.push(self.grant.clone());
                return Ok(grants);
            }
            Ok(vec![self.grant.clone()])
        }
    }
    let holder = grant.holder.clone();
    let (live, dead) = live_holdings(
        &holder,
        &mut One {
            grant,
            rest: source,
        },
    )?;
    // A holding the holder holds live through any grant read here is live.
    let dead = dead
        .into_iter()
        .filter(|(lost, _)| !live.iter().any(|held| same_holding(held, lost)))
        .collect();
    Ok((live, dead))
}

fn walk(
    identity: &PrincipalId,
    source: &mut dyn IssuerGrants,
    path: &mut BTreeSet<PrincipalId>,
) -> Result<(Vec<Holding>, Vec<(Holding, IssuerRefusal)>), IssuerRefusal> {
    if !path.insert(identity.clone()) {
        return Err(IssuerRefusal::Cycle {
            issuer: identity.clone(),
        });
    }
    let grants = source.grants_of(identity).map_err(IssuerRefusal::Store)?;
    if grants.is_empty() {
        path.remove(identity);
        return Err(IssuerRefusal::Missing {
            issuer: identity.clone(),
        });
    }
    let mut live = Vec::new();
    let mut dead = Vec::new();
    // A grant the identity passed on to itself (one of its keys to another)
    // is judged after the rest, against what the identity's other grants
    // hold, so it is never its own issuer.
    let (own, grants): (Vec<_>, Vec<_>) = grants.into_iter().partition(|grant| {
        grant.issued.kind.stands_on_issuer() && grant.issued.issuer == *identity
    });
    // The issuer's own holdings, read once per identity on this walk.
    let mut issuer_cache: Vec<(PrincipalId, Vec<Holding>, Vec<(Holding, IssuerRefusal)>)> =
        Vec::new();
    for grant in grants {
        if !grant.issued.kind.stands_on_issuer() {
            live.extend(grant.holdings);
            continue;
        }
        let issuer = grant.issued.issuer.clone();
        let index = match issuer_cache.iter().position(|(id, _, _)| *id == issuer) {
            Some(index) => index,
            None => {
                match walk(&issuer, source, path) {
                    Ok((holdings, refused)) => {
                        issuer_cache.push((issuer.clone(), holdings, refused));
                    }
                    Err(refusal @ IssuerRefusal::Cycle { .. })
                    | Err(refusal @ IssuerRefusal::Store(_)) => {
                        path.remove(identity);
                        return Err(refusal);
                    }
                    Err(refusal) => {
                        for holding in grant.holdings {
                            dead.push((holding, refusal.clone()));
                        }
                        continue;
                    }
                }
                issuer_cache.len() - 1
            }
        };
        let (_, issuer_holdings, issuer_dead) = &issuer_cache[index];
        for holding in grant.holdings {
            if issuer_holds(&issuer, issuer_holdings, &holding) {
                live.push(stamped(&issuer, issuer_holdings, &holding));
                continue;
            }
            if let Some((capability, cap)) = hop_cap_bite(&issuer, issuer_holdings, &holding) {
                dead.push((
                    holding,
                    IssuerRefusal::HopCap {
                        link: issuer.clone(),
                        capability,
                        cap,
                    },
                ));
                continue;
            }
            // The issuer would hold it but for a link further up that broke:
            // name that link, the first one that lost the capability.
            let upstream = issuer_dead
                .iter()
                .find(|(held, _)| issuer_holds(&issuer, std::slice::from_ref(held), &holding))
                .map(|(_, refusal)| refusal.clone());
            let refusal = upstream.unwrap_or_else(|| IssuerRefusal::NotHolding {
                link: issuer.clone(),
                capability: holding.capability.clone(),
            });
            dead.push((holding, refusal));
        }
    }
    let held = live.clone();
    for grant in own {
        for holding in grant.holdings {
            if issuer_holds(identity, &held, &holding) {
                live.push(stamped(identity, &held, &holding));
                continue;
            }
            let upstream = dead
                .iter()
                .find(|(lost, _)| issuer_holds(identity, std::slice::from_ref(lost), &holding))
                .map(|(_, refusal)| refusal.clone());
            let refusal = upstream.unwrap_or_else(|| IssuerRefusal::NotHolding {
                link: identity.clone(),
                capability: holding.capability.clone(),
            });
            dead.push((holding, refusal));
        }
    }
    path.remove(identity);
    Ok((live, dead))
}

impl IssuerRefusal {
    /// The refusal as the check reads it on an entry: which break, and the
    /// link that broke.
    pub fn broken(&self, capability: &str) -> Option<ryeos_runtime::grant_check::Judged> {
        use ryeos_runtime::grant_check::{IssuerBreak, Judged};
        let (cause, link) = match self {
            Self::Missing { issuer } => (IssuerBreak::Missing, Some(issuer.to_string())),
            Self::Cycle { issuer } => (IssuerBreak::Cycle, Some(issuer.to_string())),
            Self::NotHolding { link, .. } | Self::HopCap { link, .. } => {
                let cause = if matches!(self, Self::HopCap { .. }) {
                    IssuerBreak::HopCap
                } else {
                    IssuerBreak::NotHolding
                };
                (cause, Some(link.to_string()))
            }
            Self::Store(_) => return None,
        };
        Some(Judged::IssuerBroken {
            cause,
            link,
            capability: capability.to_owned(),
        })
    }
}

/// Mark each entry of the presented grant whose holding is not live: the
/// check then refuses it naming the broken link. An entry stays in the list;
/// nothing is dropped.
pub fn mark_broken(
    entries: &mut [ryeos_runtime::grant_check::GrantEntry],
    dead: &[(Holding, IssuerRefusal)],
) {
    for entry in entries {
        for (holding, refusal) in dead {
            if entry.capability == holding.capability
                && entry.scope == holding.scope
                && entry.resources == holding.resources
                && let Some(judged) = refusal.broken(&entry.capability)
            {
                entry.conditions = judged;
            }
        }
    }
}

#[cfg(test)]
#[path = "issuer_chain_tests.rs"]
mod tests;
