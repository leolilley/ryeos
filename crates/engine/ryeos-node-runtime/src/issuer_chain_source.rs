//! The live grants of an identity, read from the authorized-keys directory
//! for [`crate::issuer_chain`].
//!
//! One request reads the directory once: [`DirectoryIssuerGrants::new`] scans
//! it and keeps the grants that stand now (verified, not revoked, not lapsed),
//! and [`IssuerGrants::grants_of`] answers from that list. Nothing outlives
//! the request, so a revocation or an expiry is seen by the next check.
//!
//! A grant counts for an identity only while the trust store still resolves
//! the grant's key to that identity: a retired or revoked key's grant holds
//! nothing. A node that cannot resolve keys at all is a failure to read, not
//! an issuer that holds nothing.

use std::path::Path;

use ryeos_state::principal_id::PrincipalId;

use crate::grant_body::{GrantCapability, GrantContent};
use crate::identity::{GrantFileState, NodeIdentity, VerifiedAuthorizedKeyGrant};
use crate::issuer_chain::{HeldGrant, Holding, IssuerGrants};
use crate::role::Role;

/// Why a grant's holdings could not be read.
pub type SourceFailure = String;

pub struct DirectoryIssuerGrants<'a> {
    grants: Vec<VerifiedAuthorizedKeyGrant>,
    read_role: Box<dyn FnMut(&str) -> Result<Role, SourceFailure> + 'a>,
    identity_of_key: Box<dyn FnMut(&str) -> Result<Option<PrincipalId>, SourceFailure> + 'a>,
}

impl<'a> DirectoryIssuerGrants<'a> {
    /// Scan `auth_dir` at `now` (Unix seconds). `identity_of_key` answers
    /// the identity a key acts for now (`None` for a key that no longer acts,
    /// an error when the node cannot tell); `read_role` reads a role item
    /// live.
    pub fn new(
        auth_dir: &Path,
        node: &NodeIdentity,
        now: u64,
        identity_of_key: impl FnMut(&str) -> Result<Option<PrincipalId>, SourceFailure> + 'a,
        read_role: impl FnMut(&str) -> Result<Role, SourceFailure> + 'a,
    ) -> Result<Self, SourceFailure> {
        let inspections = crate::identity::inspect_authorized_keys(auth_dir, node)
            .map_err(|error| format!("{error:#}"))?;
        let grants = inspections
            .into_iter()
            .filter_map(|inspection| match inspection.state {
                GrantFileState::Current(grant) if grant.ensure_unexpired(now).is_ok() => {
                    Some(*grant)
                }
                _ => None,
            })
            .collect();
        Ok(Self {
            grants,
            read_role: Box::new(read_role),
            identity_of_key: Box::new(identity_of_key),
        })
    }
}

/// A grant's own conditions apply to everything it gives, so they ride on
/// each holding as data.
fn direct(content: &GrantContent, capability: &GrantCapability) -> Holding {
    Holding {
        capability: capability.name.clone(),
        scope: capability.scope.for_check(),
        resources: capability.resources.clone(),
        // The grant's conditions and the entry's own: passing the entry on
        // never sheds either.
        conditions: {
            let mut conditions = content.conditions.clone();
            for condition in &capability.conditions {
                if !conditions.contains(condition) {
                    conditions.push(condition.clone());
                }
            }
            conditions
        },
        // A direct capability may be passed on unless its grant says it is
        // kept.
        pass_on: capability.pass_on,
        max_hops: None,
        hops: 0,
    }
}

/// The holdings of one verified grant as data: its direct capabilities and
/// every capability of every role it names, read live through `read_role`.
pub fn held_grant(
    grant: &VerifiedAuthorizedKeyGrant,
    mut read_role: impl FnMut(&str) -> Result<Role, SourceFailure>,
) -> Result<HeldGrant, SourceFailure> {
    let mut holdings: Vec<Holding> = grant
        .content
        .capabilities
        .iter()
        .map(|capability| direct(&grant.content, capability))
        .collect();
    for name in &grant.content.roles {
        let role = read_role(name)?;
        holdings.extend(role.capabilities.iter().map(|capability| {
            let mut conditions = grant.content.conditions.clone();
            for condition in &capability.conditions {
                if !conditions.contains(condition) {
                    conditions.push(condition.clone());
                }
            }
            Holding {
                capability: capability.name.clone(),
                scope: capability.scope.for_check(),
                resources: None,
                conditions,
                pass_on: capability.pass_on,
                max_hops: capability.max_hops,
                hops: 0,
            }
        }));
    }
    Ok(HeldGrant {
        holder: grant.content.identity.clone(),
        issued: grant.issued.clone(),
        holdings,
    })
}

/// How many live grants `issuer` has issued: grants in `auth_dir` that stand
/// now (verified, not revoked, not lapsed) and say they stand on `issuer`.
pub fn count_live_issued(
    auth_dir: &Path,
    node: &NodeIdentity,
    now: u64,
    issuer: &PrincipalId,
) -> Result<u64, SourceFailure> {
    let inspections = crate::identity::inspect_authorized_keys(auth_dir, node)
        .map_err(|error| format!("{error:#}"))?;
    Ok(inspections
        .into_iter()
        .filter(|inspection| match &inspection.state {
            GrantFileState::Current(grant) => {
                grant.ensure_unexpired(now).is_ok()
                    && grant.issued.kind.stands_on_issuer()
                    && grant.issued.issuer == *issuer
            }
            _ => false,
        })
        .count() as u64)
}

impl IssuerGrants for DirectoryIssuerGrants<'_> {
    fn grants_of(&mut self, identity: &PrincipalId) -> Result<Vec<HeldGrant>, String> {
        let mut held = Vec::new();
        for grant in &self.grants {
            if grant.content.identity != *identity {
                continue;
            }
            if (self.identity_of_key)(&grant.fingerprint)?.as_ref() != Some(identity) {
                continue;
            }
            held.push(held_grant(grant, &mut self.read_role)?);
        }
        Ok(held)
    }
}

#[cfg(test)]
#[path = "issuer_chain_source_tests.rs"]
mod tests;
