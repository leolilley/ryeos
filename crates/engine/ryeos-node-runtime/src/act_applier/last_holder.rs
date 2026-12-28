//! The last-holder check: no act leaves the node without a live grant able
//! to issue grants, or without one able to change roles, when one held that
//! power before it.
//!
//! A power is held by a grant that, with each role it names read as the act
//! leaves it, holds at scope any, unnarrowed, a capability that reaches one
//! an operation that makes the power's acts requires: each service in
//! [`GRANT_ISSUING_SERVICES`] by the capability its signed item declares,
//! and each stopped-node act by its offline scope. A grant counts while it is
//! signed by this node, not revoked, not past its expiry at the act's time,
//! and carries no recorded end: an end is judged when it is recorded, not
//! when it falls, and a future expiry still counts. A self-enrolled grant
//! never counts: it adds only to its owner's own identity. A condition on a
//! capability (custody) limits how the power is used, not whether it is held.
//!
//! The check works out the grants and node-space roles as the act's own
//! writes leave them, before anything is staged. An act that leaves each
//! power with as many holders as it had, or that finds a power with none
//! already, is not refused. An act that would empty a power reads the node's
//! `authority_change` policy: a policy that does not load refuses it
//! ([`POLICY_UNAVAILABLE_CODE`]), and otherwise it is refused
//! ([`LAST_HOLDER_CODE`]), naming the power and the files the act changes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ryeos_runtime::authorizer::cap_matches;

use super::{ActRefusal, Change, FileWrite};
use crate::authority_log::node_roles::{is_role_file_name, recorded_role_file};
use crate::grant_body::{GrantScope, IssueKind};
use crate::identity::{GrantFileState, NodeIdentity, VerifiedAuthorizedKeyGrant};
use crate::node_policy::sections::authority_change::AuthorityChangePolicy;
use crate::role::Role;

/// The refusal of an act that would leave a power with no live holder.
pub const LAST_HOLDER_CODE: &str = "authority_last_holder";

/// The refusal of an act that would empty a power on a node whose
/// `authority_change` policy section does not load. A read failure is never
/// judged as the policy's answer.
pub const POLICY_UNAVAILABLE_CODE: &str = "authority_change_policy_unavailable";

/// A power the node must keep a live holder of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Power {
    /// Writing a grant for another identity.
    IssueGrants,
    /// Changing the node's roles.
    ChangeRoles,
}

impl Power {
    pub const ALL: [Power; 2] = [Power::IssueGrants, Power::ChangeRoles];

    pub fn as_str(self) -> &'static str {
        match self {
            Power::IssueGrants => "issue_grants",
            Power::ChangeRoles => "change_roles",
        }
    }
}

/// The services whose acts write a grant for another identity, each named
/// by the item that declares the capability it requires: issuing a key,
/// issuing a client, and minting the admission token whose claim writes the
/// grant. A self-enrolment adds only to its owner's own identity, a renewal
/// keeps the grant it renews, and a remote admission pins a site without
/// writing a grant here, so none of those is one.
pub const GRANT_ISSUING_SERVICES: &[&str] = &[
    "service:identity/authorize-key",
    "service:identity/authorize-client",
    "service:identity/mint-admission-token",
];

/// The stopped-node operations whose acts write a grant for another
/// identity, by their operation table name.
pub const GRANT_ISSUING_OPERATIONS: &[&str] = &["node.authorize-client"];

/// The stopped-node act that changes a node-space role, by its name under
/// the offline scope prefix.
pub const ROLE_CHANGE_OPERATION: &str = "node.role-change";

/// The capabilities that carry each power: the ones the operations that make
/// its acts require, read from their signed items and the offline scope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PowerCapabilities {
    issue_grants: Vec<String>,
    change_roles: Vec<String>,
}

impl PowerCapabilities {
    fn read(sources: &crate::offline_admission::OfflineRoles) -> Result<Self, String> {
        let offline = |operation: &str| {
            format!(
                "{}{operation}",
                crate::identity::OFFLINE_OPERATION_SCOPE_PREFIX
            )
        };
        let mut issue_grants = Vec::new();
        for service in GRANT_ISSUING_SERVICES {
            issue_grants.extend(sources.service_required_caps(service)?);
        }
        issue_grants.extend(GRANT_ISSUING_OPERATIONS.iter().map(|op| offline(op)));
        Ok(Self {
            issue_grants,
            change_roles: vec![offline(ROLE_CHANGE_OPERATION)],
        })
    }

    fn of(&self, power: Power) -> &[String] {
        match power {
            Power::IssueGrants => &self.issue_grants,
            Power::ChangeRoles => &self.change_roles,
        }
    }
}

/// The grants and node-space roles the check judges.
struct Holdings {
    /// Grant files by name (fingerprint): the verified grant, or none for a
    /// file that is not a live grant of this node.
    grants: BTreeMap<String, Option<VerifiedAuthorizedKeyGrant>>,
    /// Digests of the grants the revocation ledger names.
    revoked: BTreeSet<String>,
    /// Node-space roles the acts write, by name; none: removed or unreadable.
    written_roles: BTreeMap<String, Option<Role>>,
}

/// What the acts change that the check reads.
enum Touch {
    Grant(String),
    Revocation(String),
    Role(String),
}

fn touch(app_root: &Path, auth_dir: &Path, target: &Path) -> Option<Touch> {
    let full = app_root.join(target);
    let name = full.file_name()?.to_str()?.to_owned();
    let parent = full.parent()?;
    if recorded_role_file(target).is_some() && is_role_file_name(&name) {
        return Some(Touch::Role(name));
    }
    let stem = name.strip_suffix(".toml")?.to_owned();
    if parent == auth_dir {
        Some(Touch::Grant(stem))
    } else if parent == crate::grant_revocation::revocations_dir(auth_dir) {
        Some(Touch::Revocation(stem))
    } else {
        None
    }
}

/// The role named by a node-space role file's bytes: its signature line
/// stripped and its body parsed. A file that does not parse holds nothing.
fn role_from_bytes(name: &str, bytes: &[u8]) -> Option<Role> {
    let text = std::str::from_utf8(bytes).ok()?;
    let (body, _) =
        lillux::signature::strip_canonical_signature_with_envelope(text, "#", None, false).ok()?;
    let value: serde_yaml::Value = serde_yaml::from_str(&body).ok()?;
    let stem = Path::new(name).file_stem()?.to_str()?;
    Role::parse(stem, &value).ok()
}

fn read_holdings(auth_dir: &Path, node: &NodeIdentity) -> Result<Holdings, ActRefusal> {
    let mut grants = BTreeMap::new();
    for inspection in crate::identity::inspect_authorized_keys(auth_dir, node)? {
        let grant = match inspection.state {
            GrantFileState::Current(grant) => Some(*grant),
            GrantFileState::Stale(_) | GrantFileState::Invalid(_) => None,
        };
        grants.insert(inspection.name, grant);
    }
    // A revoked grant reads as stale above; the ledger is read again only
    // for what the acts add to it.
    Ok(Holdings {
        grants,
        revoked: BTreeSet::new(),
        written_roles: BTreeMap::new(),
    })
}

impl Holdings {
    /// Apply the acts' writes, in order, to what was read.
    fn apply(
        &mut self,
        app_root: &Path,
        auth_dir: &Path,
        node: &NodeIdentity,
        writes: &[&FileWrite],
    ) {
        for write in writes {
            let Some(touch) = touch(app_root, auth_dir, &write.target) else {
                continue;
            };
            let bytes = match &write.change {
                Change::Put(bytes) => Some(bytes.as_slice()),
                Change::Remove | Change::Tree(_) => None,
            };
            match touch {
                Touch::Grant(name) => {
                    let grant = bytes.and_then(|bytes| {
                        crate::grant_file::grant_from_bytes(&name, bytes, node).ok()
                    });
                    self.grants.insert(name, grant);
                }
                Touch::Revocation(digest) => {
                    if bytes.is_some() {
                        self.revoked.insert(digest);
                    }
                }
                Touch::Role(name) => {
                    let role = bytes.and_then(|bytes| role_from_bytes(&name, bytes));
                    self.written_roles.insert(name, role);
                }
            }
        }
    }

    /// The live grants that hold `power`, by name.
    fn holders(
        &self,
        power: Power,
        capabilities: &PowerCapabilities,
        now: u64,
        read_role: &mut dyn FnMut(&str) -> Option<Role>,
    ) -> Vec<String> {
        let wanted = capabilities.of(power);
        let mut holders = Vec::new();
        for (name, grant) in &self.grants {
            let Some(grant) = grant else { continue };
            if self.revoked.contains(&grant.source_file_hash) || !live(grant, now) {
                continue;
            }
            let mut held: Vec<String> = grant
                .content
                .capabilities
                .iter()
                .filter(|capability| {
                    capability.scope == GrantScope::Any && capability.resources.is_none()
                })
                .map(|capability| capability.name.clone())
                .collect();
            for role_name in &grant.content.roles {
                if let Some(role) = self.role(role_name, read_role) {
                    held.extend(
                        role.capabilities
                            .iter()
                            .filter(|capability| capability.scope == GrantScope::Any)
                            .map(|capability| capability.name.clone()),
                    );
                }
            }
            if held
                .iter()
                .any(|held| wanted.iter().any(|wanted| cap_matches(held, wanted)))
            {
                holders.push(name.clone());
            }
        }
        holders
    }

    /// Role `name` as the acts leave it: a node-space role file they write
    /// is read from its bytes, any other from the node.
    fn role(&self, name: &str, read_role: &mut dyn FnMut(&str) -> Option<Role>) -> Option<Role> {
        match self
            .written_roles
            .iter()
            .find(|(file, _)| Path::new(file).file_stem().is_some_and(|stem| stem == name))
        {
            Some((_, written)) => written.clone(),
            None => read_role(name),
        }
    }
}

/// Each power that had a live holder in `before` and has none in `after`,
/// with the grants that held it.
fn emptied(
    before: &Holdings,
    after: &Holdings,
    capabilities: &PowerCapabilities,
    now: u64,
    read_role: &mut dyn FnMut(&str) -> Option<Role>,
) -> Vec<(Power, Vec<String>)> {
    Power::ALL
        .into_iter()
        .filter_map(|power| {
            let had = before.holders(power, capabilities, now, read_role);
            (!had.is_empty()
                && after
                    .holders(power, capabilities, now, read_role)
                    .is_empty())
            .then_some((power, had))
        })
        .collect()
}

/// Whether `grant` can hold a power at `now`: no recorded end, not past its
/// expiry, and not self-enrolled.
fn live(grant: &VerifiedAuthorizedKeyGrant, now: u64) -> bool {
    grant.ends_at.is_none()
        && grant.ensure_unexpired(now).is_ok()
        && grant.issued.kind != IssueKind::Enrolled
}

/// Whether any of `acts` could take a power from a grant: a write the check
/// reads, other than a new grant file, which only adds.
fn touches_authority(app_root: &Path, auth_dir: &Path, writes: &[&FileWrite]) -> bool {
    writes
        .iter()
        .any(|write| match touch(app_root, auth_dir, &write.target) {
            None => false,
            Some(Touch::Grant(_)) => {
                !(matches!(write.change, Change::Put(_)) && write.replaces.is_none())
            }
            Some(Touch::Revocation(_) | Touch::Role(_)) => true,
        })
}

/// Refuse the writes of acts if, applied in order, they would leave a power with no live
/// holder that had one before them.
pub(super) fn judge(
    app_root: &Path,
    auth_dir: &Path,
    node: &NodeIdentity,
    now: u64,
    writes: &[&FileWrite],
) -> Result<(), ActRefusal> {
    let auth_dir = auth_dir.to_path_buf();
    if !touches_authority(app_root, &auth_dir, writes) {
        return Ok(());
    }
    let before = read_holdings(&auth_dir, node)?;
    if !before
        .grants
        .values()
        .flatten()
        .any(|grant| live(grant, now))
    {
        // No live grant holds anything before the act, so it can take no
        // power from one.
        return Ok(());
    }
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| anyhow::anyhow!("load the node signer registry: {error}"))?;
    let sources = crate::offline_admission::OfflineRoles::load(app_root, node, trust);
    let capabilities = PowerCapabilities::read(&sources).map_err(|error| {
        ActRefusal::Failed(anyhow::anyhow!(
            "the capabilities that carry the node's powers could not be read: {error}"
        ))
    })?;
    let mut after = read_holdings(&auth_dir, node)?;
    after.apply(app_root, &auth_dir, node, writes);
    // A role that does not read holds nothing.
    let mut roles: BTreeMap<String, Option<Role>> = BTreeMap::new();
    let mut read_role = |name: &str| {
        roles
            .entry(name.to_owned())
            .or_insert_with(|| sources.try_read(name).ok())
            .clone()
    };
    let emptied = emptied(&before, &after, &capabilities, now, &mut read_role);
    if emptied.is_empty() {
        return Ok(());
    }
    let changed = writes
        .iter()
        .filter(|write| touch(app_root, &auth_dir, &write.target).is_some())
        .map(|write| write.target.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let names = emptied
        .iter()
        .map(|(power, had)| format!("{} (held now by {})", power.as_str(), had.join(", ")))
        .collect::<Vec<_>>()
        .join("; ");
    if let Err(error) = AuthorityChangePolicy::load_offline(app_root, node) {
        return Err(ActRefusal::Refused {
            code: POLICY_UNAVAILABLE_CODE,
            detail: format!(
                "the act would leave no live grant holding {names}, and the node's authority_change policy does not load, so whether the node may be sealed cannot be read: {error:#}"
            ),
        });
    }
    Err(ActRefusal::Refused {
        code: LAST_HOLDER_CODE,
        detail: format!("the act would leave no live grant holding {names}; it changes {changed}"),
    })
}

#[cfg(test)]
#[path = "last_holder_tests.rs"]
mod tests;
