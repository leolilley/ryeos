//! The last-holder check: no act leaves the node without a live grant able
//! to issue grants, or without one able to change roles, when one held that
//! power before it.
//!
//! A power is held by a grant that, with each role it names read as the act
//! leaves it, holds at scope any, unnarrowed, a capability that reaches one
//! an operation that makes the power's acts requires (role change only by an
//! entry naming its scope exactly): each service in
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

/// The refusal of an act the check cannot judge, because what it reads (the
/// node's signer registry, the service items that carry a power, a grant
/// file or a role a grant names) did not read. A read error is never judged
/// as content: it is not [`LAST_HOLDER_CODE`].
pub const HOLDERS_UNAVAILABLE_CODE: &str = "authority_holders_unavailable";

/// The refusal of an act that asks to seal the node on a node whose policy
/// does not allow it.
pub const SEAL_NOT_ALLOWED_CODE: &str = "authority_seal_not_allowed";

/// The refusal of an act that asks to seal the node but leaves every power
/// with a live holder, so no seal would be recorded on an act that sealed
/// nothing.
pub const SEAL_NOT_NEEDED_CODE: &str = "authority_seal_not_needed";

/// The field an act's entry carries, `true`, when the act asks to seal.
pub const SEAL_FIELD: &str = "seal";

/// The field the applier adds to a sealing act's entry: the powers it left
/// with no holder.
pub const SEALED_FIELD: &str = "sealed";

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

    /// Whether the entry `held` holds the capability `wanted` for this power.
    /// Role change is held only by an entry naming it exactly: a wildcard
    /// would void the conditions the first holder's entry carries (kept, from
    /// this node's own machine), so it never reaches the power.
    fn met_by(self, held: &str, wanted: &str) -> bool {
        match self {
            Power::IssueGrants => cap_matches(held, wanted),
            Power::ChangeRoles => held == wanted,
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
    /// Grant files that did not read, by name, with why: whether they hold a
    /// power is not known.
    unreadable: BTreeMap<String, String>,
    /// Digests of the grants the revocation ledger names.
    revoked: BTreeSet<String>,
    /// Node-space roles the acts write, by name; none: removed or unreadable.
    written_roles: BTreeMap<String, Option<Role>>,
    /// Roles the acts write whose file on disk is not the one the log's head
    /// records, by name less its extension: the disk already holds the edit
    /// (a stopped node's sign-edit and start), so what the role gave before
    /// is not on disk to read.
    unrecorded_roles: BTreeSet<String>,
    /// Why a written role's file or its record did not read: whether the
    /// disk holds the edit is not known.
    role_record_failures: Vec<String>,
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
    let mut unreadable = BTreeMap::new();
    let inspections =
        crate::identity::inspect_authorized_keys(auth_dir, node).map_err(|error| {
            unavailable(format!(
                "the grant directory {} did not read: {error:#}",
                auth_dir.display()
            ))
        })?;
    for inspection in inspections {
        let grant = match inspection.state {
            GrantFileState::Current(grant) => Some(*grant),
            // A retired schema or class, or a revoked grant: it holds nothing.
            GrantFileState::Stale(_) => None,
            GrantFileState::Invalid(cause) => {
                unreadable.insert(inspection.name.clone(), cause);
                None
            }
        };
        grants.insert(inspection.name, grant);
    }
    // A revoked grant reads as stale above; the ledger is read again only
    // for what the acts add to it.
    Ok(Holdings {
        grants,
        unreadable,
        revoked: BTreeSet::new(),
        written_roles: BTreeMap::new(),
        unrecorded_roles: BTreeSet::new(),
        role_record_failures: Vec::new(),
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
                    self.unreadable.remove(&name);
                    self.grants.insert(name, grant);
                }
                Touch::Revocation(digest) => {
                    if bytes.is_some() {
                        self.revoked.insert(digest);
                    }
                }
                Touch::Role(name) => {
                    match on_disk_as_recorded(app_root, node, &write.target) {
                        Ok(true) => {}
                        Ok(false) => {
                            if let Some(stem) = Path::new(&name).file_stem() {
                                self.unrecorded_roles
                                    .insert(stem.to_string_lossy().into_owned());
                            }
                        }
                        Err(cause) => self.role_record_failures.push(cause),
                    }
                    let role = bytes.and_then(|bytes| role_from_bytes(&name, bytes));
                    self.written_roles.insert(name, role);
                }
            }
        }
    }

    /// The live grants that hold `power`, and those whose standing did not
    /// read (a grant file, or a role a grant names), by name with why.
    fn holders(
        &self,
        power: Power,
        capabilities: &PowerCapabilities,
        now: u64,
        read_role: &mut dyn FnMut(&str) -> RoleRead,
    ) -> Standing {
        let wanted = capabilities.of(power);
        let mut standing = Standing {
            holders: Vec::new(),
            unknown: self
                .unreadable
                .iter()
                .map(|(name, cause)| (name.clone(), cause.clone()))
                .collect(),
        };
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
            let mut unread = None;
            for role_name in &grant.content.roles {
                match self.role(role_name, read_role) {
                    RoleRead::Role(role) => held.extend(
                        role.capabilities
                            .iter()
                            .filter(|capability| capability.scope == GrantScope::Any)
                            .map(|capability| capability.name.clone()),
                    ),
                    RoleRead::Absent => {}
                    RoleRead::Failed(cause) => {
                        unread.get_or_insert(format!("its role `{role_name}`: {cause}"));
                    }
                }
            }
            if held
                .iter()
                .any(|held| wanted.iter().any(|wanted| power.met_by(held, wanted)))
            {
                standing.holders.push(name.clone());
            } else if let Some(cause) = unread {
                standing.unknown.push((name.clone(), cause));
            }
        }
        standing
    }

    /// The live grants that name any of `roles`.
    fn naming(&self, roles: &BTreeSet<String>, now: u64) -> Vec<String> {
        if roles.is_empty() {
            return Vec::new();
        }
        self.grants
            .iter()
            .filter_map(|(name, grant)| {
                let grant = grant.as_ref()?;
                (!self.revoked.contains(&grant.source_file_hash)
                    && live(grant, now)
                    && grant.content.roles.iter().any(|role| roles.contains(role)))
                .then(|| name.clone())
            })
            .collect()
    }

    /// Role `name` as the acts leave it: a node-space role file they write
    /// is read from its bytes (one that does not parse holds nothing), any
    /// other from the node.
    fn role(&self, name: &str, read_role: &mut dyn FnMut(&str) -> RoleRead) -> RoleRead {
        match self
            .written_roles
            .iter()
            .find(|(file, _)| Path::new(file).file_stem().is_some_and(|stem| stem == name))
        {
            Some((_, Some(written))) => RoleRead::Role(written.clone()),
            Some((_, None)) => RoleRead::Absent,
            None => read_role(name),
        }
    }
}

/// A role as the check reads it.
#[derive(Debug, Clone)]
enum RoleRead {
    Role(Role),
    /// No such role: it holds nothing.
    Absent,
    /// The role did not read; what it holds is not known.
    Failed(String),
}

/// Who holds a power, as far as the check can read.
#[derive(Debug, Default)]
struct Standing {
    holders: Vec<String>,
    /// Grants whose standing did not read, with why.
    unknown: Vec<(String, String)>,
}

/// What the acts do to one power.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// It had a live holder and has none after.
    Emptied(Vec<String>),
    /// Whether it keeps a holder turns on grants that did not read.
    Unknown(Vec<(String, String)>),
}

/// What the acts do to each power that had a known live holder before them
/// and has none after: emptied, or unknown where a grant left standing did
/// not read. A grant that does not read is not honoured at the gate, so it
/// holds nothing live; taking one away takes no power.
fn outcomes(
    before: &Holdings,
    after: &Holdings,
    capabilities: &PowerCapabilities,
    now: u64,
    read_role: &mut dyn FnMut(&str) -> RoleRead,
) -> Vec<(Power, Outcome)> {
    Power::ALL
        .into_iter()
        .filter_map(|power| {
            let mut had = before.holders(power, capabilities, now, read_role);
            // A role the acts write is read before them as it is on disk. Where
            // that is not the file the log records, it is the edit itself, and
            // what the role gave is not known. A live grant naming it is
            // counted as a holder before, so an edit cannot take a power from
            // the last grants that held it through the edited role unseen. The
            // log keeps a role's digest and not its text, so this counts such
            // a grant for every power, also one the role never gave: an edit
            // may be refused, or record as sealed, a power that was already
            // without a holder. A live node's role file is the recorded one,
            // so its before is read and none of this applies.
            for name in before.naming(&after.unrecorded_roles, now) {
                if !had.holders.contains(&name) {
                    had.holders.push(name);
                }
            }
            if had.holders.is_empty() {
                return None;
            }
            let has = after.holders(power, capabilities, now, read_role);
            if !has.holders.is_empty() {
                return None;
            }
            let outcome = if has.unknown.is_empty() {
                Outcome::Emptied(had.holders)
            } else {
                Outcome::Unknown(has.unknown)
            };
            Some((power, outcome))
        })
        .collect()
}

fn unavailable(detail: String) -> ActRefusal {
    ActRefusal::Refused {
        code: HOLDERS_UNAVAILABLE_CODE,
        detail,
    }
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

/// Whether the role file at `target` (relative to `app_root`) is on disk as
/// the log's head records it: both absent, or the same digest. A file or a
/// record that does not read is an error, not a difference.
fn on_disk_as_recorded(
    app_root: &Path,
    node: &NodeIdentity,
    target: &Path,
) -> Result<bool, String> {
    use ryeos_engine::role_source::NodeRoleRecord as _;
    let full = app_root.join(target);
    let disk = match std::fs::read(&full) {
        Ok(bytes) => Some(lillux::sha256_hex(&bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("{}: {error}", full.display())),
    };
    let record = crate::authority_log::node_roles::LoggedNodeRoles::new(
        app_root,
        node.verifying_key().clone(),
    );
    let recorded = record
        .recorded(&full)
        .map_err(|error| format!("the log's record of {}: {error:?}", target.display()))?;
    Ok(recorded == disk)
}

/// Whether the acts only add: they write no role and no revocation, and
/// each grant they write was not live before, or stays live with all its
/// roles and capabilities and no condition it did not have. Holding a power
/// only grows with those, so such acts take none.
fn only_adds(
    before: &Holdings,
    after: &Holdings,
    app_root: &Path,
    auth_dir: &Path,
    writes: &[&FileWrite],
    now: u64,
) -> bool {
    writes
        .iter()
        .all(|write| match touch(app_root, auth_dir, &write.target) {
            None => true,
            Some(Touch::Revocation(_) | Touch::Role(_)) => false,
            Some(Touch::Grant(name)) => {
                if before.unreadable.contains_key(&name) {
                    return false;
                }
                let Some(was) = before.grants.get(&name).and_then(Option::as_ref) else {
                    return true;
                };
                if !live(was, now) {
                    return true;
                }
                let Some(is) = after.grants.get(&name).and_then(Option::as_ref) else {
                    return false;
                };
                live(is, now)
                    && is.public_key == was.public_key
                    && was
                        .content
                        .roles
                        .iter()
                        .all(|role| is.content.roles.contains(role))
                    && was
                        .content
                        .capabilities
                        .iter()
                        .all(|capability| is.content.capabilities.contains(capability))
                    && is
                        .content
                        .conditions
                        .iter()
                        .all(|condition| was.content.conditions.contains(condition))
            }
        })
}

/// Judge the writes of acts, applied in order: refuse them if they would
/// leave a power with no live holder that had one, unless `seal` asks for
/// exactly that on a node whose policy allows it. Returns the powers a
/// sealing act leaves with no holder, for its entry to record; an act that
/// does not seal returns none.
pub(super) fn judge(
    app_root: &Path,
    auth_dir: &Path,
    node: &NodeIdentity,
    now: u64,
    writes: &[&FileWrite],
    seal: bool,
) -> Result<Vec<Power>, ActRefusal> {
    let not_needed = || {
        Err(ActRefusal::Refused {
            code: SEAL_NOT_NEEDED_CODE,
            detail: "the act asks to seal the node, but it leaves every power with a live holder, so there is nothing to seal".to_owned(),
        })
    };
    let nothing = |seal: bool| if seal { not_needed() } else { Ok(Vec::new()) };
    if !touches_authority(app_root, auth_dir, writes) {
        return nothing(seal);
    }
    let before = read_holdings(auth_dir, node)?;
    if !before
        .grants
        .values()
        .flatten()
        .any(|grant| live(grant, now))
    {
        // No live grant holds anything before the act, so it can take no
        // power from one.
        return nothing(seal);
    }
    let mut after = read_holdings(auth_dir, node)?;
    after.apply(app_root, auth_dir, node, writes);
    if let Some(cause) = after.role_record_failures.first() {
        return Err(unavailable(format!(
            "a role file the act writes, or its record in the authority log, did not read: {cause}"
        )));
    }
    if only_adds(&before, &after, app_root, auth_dir, writes, now) {
        // Each grant the acts write keeps all it gave, so no power can go;
        // the registry and the service items need not read for that.
        return nothing(seal);
    }
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root).map_err(|error| {
        unavailable(format!("the node's signer registry did not read: {error}"))
    })?;
    let sources = crate::offline_admission::OfflineRoles::load(app_root, node, trust);
    let capabilities = PowerCapabilities::read(&sources).map_err(|error| {
        unavailable(format!(
            "the service items that carry the node's powers did not read: {error}"
        ))
    })?;
    let mut roles: BTreeMap<String, RoleRead> = BTreeMap::new();
    let mut read_role = |name: &str| {
        roles
            .entry(name.to_owned())
            .or_insert_with(|| match sources.try_read(name) {
                Ok(role) => RoleRead::Role(role),
                Err((code, _)) if code == "role_unknown" => RoleRead::Absent,
                Err((code, cause)) => RoleRead::Failed(format!("{code}: {cause}")),
            })
            .clone()
    };
    let outcomes = outcomes(&before, &after, &capabilities, now, &mut read_role);
    let unknown: Vec<String> = outcomes
        .iter()
        .filter_map(|(power, outcome)| match outcome {
            Outcome::Unknown(grants) => Some(format!(
                "{}: {}",
                power.as_str(),
                grants
                    .iter()
                    .map(|(name, cause)| format!("{name} ({cause})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            Outcome::Emptied(_) => None,
        })
        .collect();
    if !unknown.is_empty() {
        return Err(unavailable(format!(
            "whether the act leaves a live grant holding each power turns on grants whose standing did not read: {}",
            unknown.join("; ")
        )));
    }
    let emptied: Vec<(Power, Vec<String>)> = outcomes
        .into_iter()
        .filter_map(|(power, outcome)| match outcome {
            Outcome::Emptied(had) => Some((power, had)),
            Outcome::Unknown(_) => None,
        })
        .collect();
    if emptied.is_empty() {
        return nothing(seal);
    }
    let changed = writes
        .iter()
        .filter(|write| touch(app_root, auth_dir, &write.target).is_some())
        .map(|write| write.target.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let names = emptied
        .iter()
        .map(|(power, had)| format!("{} (held now by {})", power.as_str(), had.join(", ")))
        .collect::<Vec<_>>()
        .join("; ");
    let policy = AuthorityChangePolicy::load_offline(app_root, node).map_err(|error| {
        ActRefusal::Refused {
            code: POLICY_UNAVAILABLE_CODE,
            detail: format!(
                "the act would leave no live grant holding {names}, and the node's authority_change policy does not load, so whether the node may be sealed cannot be read: {error:#}"
            ),
        }
    })?;
    if !seal {
        return Err(ActRefusal::Refused {
            code: LAST_HOLDER_CODE,
            detail: format!(
                "the act would leave no live grant holding {names}; it changes {changed}"
            ),
        });
    }
    if !policy.node_may_be_sealed {
        return Err(ActRefusal::Refused {
            code: SEAL_NOT_ALLOWED_CODE,
            detail: format!(
                "the act asks to seal the node, leaving no live grant holding {names}, but the node's authority_change policy states node_may_be_sealed: false"
            ),
        });
    }
    Ok(emptied.into_iter().map(|(power, _)| power).collect())
}

#[cfg(test)]
#[path = "last_holder_tests.rs"]
mod tests;
