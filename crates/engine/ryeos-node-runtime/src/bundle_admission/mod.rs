//! Which of an installed bundle's command items the node admitted.
//!
//! A bundle's command items register commands. An install admits them by
//! writing one node-signed record per bundle through the act applier: it
//! lists each admitted command item by its name and the digest of its exact
//! signed bytes, and names the identity that installed it. The loader
//! registers a command item only when a record names its digest, so a
//! command placed by hand, or swapped for another file after the install,
//! is refused when the node loads.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

mod roles;
mod scan;
mod schedules;
pub use roles::{
    BUNDLE_ROLES_DIR, ROLE_CHANGE_NOT_AUTHORIZED, ROLES_FIELD, RoleChange, RoleChangeKind,
    judge_role_changes, role_change_capability, role_changes, role_files,
};
pub use scan::{
    BundleNotAdmitted, INSTALLER_GRANT_UNAVAILABLE, Scan, scan_installed_bundles,
    unavailable_repair,
};
pub use schedules::{
    SCHEDULES_DIR, SCHEDULES_FIELD, ScheduleSource, schedule_source_relative_path,
};

use anyhow::{Context as _, Result};
use lillux::crypto::PublicKey;
use serde::{Deserialize, Serialize};

use crate::act_applier::{Act, ActRefusal, Admission, Applier, FileWrite};
use crate::authority_log::Envelope;
use crate::grant_body::PrincipalId;
pub use ryeos_runtime::CommandRegistrationPolicy;
use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, Scope, Target};

/// The act kind an install's admission record is written under.
pub const BUNDLE_INSTALL_KIND: &str = "bundle_install";

/// Where the admission records live under the app root.
pub const ADMISSIONS_DIR: &str = ".ryeos/node/bundle-admissions";

/// A record is a short list; anything larger is not one.
const RECORD_MAX_BYTES: u64 = 4 * 1024 * 1024;

const COMMENT_PREFIX: &str = "#";

/// Where a bundle's command items sit under its root.
const COMMANDS_DIR: &str = ".ryeos/node/commands";

/// One admitted command item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedCommand {
    /// The item's path under the bundle's command directory.
    pub item: String,
    /// The digest of the item's exact signed bytes.
    pub digest: String,
}

/// What an install admitted for one bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionRecord {
    pub schema: u32,
    pub bundle: String,
    /// The identity that installed the bundle.
    pub installer: String,
    pub commands: Vec<AdmittedCommand>,
}

/// The record file's path under `app_root`, relative to it.
pub fn record_relative_path(bundle: &str) -> PathBuf {
    PathBuf::from(ADMISSIONS_DIR).join(format!("{bundle}.json"))
}

/// The command items under a bundle root, each with the digest of its bytes,
/// sorted by item path.
pub fn command_items(bundle_root: &Path) -> Result<Vec<AdmittedCommand>> {
    let root = bundle_root.join(COMMANDS_DIR);
    let mut found = Vec::new();
    collect(&root, &root, &mut found)?;
    found.sort_by(|a, b| a.item.cmp(&b.item));
    Ok(found)
}

fn collect(root: &Path, directory: &Path, found: &mut Vec<AdmittedCommand>) -> Result<()> {
    let read = match std::fs::read_dir(directory) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", directory.display()));
        }
    };
    for entry in read {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(root, &path, found)?;
        } else if kind.is_file()
            && path
                .extension()
                .is_some_and(|ext| ext == "yaml" || ext == "yml")
        {
            let bytes = std::fs::read(&path)
                .with_context(|| format!("read command item {}", path.display()))?;
            let item = path
                .strip_prefix(root)
                .with_context(|| format!("{} is not under {}", path.display(), root.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            found.push(AdmittedCommand {
                item,
                digest: lillux::cas::sha256_hex(&bytes),
            });
        }
    }
    Ok(())
}

/// The digests of the command items `app_root`'s record for `bundle` admits.
/// No record admits nothing. A record that is unreadable, was not signed by
/// `node_key`, or names another bundle also admits nothing.
pub fn admitted_digests(app_root: &Path, bundle: &str, node_key: &PublicKey) -> BTreeSet<String> {
    read_record(app_root, bundle, node_key)
        .map(|record| {
            record
                .commands
                .into_iter()
                .map(|command| command.digest)
                .collect()
        })
        .unwrap_or_default()
}

/// The verified record for `bundle`, or why there is none.
pub fn read_record(app_root: &Path, bundle: &str, node_key: &PublicKey) -> Result<AdmissionRecord> {
    let path = app_root.join(record_relative_path(bundle));
    let bytes = lillux::read_regular_file_bounded_no_follow(&path, RECORD_MAX_BYTES)
        .with_context(|| format!("read {}", path.display()))?;
    let text = std::str::from_utf8(&bytes).context("admission record is not text")?;
    let body = lillux::signature::verified_leading_body(
        lillux::signature::envelope::LineDomain::Item,
        text,
        COMMENT_PREFIX,
        None,
        node_key,
        &lillux::signature::compute_fingerprint(node_key),
    )
    .context("admission record is not signed by this node")?;
    let record: AdmissionRecord =
        serde_json::from_str(body).context("admission record does not parse")?;
    anyhow::ensure!(
        record.bundle == bundle,
        "admission record names bundle `{}`, not `{bundle}`",
        record.bundle
    );
    Ok(record)
}

/// Whether `bundle`'s record under `app_root` lists exactly the command items
/// the bundle at `bundle_root` carries now.
pub fn record_is_current(
    app_root: &Path,
    bundle: &str,
    bundle_root: &Path,
    node_key: &PublicKey,
) -> Result<bool> {
    let current = read_record(app_root, bundle, node_key)
        .ok()
        .map(|record| record.commands);
    Ok(current == Some(command_items(bundle_root)?))
}

/// What an init does about one installed bundle's commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionStatus {
    /// The bundle carries no command item, so there is nothing to admit.
    NoCommands,
    /// The bundle's record lists exactly its command items.
    Current,
    /// The record is missing or lists other items, and the installer holds
    /// every capability the commands' claims need: an init admits it.
    WouldAdmit,
    /// The record is missing or lists other items, and the installer lacks a
    /// capability a command needs: no init admits it. Carries the refusal.
    CapabilityMissing(String),
}

/// The one test init and the upgrade plan share to decide what happens to
/// `bundle`'s commands when `installer` installs it.
pub fn admission_status(
    policy: &CommandRegistrationPolicy,
    installer: &Installer,
    app_root: &Path,
    bundle: &str,
    bundle_root: &Path,
    node_key: &PublicKey,
) -> Result<AdmissionStatus> {
    if command_items(bundle_root)?.is_empty() {
        return Ok(AdmissionStatus::NoCommands);
    }
    if record_is_current(app_root, bundle, bundle_root, node_key)? {
        return Ok(AdmissionStatus::Current);
    }
    Ok(match judge_installer(policy, installer, bundle_root) {
        Ok(_) => AdmissionStatus::WouldAdmit,
        Err(refusal) => AdmissionStatus::CapabilityMissing(refusal.to_string()),
    })
}

/// Who installs a bundle: the identity the act is logged under and what the
/// node holds for it.
#[derive(Debug, Clone)]
pub struct Installer {
    pub identity: PrincipalId,
    pub grant: CallerGrant,
}

/// The installer acting through the key `key`: the identity it speaks for and
/// what the node holds for its grant now, roles and conditions included.
/// `local_socket` is whether the install arrives on this node's own machine.
pub fn installer_for_key(
    app_root: &Path,
    node: &crate::identity::NodeIdentity,
    key: &str,
    local_socket: bool,
) -> Result<Installer> {
    match installer_if_granted(app_root, node, key, local_socket)? {
        InstallerGrant::Held(installer) => Ok(installer),
        InstallerGrant::Unavailable { reason, .. } => Err(anyhow::anyhow!(reason)),
    }
}

/// What the node holds for a key that would install: its grant, or the
/// reason it holds none now (absent, lapsed or revoked).
#[derive(Debug)]
pub enum InstallerGrant {
    Held(Installer),
    Unavailable { why: Unavailability, reason: String },
}

/// Why the node holds no usable grant for a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailability {
    Absent,
    Lapsed,
    Revoked,
}

/// Like [`installer_for_key`], but a key whose grant is absent, lapsed or
/// revoked is [`InstallerGrant::Unavailable`] rather than an error, for a
/// caller that reports it instead of stopping. A grant that is corrupt or
/// does not verify still fails.
pub fn installer_if_granted(
    app_root: &Path,
    node: &crate::identity::NodeIdentity,
    key: &str,
    local_socket: bool,
) -> Result<InstallerGrant> {
    let keys_dir =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).authorized_keys_dir();
    let grant = match crate::identity::load_verified_authorized_key(key, &keys_dir, node) {
        Ok(Some(grant)) => grant,
        Ok(None) => {
            return Ok(InstallerGrant::Unavailable {
                why: Unavailability::Absent,
                reason: format!("{key} holds no grant on this node"),
            });
        }
        Err(error) => {
            use crate::identity::AuthorizedKeyError;
            let why = match error.downcast_ref::<AuthorizedKeyError>() {
                Some(AuthorizedKeyError::Expired { .. }) => Unavailability::Lapsed,
                Some(AuthorizedKeyError::Revoked { .. }) => Unavailability::Revoked,
                _ => return Err(error),
            };
            return Ok(InstallerGrant::Unavailable {
                why,
                reason: error.to_string(),
            });
        }
    };
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| anyhow::anyhow!("load the node signer registry: {error}"))?;
    let identity = crate::identity::identity_of_key(&trust, key)?;
    let caller = crate::offline_admission::signer_caller_grant(
        app_root,
        &keys_dir,
        node,
        lillux::time::unix_secs_now(),
        &grant,
        local_socket,
    )
    .map_err(|refusal| anyhow::anyhow!("judge the installer's grant: {refusal:?}"))?;
    Ok(InstallerGrant::Held(Installer {
        identity,
        grant: caller,
    }))
}

/// The key the node's first run named as its operator, from the operator
/// genesis file.
pub fn first_holder_key(app_root: &Path) -> Result<String> {
    let path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_genesis_path();
    let bytes = lillux::read_regular_file_bounded_no_follow(&path, RECORD_MAX_BYTES)
        .with_context(|| format!("read {}", path.display()))?;
    let genesis: serde_json::Value =
        serde_json::from_slice(&bytes).context("operator genesis does not parse")?;
    genesis
        .get("operator_fingerprint")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .context("operator genesis names no operator_fingerprint")
}

/// The typed refusal of a bundle one of whose commands needs a capability the
/// installer does not hold at scope any.
pub const CAPABILITY_MISSING: &str = "bundle_command_capability_missing";

/// The capabilities the commands of the bundle at `bundle_root` need, each
/// with the command item that needs it, by the policy's claim rules.
fn required_by_items(
    policy: &CommandRegistrationPolicy,
    bundle_root: &Path,
) -> Result<Vec<(String, Vec<String>)>> {
    let mut needed = Vec::new();
    for command in command_items(bundle_root)? {
        let path = bundle_root.join(COMMANDS_DIR).join(&command.item);
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("read command item {}", path.display()))?;
        let body: serde_json::Value =
            serde_yaml::from_str(&crate::node_config_source::strip_signature(&text))
                .with_context(|| format!("parse command item `{}`", command.item))?;
        let record: ryeos_runtime::CommandDef = serde_json::from_value(body)
            .with_context(|| format!("parse command item `{}`", command.item))?;
        needed.push((
            command.item,
            ryeos_runtime::required_registration_caps(&record, policy),
        ));
    }
    Ok(needed)
}

/// Judge `installer` by the one check, at scope any, for every capability
/// the commands of the bundle at `bundle_root` need. The first one the
/// installer lacks is refused, naming the capability and the command item.
/// Returns the capabilities the install was judged against.
pub fn judge_installer(
    policy: &CommandRegistrationPolicy,
    installer: &Installer,
    bundle_root: &Path,
) -> Result<Vec<String>, ActRefusal> {
    let mut judged = std::collections::BTreeSet::new();
    for (item, caps) in required_by_items(policy, bundle_root)? {
        for cap in caps {
            let checked = Authorizer::new().check(
                &installer.grant,
                &AuthorizationPolicy::require(&cap),
                &Target::undeclared(),
            );
            let why = match &checked {
                Ok(proof) if proof.scope_of(&cap) == Some(&Scope::Any) => None,
                Ok(proof) => Some(format!(
                    "held only at scope {}",
                    proof.scope_of(&cap).map_or("none", Scope::label)
                )),
                Err(refusal) => Some(refusal.to_string()),
            };
            if let Some(why) = why {
                return Err(ActRefusal::Refused {
                    code: CAPABILITY_MISSING,
                    detail: format!(
                        "command item `{item}` needs `{cap}` at scope any, which the installer \
                         {} does not hold ({why})",
                        installer.identity
                    ),
                });
            }
            judged.insert(cap);
        }
    }
    Ok(judged.into_iter().collect())
}

/// The act that admits every command item `bundle_root` carries for
/// `bundle`, as installed by `installer`; `capabilities` are the ones the
/// install was judged against, kept in the log entry.
pub fn admission_act(
    app_root: &Path,
    node_key: &lillux::crypto::Ed25519SigningKey,
    bundle: &str,
    bundle_root: &Path,
    installer: PrincipalId,
    capabilities: &[String],
) -> Result<Act> {
    let commands = command_items(bundle_root)?;
    let record = AdmissionRecord {
        schema: 1,
        bundle: bundle.to_owned(),
        installer: installer.to_string(),
        commands: commands.clone(),
    };
    let body = serde_json::to_string_pretty(&record).context("serialize admission record")?;
    let signed = lillux::signature::sign_content(&body, node_key, COMMENT_PREFIX, None);
    let relative = record_relative_path(bundle);
    let replaces = std::fs::read(app_root.join(&relative))
        .ok()
        .map(|bytes| lillux::cas::sha256_hex(&bytes));
    Ok(Act {
        kind: BUNDLE_INSTALL_KIND.to_owned(),
        actor: installer,
        subject: None,
        act: serde_json::json!({
            "bundle": bundle,
            "commands": commands,
            "capabilities": capabilities,
        }),
        writes: vec![FileWrite::put(relative, signed.into_bytes(), replaces)],
    })
}

/// Admit the command items of `bundle`, just installed at `bundle_root`, by
/// writing its admission record as the act of `installer`. A bundle with a
/// command whose claim needs a capability the installer does not hold is
/// refused with [`CAPABILITY_MISSING`] and nothing is written. `roles` are
/// the role files the install changed, as [`role_changes`] computed them on
/// the install's own copy: they are judged by [`judge_role_changes`] and,
/// when there are any, logged in the act's [`ROLES_FIELD`]. `schedules` are
/// the schedule sources the install registers, already judged: the act
/// writes each, lists their ids in [`SCHEDULES_FIELD`], and publishes them
/// with the record, all or none.
pub fn admit_installed_bundle(
    applier: &Applier<'_>,
    admission: Admission<'_>,
    installer: &Installer,
    policy: &CommandRegistrationPolicy,
    bundle: &str,
    bundle_root: &Path,
    roles: &[RoleChange],
    schedules: &[ScheduleSource],
) -> Result<Envelope, ActRefusal> {
    admit_installed_bundle_noting(
        applier,
        admission,
        installer,
        policy,
        bundle,
        bundle_root,
        roles,
        schedules,
        None,
    )
}

/// [`admit_installed_bundle`] with `note`, an object whose fields are added
/// to the logged act, so the log says how the bundle came to be judged.
#[allow(clippy::too_many_arguments)]
pub fn admit_installed_bundle_noting(
    applier: &Applier<'_>,
    admission: Admission<'_>,
    installer: &Installer,
    policy: &CommandRegistrationPolicy,
    bundle: &str,
    bundle_root: &Path,
    roles: &[RoleChange],
    schedules: &[ScheduleSource],
    note: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Result<Envelope, ActRefusal> {
    judge_role_changes(installer, roles)?;
    let capabilities = judge_installer(policy, installer, bundle_root)?;
    let mut act = admission_act(
        applier.app_root,
        applier.node_key,
        bundle,
        bundle_root,
        installer.identity.clone(),
        &capabilities,
    )?;
    if let Some(fields) = act.act.as_object_mut() {
        if !roles.is_empty() {
            let listed = serde_json::to_value(roles).map_err(|error| {
                ActRefusal::Failed(anyhow::anyhow!("list role changes: {error}"))
            })?;
            fields.insert(ROLES_FIELD.to_owned(), listed);
        }
        if !schedules.is_empty() {
            let ids: Vec<&str> = schedules
                .iter()
                .map(|schedule| schedule.id.as_str())
                .collect();
            fields.insert(SCHEDULES_FIELD.to_owned(), serde_json::json!(ids));
        }
        // A note adds fields; it never replaces what the act records, such
        // as the roles and schedules above.
        if let Some(note) = note {
            for (key, value) in note {
                fields.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
    }
    // The schedule sources come first: the record's write settles the act.
    let mut writes = schedules::schedule_writes(applier.app_root, schedules)?;
    writes.append(&mut act.writes);
    act.writes = writes;
    applier.apply(admission, act)
}

/// The roles the grant held by `key` names that the installed bundles cannot
/// provide now, each with why; none when the key holds no grant.
pub fn unreadable_installer_roles(
    app_root: &Path,
    node: &crate::identity::NodeIdentity,
    key: &str,
) -> Result<Vec<(String, String)>> {
    let keys_dir =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).authorized_keys_dir();
    let Some(grant) = crate::identity::load_verified_authorized_key(key, &keys_dir, node)
        .ok()
        .flatten()
    else {
        return Ok(Vec::new());
    };
    crate::offline_admission::unreadable_grant_roles(app_root, node, &grant).map_err(|refusal| {
        match refusal {
            crate::offline_admission::OfflineRefusal::Unavailable(cause) => {
                anyhow::anyhow!(cause)
            }
            other => anyhow::anyhow!("read the grant's roles: {other:?}"),
        }
    })
}

#[cfg(test)]
mod tests;
