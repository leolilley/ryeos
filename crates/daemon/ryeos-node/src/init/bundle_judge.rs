//! How init judges and admits the command items of the bundles it installs.
//!
//! A node's bundles are judged by what its first holder's grant holds, and
//! that grant is written by genesis, which needs the bundles that provide
//! its roles. So a first run installs those bundles first, and only while
//! the authority log has no head: it installs them unjudged, writes
//! genesis, then judges every other bundle from its source before it is
//! copied and admits it once it is in place. Once the log has a head, which
//! is every run over an initialized node and a resumed run past genesis,
//! every bundle is judged before its copy.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::act_applier::{ActRefusal, Admission, Applier};
use ryeos_node_runtime::bundle_admission::{
    CommandRegistrationPolicy, Installer, RoleChange, admit_installed_bundle_noting,
    installer_for_key, judge_installer, judge_role_changes, role_changes, scan_installed_bundles,
    unreadable_installer_roles,
};
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::state_lock::StateLock;

/// The bundles of `plan` that provide a role the first run needs installed
/// before genesis: the roles the first grants name and the roles the node's
/// caller-role policy names, with everything those bundles depend on.
pub(super) fn first_phase_bundles(
    plan: &ryeos_bundle::plan::BundlePlan,
    roles: &[String],
) -> BTreeSet<String> {
    let mut first = BTreeSet::new();
    for role in roles {
        let file = format!("node/roles/{role}.yaml");
        for (name, planned) in &plan.bundles {
            let ryeos_bundle::plan::BundleSource::SourceDir(source) = &planned.source else {
                continue;
            };
            let provided = std::fs::symlink_metadata(source.join(ryeos_engine::AI_DIR).join(&file))
                .is_ok_and(|metadata| metadata.is_file());
            if provided {
                first.insert(name.to_string());
                first.extend(planned.dependency_closure.iter().map(|d| d.to_string()));
            }
        }
    }
    first
}

/// The first phase of a repair: `first` and every bundle the node already
/// has registered that the plan also names, each with its dependency closure.
/// The grant's roles are read through every registration at once, so one stale
/// registration (one that still names an old root) leaves them all unreadable
/// until it is reinstalled; leaving it to the later phase would leave the
/// installer holding nothing when the first phase is admitted.
pub(super) fn with_registered_bundles(
    mut first: BTreeSet<String>,
    plan: &ryeos_bundle::plan::BundlePlan,
    registered: &BTreeSet<String>,
) -> BTreeSet<String> {
    for (name, planned) in &plan.bundles {
        if registered.contains(&name.to_string()) {
            first.insert(name.to_string());
            first.extend(planned.dependency_closure.iter().map(|d| d.to_string()));
        }
    }
    first
}

/// Whether the node's authority log holds an entry yet.
pub(super) fn log_has_head(
    app_root: &Path,
    state_lock: &StateLock,
    node_key: &Ed25519SigningKey,
) -> Result<bool> {
    Ok(applier(app_root, state_lock, node_key).head()?.is_some())
}

fn applier<'a>(
    app_root: &'a Path,
    state_lock: &'a StateLock,
    node_key: &'a Ed25519SigningKey,
) -> Applier<'a> {
    Applier {
        authorized_keys_dir: None,
        app_root,
        held: state_lock,
        node_key,
        retention: None,
        now: lillux::time::unix_secs_now(),
    }
}

fn refusal(error: ActRefusal) -> anyhow::Error {
    match error {
        ActRefusal::Failed(error) => error,
        other => anyhow!("{other}"),
    }
}

/// The role files each bundle an init installs changes, computed once per
/// bundle before its copy, against the copy installed then: a first phase
/// installed before genesis has no judge yet, so its changes are kept here and
/// judged when its act is written, as every later bundle's are judged before
/// its copy and again at its act. The act logs the same list.
#[derive(Debug, Default)]
pub(super) struct RoleChanges(
    std::cell::RefCell<std::collections::BTreeMap<String, Vec<RoleChange>>>,
);

impl RoleChanges {
    /// The changes the bundle `name`, about to be copied from `source` over
    /// `installed` (absent for a first install), makes: computed the first
    /// time and kept, so a second read before the copy gives the same list.
    pub(super) fn note(
        &self,
        name: &str,
        installed: &Path,
        source: &Path,
    ) -> Result<Vec<RoleChange>> {
        if let Some(noted) = self.0.borrow().get(name) {
            return Ok(noted.clone());
        }
        let changes = role_changes(installed.is_dir().then_some(installed), source)
            .with_context(|| format!("read the role files of bundle `{name}`"))?;
        self.0.borrow_mut().insert(name.to_owned(), changes.clone());
        Ok(changes)
    }

    fn of(&self, name: &str) -> Vec<RoleChange> {
        self.0.borrow().get(name).cloned().unwrap_or_default()
    }
}

/// What judges and admits a bundle: the first holder's installer, the policy
/// the node will carry and the node's own signing key.
pub(super) struct Judge<'a> {
    app_root: &'a Path,
    state_lock: &'a StateLock,
    node_key: &'a Ed25519SigningKey,
    node: NodeIdentity,
    holder_key: &'a str,
    installer: Installer,
    policy: CommandRegistrationPolicy,
    roles: std::rc::Rc<RoleChanges>,
}

impl<'a> Judge<'a> {
    pub(super) fn new(
        app_root: &'a Path,
        state_lock: &'a StateLock,
        node_key: &'a Ed25519SigningKey,
        node: NodeIdentity,
        holder_key: &'a str,
        policy: CommandRegistrationPolicy,
        roles: std::rc::Rc<RoleChanges>,
    ) -> Result<Self> {
        let installer = installer_for_key(app_root, &node, holder_key, true)
            .context("the first holder's key cannot install bundles")?;
        Ok(Self {
            app_root,
            state_lock,
            node_key,
            node,
            holder_key,
            installer,
            policy,
            roles,
        })
    }

    /// Judge the role files the bundle `name` changes, from `source` over the
    /// copy `installed` now, before anything is copied: any change needs the
    /// role-change capability at scope any.
    pub(super) fn judge_roles(&self, name: &str, installed: &Path, source: &Path) -> Result<()> {
        let changes = self.roles.note(name, installed, source)?;
        judge_role_changes(&self.installer, &changes)
            .map_err(refusal)
            .with_context(|| format!("judge the roles of bundle `{name}`"))
    }

    /// Judge the bundle at `source` before anything is copied: a command
    /// whose claim needs a capability the first holder's grant lacks refuses
    /// the install.
    pub(super) fn judge_source(&self, source: &Path) -> Result<()> {
        judge_installer(&self.policy, &self.installer, source)
            .map(|_| ())
            .map_err(refusal)
    }

    /// Admit the commands of the installed bundles in `names` whose record
    /// does not list them yet, as acts of the first holder's identity. A
    /// bundle the holder's grant cannot admit fails the run.
    pub(super) fn admit(&self, names: &BTreeSet<String>) -> Result<()> {
        self.admit_noting(names, None)
    }

    /// [`Self::admit`], with the fields of `note` added to each logged act. A
    /// note says how the judgement was made, so it is logged for every bundle
    /// of `names` that has commands, one whose record is still current
    /// included.
    pub(super) fn admit_noting(
        &self,
        names: &BTreeSet<String>,
        note: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<()> {
        let scan = scan_installed_bundles(
            self.app_root,
            &self.node,
            &self.node_key.public_key(),
            self.holder_key,
            &self.policy,
            names,
        )?;
        if let Some(left) = scan.not_admitted.first() {
            bail!(
                "{}: bundle `{}`: {} {}",
                left.code,
                left.bundle,
                left.reason,
                left.repair
            );
        }
        let applier = applier(self.app_root, self.state_lock, self.node_key);
        let mut admit: BTreeSet<String> = scan.would_admit.into_iter().collect();
        if note.is_some() {
            admit.extend(scan.current);
        }
        // A bundle that changed a role is logged whether or not it carries a
        // command: the act is where the change is judged and recorded.
        admit.extend(
            names
                .iter()
                .filter(|name| !self.roles.of(name).is_empty())
                .cloned(),
        );
        for name in admit {
            let root = self
                .app_root
                .join(ryeos_engine::AI_DIR)
                .join("bundles")
                .join(&name);
            admit_installed_bundle_noting(
                &applier,
                Admission::Gated,
                &self.installer,
                &self.policy,
                &name,
                &root,
                &self.roles.of(&name),
                &[],
                note,
            )
            .map_err(refusal)
            .with_context(|| format!("admit the commands of bundle `{name}`"))?;
        }
        Ok(())
    }
}

/// The roles the grant held by `holder_key` names that the installed bundles
/// cannot provide, each with why.
pub(super) fn unreadable_roles(
    app_root: &Path,
    node: &NodeIdentity,
    holder_key: &str,
) -> Result<Vec<(String, String)>> {
    unreadable_installer_roles(app_root, node, holder_key)
}

/// What the log records for a bundle admitted after a repair that took the
/// first phase, because the grant's roles could not be read.
pub(super) fn repair_note(
    unreadable: &[(String, String)],
) -> serde_json::Map<String, serde_json::Value> {
    let mut note = serde_json::Map::new();
    note.insert(
        "judged_by".to_owned(),
        serde_json::Value::from("installed_roles_unreadable"),
    );
    note.insert(
        "unreadable_roles".to_owned(),
        serde_json::Value::from(
            unreadable
                .iter()
                .map(|(role, _)| role.clone())
                .collect::<Vec<_>>(),
        ),
    );
    note
}

/// The key that signed a bundle's manifest, read from its signature line
/// without verifying it: a damaged manifest still names who signed it.
fn manifest_signer(bundle_root: &Path) -> Option<String> {
    let text =
        std::fs::read_to_string(bundle_root.join(ryeos_engine::AI_DIR).join("manifest.yaml"))
            .ok()?;
    let first = text.lines().next()?;
    first
        .strip_prefix("# ryeos:signed:")
        .and_then(|rest| rest.rsplit(':').next())
        .map(str::to_owned)
}

/// A repair takes its roles from a source signed by the publisher the
/// installed bundle names. The name is read from the installed manifest's
/// signature line without verifying it, because the damaged manifest cannot
/// verify: the line only narrows the check, since anyone who can edit a file
/// can edit it, and the trust-store check every source passes is what stays.
/// Returns the bundles whose installed manifest names no signer, for which the
/// check was skipped, so the caller can say so.
pub(super) fn require_same_publisher(
    app_root: &Path,
    plan: &ryeos_bundle::plan::BundlePlan,
    names: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let mut skipped = Vec::new();
    for name in names {
        let Some(ryeos_bundle::plan::BundleSource::SourceDir(source)) = plan
            .bundles
            .get(name.as_str())
            .map(|planned| &planned.source)
        else {
            continue;
        };
        let installed = app_root
            .join(ryeos_engine::AI_DIR)
            .join("bundles")
            .join(name);
        let Some(was) = manifest_signer(&installed) else {
            skipped.push(name.clone());
            continue;
        };
        let brings = manifest_signer(source);
        if brings.as_deref() != Some(was.as_str()) {
            bail!(
                "repair_publisher_mismatch: bundle `{name}` was signed by {was} and the source \
                 that would repair it is signed by {}",
                brings.as_deref().unwrap_or("no readable key")
            );
        }
    }
    Ok(skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_that_names_no_signer_is_reported_as_skipped() {
        let root = tempfile::tempdir().unwrap();
        let manifest_dir = root.path().join(ryeos_engine::AI_DIR);
        std::fs::create_dir_all(&manifest_dir).unwrap();
        std::fs::write(manifest_dir.join("manifest.yaml"), "name: core\n").unwrap();
        assert_eq!(manifest_signer(root.path()), None);
        std::fs::write(
            manifest_dir.join("manifest.yaml"),
            "# ryeos:signed:2026-12-18T16:24:32Z:aa:ed25519.bb:74abcd\nname: core\n",
        )
        .unwrap();
        assert_eq!(manifest_signer(root.path()).as_deref(), Some("74abcd"));
    }
}
