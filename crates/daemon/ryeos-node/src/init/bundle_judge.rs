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
    CommandRegistrationPolicy, Installer, admit_installed_bundle, installer_for_key,
    judge_installer, scan_installed_bundles,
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
}

impl<'a> Judge<'a> {
    pub(super) fn new(
        app_root: &'a Path,
        state_lock: &'a StateLock,
        node_key: &'a Ed25519SigningKey,
        node: NodeIdentity,
        holder_key: &'a str,
        policy: CommandRegistrationPolicy,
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
        })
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
        for name in scan.would_admit {
            let root = self
                .app_root
                .join(ryeos_engine::AI_DIR)
                .join("bundles")
                .join(&name);
            admit_installed_bundle(
                &applier,
                Admission::Gated,
                &self.installer,
                &self.policy,
                &name,
                &root,
            )
            .map_err(refusal)
            .with_context(|| format!("admit the commands of bundle `{name}`"))?;
        }
        Ok(())
    }
}
