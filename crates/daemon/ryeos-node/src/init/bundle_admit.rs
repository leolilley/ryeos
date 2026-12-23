//! Init's admission of the command items of the bundles installed on the
//! node: each bundle goes through the one admission helper every install
//! entry uses, as an act of the identity that holds the node's first grant,
//! once the node's authority log exists.

use std::path::Path;

use anyhow::{Context as _, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::act_applier::{ActRefusal, Admission, Applier};
use ryeos_node_runtime::bundle_admission::{
    AdmissionStatus, admission_status, admit_installed_bundle, command_items, installer_if_granted,
    record_is_current,
};
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;
use ryeos_node_runtime::state_lock::StateLock;

/// A bundle init left unadmitted, and why.
#[derive(Debug)]
pub(super) struct Unadmitted {
    pub bundle: String,
    pub refusal: String,
}

/// Admit every bundle installed under `app_root` whose record does not list
/// its command items now, as an act of the identity `holder_key` acts for,
/// judged by what the node holds for that key's genesis grant. A bundle with
/// a command whose claim needs a capability that grant lacks is refused and
/// left unadmitted; the others are still admitted. A node with no authority log
/// yet has nothing to write records into, so its bundles stay unadmitted.
pub(super) fn admit_installed_bundles(
    app_root: &Path,
    state_lock: &StateLock,
    node_key: &Ed25519SigningKey,
    node: &ryeos_node_runtime::identity::NodeIdentity,
    holder_key: &str,
    authority: &CommandRegistrationAuthority,
) -> Result<Vec<Unadmitted>> {
    let applier = Applier {
        app_root,
        held: state_lock,
        node_key,
        retention: None,
        now: lillux::time::unix_secs_now(),
    };
    if applier.head()?.is_none() {
        return Ok(Vec::new());
    }
    let policy = authority.runtime_policy();
    let mut unadmitted = Vec::new();
    let Some(holder) = installer_if_granted(app_root, node, holder_key, true)? else {
        // The node holds no grant for the key that set it up (a lost grant is
        // not written again), so nothing can be admitted as its act.
        for name in super::installed_bundle_names(app_root)? {
            let root = app_root
                .join(ryeos_engine::AI_DIR)
                .join("bundles")
                .join(&name);
            if !command_items(&root)?.is_empty()
                && !record_is_current(app_root, &name, &root, &node_key.public_key())?
            {
                unadmitted.push(Unadmitted {
                    bundle: name,
                    refusal: format!("{holder_key} holds no grant on this node"),
                });
            }
        }
        return Ok(unadmitted);
    };
    for name in super::installed_bundle_names(app_root)? {
        let root = app_root
            .join(ryeos_engine::AI_DIR)
            .join("bundles")
            .join(&name);
        match admission_status(
            &policy,
            &holder,
            app_root,
            &name,
            &root,
            &node_key.public_key(),
        )? {
            AdmissionStatus::NoCommands | AdmissionStatus::Current => continue,
            AdmissionStatus::WouldAdmit | AdmissionStatus::CapabilityMissing(_) => {}
        }
        match admit_installed_bundle(&applier, Admission::Gated, &holder, &policy, &name, &root) {
            Ok(_) => {}
            Err(ActRefusal::Failed(error)) => {
                return Err(error)
                    .with_context(|| format!("admit the commands of bundle `{name}`"));
            }
            Err(refusal) => {
                unadmitted.push(Unadmitted {
                    bundle: name,
                    refusal: refusal.to_string(),
                });
            }
        }
    }
    Ok(unadmitted)
}
