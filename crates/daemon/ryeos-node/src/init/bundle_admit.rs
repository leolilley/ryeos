//! Init's admission of the command items of the bundles installed on the
//! node: each bundle goes through the one admission helper every install
//! entry uses, as an act of the identity that holds the node's first grant,
//! once the node's authority log exists.

use std::path::Path;

use anyhow::{Context as _, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::act_applier::{ActRefusal, Admission, Applier};
use ryeos_node_runtime::bundle_admission::{admit_installed_bundle, command_items, read_record};
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;
use ryeos_node_runtime::state_lock::StateLock;

/// A bundle init left unadmitted, and why.
#[derive(Debug)]
pub(super) struct Unadmitted {
    pub bundle: String,
    pub refusal: String,
}

/// Admit every bundle installed under `app_root` whose record does not list
/// its command items now, as an act of the identity `holder_key` acts for. A
/// bundle the policy `authority` does not name is refused and left
/// unadmitted; the others are still admitted. A node with no authority log
/// yet has nothing to write records into, so its bundles stay unadmitted.
pub(super) fn admit_installed_bundles(
    app_root: &Path,
    state_lock: &StateLock,
    node_key: &Ed25519SigningKey,
    trust: &ryeos_engine::trust::TrustStore,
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
    let holder = ryeos_node_runtime::identity::identity_of_key(trust, holder_key)?;
    let mut unadmitted = Vec::new();
    for name in super::installed_bundle_names(app_root)? {
        let root = app_root
            .join(ryeos_engine::AI_DIR)
            .join("bundles")
            .join(&name);
        // A bundle whose record already lists exactly these command items is
        // admitted; a rerun writes nothing for it.
        let current = read_record(app_root, &name, &node_key.public_key())
            .ok()
            .map(|record| record.commands);
        if current == Some(command_items(&root)?) {
            continue;
        }
        match admit_installed_bundle(
            &applier,
            Admission::Gated,
            holder.clone(),
            authority,
            &name,
            &root,
        ) {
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
