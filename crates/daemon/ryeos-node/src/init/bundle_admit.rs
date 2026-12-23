//! Init's admission of the command items of the bundles it installed: each
//! bundle's record is written as an act of the identity that holds the
//! node's first grant, once the node's authority log exists.

use std::path::Path;

use anyhow::{Context as _, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::act_applier::{Admission, Applier};
use ryeos_node_runtime::state_lock::StateLock;

/// Write the admission record of every bundle installed under `app_root`
/// whose record does not list its command items now, as an act of the
/// identity `holder_key` acts for. A node with no authority log yet has
/// nothing to write them into, so its bundles' commands stay unadmitted.
pub(super) fn admit_installed_bundles(
    app_root: &Path,
    state_lock: &StateLock,
    node_key: &Ed25519SigningKey,
    trust: &ryeos_engine::trust::TrustStore,
    holder_key: &str,
) -> Result<()> {
    let applier = Applier {
        app_root,
        held: state_lock,
        node_key,
        retention: None,
        now: lillux::time::unix_secs_now(),
    };
    if applier.head()?.is_none() {
        return Ok(());
    }
    let holder = ryeos_node_runtime::identity::identity_of_key(trust, holder_key)?;
    for name in super::installed_bundle_names(app_root)? {
        let name = &name;
        let root = app_root
            .join(ryeos_engine::AI_DIR)
            .join("bundles")
            .join(name);
        // A bundle whose record already lists exactly these command items
        // is admitted; a rerun writes nothing for it.
        let current = ryeos_node_runtime::bundle_admission::read_record(
            app_root,
            name,
            &node_key.public_key(),
        )
        .ok()
        .map(|record| record.commands);
        if current == Some(ryeos_node_runtime::bundle_admission::command_items(&root)?) {
            continue;
        }
        let act = ryeos_node_runtime::bundle_admission::admission_act(
            app_root,
            node_key,
            name,
            &root,
            holder.clone(),
            &[],
        )?;
        applier
            .apply(Admission::Gated, act)
            .map_err(|refusal| anyhow::anyhow!("{refusal}"))
            .with_context(|| format!("admit the commands of bundle `{name}`"))?;
    }
    Ok(())
}
