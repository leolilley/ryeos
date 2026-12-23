//! Init's admission of the command items of the bundles it installed: each
//! bundle's record is written as an act of the identity that holds the
//! node's first grant, once the node's authority log exists.

use std::path::Path;

use anyhow::{Context as _, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::act_applier::{Admission, Applier};
use ryeos_node_runtime::authority_log::trim::Retention;
use ryeos_node_runtime::state_lock::StateLock;

/// Write the admission record of every bundle in `names`, installed under
/// `app_root`, as an act of `holder`. A node with no authority log yet has
/// nothing to write them into, so its bundles' commands stay unadmitted.
pub(super) fn admit_installed_bundles(
    app_root: &Path,
    state_lock: &StateLock,
    node_key: &Ed25519SigningKey,
    retention: &Retention,
    holder: &ryeos_node_runtime::grant_body::PrincipalId,
    names: &[String],
) -> Result<()> {
    let applier = Applier {
        app_root,
        held: state_lock,
        node_key,
        retention: Some(retention),
        now: lillux::time::unix_secs_now(),
    };
    if applier.head()?.is_none() {
        return Ok(());
    }
    for name in names {
        let root = app_root
            .join(ryeos_engine::AI_DIR)
            .join("bundles")
            .join(name);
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
