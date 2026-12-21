//! The authority log's retention, applied by node maintenance: bodies past
//! the node policy's body window are removed, and envelopes past its
//! envelope window are dropped behind a signed checkpoint, so a client's
//! pinned head still verifies. Nothing inside either window is dropped.

use anyhow::{Context as _, Result};
use ryeos_app::state::AppState;
use ryeos_node_runtime::authority_log::AuthorityLog;
use ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy;
use ryeos_state::gc::GcResult;

/// Trim the log at `now` under the controller's state lock and record what
/// was done in `result`. A node with no genesis has no log to trim.
pub(crate) fn trim_authority_log(state: &AppState, now: u64, result: &mut GcResult) -> Result<()> {
    let app_root = &state.config.app_root;
    let Some(genesis) = ryeos_node_runtime::node_genesis::read_node_genesis(
        app_root,
        state.identity.verifying_key(),
    )?
    else {
        return Ok(());
    };
    let retention = state
        .node_policy
        .require::<AuthorityLogPolicy>()?
        .retention();
    let held = state.controller_lifetime.as_ref();
    let node_key = state.identity.signing_key();
    let mut log = AuthorityLog::open(app_root, held, node_key, &retention, now)
        .context("open the authority log to trim it")?;
    let report = log
        .trim(held, node_key, &genesis.node.identity, retention, now)
        .context("trim the authority log")?;
    if report.over_size {
        tracing::warn!(
            max_bytes = retention.max_bytes,
            "authority_log_over_size: the authority log is over its size bound with nothing \
             outside its retention windows"
        );
    }
    result.authority_log_bodies_removed = report.bodies_removed;
    result.authority_log_envelopes_dropped = report
        .checkpoint
        .as_ref()
        .map_or(0, |checkpoint| checkpoint.trimmed_count);
    result.authority_log_over_size = report.over_size;
    Ok(())
}
