//! `bundle.remove` — remove a bundle via node-config deletion.
//!
//! Deletes the signed `kind: node` item at `<app_root>/.ryeos/node/bundles/<name>.yaml`
//! and the bundle directory at `<app_root>/.ryeos/bundles/<name>/`.
//!
//! Stopped-node only: the daemon must be stopped (engine reload not implemented).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use ryeos_bundle::plan::{BundleAction, BundlePlan, BundlePlanMode, build_plan};
use ryeos_engine::trust::TrustStore;

use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Bundle name (directory under `<app_root>/.ryeos/bundles/`).
    pub name: String,
    /// The operator key the removal acts with, when it is kept off the node's
    /// volume (`--operator-key`); absent, the key on the volume.
    #[serde(default)]
    pub operator_key: Option<PathBuf>,
}

/// The offline operation a stopped-node removal's reseal is judged under: the
/// right that sets the node's exact bundle set, removals included.
pub const REMOVE_SEAL_OPERATION: &str = "node.bundle-set.update";

pub async fn handle(
    req: Request,
    ctx: ryeos_app::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    if req.name.is_empty() || req.name.len() > 64 {
        bail!(
            "invalid bundle name '{}': must be 1–64 characters",
            req.name
        );
    }
    if !req
        .name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        bail!(
            "invalid bundle name '{}': must contain only lowercase letters, digits, underscore, or hyphen",
            req.name
        );
    }

    // The registration reseal names who made the change: the caller's own
    // key, judged on this node before anything is written.
    let remover =
        ctx.grant_at_gate().identity.clone().context(
            "bundle_remove_no_caller: the call carries no identity to remove the bundle as",
        )?;
    let acting_key = ryeos_node::init::acting_operator_key::load_acting_operator_key(
        &state.config.app_root,
        req.operator_key.as_deref(),
    )?;
    let acting = ryeos_node::init::acting_operator_key::judge_acting_key(
        &state.config.app_root,
        &acting_key,
        REMOVE_SEAL_OPERATION,
        &remover,
    )?;

    // The registry guard remains held through reconciliation, exact
    // post-removal planning/admission, and the final namespace mutation. It is
    // always acquired before the per-name transaction lock.
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(&state.config.app_root)?;
    let transaction = ryeos_app::bundle_transaction::BundleMutationTransaction::acquire(
        &registry_lock,
        &req.name,
    )?;
    let recovered = match transaction.reconcile(state.identity.signing_key()) {
        Ok(recovered) => recovered,
        Err(error) => {
            // Reconciliation can mutate registration/tree state before a later
            // durability or journal-cleanup error. Conservatively invalidate
            // the cache before surfacing that failure.
            state.engine_cache.bump_system_install_generation();
            return Err(error).context("reconcile interrupted bundle transaction");
        }
    };
    if recovered.is_some() {
        let new_gen = state.engine_cache.bump_system_install_generation();
        tracing::info!(
            bundle = %req.name,
            engine_cache_generation = new_gen,
            operation = ?recovered,
            "reconciled bundle transaction: bumped engine cache generation"
        );
    }

    // Delete the signed node-config item
    let config_item_path = state
        .config
        .app_root
        .join(".ryeos")
        .join("node")
        .join("bundles")
        .join(format!("{}.yaml", req.name));

    // Delete the bundle directory
    let bundle_dir = state
        .config
        .app_root
        .join(".ryeos")
        .join("bundles")
        .join(&req.name);

    let registered = config_item_path.exists();
    let installed_tree = bundle_dir.exists();
    let recovered_remove = matches!(
        recovered,
        Some(ryeos_app::bundle_transaction::BundleOperation::Remove)
    );

    if !registered && !installed_tree {
        return Ok(serde_json::json!({
            "name": req.name,
            "removed_config_item": recovered_remove,
            "removed_dir": recovered_remove,
        }));
    }
    if registered != installed_tree {
        bail!(
            "bundle '{}' has inconsistent installed state (registration: {}, tree: {}); refusing unplanned removal",
            req.name,
            registered,
            installed_tree
        );
    }

    let plan = build_prospective_remove_plan(&state.config.app_root, &req.name)?;
    let prospective_validator = state
        .extensions
        .get::<ryeos_app::prospective_admission::ProspectiveNodeConfigValidator>()
        .context("prospective node-config validator is not installed at the composition root")?;
    admit_prospective_remove(
        &state.config.app_root,
        &req.name,
        &plan,
        &state.engine.node_trust_store,
        &prospective_validator,
    )?;

    // Invalidate before any new journal or namespace mutation. Reconciliation
    // above may also have completed a previous operation, and `commit_absent` removes
    // registration and tree durably in sequence, so an error can otherwise
    // leave a partially removed namespace while cached engines remain live.
    // A conservative bump when the operation later fails is harmless.
    let new_gen = state.engine_cache.bump_system_install_generation();
    tracing::info!(
        bundle = %req.name,
        engine_cache_generation = new_gen,
        "bundle removal begun: bumped engine cache generation"
    );
    transaction.begin_remove()?;
    transaction.commit_absent()?;
    // The registration set is pinned by the signed init completion record;
    // reseal it so the node without this bundle is startable and the next
    // stopped-node operation is admitted.
    ryeos_node::seal_completion_after_bundle_change(
        &state.config.app_root,
        &state.controller_lifetime,
        ryeos_node::apply_authority::DocumentSigner::Key(&acting),
    )
    .context("commit bundle removal into initialized state")?;

    Ok(serde_json::json!({
        "name": req.name,
        "removed_config_item": true,
        "removed_dir": true,
    }))
}

fn build_prospective_remove_plan(app_root: &Path, bundle_name: &str) -> Result<BundlePlan> {
    let node_trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .context("load node trust store for removal planning")?;
    // Raw registrations: a laned bundle the boot audit skips is still
    // registered and must stay removable by name.
    let registrations = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store: &node_trust_store,
    }
    .load_registrations()
    .context("load verified installed bundle registrations")?;
    let installed = ryeos_bundle::installed::plan_inputs_from_registrations(
        &ryeos_node::bundle_install::plan::registered_bundles(registrations),
        &node_trust_store,
    )
    .context("load verified installed bundle graph")?;
    let removal = installed
        .iter()
        .find(|input| input.name == bundle_name)
        .cloned()
        .with_context(|| format!("bundle '{bundle_name}' is not registered as installed"))?;
    build_plan(BundlePlanMode::Remove, &[removal], &installed)
        .context("resolve exact prospective removal graph")
}

fn admit_prospective_remove(
    app_root: &Path,
    bundle_name: &str,
    plan: &BundlePlan,
    node_trust_store: &TrustStore,
    prospective_validator: &ryeos_app::prospective_admission::ProspectiveNodeConfigValidator,
) -> Result<()> {
    let removal = plan
        .bundles
        .get(bundle_name)
        .with_context(|| format!("prospective removal plan omitted bundle '{bundle_name}'"))?;
    if removal.action != BundleAction::Remove {
        bail!(
            "prospective removal plan did not mark bundle '{}' for removal",
            bundle_name
        );
    }

    let loader = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store: node_trust_store,
    };
    // A laned bundle that fails its boot audit is not loaded, so it is not in
    // the set this node will load after the removal either; removing another
    // bundle is not blocked by it.
    let skipped_laned: std::collections::BTreeSet<String>;
    let mut current_records: std::collections::BTreeMap<
        String,
        ryeos_node_runtime::node_config_source::BundleRecord,
    > = {
        let (loaded, skipped) = loader
            .load_bundle_section_reporting_skipped()
            .context("load current node bundle registrations for prospective removal")?;
        skipped_laned = skipped.into_iter().map(|bundle| bundle.name).collect();
        loaded
            .into_iter()
            .map(|record| (record.name.clone(), record))
            .collect()
    };
    let prospective_records = plan
        .bundles
        .iter()
        .filter(|(name, bundle)| {
            retained_after_removal(name, bundle.action != BundleAction::Remove, &skipped_laned)
        })
        .map(|(name, bundle)| {
            let record = current_records.remove(name).with_context(|| {
                format!("prospective bundle '{name}' has no verified current registration")
            })?;
            if &record.path != bundle.source.root_path() {
                bail!(
                    "prospective bundle '{}' registry path mismatch: registration {}, plan {}",
                    name,
                    record.path.display(),
                    bundle.source.root_path().display()
                );
            }
            Ok(record)
        })
        .collect::<Result<Vec<_>>>()?;
    let config_table = ryeos_app::node_config::NodeConfigTable::new();
    let policy_table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
    let policy_snapshot =
        ryeos_node_runtime::node_policy::load_snapshot(app_root, node_trust_store, &policy_table)
            .context("load exact node policy generation for prospective removal")?;
    let command_registration = policy_snapshot.require::<
        ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority,
    >()?;
    let snapshot = ryeos_app::node_config::loader::NodeConfigLoader {
        app_root,
        trust_store: node_trust_store,
    }
    .load_full(
        &config_table,
        &prospective_records,
        command_registration,
        &policy_table,
    )
    .context("prospective removal would fail full node-config boot")?;
    prospective_validator
        .validate(&snapshot)
        .context("prospective removal would fail composed node-config admission")?;
    let prospective_roots: Vec<PathBuf> = plan
        .bundles
        .iter()
        .filter(|(name, bundle)| {
            retained_after_removal(name, bundle.action != BundleAction::Remove, &skipped_laned)
        })
        .map(|(_, bundle)| bundle.source.root_path().clone())
        .collect();
    ryeos_node_runtime::engine_init::admit_node_bundle_roots(
        app_root,
        &prospective_roots,
        node_trust_store,
        policy_snapshot.require::<ryeos_engine::isolation::IsolationPolicy>()?,
        policy_snapshot.section_digest::<ryeos_engine::isolation::IsolationPolicy>()?,
    )
    .context("prospective removal failed node definition admission")?;
    Ok(())
}

/// Whether a bundle of the removal plan is part of the set the node loads
/// after the removal: it stays (not removed) and the node loads it (it is not
/// a laned bundle that fails its boot audit).
fn retained_after_removal(
    name: &str,
    stays: bool,
    skipped_laned: &std::collections::BTreeSet<String>,
) -> bool {
    stays && !skipped_laned.contains(name)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:bundle/remove",
    endpoint: "bundle.remove",
    availability: ServiceAvailability::StoppedNodeOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request =
                serde_json::from_value(params).context("bundle.remove requires { name }")?;
            handle(req, ctx, state).await
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_skipped_laned_bundle_is_not_in_the_set_the_node_loads_after_a_removal() {
        let skipped: std::collections::BTreeSet<String> =
            ["laned-a".to_owned(), "laned-b".to_owned()].into();
        // Removing `laned-a`: it goes, `laned-b` stays registered but is not
        // loaded, the native bundle stays loaded.
        assert!(!retained_after_removal("laned-a", false, &skipped));
        assert!(!retained_after_removal("laned-b", true, &skipped));
        assert!(retained_after_removal("native", true, &skipped));
        // Nothing skipped: every bundle that stays is retained.
        let none = std::collections::BTreeSet::new();
        assert!(retained_after_removal("laned-b", true, &none));
        assert!(!retained_after_removal("laned-a", false, &none));
    }
}
