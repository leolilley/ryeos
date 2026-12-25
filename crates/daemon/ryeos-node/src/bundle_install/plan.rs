use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};

use ryeos_bundle::plan::{
    BundlePlan, BundlePlanMode, BundleSource, PlanInput, VerificationSubjectKind, build_plan,
};
use ryeos_bundle::preflight::{
    preflight_verify_bundle_staging_in_context, preflight_verify_named_bundle_in_context,
};
use ryeos_engine::trust::TrustStore;

use super::guards::refuse_unadmitted_public_routes;
use super::request::LaneAdmission;

/// The planner's view of validated registrations.
pub fn registered_bundles(
    records: Vec<ryeos_node_runtime::node_config_source::BundleRecord>,
) -> Vec<ryeos_bundle::installed::RegisteredBundle> {
    records
        .into_iter()
        .map(|record| ryeos_bundle::installed::RegisteredBundle {
            name: record.name,
            registration_path: record.source_file,
            bundle_root: record.path,
        })
        .collect()
}

/// Build the exact post-operation bundle graph used for dependency closure and
/// prospective boot admission.
pub fn build_prospective_bundle_plan(
    app_root: &Path,
    bundle_name: &str,
    candidate_root: &Path,
    replace: bool,
) -> Result<BundlePlan> {
    let candidate_root = candidate_root.canonicalize().with_context(|| {
        format!(
            "canonicalize prospective bundle root {}",
            candidate_root.display()
        )
    })?;
    let node_trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .context("load node trust store for install planning")?;
    // A laned bundle the boot audit skips is never a dependency, so planning
    // reads the audited registrations.
    let (registrations, _skipped) = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store: &node_trust_store,
    }
    .load_bundle_section_reporting_skipped()
    .context("load verified installed bundle registrations")?;
    let installed = ryeos_bundle::installed::plan_inputs_from_registrations(
        &registered_bundles(registrations),
        &node_trust_store,
    )
    .context("load verified installed bundle graph")?;
    let candidate = PlanInput {
        name: bundle_name.to_string(),
        source: BundleSource::SourceDir(candidate_root),
    };
    let mode = if replace {
        BundlePlanMode::Replace
    } else {
        BundlePlanMode::Install
    };
    build_plan(mode, &[candidate], &installed).context("resolve prospective bundle graph")
}

/// Verify only the candidate using the planner's exact transitive dependency
/// closure, never the ambient set of every installed bundle.
pub fn verify_planned_candidate(
    plan: &BundlePlan,
    bundle_name: &str,
    app_root: &Path,
    completed_staging: bool,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
) -> Result<()> {
    let job = plan
        .verification_jobs
        .iter()
        .find(|job| {
            job.subject == bundle_name
                && job.subject_kind == VerificationSubjectKind::CandidateSource
        })
        .with_context(|| {
            format!(
                "prospective plan has no candidate verification job for '{}'",
                bundle_name
            )
        })?;

    if completed_staging {
        preflight_verify_bundle_staging_in_context(
            &job.subject_root,
            bundle_name,
            &job.dependency_roots,
            app_root,
            isolation,
        )
    } else {
        preflight_verify_named_bundle_in_context(
            &job.subject_root,
            bundle_name,
            &job.dependency_roots,
            app_root,
            isolation,
        )
    }
}

/// What admission saw of a completed staging generation: the prospective
/// node config, and the bundle sets before and after, by name and root.
pub struct AdmittedStaging {
    pub snapshot: ryeos_app::node_config::NodeConfigSnapshot,
    pub current: Vec<(String, PathBuf)>,
    pub prospective: Vec<(String, PathBuf)>,
}

/// Re-plan the completed staging generation, verify it with the exact closure,
/// then run the same node-owned registry/executable admission used at boot.
// This admission boundary deliberately keeps every verified authority explicit.
pub fn admit_completed_staging(
    app_root: &Path,
    bundle_name: &str,
    staging: &Path,
    replace: bool,
    node_trust_store: &TrustStore,
    prospective_validator: &ryeos_app::prospective_admission::ProspectiveNodeConfigValidator,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
    lane: Option<&LaneAdmission<'_>>,
) -> Result<AdmittedStaging> {
    if let Some(admission) = lane {
        // A laned bundle is checked against this node's kinds and its
        // publication_lane policy before anything else looks at the tree.
        // This is the install's own completed copy: the tree that is audited
        // is the tree that is activated.
        ryeos_bundle::lane::audit_installed_lane_bundle(
            staging,
            bundle_name,
            admission.kinds,
            &admission.grants,
        )
        .map_err(|refusal| {
            anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
                refusal.code(),
                422,
                refusal.to_string(),
            ))
        })?;
    }
    let plan = build_prospective_bundle_plan(app_root, bundle_name, staging, replace)?;
    verify_planned_candidate(&plan, bundle_name, app_root, true, Arc::clone(&isolation))?;
    // Exercise the second boot phase too: bundle-contributed node config is
    // scanned from the prospective roots and policy-directory collisions are
    // rejected before activation. Command grants come only from the exact
    // node-policy generation, never from bundle registrations.
    let loader = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store: node_trust_store,
    };
    let mut current_records: std::collections::BTreeMap<
        String,
        ryeos_node_runtime::node_config_source::BundleRecord,
    > = loader
        .load_bundle_section()
        .context("load current node bundle registrations for prospective admission")?
        .into_iter()
        .map(|record| (record.name.clone(), record))
        .collect();
    let current: Vec<(String, PathBuf)> = current_records
        .values()
        .map(|record| (record.name.clone(), record.path.clone()))
        .collect();
    let prospective_records = plan
        .bundles
        .iter()
        .map(|(name, bundle)| {
            if name == bundle_name {
                if replace {
                    current_records.remove(name).with_context(|| {
                        format!(
                            "replacement bundle '{}' has no verified current registration",
                            name
                        )
                    })?;
                }
                Ok(ryeos_node_runtime::node_config_source::BundleRecord {
                    name: name.clone(),
                    lane: lane.map(|admission| admission.marker.clone()),
                    path: bundle.source.root_path().clone(),
                    source_file: app_root
                        .join(ryeos_engine::AI_DIR)
                        .join("node/bundles")
                        .join(format!("{name}.yaml")),
                })
            } else {
                current_records.remove(name).with_context(|| {
                    format!(
                        "prospective bundle '{}' has no verified current registration",
                        name
                    )
                })
            }
        })
        .collect::<Result<Vec<_>>>()?;
    let config_table = ryeos_app::node_config::NodeConfigTable::new();
    let policy_table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
    let policy_snapshot =
        ryeos_node_runtime::node_policy::load_snapshot(app_root, node_trust_store, &policy_table)
            .context("load exact node policy generation for prospective admission")?;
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
    .context("prospective bundle set would fail full node-config boot")?;
    // Public routes are judged first: the composed validator refuses a
    // keyed or non-static public route without saying which, and a public
    // route the policy does not name is a typed refusal here, not a boot skip.
    let candidate_root = plan
        .bundles
        .get(bundle_name)
        .map(|bundle| bundle.source.root_path().clone())
        .with_context(|| format!("the prospective plan has no bundle `{bundle_name}`"))?;
    refuse_unadmitted_public_routes(
        &snapshot.routes,
        &candidate_root,
        policy_snapshot.require::<
            ryeos_node_runtime::node_policy::sections::public_routes::PublicRoutesPolicy,
        >()?,
    )?;
    prospective_validator
        .validate(&snapshot)
        .context("prospective bundle set would fail composed node-config admission")?;
    let prospective_roots: Vec<PathBuf> = plan
        .bundles
        .values()
        .map(|bundle| bundle.source.root_path().clone())
        .collect();
    ryeos_node_runtime::engine_init::admit_node_bundle_roots(
        app_root,
        &prospective_roots,
        node_trust_store,
        policy_snapshot.require::<ryeos_engine::isolation::IsolationPolicy>()?,
        policy_snapshot.section_digest::<ryeos_engine::isolation::IsolationPolicy>()?,
    )
    .context("prospective bundle set failed node definition admission")?;
    let prospective = prospective_records
        .iter()
        .map(|record| (record.name.clone(), record.path.clone()))
        .collect();

    Ok(AdmittedStaging {
        snapshot,
        current,
        prospective,
    })
}
