use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use super::atomic::install_dir_atomic;
use super::guards::{
    check_staged_bindings, lane_requirement_guard, refuse_signers_without_standing,
    replacement_guard,
};
use super::plan::admit_completed_staging;
use super::replace::replace_dir_atomic;
use super::request::{
    BundleAlreadyInstalledError, InstallAuthority, InstallChecks, InstallEnv, LaneAdmission,
    LaneInstall, Request, validate_name,
};

/// Install or replace one bundle from a source directory under `authority`.
pub fn install(req: &Request, authority: &InstallAuthority<'_>) -> Result<Value> {
    install_with_checks(req, authority, &InstallChecks::none())
}

/// The refusal an install would give for its installer alone, read from the
/// source tree and writing nothing: a claim the installer's grant does not
/// cover, or a role change it cannot make. A caller whose other judgement
/// refused first calls this so the installer's own refusal is the one it
/// reports; the install itself judges the same on its own copy.
pub fn installer_refusal(
    req: &Request,
    app_root: &Path,
    policy: &ryeos_node_runtime::bundle_admission::CommandRegistrationPolicy,
    installer: &ryeos_node_runtime::bundle_admission::Installer,
) -> Result<()> {
    validate_name(&req.name)?;
    let refusal = |refusal| match refusal {
        ryeos_node_runtime::act_applier::ActRefusal::Failed(error) => error,
        other => anyhow::anyhow!("{other}"),
    };
    ryeos_node_runtime::bundle_admission::judge_installer(policy, installer, &req.source_path)
        .map(drop)
        .map_err(refusal)?;
    let installed_root = app_root
        .join(ryeos_engine::AI_DIR)
        .join("bundles")
        .join(&req.name);
    let changes = ryeos_node_runtime::bundle_admission::role_changes(
        installed_root.is_dir().then_some(installed_root.as_path()),
        &req.source_path,
    )?;
    ryeos_node_runtime::bundle_admission::judge_role_changes(installer, &changes).map_err(refusal)
}

/// [`install`] with extra checks on the install's own copy (see
/// [`InstallChecks`]).
pub fn install_with_checks(
    req: &Request,
    authority: &InstallAuthority<'_>,
    checks: &InstallChecks<'_>,
) -> Result<Value> {
    // The installer is judged from the source tree before any byte is
    // copied: a command whose claims need a capability its grant lacks refuses
    // the install, naming the capability, and nothing is laid down.
    validate_name(&req.name)?;
    let admission = &authority.admission;
    let schedules = match admission.schedules {
        Some(schedules) => schedules,
        None if req.schedules.is_empty() => &[],
        None => bail!(
            "bundle_install_schedules_not_judged: this install path registers no schedules; \
             send them with bundle/install on the stopped node"
        ),
    };
    ryeos_node_runtime::bundle_admission::judge_installer(
        admission.policy,
        admission.installer,
        &req.source_path,
    )
    .map_err(|refusal| match refusal {
        ryeos_node_runtime::act_applier::ActRefusal::Failed(error) => error,
        other => anyhow::anyhow!("{other}"),
    })?;
    // Every install judges every signer in its own copy as the trust store
    // stands now, whatever the source: a key revoked since a stage, or one
    // that signed a local tree, refuses the manifest and each item by its own
    // content hash.
    // The role files the install changes are computed once, on the
    // install's own copy against the bundle installed now, and judged there,
    // before anything is activated; the admission act logs this same list.
    let installed_root = authority
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("bundles")
        .join(&req.name);
    let role_changes = std::cell::RefCell::new(Vec::new());
    let staged_with_standing = |copy: &Path| -> Result<()> {
        refuse_signers_without_standing(authority.node_trust_store, copy)?;
        let changes = ryeos_node_runtime::bundle_admission::role_changes(
            installed_root.is_dir().then_some(installed_root.as_path()),
            copy,
        )?;
        ryeos_node_runtime::bundle_admission::judge_role_changes(admission.installer, &changes)
            .map_err(|refusal| match refusal {
                ryeos_node_runtime::act_applier::ActRefusal::Failed(error) => error,
                other => anyhow::anyhow!("{other}"),
            })?;
        *role_changes.borrow_mut() = changes;
        (checks.staged)(copy)
    };
    let checks = &InstallChecks {
        staged: &staged_with_standing,
        activated: checks.activated,
        converged: checks.converged,
        admission_error: checks.admission_error,
        lane: checks.lane.clone(),
        update: checks.update,
    };
    let lane_admission = checks.lane.as_ref().map(|lane| LaneAdmission {
        marker: &lane.marker,
        kinds: authority.kinds,
        grants: lane.grants.clone(),
    });
    let refuse_replace = |name: &str, laned: bool| {
        replacement_guard(authority.app_root, authority.node_trust_store, name, laned)
    };
    let kinds_now = |kind: &str| match authority.kinds.get(kind) {
        Some(schema) => ryeos_bundle::requirements::NodeKind::Known {
            version: schema.version.clone(),
        },
        None => ryeos_bundle::requirements::NodeKind::Unknown,
    };
    let node_kind: Option<&dyn Fn(&str) -> ryeos_bundle::requirements::NodeKind> =
        if checks.update.is_some() {
            Some(&kinds_now)
        } else {
            None
        };
    let refuse_lane_requirement = |staging: &Path, laned: bool| {
        lane_requirement_guard(
            authority.app_root,
            authority.node_trust_store,
            &req.name,
            staging,
            laned,
            node_kind,
        )?;
        if checks.update.is_some() {
            super::lane_update::refuse_update_target(
                authority.app_root,
                authority.node_trust_store,
                &req.name,
                staging,
            )?;
        }
        Ok(())
    };
    let refuse_update = |name: &str, target: &LaneInstall, allow_rollback: bool| {
        super::lane_update::judge_lane_update(
            authority.app_root,
            authority.node_trust_store,
            name,
            target,
            allow_rollback,
        )
    };
    let admit = |staging: &Path, replace: bool| {
        let admitted = admit_completed_staging(
            authority.app_root,
            &req.name,
            staging,
            replace,
            authority.node_trust_store,
            authority.prospective_validator,
            Arc::clone(&authority.isolation),
            lane_admission.as_ref(),
        )
        .context("admission refused completed install staging tree")?;
        check_staged_bindings(
            &admitted,
            authority.node_trust_store,
            &req.invalidate_bindings,
        )
    };
    let seal = || {
        crate::seal_completion_after_bundle_change(
            authority.app_root,
            authority.state_lock,
            authority.completion_signer,
        )
        .context("commit bundle registration into initialized state")
    };
    let mut installed = install_core(
        req,
        &InstallEnv {
            app_root: authority.app_root,
            node_signing_key: authority.node_signing_key,
            generation_changed: authority.generation_changed,
            admit: &admit,
            refuse_replace: &refuse_replace,
            refuse_lane_requirement: &refuse_lane_requirement,
            refuse_update: &refuse_update,
            seal: &seal,
        },
        checks,
    )?;
    // The install is registered: write the node's admission record for the
    // bundle's commands as the installer's own act.
    let applier = ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: None,
        app_root: authority.app_root,
        held: authority.state_lock,
        node_key: authority.node_signing_key,
        retention: admission.retention,
        now: lillux::time::unix_secs_now(),
    };
    ryeos_node_runtime::bundle_admission::admit_installed_bundle(
        &applier,
        admission.admission.to_admission(),
        admission.installer,
        admission.policy,
        &req.name,
        &installed_root,
        &role_changes.borrow(),
        schedules,
    )
    .map_err(|refusal| match refusal {
        ryeos_node_runtime::act_applier::ActRefusal::Failed(error) => error,
        other => anyhow::anyhow!("{other}"),
    })?;
    if let Some(report) = installed.as_object_mut() {
        report.insert(
            ryeos_node_runtime::bundle_admission::ROLES_FIELD.to_owned(),
            serde_json::to_value(&*role_changes.borrow()).context("list role changes")?,
        );
        let ids: Vec<&str> = schedules
            .iter()
            .map(|schedule| schedule.id.as_str())
            .collect();
        report.insert(
            ryeos_node_runtime::bundle_admission::SCHEDULES_FIELD.to_owned(),
            serde_json::json!(ids),
        );
    }
    Ok(installed)
}

pub fn install_core(
    req: &Request,
    env: &InstallEnv<'_>,
    checks: &InstallChecks<'_>,
) -> Result<Value> {
    validate_name(&req.name)?;

    if !req.source_path.is_dir() {
        bail!(
            "source_path is not a directory: {}",
            req.source_path.display()
        );
    }

    let app_root = env.app_root;
    let bundles_root = app_root.join(".ryeos").join("bundles");
    let target = bundles_root.join(&req.name);
    // Keep the exact installed-set read, admission, and namespace mutation in
    // one node-wide critical section. The registry lock always precedes the
    // per-name transaction lock.
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(app_root)?;
    let transaction = ryeos_app::bundle_transaction::BundleMutationTransaction::acquire(
        &registry_lock,
        &req.name,
    )?;
    let recovered = match transaction.reconcile(env.node_signing_key) {
        Ok(recovered) => recovered,
        Err(error) => {
            // Reconciliation may finish the tree/registration mutation and
            // then fail while durably removing its journal. Invalidate before
            // returning so a namespace-visible repair never leaves old engines
            // cached in this daemon process.
            (env.generation_changed)("reconcile failed");
            return Err(error).context("reconcile interrupted bundle transaction");
        }
    };
    if recovered.is_some() {
        (env.generation_changed)("reconciled bundle transaction");
        // Reconciliation may have committed or removed a registration. The
        // registration set is pinned by the signed init completion, so it is
        // resealed here, unconditionally and before anything else can refuse:
        // a registration that is real must never be left unsealed, because a
        // node whose registrations differ from its sealed record cannot boot.
        // The reseal rewrites the record from current state, so repeating it
        // is harmless.
        (env.seal)()?;
    }
    if matches!(
        recovered,
        Some(
            ryeos_app::bundle_transaction::BundleOperation::Install
                | ryeos_app::bundle_transaction::BundleOperation::RemoteInstall
        )
    ) && transaction.target().is_dir()
        && !req.replace
    {
        // The completed install is already sealed. Whether it is the bundle
        // this caller meant is decided after, and a refusal leaves it
        // installed and sealed.
        (checks.converged)(transaction.target())?;
        return Ok(serde_json::json!({
            "name": req.name,
            "path": transaction.target(),
            "recovered": true,
        }));
    }

    if checks.update.is_some()
        && matches!(
            recovered,
            Some(ryeos_app::bundle_transaction::BundleOperation::Replace)
        )
        && transaction.target().is_dir()
    {
        // A replacement an earlier attempt of this update left half done was
        // just completed, and its registration is sealed. When the installed
        // tree is the stage the update is done; otherwise it was undone, and
        // the update runs again below.
        match (checks.converged)(transaction.target()) {
            Ok(()) => {
                return Ok(serde_json::json!({
                    "name": req.name,
                    "path": transaction.target(),
                    "recovered": true,
                }));
            }
            Err(error) if crate::bundle_staging::apply::ApplyRefusal::find(&error).is_some() => {}
            Err(error) => return Err(error),
        }
    }

    let replaced = target.exists();
    if replaced && !req.replace {
        return Err(anyhow::Error::new(BundleAlreadyInstalledError {
            name: req.name.clone(),
            path: target.clone(),
        }));
    }
    if checks.update.is_some() && !replaced {
        return Err(anyhow::Error::new(
            crate::bundle_staging::apply::ApplyRefusal::new(
                crate::bundle_staging::apply::ApplyRefusalCode::BundleNotInstalled,
                format!(
                    "`{}` is not installed, so there is nothing to replace",
                    req.name
                ),
            ),
        ));
    }

    if replaced {
        match (&checks.update, &checks.lane) {
            (Some(update), Some(lane)) => {
                (env.refuse_update)(&req.name, lane, update.allow_rollback)?;
            }
            (Some(_), None) => {
                bail!("an update replaces a publication-lane bundle with a laned install")
            }
            (None, _) => (env.refuse_replace)(&req.name, checks.lane.is_some())?,
        }
    }

    // Trust comes only from the node's persistent trust store. Admission runs
    // against the completed staging tree below, never the mutable source tree.

    fs::create_dir_all(&bundles_root)
        .with_context(|| format!("failed to create bundles root {}", bundles_root.display()))?;

    let mut registration = serde_json::json!({ "kind": "node", "path": target });
    if let Some(lane) = &checks.lane {
        registration["lane"] =
            serde_json::to_value(&lane.marker).context("serialize bundle lane marker")?;
    }
    let mut invalidated_bindings = Vec::new();
    let verify_staged = |staging: &Path,
                         replace: bool|
     -> Result<Vec<ryeos_app::node_config::coherence::BindingRef>> {
        (checks.staged)(staging)?;
        (env.admit)(staging, replace)
            .and_then(|invalidated| {
                (env.refuse_lane_requirement)(staging, checks.lane.is_some())?;
                Ok(invalidated)
            })
            .map_err(checks.admission_error)
    };
    let activation = if replaced {
        replace_dir_atomic(
            &req.source_path,
            &target,
            req.preserve_runtime_artifacts,
            &transaction,
            registration.clone(),
            |staging| {
                invalidated_bindings = verify_staged(staging, true)?;
                Ok(())
            },
            checks.activated,
        )
        .with_context(|| {
            format!(
                "failed to replace bundle from {} to {}",
                req.source_path.display(),
                target.display()
            )
        })
    } else {
        install_dir_atomic(
            &req.source_path,
            &target,
            &transaction,
            registration.clone(),
            |staging| {
                invalidated_bindings = verify_staged(staging, false)?;
                Ok(())
            },
            checks.activated,
        )
        .with_context(|| {
            format!(
                "failed to install bundle from {} to {}",
                req.source_path.display(),
                target.display()
            )
        })
    };

    // Invalidate cached engines as soon as a generation may be visible. This
    // deliberately happens before propagating a post-rename/exchange journal
    // error: activation can succeed even when `mark_activated` or its durable
    // journal write fails. A conservative bump for a failed replacement that
    // left the old target unchanged is harmless.
    if target.is_dir() {
        (env.generation_changed)("bundle namespace observed after activation attempt");
    }
    activation?;

    let canonical_target = target
        .canonicalize()
        .context("failed to canonicalize installed bundle path")?;

    // Write signed kind: node bundle registration
    let config_item_path = transaction
        .commit_present(env.node_signing_key)
        .context("commit bundle registration")?;
    // The registration set is pinned by the signed init completion record;
    // reseal it so the node with this bundle is startable and the next
    // stopped-node operation is admitted.
    (env.seal)()?;

    let report = serde_json::json!({
        "name": req.name,
        "path": canonical_target.display().to_string(),
        "config_item": config_item_path.display().to_string(),
        "replaced": replaced,
        "preserve_runtime_artifacts": req.preserve_runtime_artifacts,
        "invalidated_bindings": invalidated_bindings,
    });

    Ok(report)
}
