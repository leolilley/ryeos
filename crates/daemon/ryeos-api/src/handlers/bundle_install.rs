//! `bundle.install` — install a downstream bundle via node-config writer.
//!
//! Copies source to `<app_root>/.ryeos/bundles/<name>/`, writes a signed
//! `kind: node` bundle registration item at `<app_root>/.ryeos/node/bundles/<name>.yaml`.
//!
//! Any bundle name is accepted — no special treatment for any name.
//!
//! Stopped-node only: the daemon must be stopped (engine reload not implemented).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use ryeos_node::bundle_install::guards::is_lane_requirement_refusal;
use ryeos_node::bundle_install::{
    BundleAlreadyInstalledError, InstallAuthority, InstallChecks, LaneUpdate, Request, install,
    install_with_checks, lane_update, validate_name,
};

use crate::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// The offline operation a stopped-node install's reseal is judged under: the
/// right that activates a staged bundle is the right that installs one.
pub const INSTALL_SEAL_OPERATION: &str = "node.bundle.apply-staged";

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    // The install admits the bundle's commands under the node's authority-act
    // lock, which blocks, so the whole install runs on a blocking thread.
    tokio::task::spawn_blocking(move || install_blocking(req, ctx, &state))
        .await
        .context("the bundle install task panicked")?
}

fn install_blocking(req: Request, ctx: HandlerContext, state: &Arc<AppState>) -> Result<Value> {
    let prospective_validator = state
        .extensions
        .get::<ryeos_app::prospective_admission::ProspectiveNodeConfigValidator>()
        .context("prospective node-config validator is not installed at the composition root")?;
    let bump = |reason: &str| {
        let new_gen = state.engine_cache.bump_system_install_generation();
        tracing::info!(
            bundle = %req.name,
            engine_cache_generation = new_gen,
            reason,
            "bumped engine cache generation"
        );
    };
    let grant = ctx.grant_at_gate();
    let identity = grant
        .identity
        .clone()
        .context("bundle_install_no_installer: the call carries no identity to admit the bundle's commands as")?;
    let installer = ryeos_node_runtime::bundle_admission::Installer { identity, grant };
    // The registration reseal names who made the change: the installer's own
    // key, judged on this node before anything is written.
    let acting_key = ryeos_node::init::acting_operator_key::load_acting_operator_key(
        &state.config.app_root,
        req.operator_key.as_deref(),
    )?;
    let command_policy = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority>()?
        .runtime_policy();
    let acting = ryeos_node::init::acting_operator_key::judge_acting_key(
        &state.config.app_root,
        &acting_key,
        INSTALL_SEAL_OPERATION,
        &installer.identity,
    )
    .or_else(|seal_refusal| {
        // An installer whose own grant refuses the install hears that
        // refusal, not the seal's: both are judged before anything is
        // written.
        ryeos_node::bundle_install::installer_refusal(
            &req,
            &state.config.app_root,
            &command_policy,
            &installer,
        )?;
        Err(seal_refusal)
    })?;
    let retention = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy>()?
        .retention();
    // Every schedule the request carries is judged before the install
    // starts; one refusal installs and registers nothing.
    #[cfg(feature = "scheduling")]
    let schedules = schedules::admit_install_schedules(&req.schedules, &ctx, state)?;
    #[cfg(not(feature = "scheduling"))]
    let schedules: Vec<ryeos_node_runtime::bundle_admission::ScheduleSource> = {
        if !req.schedules.is_empty() {
            anyhow::bail!(
                "bundle_install_schedules_unavailable: this node is built without a scheduler"
            );
        }
        Vec::new()
    };
    // The service gate already judged the caller for this operation.
    install(
        &req,
        &InstallAuthority {
            app_root: &state.config.app_root,
            node_signing_key: state.identity.signing_key(),
            node_trust_store: &state.engine.node_trust_store,
            kinds: &state.engine.kinds,
            prospective_validator: &prospective_validator,
            isolation: Arc::clone(&state.isolation),
            state_lock: &state.controller_lifetime,
            completion_signer: ryeos_node::apply_authority::DocumentSigner::Key(&acting),
            generation_changed: &bump,
            admission: ryeos_node::bundle_install::InstallAdmission {
                installer: &installer,
                policy: &command_policy,
                retention: Some(&retention),
                admission: ryeos_node::bundle_install::AdmissionMode::Gated,
                schedules: Some(&schedules),
            },
        },
    )
}

/// Install a verified stage under the name and tree digest its signed record
/// carries. `replace` says what happens when a bundle of that name is
/// installed: nothing (it is refused), an install over a native bundle, or an
/// update of a publication-lane bundle by a newer publication of it (see
/// [`super::lane_update`]). An update rewrites the lane marker from the stage
/// and keeps the lane; it never drops the marker.
///
/// The bytes come from the stage's `tree/` directory, but nothing about them is
/// trusted at the moment of copying: the install copies them into its own
/// staging directory and recomputes the tree digest on that copy before
/// admission, so the tree that is verified is the tree that is activated. The
/// signers are checked against the node's trust store as it stands now, by the
/// same admission a command-line install runs. After the tree is moved into
/// place the digest is recomputed once more, before the registration is
/// committed. Only the record's `bundle_name` and `tree_digest` are used, and
/// both are re-derived from the bytes.
///
/// Refusals are [`ryeos_node::bundle_staging::apply::ApplyRefusal`] values in
/// the error chain; anything else is a fault of the environment.
pub fn install_staged(
    staged: &ryeos_node::bundle_staging::StagedBundle,
    evidence: &std::collections::BTreeMap<String, Vec<u8>>,
    replace: ryeos_node::offline_operation::StageReplace,
    authority: &InstallAuthority<'_>,
) -> Result<Value> {
    use ryeos_node::bundle_staging::apply::{ApplyRefusal, ApplyRefusalCode};
    use ryeos_node::offline_operation::StageReplace;

    let name = staged.record.bundle_name.as_str();
    let expected = staged.record.tree_digest.as_str();
    // A stage from a publication is installed in the publication lane, under
    // what the policy admits as it stands now. Everything the lane needs is
    // re-derived from the evidence bytes the verified stage returned.
    let lane = super::stage_lane::prepare_apply_lane(staged, evidence, authority)?;
    let update = match replace {
        StageReplace::LaneUpdate { allow_rollback } => {
            if lane.is_none() {
                return Err(anyhow::Error::new(ApplyRefusal::new(
                    ApplyRefusalCode::UpdateRequiresPublicationStage,
                    format!(
                        "the stage of `{name}` was not pulled from a publication, so it cannot update a publication-lane bundle"
                    ),
                )));
            }
            Some(LaneUpdate { allow_rollback })
        }
        StageReplace::No | StageReplace::Over => None,
    };
    let limits = ryeos_node::bundle_staging::TreeLimits {
        max_files: super::bundle_export::MAX_EXPORTED_BUNDLE_FILES,
        max_bytes: super::bundle_export::MAX_EXPORTED_BUNDLE_TOTAL_BYTES,
    };
    let verify_copy = |tree: &Path, mismatch: ApplyRefusalCode| -> Result<()> {
        verify_tree_digest(name, tree, expected, &limits, mismatch)
    };
    let staged_check = |copy: &Path| -> Result<()> {
        // The copy's directories took the daemon's umask; the digest accepts
        // only directories no group or other can write.
        lillux::set_tree_directory_modes(copy).context("set the install copy's directory modes")?;
        verify_copy(copy, ApplyRefusalCode::TreeDigestMismatch)?;
        // The publication-lane audit runs on this same copy as the first step
        // of admission, after the digest check above: the tree that is
        // audited is the tree that is activated. It takes its inputs from
        // `stage.evidence` (see `prepare_apply_lane`), never from the files.
        Ok(())
    };
    let activated_check = |target: &Path| -> Result<()> {
        verify_copy(target, ApplyRefusalCode::TreeChangedDuringInstall)
    };
    let converged_check = |target: &Path| -> Result<()> {
        // A rerun refuses a tree that is not the stage's own bytes: any
        // other tree under this name is an install somebody else made. The
        // registration it completed has already been sealed.
        verify_tree_digest(
            name,
            target,
            expected,
            &limits,
            ApplyRefusalCode::BundleAlreadyInstalled,
        )
        .map_err(|error| match ApplyRefusal::find(&error) {
            Some(refusal) => anyhow::Error::new(ApplyRefusal::new(
                ApplyRefusalCode::BundleAlreadyInstalled,
                format!(
                    "an interrupted install of `{name}` was completed, and the installed tree is not this stage: {}",
                    refusal.detail()
                ),
            )),
            None => error,
        })
    };
    // A rerun converges over an installed tree equal to the stage. An update
    // converges only when the installed registration already carries the
    // stage's own publication record: the same tree under another record is
    // judged by the update rules like any other.
    let converges = match (&update, &lane) {
        (Some(_), Some(lane)) => matches!(
            lane_update::registration_of(
                authority.app_root,
                authority.node_trust_store,
                name
            )?,
            Some(ryeos_node_runtime::node_config_source::BundleRecord {
                lane: Some(marker), ..
            }) if marker.record_hash == lane.marker.record_hash
        ),
        _ => true,
    };
    if converges
        && let Some(report) = converge_on_installed_stage(name, expected, &limits, authority)?
    {
        return Ok(report);
    }
    let result = install_with_checks(
        &Request {
            name: name.to_owned(),
            source_path: staged.tree(),
            replace: replace.replaces(),
            preserve_runtime_artifacts: false,
            // A replacement that would strand a binding refuses.
            invalidate_bindings: Vec::new(),
            schedules: Vec::new(),
            operator_key: None,
        },
        authority,
        &InstallChecks {
            staged: &staged_check,
            activated: &activated_check,
            converged: &converged_check,
            admission_error: &stage_admission_error,
            lane: lane.clone(),
            update,
        },
    );
    let result = result.map(|mut report| {
        if let (Some(lane), Some(object)) = (&lane, report.as_object_mut()) {
            object.insert(
                "lane".to_owned(),
                super::stage_lane::applied_lane_report(lane),
            );
        }
        report
    });
    result.map_err(
        |error| match error.downcast_ref::<BundleAlreadyInstalledError>() {
            Some(installed) => anyhow::Error::new(ApplyRefusal::new(
                ApplyRefusalCode::BundleAlreadyInstalled,
                format!(
                    "bundle `{}` is installed and the request does not replace it",
                    installed.name()
                ),
            )),
            None => match ryeos_app::handler_error::extract_handler_error(&error) {
                // A laned bundle is only removed, never replaced.
                Some(crate::handler_error::HandlerError::Structured { code, .. })
                    if code == "bundle_lane_not_replaceable"
                        || code == "bundle_name_held_by_native_lane" =>
                {
                    anyhow::Error::new(ApplyRefusal::new(
                        ApplyRefusalCode::LaneNameRefused,
                        format!("{error:#}"),
                    ))
                }
                _ => error,
            },
        },
    )
}

/// What a refusal of node admission, the lane audit or the lane's rule on
/// requirements is to an apply: a refusal already typed stays, a lane refusal
/// is `lane_refused`, and anything else (a stranded binding included, which
/// names its own code in the detail) is `admission_refused`.
fn stage_admission_error(error: anyhow::Error) -> anyhow::Error {
    use ryeos_node::bundle_staging::apply::{ApplyRefusal, ApplyRefusalCode};
    if ApplyRefusal::find(&error).is_some() {
        error
    } else if super::stage_lane::is_lane_audit_refusal(&error)
        || is_lane_requirement_refusal(&error)
    {
        anyhow::Error::new(ApplyRefusal::new(
            ApplyRefusalCode::LaneRefused,
            format!("{error:#}"),
        ))
    } else {
        anyhow::Error::new(ApplyRefusal::new(
            ApplyRefusalCode::AdmissionRefused,
            format!("{error:#}"),
        ))
    }
}

/// A rerun after the node died past the registration commit: the bundle is
/// registered, no bundle transaction is pending for it, and the installed tree
/// hashes to the stage's digest. The registration set is then resealed, which
/// is idempotent, and nothing is copied. Any other state is not convergence:
/// `None` sends the apply down the install path.
fn converge_on_installed_stage(
    name: &str,
    expected: &str,
    limits: &ryeos_node::bundle_staging::TreeLimits,
    authority: &InstallAuthority<'_>,
) -> Result<Option<Value>> {
    use ryeos_node::bundle_staging::StagingRefusal;

    let app_root = authority.app_root;
    let target = app_root
        .join(ryeos_engine::AI_DIR)
        .join("bundles")
        .join(name);
    let registration = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/bundles")
        .join(format!("{name}.yaml"));
    if !target.is_dir() || !registration.is_file() {
        return Ok(None);
    }
    let _registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(app_root)?;
    let diagnostics = ryeos_app::bundle_transaction::inspect_bundle_transactions(app_root)
        .context("inspect pending bundle transactions")?;
    if diagnostics.pending.iter().any(|pending| pending == name)
        || diagnostics.invalid.iter().any(|invalid| invalid == name)
    {
        return Ok(None);
    }
    match ryeos_node::bundle_staging::tree_digest_from_dir(name, &target, limits) {
        Ok(summary) if summary.digest == expected => {}
        Ok(_) | Err(StagingRefusal::Invalid(_)) => return Ok(None),
        Err(fault) => return Err(anyhow::Error::new(fault)),
    }
    ryeos_node::seal_completion_after_bundle_change(
        app_root,
        authority.state_lock,
        authority.completion_signer,
    )
    .context("commit bundle registration into initialized state")?;
    Ok(Some(serde_json::json!({
        "name": name,
        "path": target.display().to_string(),
        "converged": true,
    })))
}

/// Recompute the digest of `tree` and compare it with `expected`. A tree the
/// digest refuses (link, special file, empty directory, owner, writable
/// directory, bounds) is `tree_invalid`, or `mismatch` if the tree is read but
/// differs; a fault of the environment is not a refusal.
fn verify_tree_digest(
    name: &str,
    tree: &Path,
    expected: &str,
    limits: &ryeos_node::bundle_staging::TreeLimits,
    mismatch: ryeos_node::bundle_staging::apply::ApplyRefusalCode,
) -> Result<()> {
    use ryeos_node::bundle_staging::StagingRefusal;
    use ryeos_node::bundle_staging::apply::{ApplyRefusal, ApplyRefusalCode};

    match ryeos_node::bundle_staging::tree_digest_from_dir(name, tree, limits) {
        Ok(summary) if summary.digest == expected => Ok(()),
        Ok(summary) => Err(anyhow::Error::new(ApplyRefusal::new(
            mismatch,
            format!(
                "the tree hashes to {}, not the {expected} the stage names",
                summary.digest
            ),
        ))),
        Err(StagingRefusal::Invalid(reason)) => {
            let code = if mismatch == ApplyRefusalCode::TreeChangedDuringInstall {
                ApplyRefusalCode::TreeChangedDuringInstall
            } else {
                ApplyRefusalCode::TreeInvalid
            };
            Err(anyhow::Error::new(ApplyRefusal::new(code, reason)))
        }
        Err(fault) => Err(anyhow::Error::new(fault)),
    }
}

/// Most bytes one bundle archive may expand to.
pub const MAX_ARCHIVE_EXPANDED_BYTES: u64 = 64 * 1024 * 1024;
/// Most entries one bundle archive may hold.
pub const MAX_ARCHIVE_ENTRIES: usize = 8192;

/// Install the bundle a gzip-compressed tar holds under `name`, replacing the
/// installed bundle of that name, with the same verification as
/// `bundle install --replace`. The archive holds one top-level directory
/// named after the bundle (`tar czf site.tgz site`), and only directories and
/// regular files below it.
pub fn replace_from_archive(
    name: &str,
    archive: &[u8],
    preserve_runtime_artifacts: bool,
    authority: &InstallAuthority<'_>,
) -> Result<Value> {
    validate_name(name)?;
    let bundles_root = authority
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("bundles");
    fs::create_dir_all(&bundles_root)
        .with_context(|| format!("failed to create bundles root {}", bundles_root.display()))?;
    let extraction = bundles_root.join(format!(".{name}.archive-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&extraction)
        .with_context(|| format!("create archive extraction {}", extraction.display()))?;
    let result = extract_bundle_archive(archive, name, &extraction).and_then(|()| {
        install(
            &Request {
                name: name.to_owned(),
                source_path: extraction.join(name),
                replace: true,
                preserve_runtime_artifacts,
                // An archive install names no binding overrides: a
                // replacement that would strand a pinned binding refuses.
                invalidate_bindings: Vec::new(),
                schedules: Vec::new(),
                operator_key: None,
            },
            authority,
        )
    });
    if let Err(error) = fs::remove_dir_all(&extraction) {
        tracing::warn!(
            path = %extraction.display(),
            %error,
            "bundle archive extraction was not removed"
        );
    }
    result
}

/// Extract a bundle archive below `into`, refusing anything but directories
/// and regular files at plain relative paths under one top-level directory
/// named `name`, and anything past the entry and size bounds.
pub fn extract_bundle_archive(archive: &[u8], name: &str, into: &Path) -> Result<()> {
    use std::io::Read as _;
    let decoder = flate2::read::GzDecoder::new(archive);
    let mut tar = tar::Archive::new(decoder.take(MAX_ARCHIVE_EXPANDED_BYTES + 1));
    let mut entries = 0usize;
    let mut expanded = 0u64;
    let mut saw_root = false;
    for entry in tar
        .entries()
        .context("bundle archive is not a gzip-compressed tar")?
    {
        let mut entry = entry.context("read a bundle archive entry")?;
        entries += 1;
        if entries > MAX_ARCHIVE_ENTRIES {
            bail!("bundle archive holds more than {MAX_ARCHIVE_ENTRIES} entries");
        }
        let path = entry
            .path()
            .context("bundle archive entry path is not valid")?
            .into_owned();
        let mut components = Vec::new();
        for component in path.components() {
            match component {
                std::path::Component::Normal(part) => components.push(part.to_owned()),
                std::path::Component::CurDir if components.is_empty() => {}
                _ => bail!(
                    "bundle archive entry `{}` is not a plain relative path",
                    path.display()
                ),
            }
        }
        if components.first().and_then(|first| first.to_str()) != Some(name) {
            bail!(
                "bundle archive entry `{}` is not under the top-level directory `{name}`",
                path.display()
            );
        }
        let relative: PathBuf = components.iter().collect();
        let destination = into.join(&relative);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            saw_root |= components.len() == 1;
            fs::create_dir_all(&destination)
                .with_context(|| format!("create {}", destination.display()))?;
        } else if kind.is_file() {
            if components.len() == 1 {
                bail!("bundle archive top-level entry `{name}` is not a directory");
            }
            let size = entry.header().size().context("bundle archive entry size")?;
            expanded = expanded.saturating_add(size);
            if expanded > MAX_ARCHIVE_EXPANDED_BYTES {
                bail!("bundle archive expands past {MAX_ARCHIVE_EXPANDED_BYTES} bytes");
            }
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
            }
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&destination)
                .with_context(|| {
                    format!(
                        "bundle archive names `{}` twice or it cannot be written",
                        relative.display()
                    )
                })?;
            let copied = std::io::copy(&mut (&mut entry).take(size), &mut file)
                .with_context(|| format!("write {}", destination.display()))?;
            if copied != size {
                bail!("bundle archive entry `{}` is truncated", relative.display());
            }
            let mode = entry.header().mode().unwrap_or(0o644);
            let mode = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
            lillux::set_open_regular_file_mode(&file, mode)
                .with_context(|| format!("set the mode of {}", destination.display()))?;
        } else {
            bail!(
                "bundle archive entry `{}` is a link or special file; a bundle archive holds only directories and regular files",
                path.display()
            );
        }
    }
    if !saw_root && !into.join(name).is_dir() {
        bail!("bundle archive holds no top-level directory `{name}`");
    }
    Ok(())
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:bundle/install",
    endpoint: "bundle.install",
    availability: ServiceAvailability::StoppedNodeOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = serde_json::from_value(params)
                .context("bundle.install requires { name, source_path, replace? }")?;
            handle(req, ctx, state).await
        })
    },
};

#[cfg(feature = "scheduling")]
mod schedules;
#[cfg(test)]
mod tests;
