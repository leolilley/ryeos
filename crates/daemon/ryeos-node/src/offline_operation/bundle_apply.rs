//! `node.bundle.apply-staged`: activate a staged bundle by a signed request.
//!
//! The request names a stage by its tree digest and the bundle by name, and
//! pins the bundle set it expects the apply to leave. The bytes never ride the
//! request: they come from the node's own staging area, verified under the
//! node's signature, and the install copies and re-verifies them itself (see
//! [`OfflineHost::apply_staged_bundle`]). Only the stage record's bundle name
//! and tree digest are used, and both are re-derived from the bytes; nothing
//! else the record says is read as authority.
//!
//! Who may sign: the node's own operator key, and nobody else.
//! [`super::envelope::Envelope::check`] admits a signer in one of two ways,
//! the key whose fingerprint is the node's operator genesis (the local form,
//! which names no grant) or a key holding a verified `remote_principal` grant.
//! Another key of the operator's, held on another machine, is the second
//! kind: it is a grant, never the local form. The operation is `local_socket_only`, so
//! its grant entry counts only for a request that arrived on this machine,
//! and the envelope refuses a remote grant-holder for it (`ConditionUnmet`,
//! in the one check, before delegation is consulted), so such a key cannot
//! activate a stage. Delegation of this
//! operation waits for a grant that can name the exact stage.
//!
//! A refusal is a result, not a failure: the handler returns
//! `{"outcome":"refused","code":...}`, which the applier records as an
//! ordinary chained ledger receipt that consumes the request, after writing a
//! node-signed marker in the stage directory. Only a fault of the environment
//! (disk, lock, I/O) is an error, which retries at the next start.
//!
//! `node.bundle.apply-staged-plan` applies several stages in one start, in the
//! order the request names them. The signed request pins the bundle set the
//! whole plan leaves and, per stage, the publication record hash it was pulled
//! from. The node checks every stage against the plan before it installs any;
//! a refusal then installs nothing and writes no marker. Once installing
//! begins, a refused install stops the plan and the receipt names the applied
//! prefix and what is left staged. A rerun after a crash converges: a stage
//! that is gone counts as applied when the installed bundle of its name has
//! the plan's tree digest.
//!
//! A plan stage may name `replace`, which replaces the installed
//! publication-lane bundle of that name with the stage, under the update
//! rules; `allow_rollback` is part of the same signed stage and lifts only
//! the version order of those rules. Both are required on every stage, so a
//! request that does not state them is refused.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::bundle_staging::apply::{ApplyRefusal, ApplyRefusalCode};
use crate::bundle_staging::{StagingArea, StagingRefusal, VerifiedStage, tree_digest_from_dir};

use super::contract::is_digest;
use super::host::{StageReplace, StagedBundleApply};
use super::table::HandlerContext;

/// Schema tag of the document whose digest `expected_bundle_set` carries.
pub const BUNDLE_SET_SCHEMA: &str = "ryeos.bundle-set/v1";

/// Schema tag of the document whose digest a plan's `expected_bundle_set`
/// carries.
pub const BUNDLE_SET_PLAN_SCHEMA: &str = "ryeos.bundle-set-plan/v1";

/// Most stages one `node.bundle.apply-staged-plan` request names.
pub const MAX_PLAN_STAGES: usize = 64;

/// When a signed apply request is applied. The request says it, so the
/// delivery path that runs it cannot be chosen by anyone but the signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyMode {
    /// At the next start, by the start-time applier.
    NextStart,
    /// On the running node, as a successor to its pinned init completion.
    Live,
}

/// The arguments of `node.bundle.apply-staged`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleApplyStagedArguments {
    /// When the request is applied. The start-time applier refuses `live`.
    pub mode: ApplyMode,
    /// The bundle's name; must equal the staged record's.
    pub name: String,
    /// The stage's tree digest, which is also its directory name.
    pub staged_digest: String,
    /// Install over an installed bundle of that name. Without it an installed
    /// name is refused `bundle_already_installed`.
    #[serde(default)]
    pub replace: bool,
    /// The digest [`bundle_set_after`] gives for the set this apply leaves.
    /// It is signed with the request and checked before any byte is copied.
    pub expected_bundle_set: String,
}

impl BundleApplyStagedArguments {
    pub fn validate(&self) -> Result<()> {
        validate_bundle_name(&self.name)?;
        ensure!(
            is_digest(&self.staged_digest),
            "`staged_digest` is not a lowercase SHA-256 digest"
        );
        ensure!(
            is_digest(&self.expected_bundle_set),
            "`expected_bundle_set` is not a lowercase SHA-256 digest"
        );
        Ok(())
    }
}

/// One stage a plan applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStage {
    /// The bundle's name; must equal the staged record's.
    pub name: String,
    /// The stage's tree digest, which is also its directory name.
    pub staged_digest: String,
    /// The publication record hash the stage was pulled from; must equal the
    /// one the stage's record holds.
    pub record_hash: String,
    /// Replace the installed publication-lane bundle of this name with the
    /// stage. Without it an installed name is refused.
    pub replace: bool,
    /// With `replace`, let the stage's version order below the installed
    /// one. It lifts that check alone: never the index sequence floor, the
    /// equivocation rule, or the publisher and node rules.
    pub allow_rollback: bool,
}

/// The arguments of `node.bundle.apply-staged-plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleApplyStagedPlanArguments {
    /// The stages in apply order, dependencies first.
    pub bundles: Vec<PlanStage>,
    /// The digest [`bundle_set_after_plan`] gives for the set the whole plan
    /// leaves. It is signed with the request and checked before any byte is
    /// copied.
    pub expected_bundle_set: String,
}

impl BundleApplyStagedPlanArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.bundles.is_empty() && self.bundles.len() <= MAX_PLAN_STAGES,
            "`bundles` names {} stages; a plan names 1 to {MAX_PLAN_STAGES}",
            self.bundles.len()
        );
        let mut seen = BTreeSet::new();
        for stage in &self.bundles {
            validate_bundle_name(&stage.name)?;
            ensure!(
                is_digest(&stage.staged_digest),
                "`staged_digest` of `{}` is not a lowercase SHA-256 digest",
                stage.name
            );
            ensure!(
                is_digest(&stage.record_hash),
                "`record_hash` of `{}` is not a lowercase SHA-256 digest",
                stage.name
            );
            ensure!(
                stage.replace || !stage.allow_rollback,
                "`allow_rollback` of `{}` needs `replace`",
                stage.name
            );
            ensure!(
                seen.insert(stage.name.as_str()),
                "bundle `{}` is named twice in the plan",
                stage.name
            );
        }
        ensure!(
            is_digest(&self.expected_bundle_set),
            "`expected_bundle_set` is not a lowercase SHA-256 digest"
        );
        Ok(())
    }
}

/// A bundle name is 1 to 64 of `a-z`, `0-9`, `_` and `-`.
pub fn validate_bundle_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'),
        "bundle name `{name}` is not 1-64 lowercase letters, digits, `_` or `-`"
    );
    Ok(())
}

/// The names of the bundles the node has registered, from the registration
/// files under `.ryeos/node/bundles`. A node with none has an empty set.
pub fn installed_bundle_names(app_root: &Path) -> Result<BTreeSet<String>> {
    let directory = app_root.join(ryeos_engine::AI_DIR).join("node/bundles");
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BTreeSet::new());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("read bundle registrations {}", directory.display()));
        }
    };
    let mut names = BTreeSet::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("read {}", directory.display()))?;
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            bail!("a bundle registration name is not UTF-8");
        };
        let Some(stem) = file_name.strip_suffix(".yaml") else {
            continue;
        };
        ensure!(
            entry.file_type()?.is_file(),
            "bundle registration {file_name} is not a regular file"
        );
        validate_bundle_name(stem)
            .with_context(|| format!("bundle registration {file_name} names no valid bundle"))?;
        names.insert(stem.to_owned());
    }
    Ok(names)
}

/// The digest that names the bundle set an apply leaves: the sorted names of
/// every installed bundle once `name` is among them, and the one bundle that
/// changes, by name and tree digest. A signer computes it from `bundle/list`
/// and the stage digest; it does not depend on registration timestamps.
pub fn bundle_set_after(
    installed: &BTreeSet<String>,
    name: &str,
    tree_digest: &str,
) -> Result<String> {
    let mut names = installed.clone();
    names.insert(name.to_owned());
    let document = json!({
        "schema": BUNDLE_SET_SCHEMA,
        "names": names,
        "applied": { "name": name, "tree_digest": tree_digest },
    });
    let text = lillux::canonical_json(&document)?;
    Ok(lillux::sha256_hex(text.as_bytes()))
}

/// The digest that names the bundle set a plan leaves: the sorted names of
/// every installed bundle together with every bundle the plan names, and the
/// bundles the plan applies, by name and tree digest, in plan order. The order
/// matters: a plan that applies the same stages in another order is another
/// plan. Like [`bundle_set_after`] it does not depend on registration
/// timestamps.
pub fn bundle_set_after_plan(
    installed: &BTreeSet<String>,
    stages: &[(&str, &str)],
) -> Result<String> {
    let mut names = installed.clone();
    names.extend(stages.iter().map(|(name, _)| (*name).to_owned()));
    let applied: Vec<Value> = stages
        .iter()
        .map(|(name, tree_digest)| json!({ "name": name, "tree_digest": tree_digest }))
        .collect();
    let document = json!({
        "schema": BUNDLE_SET_PLAN_SCHEMA,
        "names": names,
        "applied": applied,
    });
    let text = lillux::canonical_json(&document)?;
    Ok(lillux::sha256_hex(text.as_bytes()))
}

/// What a node-signed policy generation says it is now, for the receipt. A
/// node with no generation reports `absent`; one whose generation cannot be
/// read reports `unreadable`: neither stops the apply, whose admission reads
/// the policy again and refuses on its own.
fn current_policy_generation(app_root: &Path) -> String {
    let directory = ryeos_node_runtime::node_policy::generation::policy_directory(app_root);
    match lillux::inspect_optional_entry_no_follow(&directory) {
        Ok(None) => return "absent".to_owned(),
        Ok(Some(_)) => {}
        Err(_) => return "unreadable".to_owned(),
    }
    let loaded = (|| -> Result<String> {
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)?;
        let snapshot = ryeos_node_runtime::node_policy::load_snapshot(
            app_root,
            &trust,
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        )?;
        Ok(snapshot.generation_digest().to_owned())
    })();
    loaded.unwrap_or_else(|_| "unreadable".to_owned())
}

const APPLIED_NOTE: &str = "the tree digest was recomputed from the install's own copy and again after it was moved into place; signers were verified against the trust store as it stands at apply; the publication's offer window (not_after) was open at apply; the stage's policy generation is recorded beside the current one and neither is compared, except that a stage in the publication lane is audited, and its lifts are derived, from the publication_lane policy as it stands at apply";

pub(super) fn bundle_apply_staged(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: BundleApplyStagedArguments = ctx.arguments()?;
    arguments.validate()?;
    if arguments.mode != ApplyMode::NextStart {
        // No marker: a request for the other delivery path says nothing
        // about the stage, which stays applicable by a request of the right
        // mode.
        return Ok(refused_result(
            &arguments,
            ApplyRefusalCode::ApplyModeMismatch,
            "the start-time applier applies `next_start` requests only",
            false,
        ));
    }
    match apply(ctx, &arguments) {
        Ok(result) => Ok(result),
        Err(error) => match ApplyRefusal::find(&error) {
            Some(refusal) => refuse(ctx, &arguments, refusal),
            None => Err(error),
        },
    }
}

fn refused_result(
    arguments: &BundleApplyStagedArguments,
    code: ApplyRefusalCode,
    detail: &str,
    marker_written: bool,
) -> Value {
    json!({
        "outcome": "refused",
        "code": code.as_str(),
        "name": arguments.name,
        "staged_digest": arguments.staged_digest,
        "detail": detail,
        "marker_written": marker_written,
        "note": "nothing was installed or registered",
    })
}

/// Record a refusal: a node-signed marker in the stage directory when the
/// stage's record verifies, then the refused result the applier chains into
/// the ledger. A stage whose record does not verify gets no marker.
fn refuse(
    ctx: &HandlerContext<'_>,
    arguments: &BundleApplyStagedArguments,
    refusal: &ApplyRefusal,
) -> Result<Value> {
    let mut marker_written = false;
    // Nothing is written for a stage the node cannot vouch for: no stage, or a
    // stage whose record (or directory) does not verify.
    let vouched = !matches!(
        refusal.code(),
        ApplyRefusalCode::StageNotFound | ApplyRefusalCode::StageRecordUnverified
    );
    let area = match open_area(ctx.app_root) {
        Ok(area) => area,
        Err(error) if ApplyRefusal::find(&error).is_some() => None,
        Err(error) => return Err(error),
    };
    if vouched && let Some(area) = area {
        match area.write_refusal_marker(
            &arguments.staged_digest,
            ctx.request_digest,
            refusal.code(),
            &ctx.request.signer_fingerprint,
            ctx.node.signing_key(),
        ) {
            Ok(_) => marker_written = true,
            // The record does not verify, or the stage is absent: there is
            // nothing the node can testify about, so it writes nothing.
            Err(StagingRefusal::Invalid(_)) => {}
            Err(fault) => {
                return Err(anyhow::Error::new(fault).context("write the refusal marker"));
            }
        }
    }
    Ok(refused_result(
        arguments,
        refusal.code(),
        refusal.detail(),
        marker_written,
    ))
}

/// Open the staging area without creating it. An area the node cannot trust
/// is a refusal; an unreadable one is a fault.
pub(super) fn open_area(app_root: &Path) -> Result<Option<StagingArea>> {
    match StagingArea::open_if_present(app_root) {
        Ok(area) => Ok(area),
        Err(StagingRefusal::Invalid(reason)) => Err(anyhow::Error::new(ApplyRefusal::new(
            ApplyRefusalCode::StageRecordUnverified,
            reason,
        ))),
        Err(fault) => Err(anyhow::Error::new(fault).context("open the bundle staging area")),
    }
}

fn apply(ctx: &HandlerContext<'_>, arguments: &BundleApplyStagedArguments) -> Result<Value> {
    let verifying = ctx.node.signing_key().public_key();
    let area = open_area(ctx.app_root)?;

    // A rerun of a request that was already refused (the node died after the
    // marker, before the receipt) returns the same refusal.
    if let Some(area) = &area
        && let Some(marker) = area.refusal_marker(&arguments.staged_digest, &verifying)
        && marker.request_digest == ctx.request_digest
    {
        return Ok(refused_result(
            arguments,
            marker.code,
            "recorded by an earlier attempt of this request",
            true,
        ));
    }

    // The bundle set this apply leaves must be the one the signer expects,
    // before any byte is copied. The digest argument is checked here; the
    // stage itself is read below and must hash to it.
    let installed = installed_bundle_names(ctx.app_root)?;
    let after = super::bundle_apply_plan::expected_bundle_set(&installed, &[arguments.stage()])?;
    if after != arguments.expected_bundle_set {
        return Err(anyhow::Error::new(ApplyRefusal::new(
            ApplyRefusalCode::BundleSetMismatch,
            format!(
                "applying this stage leaves the bundle set {after}, not the {} the request names",
                arguments.expected_bundle_set
            ),
        )));
    }

    let Some(area) = area else {
        return Err(anyhow::Error::new(ApplyRefusal::new(
            ApplyRefusalCode::StageNotFound,
            "the node has no staging area",
        )));
    };
    let stage = area.read_for_apply(&arguments.staged_digest, &verifying)?;
    // `stage.evidence` holds the evidence bytes that were verified. The lane
    // audit reads those bytes and never the files again.
    if stage.record.bundle_name != arguments.name {
        return Err(anyhow::Error::new(ApplyRefusal::new(
            ApplyRefusalCode::StageNameMismatch,
            format!(
                "the request names `{}` and the stage holds `{}`",
                arguments.name, stage.record.bundle_name
            ),
        )));
    }

    let installer = super::bundle_admission::OfflineInstaller::of(ctx)?;
    let report = ctx.host.apply_staged_bundle(StagedBundleApply {
        app_root: ctx.app_root,
        state_lock: ctx.state_lock,
        node: ctx.node,
        staged: &stage.bundle,
        evidence: &stage.evidence,
        replace: if arguments.replace {
            StageReplace::Over
        } else {
            StageReplace::No
        },
        admission: installer.admission(),
        signer: ctx.sealing_signer(),
    })?;

    // The stage has been applied; failing to remove it is reported, never a
    // failure of the apply.
    let stage_removed = match area.remove(&arguments.staged_digest) {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(%error, stage = %arguments.staged_digest, "applied bundle stage was not removed");
            false
        }
    };
    // A rerun that found the stage already installed did not replace anything
    // this time, so what an earlier attempt replaced is not known.
    let converged = report.get("converged") == Some(&Value::Bool(true));
    let replaced = if converged {
        Value::Null
    } else {
        report
            .get("replaced")
            .cloned()
            .unwrap_or(Value::Bool(false))
    };
    Ok(json!({
        "outcome": "applied",
        "name": arguments.name,
        "staged_digest": arguments.staged_digest,
        "replaced": replaced,
        "converged": converged,
        "bundle_set_after": after,
        "source": stage.record.source,
        "requested_by": stage.record.requested_by,
        "stage_policy_generation": stage.record.policy_generation,
        "current_policy_generation": current_policy_generation(ctx.app_root),
        "stage_removed": stage_removed,
        // What the publication lane admitted and lifted, as the node's policy
        // stood at this apply; null for a stage that is not in the lane.
        "lane": report.get("lane").cloned().unwrap_or(Value::Null),
        "note": APPLIED_NOTE,
    }))
}

/// A plan's stages as the (name, tree digest) pairs the set digest covers.
fn plan_pairs(stages: &[PlanStage]) -> Vec<(&str, &str)> {
    stages
        .iter()
        .map(|stage| (stage.name.as_str(), stage.staged_digest.as_str()))
        .collect()
}

pub(super) fn bundle_apply_staged_plan(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: BundleApplyStagedPlanArguments = ctx.arguments()?;
    arguments.validate()?;
    match apply_plan(ctx, &arguments) {
        Ok(result) => Ok(result),
        Err(error) => match ApplyRefusal::find(&error) {
            Some(refusal) => Ok(plan_refused_result(
                &arguments,
                refusal.code(),
                refusal.detail(),
            )),
            None => Err(error),
        },
    }
}

/// The result of a plan refused before anything was installed.
///
/// Unlike a refused `node.bundle.apply-staged`, it writes no refusal marker in
/// any stage directory: a plan is checked as a whole and a refusal says
/// nothing about one stage in particular, so a rerun of the same request
/// checks again and refuses identically.
fn plan_refused_result(
    arguments: &BundleApplyStagedPlanArguments,
    code: ApplyRefusalCode,
    detail: &str,
) -> Value {
    json!({
        "outcome": "refused",
        "code": code.as_str(),
        "bundles": arguments.bundles.iter().map(|stage| stage.name.as_str()).collect::<Vec<_>>(),
        "detail": detail,
        "marker_written": false,
        "note": "nothing was installed or registered",
    })
}

/// Whether bundle `name` is installed with exactly the tree `digest`: a
/// registered bundle whose installed tree hashes to it. A tree that cannot be
/// hashed under the digest's rules is not a match; only a fault of the
/// environment is an error.
fn installed_tree_matches(
    app_root: &Path,
    installed: &BTreeSet<String>,
    name: &str,
    digest: &str,
) -> Result<bool> {
    if !installed.contains(name) {
        return Ok(false);
    }
    let tree = app_root
        .join(ryeos_engine::AI_DIR)
        .join("bundles")
        .join(name);
    if !tree.is_dir() {
        return Ok(false);
    }
    match tree_digest_from_dir(name, &tree, &crate::bundle_staging::BUNDLE_TREE_LIMITS) {
        Ok(summary) => Ok(summary.digest == digest),
        Err(StagingRefusal::Invalid(_)) => Ok(false),
        Err(fault) => {
            Err(anyhow::Error::new(fault).context(format!("hash the installed bundle `{name}`")))
        }
    }
}

/// A stage of the plan, as the check before any install found it.
enum PlannedStage {
    /// No stage is present and the installed bundle already has the plan's
    /// tree digest: an earlier run of this plan installed it and removed it.
    AlreadyApplied,
    /// The stage is present and verified.
    Staged(VerifiedStage),
}

/// Check every stage against the plan, installing nothing.
fn check_plan(
    ctx: &HandlerContext<'_>,
    arguments: &BundleApplyStagedPlanArguments,
    area: Option<&StagingArea>,
    installed: &BTreeSet<String>,
) -> Result<Vec<PlannedStage>> {
    let verifying = ctx.node.signing_key().public_key();
    let mut planned = Vec::with_capacity(arguments.bundles.len());
    for stage in &arguments.bundles {
        let read = match area {
            Some(area) => area.read_for_apply(&stage.staged_digest, &verifying),
            None => Err(ApplyRefusal::new(
                ApplyRefusalCode::StageNotFound,
                "the node has no staging area",
            )),
        };
        let verified = match read {
            Ok(verified) => verified,
            Err(refusal) if refusal.code() == ApplyRefusalCode::StageNotFound => {
                if installed_tree_matches(
                    ctx.app_root,
                    installed,
                    &stage.name,
                    &stage.staged_digest,
                )? {
                    planned.push(PlannedStage::AlreadyApplied);
                    continue;
                }
                return Err(anyhow::Error::new(ApplyRefusal::new(
                    ApplyRefusalCode::StageNotFound,
                    format!(
                        "no stage {} for `{}`, and no installed bundle of that name has that tree: {}",
                        stage.staged_digest,
                        stage.name,
                        refusal.detail()
                    ),
                )));
            }
            Err(refusal) => return Err(anyhow::Error::new(refusal)),
        };
        if verified.record.bundle_name != stage.name {
            return Err(anyhow::Error::new(ApplyRefusal::new(
                ApplyRefusalCode::StageNameMismatch,
                format!(
                    "the plan names `{}` and the stage {} holds `{}`",
                    stage.name, stage.staged_digest, verified.record.bundle_name
                ),
            )));
        }
        if verified.record.source.publication_record_hash.as_deref() != Some(&stage.record_hash) {
            return Err(anyhow::Error::new(ApplyRefusal::new(
                ApplyRefusalCode::StageRecordHashMismatch,
                format!(
                    "the stage of `{}` was not pulled from the publication record {} the plan names",
                    stage.name, stage.record_hash
                ),
            )));
        }
        if stage.replace {
            // A replacement needs an installed bundle of the name. Whether it
            // is laned, and whether the update rules admit the stage, is read
            // at apply under the registry lock, from the marker as it stands.
            if !installed.contains(&stage.name) {
                return Err(anyhow::Error::new(ApplyRefusal::new(
                    ApplyRefusalCode::BundleNotInstalled,
                    format!(
                        "`{}` is not installed, so there is nothing to replace",
                        stage.name
                    ),
                )));
            }
        } else if installed.contains(&stage.name)
            && !installed_tree_matches(ctx.app_root, installed, &stage.name, &stage.staged_digest)?
        {
            // A stage that does not replace never takes an installed name:
            // a name already installed with another tree is refused here,
            // before any install. One installed with exactly this tree is an
            // interrupted earlier run, which the install converges over.
            return Err(anyhow::Error::new(ApplyRefusal::new(
                ApplyRefusalCode::BundleAlreadyInstalled,
                format!(
                    "`{}` is already installed with another tree; a stage that does not replace leaves an installed bundle alone",
                    stage.name
                ),
            )));
        }
        planned.push(PlannedStage::Staged(verified));
    }
    Ok(planned)
}

/// Apply a plan: check the whole plan, then install its stages in order.
///
/// Nothing is installed until the bundle set the plan leaves is the expected
/// one and every stage that is still present is the stage the plan names. A
/// refusal of one install part-way stops the plan: the stages before it stay
/// installed, and the result names them and the stages left staged.
///
/// A fault of the environment on the first stage changes nothing and is an
/// error, so the applier retries the request at the next start. A fault after
/// a stage is in place is not retried: that install moved the registrations
/// the request pins, so a fresh evaluation would refuse it. Instead the result
/// is `partially_applied` with code `install_fault`, which consumes the
/// request, and the operator signs a new plan for the stages left staged. A
/// crash part-way keeps the intent record, and the next start resumes it
/// without re-checking preconditions, converging over what was installed.
fn apply_plan(
    ctx: &HandlerContext<'_>,
    arguments: &BundleApplyStagedPlanArguments,
) -> Result<Value> {
    let area = open_area(ctx.app_root)?;
    let installed = installed_bundle_names(ctx.app_root)?;
    let stages: Vec<_> = arguments.bundles.iter().map(PlanStage::stage).collect();
    let after = super::bundle_apply_plan::expected_bundle_set_of_plan(&installed, &stages)?;
    if after != arguments.expected_bundle_set {
        return Err(anyhow::Error::new(ApplyRefusal::new(
            ApplyRefusalCode::BundleSetMismatch,
            format!(
                "applying this plan leaves the bundle set {after}, not the {} the request names",
                arguments.expected_bundle_set
            ),
        )));
    }
    let planned = check_plan(ctx, arguments, area.as_ref(), &installed)?;

    let mut applied: Vec<Value> = Vec::with_capacity(planned.len());
    for (index, (stage, planned)) in arguments.bundles.iter().zip(&planned).enumerate() {
        let verified = match planned {
            PlannedStage::AlreadyApplied => {
                applied.push(json!({
                    "name": stage.name,
                    "staged_digest": stage.staged_digest,
                    "replaced": Value::Null,
                    "converged": true,
                    "stage_removed": true,
                }));
                continue;
            }
            PlannedStage::Staged(verified) => verified,
        };
        let installer = super::bundle_admission::OfflineInstaller::of(ctx)?;
        let report = match ctx.host.apply_staged_bundle(StagedBundleApply {
            app_root: ctx.app_root,
            state_lock: ctx.state_lock,
            node: ctx.node,
            staged: &verified.bundle,
            evidence: &verified.evidence,
            replace: if stage.replace {
                StageReplace::LaneUpdate {
                    allow_rollback: stage.allow_rollback,
                }
            } else {
                StageReplace::No
            },
            admission: installer.admission(),
            signer: ctx.sealing_signer(),
        }) {
            Ok(report) => report,
            Err(error) => {
                if let Some(refusal) = ApplyRefusal::find(&error) {
                    let stopped_by = json!({
                        "name": stage.name,
                        "code": refusal.code().as_str(),
                        "detail": refusal.detail(),
                    });
                    return partially_applied(ctx, arguments, index, stopped_by);
                }
                // A fault before any stage of this plan is in place changes
                // nothing, so it is retried at the next start. After one is,
                // the registrations the request pins have moved, so a retry
                // would be refused on its preconditions: the receipt records
                // the applied prefix instead, and the rest stays staged.
                if index == 0 {
                    return Err(error);
                }
                let stopped_by = json!({
                    "name": stage.name,
                    "code": "install_fault",
                    "detail": format!("{error:#}"),
                });
                return partially_applied(ctx, arguments, index, stopped_by);
            }
        };
        // The stage has been applied; failing to remove it is reported, never
        // a failure of the apply.
        let stage_removed = match area.as_ref().map(|area| area.remove(&stage.staged_digest)) {
            Some(Ok(())) | None => true,
            Some(Err(error)) => {
                tracing::warn!(%error, stage = %stage.staged_digest, "applied bundle stage was not removed");
                false
            }
        };
        // A rerun that found the stage already installed did not replace
        // anything this time.
        let converged = report.get("converged") == Some(&Value::Bool(true));
        let replaced = if converged {
            Value::Null
        } else {
            report
                .get("replaced")
                .cloned()
                .unwrap_or(Value::Bool(false))
        };
        applied.push(json!({
            "name": stage.name,
            "staged_digest": stage.staged_digest,
            "replaced": replaced,
            "converged": converged,
            "stage_removed": stage_removed,
        }));
    }
    Ok(json!({
        "outcome": "applied",
        "applied": applied,
        "bundle_set_after": after,
        "current_policy_generation": current_policy_generation(ctx.app_root),
        "note": APPLIED_NOTE,
    }))
}

/// The result of a plan whose install of stage `refused_at` was refused, or
/// failed after an earlier stage was in place (`stopped_by` says which): the
/// stages before it stay installed, and it and the stages after it stay
/// staged. The result claims no expected set; it reports the set as it stands.
fn partially_applied(
    ctx: &HandlerContext<'_>,
    arguments: &BundleApplyStagedPlanArguments,
    refused_at: usize,
    stopped_by: Value,
) -> Result<Value> {
    let installed = installed_bundle_names(ctx.app_root)?;
    let prefix = plan_pairs(&arguments.bundles[..refused_at]);
    let bundle_set_now = bundle_set_after_plan(&installed, &prefix)?;
    Ok(json!({
        "outcome": "partially_applied",
        "applied": arguments.bundles[..refused_at]
            .iter()
            .map(|stage| stage.name.as_str())
            .collect::<Vec<_>>(),
        "refused": stopped_by,
        "still_staged": arguments.bundles[refused_at..]
            .iter()
            .map(|stage| stage.name.as_str())
            .collect::<Vec<_>>(),
        "bundle_set_now": bundle_set_now,
        "note": "the stages before the refused one stay installed; the refused one and those after it stay staged",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arguments() -> BundleApplyStagedArguments {
        BundleApplyStagedArguments {
            mode: ApplyMode::NextStart,
            name: "site".to_owned(),
            staged_digest: "a".repeat(64),
            replace: false,
            expected_bundle_set: "b".repeat(64),
        }
    }

    #[test]
    fn arguments_validate_name_and_both_digests() {
        arguments().validate().unwrap();
        let long = "x".repeat(65);
        for bad in ["", "Site", "a/b", "a.b", long.as_str()] {
            let mut args = arguments();
            args.name = bad.to_owned();
            assert!(args.validate().is_err(), "{bad}");
        }
        let upper = "A".repeat(64);
        let short = "a".repeat(63);
        for bad in ["", "sha256:aaaa", upper.as_str(), short.as_str()] {
            let mut args = arguments();
            args.staged_digest = bad.to_owned();
            assert!(args.validate().is_err(), "{bad}");
            let mut args = arguments();
            args.expected_bundle_set = bad.to_owned();
            assert!(args.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_and_missing_argument_fields_are_refused() {
        assert!(
            serde_json::from_value::<BundleApplyStagedArguments>(json!({
                "mode": "next_start", "name": "site", "staged_digest": "a".repeat(64),
                "expected_bundle_set": "b".repeat(64), "extra": 1
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<BundleApplyStagedArguments>(json!({
                "mode": "next_start", "name": "site", "staged_digest": "a".repeat(64)
            }))
            .is_err()
        );
        // The mode is required: a request that does not say when it applies
        // is refused, never read as the start-time form.
        assert!(
            serde_json::from_value::<BundleApplyStagedArguments>(json!({
                "name": "site", "staged_digest": "a".repeat(64),
                "expected_bundle_set": "b".repeat(64)
            }))
            .is_err()
        );
        let parsed: BundleApplyStagedArguments = serde_json::from_value(json!({
            "mode": "live", "name": "site", "staged_digest": "a".repeat(64),
            "expected_bundle_set": "b".repeat(64)
        }))
        .unwrap();
        assert!(!parsed.replace);
        assert_eq!(parsed.mode, ApplyMode::Live);
    }

    #[test]
    fn the_bundle_set_digest_covers_names_and_the_applied_tree() {
        let installed: BTreeSet<String> = ["alpha", "core"].map(str::to_owned).into();
        let digest = "c".repeat(64);
        let base = bundle_set_after(&installed, "site", &digest).unwrap();
        assert!(is_digest(&base));
        // Insertion order and an already-installed name do not change it.
        let reordered: BTreeSet<String> = ["core", "alpha"].map(str::to_owned).into();
        assert_eq!(base, bundle_set_after(&reordered, "site", &digest).unwrap());
        let with_site: BTreeSet<String> = ["alpha", "core", "site"].map(str::to_owned).into();
        assert_eq!(base, bundle_set_after(&with_site, "site", &digest).unwrap());
        // Another applied digest, another applied name, another installed
        // name each change it.
        assert_ne!(
            base,
            bundle_set_after(&installed, "site", &"d".repeat(64)).unwrap()
        );
        assert_ne!(
            base,
            bundle_set_after(&installed, "other", &digest).unwrap()
        );
        let more: BTreeSet<String> = ["alpha", "core", "zed"].map(str::to_owned).into();
        assert_ne!(base, bundle_set_after(&more, "site", &digest).unwrap());
        // The pinned shape: canonical JSON of the schema, sorted names and the
        // applied bundle.
        let expected = lillux::sha256_hex(
            format!(
                "{{\"applied\":{{\"name\":\"site\",\"tree_digest\":\"{digest}\"}},\"names\":[\"alpha\",\"core\",\"site\"],\"schema\":\"{BUNDLE_SET_SCHEMA}\"}}"
            )
            .as_bytes(),
        );
        assert_eq!(base, expected);
    }

    #[test]
    fn installed_names_come_from_the_registration_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(installed_bundle_names(dir.path()).unwrap().is_empty());
        let registrations = dir.path().join(".ryeos/node/bundles");
        std::fs::create_dir_all(&registrations).unwrap();
        std::fs::write(registrations.join("core.yaml"), b"x").unwrap();
        std::fs::write(registrations.join("site-2.yaml"), b"x").unwrap();
        std::fs::write(registrations.join(".core.yaml.tmp"), b"x").unwrap();
        let names = installed_bundle_names(dir.path()).unwrap();
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            ["core".to_owned(), "site-2".to_owned()]
        );
        std::fs::write(registrations.join("Bad Name.yaml"), b"x").unwrap();
        assert!(installed_bundle_names(dir.path()).is_err());
    }

    fn plan_arguments() -> BundleApplyStagedPlanArguments {
        BundleApplyStagedPlanArguments {
            bundles: vec![
                PlanStage {
                    name: "base".to_owned(),
                    staged_digest: "a".repeat(64),
                    record_hash: "c".repeat(64),
                    replace: false,
                    allow_rollback: false,
                },
                PlanStage {
                    name: "site".to_owned(),
                    staged_digest: "b".repeat(64),
                    record_hash: "d".repeat(64),
                    replace: false,
                    allow_rollback: false,
                },
            ],
            expected_bundle_set: "e".repeat(64),
        }
    }

    #[test]
    fn plan_arguments_validate_count_names_digests_and_repeats() {
        plan_arguments().validate().unwrap();

        let mut args = plan_arguments();
        args.bundles.clear();
        assert!(args.validate().is_err());

        let mut args = plan_arguments();
        args.bundles = (0..=MAX_PLAN_STAGES)
            .map(|index| PlanStage {
                name: format!("bundle-{index}"),
                staged_digest: "a".repeat(64),
                record_hash: "c".repeat(64),
                replace: false,
                allow_rollback: false,
            })
            .collect();
        assert!(args.validate().is_err());
        args.bundles.pop();
        args.validate().unwrap();

        let mut args = plan_arguments();
        args.bundles[1].name = "base".to_owned();
        assert!(args.validate().is_err());

        let mut args = plan_arguments();
        args.bundles[0].name = "Base".to_owned();
        assert!(args.validate().is_err());

        let upper = "A".repeat(64);
        for bad in ["", "sha256:aaaa", upper.as_str()] {
            let mut args = plan_arguments();
            args.bundles[0].staged_digest = bad.to_owned();
            assert!(args.validate().is_err(), "{bad}");
            let mut args = plan_arguments();
            args.bundles[1].record_hash = bad.to_owned();
            assert!(args.validate().is_err(), "{bad}");
            let mut args = plan_arguments();
            args.expected_bundle_set = bad.to_owned();
            assert!(args.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_plan_argument_fields_are_refused() {
        assert!(
            serde_json::from_value::<BundleApplyStagedPlanArguments>(json!({
                "bundles": [], "expected_bundle_set": "b".repeat(64), "extra": 1
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<BundleApplyStagedPlanArguments>(json!({
                "bundles": [{
                    "name": "site", "staged_digest": "a".repeat(64),
                    "record_hash": "c".repeat(64),
                    "replace": false, "allow_rollback": false, "extra": 1
                }],
                "expected_bundle_set": "b".repeat(64)
            }))
            .is_err()
        );
    }

    #[test]
    fn a_plan_stage_must_state_replace_and_allow_rollback() {
        let stage = |fields: Value| {
            serde_json::from_value::<BundleApplyStagedPlanArguments>(json!({
                "bundles": [fields],
                "expected_bundle_set": "b".repeat(64)
            }))
        };
        let full = json!({
            "name": "site", "staged_digest": "a".repeat(64),
            "record_hash": "c".repeat(64),
            "replace": true, "allow_rollback": true,
        });
        assert!(stage(full.clone()).is_ok());
        for missing in ["replace", "allow_rollback"] {
            let mut partial = full.clone();
            partial.as_object_mut().unwrap().remove(missing);
            assert!(stage(partial).is_err(), "{missing} has no default");
        }
    }

    #[test]
    fn allow_rollback_needs_replace() {
        let mut args = plan_arguments();
        args.bundles[0].allow_rollback = true;
        let error = args.validate().unwrap_err();
        assert!(format!("{error:#}").contains("allow_rollback"), "{error:#}");
        args.bundles[0].replace = true;
        args.validate().unwrap();
        // A replacement without a rollback is the ordinary update.
        args.bundles[0].allow_rollback = false;
        args.validate().unwrap();
    }

    #[test]
    fn the_plan_set_digest_covers_names_and_the_applied_trees_in_order() {
        let installed: BTreeSet<String> = ["alpha", "core"].map(str::to_owned).into();
        let (first, second) = ("c".repeat(64), "d".repeat(64));
        let stages = [("site", first.as_str()), ("base", second.as_str())];
        let base = bundle_set_after_plan(&installed, &stages).unwrap();
        assert!(is_digest(&base));
        // Insertion order of the installed names, and an already-installed
        // plan name, do not change it.
        let reordered: BTreeSet<String> = ["core", "alpha"].map(str::to_owned).into();
        assert_eq!(base, bundle_set_after_plan(&reordered, &stages).unwrap());
        let with_site: BTreeSet<String> = ["alpha", "core", "site"].map(str::to_owned).into();
        assert_eq!(base, bundle_set_after_plan(&with_site, &stages).unwrap());
        // The order of the applied stages does.
        let swapped = [stages[1], stages[0]];
        assert_ne!(base, bundle_set_after_plan(&installed, &swapped).unwrap());
        // Another digest, another installed name and another plan length each
        // change it.
        let other = "e".repeat(64);
        assert_ne!(
            base,
            bundle_set_after_plan(&installed, &[stages[0], ("base", other.as_str())]).unwrap()
        );
        let more: BTreeSet<String> = ["alpha", "core", "zed"].map(str::to_owned).into();
        assert_ne!(base, bundle_set_after_plan(&more, &stages).unwrap());
        assert_ne!(
            base,
            bundle_set_after_plan(&installed, &stages[..1]).unwrap()
        );
        // The pinned shape: canonical JSON of the schema, the sorted union of
        // names and the applied list in plan order.
        let expected = lillux::sha256_hex(
            format!(
                "{{\"applied\":[{{\"name\":\"site\",\"tree_digest\":\"{first}\"}},{{\"name\":\"base\",\"tree_digest\":\"{second}\"}}],\"names\":[\"alpha\",\"base\",\"core\",\"site\"],\"schema\":\"{BUNDLE_SET_PLAN_SCHEMA}\"}}"
            )
            .as_bytes(),
        );
        assert_eq!(base, expected);
    }
}
