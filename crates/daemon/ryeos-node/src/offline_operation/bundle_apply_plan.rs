//! The plan of a staged bundle apply, read without writing anything.
//!
//! One function serves the apply itself and the read that shows a person what
//! the apply would do. It derives the digest of the bundle set the stages
//! leave (the one a signer puts in `expected_bundle_set`) from the installed
//! names, and it reads each stage through the same verified read the apply
//! uses, without removing a stage or writing a refusal marker. The apply
//! compares its signed `expected_bundle_set` with the digest derived here, so
//! the read and the act cannot disagree about it.
//!
//! The plan is a snapshot of a running node. It does not predict what the
//! install itself decides: [`NOT_PREDICTED`] says so in every answer.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Result;
use lillux::crypto::PublicKey;
use serde::Serialize;

use crate::bundle_staging::apply::{ApplyRefusal, ApplyRefusalCode};

use super::bundle_apply::{
    bundle_set_after, bundle_set_after_plan, installed_bundle_names, open_area,
};

/// The operation a plan of one stage is for.
pub const APPLY_STAGED_OPERATION: &str = "node.bundle.apply-staged";

/// The operation a plan of several stages is for.
pub const APPLY_STAGED_PLAN_OPERATION: &str = "node.bundle.apply-staged-plan";

/// The words of the command line that queues an apply of one stage, in the
/// order they are typed. The command line tool names its command from them,
/// so a change to either shows in the command a person is shown.
pub const APPLY_COMMAND: [&str; 4] = ["ryeos", "node", "bundle-staging", "apply"];

/// The command line's flags, by the name each has on the command line.
pub const FLAG_NAME: &str = "--name";
pub const FLAG_DIGEST: &str = "--digest";
pub const FLAG_REPLACE: &str = "--replace";

/// What an answer does not say, so a plan is never read as "this will apply".
pub const NOT_PREDICTED: [&str; 4] = [
    "the replace rule over an installed name",
    "the publication lane's audit of the stage and the version order",
    "a bundle installed or removed between this read and the next start, which makes the act refuse with `bundle_set_mismatch`",
    "the signer's grant, which is judged when the request is applied",
];

/// One stage a plan applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedStage {
    pub name: String,
    pub staged_digest: String,
    pub replace: bool,
}

/// What the plan says of one stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedStageEntry {
    pub name: String,
    pub staged_digest: String,
    pub replace: bool,
    /// Whether a bundle of this name is installed now.
    pub installed: bool,
    /// The role files the stage adds, rewrites or removes against the copy
    /// installed now, by the install path's own computation: the list the
    /// apply judges and its act logs. Empty for a stage the plan refuses.
    pub roles: Vec<ryeos_node_runtime::bundle_admission::RoleChange>,
}

/// A refusal the apply would make before it copies a byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanRefusal {
    pub code: &'static str,
    pub detail: String,
    pub staged_digest: String,
}

/// The plan of a staged apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StagedApplyPlan {
    /// The operation the plan is for.
    pub operation: &'static str,
    /// The digest of the bundle set the stages leave: the value a signed
    /// request carries as `expected_bundle_set`.
    pub expected_bundle_set: String,
    /// The names installed now.
    pub installed: Vec<String>,
    /// The stages, in apply order.
    pub stages: Vec<PlannedStageEntry>,
    /// The first refusal the apply would make before any copy, if any.
    pub refusal: Option<PlanRefusal>,
    /// An apply happens at the node's next start.
    pub requires_stopped_node: bool,
    /// What this plan does not say.
    pub not_predicted: Vec<&'static str>,
}

/// The operation that applies `stages`: one stage is `node.bundle.apply-staged`
/// and several are `node.bundle.apply-staged-plan`.
pub fn operation_for(stages: &[PlannedStage]) -> &'static str {
    if stages.len() == 1 {
        APPLY_STAGED_OPERATION
    } else {
        APPLY_STAGED_PLAN_OPERATION
    }
}

/// The digest of the bundle set `stages` leave over `installed`: the value of
/// `expected_bundle_set` a signed request for them carries.
pub fn expected_bundle_set(
    installed: &BTreeSet<String>,
    stages: &[PlannedStage],
) -> Result<String> {
    match stages {
        [stage] => bundle_set_after(installed, &stage.name, &stage.staged_digest),
        _ => expected_bundle_set_of_plan(installed, stages),
    }
}

/// The digest a signed plan of several stages (`node.bundle.apply-staged-plan`)
/// carries, whatever the count: the plan operation's own derivation.
pub fn expected_bundle_set_of_plan(
    installed: &BTreeSet<String>,
    stages: &[PlannedStage],
) -> Result<String> {
    let pairs: Vec<(&str, &str)> = stages
        .iter()
        .map(|stage| (stage.name.as_str(), stage.staged_digest.as_str()))
        .collect();
    bundle_set_after_plan(installed, &pairs)
}

/// Plan an apply of `stages`. Reads the installed names and each stage; writes
/// nothing: no marker, no removal, no registration.
pub fn plan_staged_apply(
    app_root: &Path,
    node_key: &PublicKey,
    stages: &[PlannedStage],
) -> Result<StagedApplyPlan> {
    let installed = installed_bundle_names(app_root)?;
    let expected_bundle_set = expected_bundle_set(&installed, stages)?;
    let area = open_area(app_root)?;
    let mut refusal = None;
    let mut roles = std::collections::BTreeMap::new();
    for stage in stages {
        let outcome = match &area {
            None => Err(ApplyRefusal::new(
                ApplyRefusalCode::StageNotFound,
                "the node has no staging area",
            )),
            Some(area) => area
                .read_for_apply(&stage.staged_digest, node_key)
                .and_then(|verified| {
                    if verified.record.bundle_name == stage.name {
                        Ok(verified.tree())
                    } else {
                        Err(ApplyRefusal::new(
                            ApplyRefusalCode::StageNameMismatch,
                            format!(
                                "the request names `{}` and the stage holds `{}`",
                                stage.name, verified.record.bundle_name
                            ),
                        ))
                    }
                }),
        };
        match outcome {
            Ok(tree) => {
                let installed_root = app_root
                    .join(ryeos_engine::AI_DIR)
                    .join("bundles")
                    .join(&stage.name);
                let changes = ryeos_node_runtime::bundle_admission::role_changes(
                    installed_root.is_dir().then_some(installed_root.as_path()),
                    &tree,
                )?;
                roles.insert(stage.staged_digest.clone(), changes);
            }
            Err(error) => {
                refusal = Some(PlanRefusal {
                    code: error.code().as_str(),
                    detail: error.detail().to_owned(),
                    staged_digest: stage.staged_digest.clone(),
                });
                break;
            }
        }
    }
    Ok(StagedApplyPlan {
        operation: operation_for(stages),
        expected_bundle_set,
        stages: stages
            .iter()
            .map(|stage| PlannedStageEntry {
                name: stage.name.clone(),
                staged_digest: stage.staged_digest.clone(),
                replace: stage.replace,
                installed: installed.contains(&stage.name),
                roles: roles.remove(&stage.staged_digest).unwrap_or_default(),
            })
            .collect(),
        installed: installed.into_iter().collect(),
        refusal,
        requires_stopped_node: true,
        not_predicted: NOT_PREDICTED.to_vec(),
    })
}

/// The argument list that queues an apply of one stage: what a person types,
/// built from the command line's own words. It carries no key path and no
/// `--now`; both are the person's to add.
pub fn apply_command(name: &str, staged_digest: &str, replace: bool) -> Vec<String> {
    let mut argv: Vec<String> = APPLY_COMMAND
        .iter()
        .map(|word| (*word).to_owned())
        .collect();
    argv.extend([
        FLAG_NAME.to_owned(),
        name.to_owned(),
        FLAG_DIGEST.to_owned(),
        staged_digest.to_owned(),
    ]);
    if replace {
        argv.push(FLAG_REPLACE.to_owned());
    }
    argv
}

impl super::bundle_apply::BundleApplyStagedArguments {
    /// The one stage this apply names.
    pub fn stage(&self) -> PlannedStage {
        PlannedStage {
            name: self.name.clone(),
            staged_digest: self.staged_digest.clone(),
            replace: self.replace,
        }
    }
}

impl super::bundle_apply::PlanStage {
    /// The stage this plan entry names.
    pub fn stage(&self) -> PlannedStage {
        PlannedStage {
            name: self.name.clone(),
            staged_digest: self.staged_digest.clone(),
            replace: self.replace,
        }
    }
}
