//! The plan read and the apply share one derivation, and the read writes
//! nothing.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::*;
use crate::offline_operation::bundle_apply_plan::{PlannedStage, plan_staged_apply};

fn stage_of(name: &str, digest: &str) -> PlannedStage {
    PlannedStage {
        name: name.to_owned(),
        staged_digest: digest.to_owned(),
        replace: false,
    }
}

/// Every path under `root` with its length, so a written, changed or removed
/// file shows.
fn tree(root: &Path) -> BTreeSet<(PathBuf, u64)> {
    fn walk(dir: &Path, root: &Path, out: &mut BTreeSet<(PathBuf, u64)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = entry.metadata().unwrap();
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            out.insert((rel, if meta.is_file() { meta.len() } else { 0 }));
            if meta.is_dir() {
                walk(&path, root, out);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn the_read_and_the_apply_give_the_same_expected_bundle_set() {
    let fx = fixture();
    let digest = stage(&fx, "site", b"hello");
    let key = fx.node.signing_key().public_key();
    let plan = plan_staged_apply(fx.path(), &key, &[stage_of("site", &digest)]).unwrap();
    assert!(plan.refusal.is_none(), "{:?}", plan.refusal);
    assert_eq!(plan.operation, OPERATION);
    // The apply's own derivation, through its own caller.
    let by_apply =
        bundle_set_after(&installed_bundle_names(fx.path()).unwrap(), "site", &digest).unwrap();
    assert_eq!(plan.expected_bundle_set, by_apply);
    // A signed request carrying the read's value is accepted by the apply.
    let request = fx.sign(apply_body(
        &fx,
        "site",
        &digest,
        Some(plan.expected_bundle_set.clone()),
    ));
    fx.drop_request(&request);
    let host = StagingHost::new(Behaviour::Install);
    run_with(&fx, &host);
    assert_eq!(receipt_result(&fx, &request)["outcome"], "applied");
    assert_eq!(host.calls.get(), 1);
}

#[test]
fn the_read_writes_nothing_for_a_good_stage_or_a_refused_one() {
    let fx = fixture();
    let digest = stage(&fx, "site", b"hello");
    let key = fx.node.signing_key().public_key();
    let before = tree(fx.path());
    let good = plan_staged_apply(fx.path(), &key, &[stage_of("site", &digest)]).unwrap();
    assert!(good.refusal.is_none());
    let wrong_name = plan_staged_apply(fx.path(), &key, &[stage_of("other", &digest)]).unwrap();
    assert_eq!(wrong_name.refusal.unwrap().code, "stage_name_mismatch");
    let missing = plan_staged_apply(fx.path(), &key, &[stage_of("site", &"d".repeat(64))]).unwrap();
    assert_eq!(missing.refusal.unwrap().code, "stage_not_found");
    assert_eq!(tree(fx.path()), before, "no marker, no removal, no file");
    let listed = area(&fx).list(&key).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].refusal.is_none());
}

#[test]
fn a_node_with_no_staging_area_reads_stage_not_found() {
    let fx = fixture();
    let key = fx.node.signing_key().public_key();
    let before = tree(fx.path());
    let plan = plan_staged_apply(fx.path(), &key, &[stage_of("site", &"d".repeat(64))]).unwrap();
    assert_eq!(plan.refusal.unwrap().code, "stage_not_found");
    assert_eq!(tree(fx.path()), before);
}

#[test]
fn the_read_of_several_stages_gives_the_plan_operations_expected_bundle_set() {
    let fx = fixture();
    let stages = stage_plan(&fx, &["site", "base"]);
    let key = fx.node.signing_key().public_key();
    let planned: Vec<PlannedStage> = stages
        .iter()
        .map(|(name, digest)| stage_of(name, digest))
        .collect();
    let plan = plan_staged_apply(fx.path(), &key, &planned).unwrap();
    assert!(plan.refusal.is_none(), "{:?}", plan.refusal);
    assert_eq!(plan.operation, PLAN_OPERATION);
    let request = fx.sign(plan_body(&fx, &stages, Some(plan.expected_bundle_set)));
    fx.drop_request(&request);
    let host = StagingHost::new(Behaviour::Install);
    run_with(&fx, &host);
    assert_eq!(receipt_result(&fx, &request)["outcome"], "applied");
    assert_eq!(host.calls.get(), 2);
}

#[test]
fn the_answer_names_its_operation_and_lists_what_it_does_not_predict() {
    use crate::offline_operation::bundle_apply_plan::NOT_PREDICTED;
    let fx = fixture();
    let digest = stage(&fx, "site", b"hello");
    let key = fx.node.signing_key().public_key();
    let plan = plan_staged_apply(fx.path(), &key, &[stage_of("site", &digest)]).unwrap();
    assert_eq!(plan.operation, OPERATION);
    assert!(plan.requires_stopped_node);
    assert_eq!(plan.not_predicted, NOT_PREDICTED.to_vec());
    let answer = serde_json::to_value(&plan).unwrap();
    let listed = answer["not_predicted"].as_array().unwrap();
    assert_eq!(listed.len(), NOT_PREDICTED.len(), "{answer}");
    for item in listed {
        assert!(
            item.as_str().is_some_and(|text| !text.is_empty()),
            "{answer}"
        );
    }
    assert_eq!(answer["operation"], OPERATION);
}
