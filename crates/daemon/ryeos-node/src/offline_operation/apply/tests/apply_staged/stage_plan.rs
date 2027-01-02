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

/// Commit a stage of `name` whose tree holds `files`, and return its digest.
fn stage_files(fx: &Fixture, name: &str, files: &[(&str, &[u8])]) -> String {
    plant_command_registration_policy(fx);
    let digest = tree_digest(
        name,
        &files
            .iter()
            .map(|(path, content)| TreeFile {
                path: (*path).to_owned(),
                hash: lillux::sha256_hex(content),
                size: content.len() as u64,
                mode: 0o644,
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let record = StagingRecord {
        schema: STAGING_SCHEMA.to_owned(),
        bundle_name: name.to_owned(),
        tree_digest: digest.clone(),
        source: StagedSource {
            kind: SOURCE_REMOTE.to_owned(),
            origin: "remote:test".to_owned(),
            publication_record_hash: None,
            pinned_node: None,
            manifest_hash: None,
            index_sequence: None,
        },
        requested_by: "e".repeat(64),
        requested_by_identity: None,
        policy_generation: "4".repeat(64),
        declared: DeclaredFacets {
            provides_kinds: vec!["anything".to_owned()],
            requires_kinds: Vec::new(),
            uses_kinds: Vec::new(),
        },
        file_count: files.len() as u64,
        total_bytes: files.iter().map(|(_, content)| content.len() as u64).sum(),
        evidence: BTreeMap::new(),
        staged_at: "2026-11-27T00:00:00Z".to_owned(),
    };
    let area = area(fx);
    let temp = area.begin().unwrap();
    for (path, content) in files {
        let file = temp.tree().join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, content).unwrap();
    }
    area.commit(
        temp,
        record,
        &[("note.json".to_owned(), b"{}".to_vec())],
        &StagingCaps::TEST_GENEROUS,
        fx.node.signing_key(),
    )
    .unwrap();
    digest
}

#[test]
fn the_plan_lists_the_role_files_a_stage_changes_by_the_install_paths_own_computation() {
    use ryeos_node_runtime::bundle_admission::{RoleChangeKind, role_changes};
    let fx = fixture();
    let installed = fx.path().join(".ryeos/bundles/site");
    std::fs::create_dir_all(installed.join(".ryeos/node/roles")).unwrap();
    std::fs::write(installed.join(".ryeos/node/roles/reader.yaml"), b"old").unwrap();
    std::fs::write(installed.join(".ryeos/node/roles/kept.yaml"), b"same").unwrap();
    let digest = stage_files(
        &fx,
        "site",
        &[
            (".ryeos/node/roles/reader.yaml", b"new"),
            (".ryeos/node/roles/kept.yaml", b"same"),
            (".ryeos/node/roles/writer.yaml", b"added"),
        ],
    );
    let key = fx.node.signing_key().public_key();
    let plan = plan_staged_apply(
        fx.path(),
        &key,
        &[PlannedStage {
            replace: true,
            ..stage_of("site", &digest)
        }],
    )
    .unwrap();
    assert!(plan.refusal.is_none(), "{:?}", plan.refusal);
    let shown = &plan.stages[0].roles;
    // The install path's own function, on the stage's tree: the list the
    // apply judges and its act logs.
    let stage_tree = area(&fx).read_for_apply(&digest, &key).unwrap().tree();
    assert_eq!(shown, &role_changes(Some(&installed), &stage_tree).unwrap());
    let kinds: Vec<_> = shown
        .iter()
        .map(|change| (change.role.as_str(), change.change))
        .collect();
    assert_eq!(
        kinds,
        vec![
            ("reader.yaml", RoleChangeKind::Changed),
            ("writer.yaml", RoleChangeKind::Added),
        ]
    );
    assert_eq!(shown[0].before, Some(lillux::sha256_hex(b"old")));
    assert_eq!(shown[0].after, Some(lillux::sha256_hex(b"new")));
    let answer = serde_json::to_value(&plan).unwrap();
    assert_eq!(
        answer["stages"][0]["roles"][1]["change"], "added",
        "{answer}"
    );
}
