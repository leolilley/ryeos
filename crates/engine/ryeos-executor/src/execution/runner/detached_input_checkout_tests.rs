//! A detached child resumes on a real pinned checkout with its by-hash
//! workspace input re-attached. The fixture stores two project snapshots in
//! the state's own store, builds the resume record by hand (production reads
//! it from the launch metadata of the spawned thread) and calls the
//! production rebuild.

use super::*;
use crate::execution::pinned_child_authority_tests::store_test_snapshot;
use ryeos_app::launch_metadata::OriginalPushedHeadRef;
use ryeos_state::objects::WorkspaceGenerationPair;

#[test]
fn a_resumed_detached_child_checks_out_its_pinned_base_and_re_attaches_its_input() {
    let (_temp, _store_owner, state) =
        crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture();
    // The daemon arms the node-owned copy allowance at start-up; the test
    // arms it the same way, with the production function.
    crate::execution::arm_private_materialization_copy_limit(32 * 1024 * 1024).unwrap();
    let authority = crate::execution::pinned_state_authority(&state).unwrap();
    let base = store_test_snapshot(&authority, &[("data/a.txt", "base\n")]);
    let input = store_test_snapshot(&authority, &[("data/a.txt", "input at detach\n")]);
    let stale = tempfile::tempdir().unwrap();
    let mut resume = super::tests::resume_record(
        ProjectContext::LocalPath {
            path: stale.path().to_path_buf(),
        },
        Some(OriginalPushedHeadRef {
            snapshot_hash: base,
            original_project_path: PathBuf::from("/laptop/proj"),
        }),
    );
    let pair = WorkspaceGenerationPair {
        snapshot_hash: input,
        output_capture_hash: None,
    };
    resume.workspace_input = Some(pair.clone());

    let (provenance, context) = execution_provenance_from_resume_context(&state, &resume).unwrap();
    assert_eq!(
        provenance.immutable_workspace_input_generation(),
        Some(pair),
        "the sealed input is re-attached to the rebuilt root"
    );
    let ProjectContext::LocalPath { path } = context else {
        panic!("a pinned resume rebuilds a checkout path");
    };
    assert_eq!(
        std::fs::read_to_string(path.join("data/a.txt")).unwrap(),
        "base\n",
        "the checkout is the pinned base, not the input generation"
    );

    // Positive control: the same record without an input re-attaches none.
    resume.workspace_input = None;
    let (plain, _plain_context) =
        execution_provenance_from_resume_context(&state, &resume).unwrap();
    assert_eq!(plain.immutable_workspace_input_generation(), None);
}
