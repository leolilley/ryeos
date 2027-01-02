//! A detached child resumes on a real pinned checkout with its by-hash
//! workspace input re-attached. The fixture stores two project snapshots in
//! the state's own store, builds the resume record by hand (production reads
//! it from the launch metadata of the spawned thread) and calls the
//! production rebuild.

use super::*;
use crate::execution::pinned_child_authority_tests::store_test_snapshot;
use ryeos_app::launch_metadata::OriginalPushedHeadRef;
use ryeos_state::objects::WorkspaceGenerationPair;

/// The resumed run's own record, written before the rebuild, carrying the
/// authority (and so the base) the resume record names.
fn record_resumed_run(state: &ryeos_app::state::AppState, thread_id: &str, resume: &ResumeContext) {
    let mut record =
        crate::augmentations::compose_context_positions::tests::augmentation_child_record(
            thread_id,
        );
    record.project_root = resume
        .project_authority
        .project_root_projection()
        .map(std::path::Path::to_path_buf);
    record.base_project_snapshot_hash = resume
        .project_authority
        .operational_snapshot_projection()
        .map(str::to_owned);
    record.project_authority = resume.project_authority.clone();
    state.state_store.create_thread_for_test(&record).unwrap();
}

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
            snapshot_hash: base.clone(),
            original_project_path: stale.path().to_path_buf(),
        }),
    );
    let pair = WorkspaceGenerationPair {
        snapshot_hash: input,
        output_capture_hash: None,
    };
    resume.workspace_input = Some(pair.clone());
    record_resumed_run(&state, "T-resumed-run", &resume);

    let (provenance, context) = execution_provenance_from_resume_context(
        &state,
        ResumeSnapshotProof::Recorded("T-resumed-run"),
        &resume,
    )
    .unwrap();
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
    let (plain, _plain_context) = execution_provenance_from_resume_context(
        &state,
        ResumeSnapshotProof::Recorded("T-resumed-run"),
        &resume,
    )
    .unwrap();
    assert_eq!(plain.immutable_workspace_input_generation(), None);
}

fn one_item_resolution() -> ryeos_engine::resolution::ResolutionOutput {
    use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace};
    use ryeos_engine::resolution::TrustClass;
    use ryeos_engine::resolution::{
        KindComposedView, ResolutionOutput, ResolutionStepName, ResolvedAncestor,
    };
    let root = ResolvedAncestor {
        requested_id: "knowledge:test/doc".to_string(),
        resolved_ref: "knowledge:test/doc".to_string(),
        source_path: PathBuf::from("/tmp/knowledge:test/doc"),
        source_space: ItemSpace::Bundle,
        source_root: ItemSourceRoot::Bundle {
            name: "fixture".to_string(),
        },
        trust_class: TrustClass::TrustedBundle,
        signer_fingerprint: Some("fixture-signer".to_string()),
        alias_resolution: None,
        added_by: ResolutionStepName::PipelineInit,
        raw_content: "hello".to_string(),
        source_content_digest: "0".repeat(16),
        raw_content_digest: "0".repeat(16),
    };
    ResolutionOutput {
        root,
        ancestors: vec![],
        references_edges: vec![],
        referenced_items: vec![],
        step_outputs: std::collections::HashMap::new(),
        effective_trust_class: TrustClass::TrustedBundle,
        composed: KindComposedView::identity(json!({})),
    }
}

#[test]
fn the_process_of_a_detached_child_sees_its_input_in_a_private_root_not_its_own_checkout() {
    crate::execution::arm_private_materialization_copy_limit(32 * 1024 * 1024).unwrap();
    let (_temp, _store_owner, state) =
        crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture();
    let authority = crate::execution::pinned_state_authority(&state).unwrap();
    let base = store_test_snapshot(&authority, &[("data/a.txt", "base\n")]);
    let input = store_test_snapshot(&authority, &[("data/a.txt", "input at detach\n")]);
    let stale = tempfile::tempdir().unwrap();
    let mut resume = super::tests::resume_record(
        ProjectContext::LocalPath {
            path: stale.path().to_path_buf(),
        },
        Some(OriginalPushedHeadRef {
            snapshot_hash: base.clone(),
            original_project_path: stale.path().to_path_buf(),
        }),
    );
    resume.workspace_input = Some(WorkspaceGenerationPair {
        snapshot_hash: input,
        output_capture_hash: None,
    });
    record_resumed_run(&state, "T-resumed-run", &resume);
    let (provenance, context) = execution_provenance_from_resume_context(
        &state,
        ResumeSnapshotProof::Recorded("T-resumed-run"),
        &resume,
    )
    .unwrap();
    let ProjectContext::LocalPath { path: checkout } = context else {
        panic!("a pinned resume rebuilds a checkout path");
    };

    let prepared = prepare_process_inputs(
        &state,
        &state.isolation,
        &provenance,
        "T-runtime-parent",
        &one_item_resolution(),
        &checkout,
        crate::execution::source_closure::SourceMountPlacement::Project,
        false,
    )
    .unwrap();

    assert_ne!(
        prepared.path, checkout,
        "the process is given a private root"
    );
    assert_eq!(
        std::fs::read_to_string(prepared.path.join("data/a.txt")).unwrap(),
        "input at detach\n",
        "the private root holds the sealed input generation"
    );
    assert_eq!(
        std::fs::read_to_string(checkout.join("data/a.txt")).unwrap(),
        "base\n",
        "the child's own pinned checkout is untouched"
    );
    // A write in the private root reaches neither the checkout nor the input.
    std::fs::write(prepared.path.join("data/a.txt"), "process wrote\n").unwrap();
    assert_eq!(
        std::fs::read_to_string(checkout.join("data/a.txt")).unwrap(),
        "base\n"
    );
}

/// Two detaches with a worker write between them. Each child is built from
/// the pinned base generation and sees, in its private root, the input of its
/// own capture: the second child the newer data, and the first child's input
/// is unchanged by the second capture. A control-directory file the worker wrote is data
/// in the input; the child's own checkout still resolves it from the base.
#[test]
fn two_detached_children_each_see_the_input_of_their_own_capture_and_resolve_from_base() {
    crate::execution::arm_private_materialization_copy_limit(32 * 1024 * 1024).unwrap();
    let (_temp, _store_owner, state) =
        crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture();
    let authority = crate::execution::pinned_state_authority(&state).unwrap();
    let control_file = ".ryeos/knowledge/doc.md";
    let base = store_test_snapshot(
        &authority,
        &[("data/a.txt", "base\n"), (control_file, "base doc\n")],
    );
    let first = store_test_snapshot(
        &authority,
        &[
            ("data/a.txt", "first write\n"),
            (control_file, "worker doc\n"),
        ],
    );
    let second = store_test_snapshot(
        &authority,
        &[
            ("data/a.txt", "second write\n"),
            (control_file, "worker doc\n"),
        ],
    );
    state
        .state_store
        .create_thread_for_test(
            &crate::augmentations::compose_context_positions::tests::augmentation_child_record(
                "T-runtime-second",
            ),
        )
        .unwrap();
    // The second child's thread is claimed the way the fixture claims the first.
    state
        .state_store
        .claim_thread_launch_active("T-runtime-second", "claim-second", "daemon:runtime-test")
        .unwrap()
        .unwrap();
    let stale = tempfile::tempdir().unwrap();
    let child = |input: &str, thread_id: &str| {
        let mut resume = super::tests::resume_record(
            ProjectContext::LocalPath {
                path: stale.path().to_path_buf(),
            },
            Some(OriginalPushedHeadRef {
                snapshot_hash: base.clone(),
                original_project_path: stale.path().to_path_buf(),
            }),
        );
        resume.workspace_input = Some(WorkspaceGenerationPair {
            snapshot_hash: input.to_owned(),
            output_capture_hash: None,
        });
        record_resumed_run(&state, &format!("T-resumed-{thread_id}"), &resume);
        let (provenance, context) = execution_provenance_from_resume_context(
            &state,
            ResumeSnapshotProof::Recorded(&format!("T-resumed-{thread_id}")),
            &resume,
        )
        .unwrap();
        let ProjectContext::LocalPath { path: checkout } = context else {
            panic!("a pinned resume rebuilds a checkout path");
        };
        let prepared = prepare_process_inputs(
            &state,
            &state.isolation,
            &provenance,
            thread_id,
            &one_item_resolution(),
            &checkout,
            crate::execution::source_closure::SourceMountPlacement::Project,
            false,
        )
        .unwrap();
        // The provenance owns the checkout: keep it alive with the result.
        (checkout, prepared, provenance)
    };
    let read = |root: &Path, file: &str| std::fs::read_to_string(root.join(file)).unwrap();

    let (first_checkout, first_prepared, _first_provenance) = child(&first, "T-runtime-parent");
    assert_eq!(read(&first_prepared.path, "data/a.txt"), "first write\n");
    let (second_checkout, second_prepared, _second_provenance) = child(&second, "T-runtime-second");
    assert_eq!(
        read(&second_prepared.path, "data/a.txt"),
        "second write\n",
        "the second child sees the newer data"
    );
    assert_eq!(
        read(&first_prepared.path, "data/a.txt"),
        "first write\n",
        "the second capture leaves the first child's input unchanged"
    );
    for checkout in [&first_checkout, &second_checkout] {
        assert_eq!(read(checkout, "data/a.txt"), "base\n");
        assert_eq!(
            read(checkout, control_file),
            "base doc\n",
            "items resolve from the base"
        );
    }
}

#[test]
fn a_resume_whose_own_record_does_not_name_the_snapshot_is_refused_like_a_missing_one() {
    let (_temp, _store_owner, state) =
        crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture();
    crate::execution::arm_private_materialization_copy_limit(32 * 1024 * 1024).unwrap();
    let authority = crate::execution::pinned_state_authority(&state).unwrap();
    let base = store_test_snapshot(&authority, &[("data/a.txt", "base\n")]);
    let other = store_test_snapshot(&authority, &[("data/a.txt", "another owner\n")]);
    let stale = tempfile::tempdir().unwrap();
    let resume_for = |hash: &str| {
        super::tests::resume_record(
            ProjectContext::LocalPath {
                path: stale.path().to_path_buf(),
            },
            Some(OriginalPushedHeadRef {
                snapshot_hash: hash.to_owned(),
                original_project_path: stale.path().to_path_buf(),
            }),
        )
    };
    record_resumed_run(&state, "T-resumed-own", &resume_for(&base));
    let refusals: Vec<String> = [other.as_str(), &"e".repeat(64)]
        .into_iter()
        .map(|hash| {
            execution_provenance_from_resume_context(
                &state,
                ResumeSnapshotProof::Recorded("T-resumed-own"),
                &resume_for(hash),
            )
            .map(|_| ())
            .expect_err("a snapshot the run's record does not name is refused")
            .to_string()
            .replace(hash, "<hash>")
        })
        .collect();
    assert_eq!(refusals[0], refusals[1], "present and missing refuse alike");
    execution_provenance_from_resume_context(
        &state,
        ResumeSnapshotProof::Recorded("T-resumed-own"),
        &resume_for(&base),
    )
    .expect("the run's own snapshot passes");
}

#[test]
fn a_handoff_target_resumes_only_the_snapshot_its_placement_verified() {
    let (_temp, _store_owner, state) =
        crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture();
    crate::execution::arm_private_materialization_copy_limit(32 * 1024 * 1024).unwrap();
    let authority = crate::execution::pinned_state_authority(&state).unwrap();
    let base = store_test_snapshot(&authority, &[("data/a.txt", "base\n")]);
    let other = store_test_snapshot(&authority, &[("data/a.txt", "another owner\n")]);
    let stale = tempfile::tempdir().unwrap();
    let resume_for = |hash: &str| {
        super::tests::resume_record(
            ProjectContext::LocalPath {
                path: stale.path().to_path_buf(),
            },
            Some(OriginalPushedHeadRef {
                snapshot_hash: hash.to_owned(),
                original_project_path: stale.path().to_path_buf(),
            }),
        )
    };
    let refusal = |verified: &str, resolved: &str| {
        execution_provenance_from_resume_context(
            &state,
            ResumeSnapshotProof::VerifiedPlacement(verified),
            &resume_for(resolved),
        )
        .map(|_| ())
        .expect_err("a snapshot the placement did not verify is refused")
        .to_string()
        .replace(resolved, "<hash>")
    };
    assert_eq!(
        refusal(&base, &other),
        refusal(&base, &"e".repeat(64)),
        "a held hash and a missing one refuse alike"
    );
    execution_provenance_from_resume_context(
        &state,
        ResumeSnapshotProof::VerifiedPlacement(&base),
        &resume_for(&base),
    )
    .expect("the verified snapshot passes");
}
