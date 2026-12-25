//! A first run installs the bundles that provide genesis's roles, writes
//! genesis, then judges every other bundle before its copy; every run over a
//! node that has a log judges each bundle before its copy.

use super::genesis_init_tests::make_opts;
use super::*;

fn core_record(state: &Path) -> PathBuf {
    state.join(ryeos_node_runtime::bundle_admission::record_relative_path(
        "core",
    ))
}

#[test]
fn a_first_run_killed_after_genesis_and_before_core_is_admitted_finishes_on_rerun() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let opts = make_opts(&state);
    // Genesis is written in the step after `Finalizing`; the next bundle to
    // install is the first one judged, with core copied and not yet admitted.
    let mut past_genesis = false;
    let killed = run_init_with_progress(&opts, |progress| {
        past_genesis |= progress.phase == InitPhase::Finalizing;
        if past_genesis && progress.phase == InitPhase::InstallingBundles {
            bail!("killed after genesis");
        }
        Ok(())
    })
    .unwrap_err();
    assert!(
        format!("{killed:#}").contains("killed after genesis"),
        "{killed:#}"
    );
    assert!(
        !core_record(&state).exists(),
        "core was copied, not admitted"
    );
    run_init(&opts).expect("a rerun finishes");
    assert!(core_record(&state).exists());
}

#[test]
fn a_first_run_killed_after_every_bundle_was_admitted_finishes_on_rerun() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let opts = make_opts(&state);
    run_init(&opts).expect("init");
    let before = std::fs::read_to_string(
        ryeos_node_runtime::authority_log::authority_log_dir(&state).join("log.jsonl"),
    )
    .unwrap();
    // The completion is the last thing a first run writes; taking it back
    // leaves a log of genesis and the admissions that followed it.
    std::fs::remove_file(init_completion_path(&state)).unwrap();
    lillux::atomic_write(&init_transaction_marker_path(&state), b"open\n").unwrap();
    run_init(&opts).expect("a rerun over genesis and its admissions finishes");
    let after = std::fs::read_to_string(
        ryeos_node_runtime::authority_log::authority_log_dir(&state).join("log.jsonl"),
    )
    .unwrap();
    assert!(
        after.starts_with(&before),
        "the log only grows: every entry written before is kept"
    );
    assert!(core_record(&state).exists());
}

#[test]
fn an_initialized_node_whose_authority_log_holds_nothing_is_refused_before_anything_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let opts = make_opts(&state);
    run_init(&opts).expect("init");
    std::fs::remove_dir_all(ryeos_node_runtime::authority_log::authority_log_dir(&state)).unwrap();
    let refused = run_init(&opts).unwrap_err();
    assert!(
        format!("{refused:#}").contains("authority_log_missing"),
        "{refused:#}"
    );
    assert!(
        init_completion_path(&state).exists(),
        "the refusal came before the completion was taken back"
    );
}
