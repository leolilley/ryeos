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

fn damage_installed_core(state: &Path) -> PathBuf {
    let manifest = state.join(".ryeos/bundles/core/.ryeos/manifest.yaml");
    let text = fs::read_to_string(&manifest).unwrap();
    let damaged = text.replacen(
        "runtime_authority:\n",
        "runtime_authority:\n  predecessor_only_authority: []\n",
        1,
    );
    assert_ne!(damaged, text, "the fixture must alter the closed wire");
    fs::write(&manifest, damaged).unwrap();
    manifest
}

fn log_text(state: &Path) -> String {
    fs::read_to_string(
        ryeos_node_runtime::authority_log::authority_log_dir(state).join("log.jsonl"),
    )
    .unwrap()
}

fn unreadable_now(state: &Path, holder: &str) -> Vec<(String, String)> {
    let node = ryeos_node_runtime::identity::NodeIdentity::load(
        &state.join(".ryeos/node/identity/private_key.pem"),
    )
    .unwrap();
    super::bundle_judge::unreadable_roles(state, &node, holder).unwrap()
}

#[test]
fn a_damaged_installed_core_is_repaired_through_the_first_phase_and_the_log_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let opts = make_opts(&state);
    let report = run_init(&opts).expect("init");
    assert!(
        unreadable_now(&state, &report.user_key_fingerprint).is_empty(),
        "a healthy node's roles all read"
    );
    assert!(!log_text(&state).contains("installed_roles_unreadable"));
    damage_installed_core(&state);
    assert!(
        !unreadable_now(&state, &report.user_key_fingerprint).is_empty(),
        "the damaged core's roles do not read"
    );
    run_init(&opts).expect("init repairs the damaged core");
    assert!(unreadable_now(&state, &report.user_key_fingerprint).is_empty());
    assert!(
        log_text(&state).contains("installed_roles_unreadable"),
        "the log records that the repair took the first phase"
    );
}

#[test]
fn a_repair_from_another_publishers_source_is_refused_naming_the_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let opts = make_opts(&state);
    run_init(&opts).expect("init");
    let manifest = damage_installed_core(&state);
    let text = fs::read_to_string(&manifest).unwrap();
    let first = text.lines().next().unwrap().to_owned();
    let signer = first.rsplit(':').next().unwrap().to_owned();
    let other = format!("{:0>width$}", "ab", width = signer.len());
    fs::write(
        &manifest,
        text.replacen(&first, &first.replace(&signer, &other), 1),
    )
    .unwrap();
    let refused = format!("{:#}", run_init(&opts).unwrap_err());
    assert!(refused.contains("repair_publisher_mismatch"), "{refused}");
}
