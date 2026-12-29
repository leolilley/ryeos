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

#[test]
fn a_source_that_brings_a_wider_role_cannot_widen_the_judgement_of_a_readable_installed_one() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let opts = make_opts(&state);
    let report = run_init(&opts).expect("init");
    // Narrow the installed `full` role to a list that holds no command
    // registration, signed by the publisher so it still reads. The source
    // tree still carries the wildcard role.
    let role = state.join(".ryeos/bundles/core/.ryeos/node/roles/full.yaml");
    let body = ryeos_node_runtime::node_config_source::strip_signature(
        &fs::read_to_string(&role).unwrap(),
    );
    let narrowed = body.replacen(
        "- name: \"*\"",
        "- name: ryeos.execute.service.bundle/list",
        1,
    );
    assert_ne!(narrowed, body, "the fixture must narrow the wildcard");
    let publisher = lillux::crypto::load_signing_key(
        &make_opts(&state).trust_files[0]
            .parent()
            .unwrap()
            .join("PUBLISHER_DEV.pem"),
    )
    .expect("the development publisher key");
    fs::write(
        &role,
        lillux::signature::sign_content(&narrowed, &publisher, "#", None),
    )
    .unwrap();
    assert!(
        unreadable_now(&state, &report.user_key_fingerprint).is_empty(),
        "the narrowed role is signed, so it reads"
    );
    let refused = format!("{:#}", run_init(&opts).unwrap_err());
    assert!(
        refused.contains("bundle_command_capability_missing"),
        "the installed role judges, not the source's wildcard: {refused}"
    );
    assert!(
        !log_text(&state).contains("installed_roles_unreadable"),
        "a readable installed role never takes the first phase"
    );
    assert!(
        init_completion_path(&state).exists(),
        "a bundle refused in the first pass leaves the completion record in place"
    );
}

#[test]
fn a_source_that_changes_after_it_was_judged_is_refused_on_the_staging_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let source = tmp.path().join("source");
    crate::bundle_install::replace::copy_dir_recursive(&make_opts(&state).source_dir, &source)
        .unwrap();
    let mut opts = make_opts(&state);
    opts.source_dir = source.clone();
    run_init(&opts).expect("init");
    // The first pass has judged every bundle when the first copy is announced;
    // a change made now is one the judgement never read.
    let refused = run_init_with_progress(&opts, |progress| {
        if let (InitPhase::InstallingBundles, Some(name)) = (progress.phase, &progress.detail) {
            fs::write(
                source.join(name).join(".ryeos/changed-after-judging.txt"),
                "x",
            )
            .unwrap();
        }
        Ok(())
    })
    .unwrap_err();
    assert!(
        format!("{refused:#}").contains("bundle_source_changed"),
        "{refused:#}"
    );
}

#[test]
fn a_repair_is_logged_whether_or_not_the_cores_record_survived_the_damage() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let opts = make_opts(&state);
    let report = run_init(&opts).expect("init");
    damage_installed_core(&state);
    fs::remove_file(core_record(&state)).unwrap();
    run_init(&opts).expect("init repairs the damaged core");
    assert!(unreadable_now(&state, &report.user_key_fingerprint).is_empty());
    assert!(
        log_text(&state).contains("installed_roles_unreadable"),
        "the log records the repair when the record had to be admitted again"
    );
}
