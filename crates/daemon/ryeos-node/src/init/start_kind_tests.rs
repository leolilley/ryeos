//! What kind of start an initialization is comes from what the app root holds,
//! not from whether the operator's key file is on its volume: a key the
//! operator supplied is never written there.

use super::*;

fn opts(state: &Path) -> InitOptions {
    InitOptions {
        app_root: state.to_path_buf(),
        bind: None,
        uds_path: None,
        source_dir: state.to_path_buf(),
        trust_files: Vec::new(),
        node_profile: None,
        host_class: None,
        substrate_identity: None,
        replace_node_policy_generation: false,
        policy_carry: Default::default(),
        replace_substrate_identity: false,
        confirm_substrate_identity_replacement: false,
        invalidate_bindings: Vec::new(),
        skip_preflight: true,
    }
}

fn kind_of(opts: &InitOptions) -> StartKind {
    classify_start(opts, InitAuthority::OperatorProcess).unwrap()
}

fn kind(state: &Path) -> StartKind {
    kind_of(&opts(state))
}

fn touch(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, b"x").unwrap();
}

fn key_file(state: &Path) -> PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(state.to_path_buf()).operator_signing_key_path()
}

#[test]
fn an_empty_root_is_a_first_run() {
    let root = tempfile::tempdir().unwrap();
    assert!(kind(root.path()) == StartKind::First);
}

#[test]
fn a_finished_node_without_its_operator_key_on_the_volume_is_an_existing_node() {
    let root = tempfile::tempdir().unwrap();
    touch(&init_completion_path(root.path()));
    assert!(!key_file(root.path()).exists());
    assert!(kind(root.path()) == StartKind::Existing);
}

#[test]
fn a_node_with_its_own_transaction_open_and_no_key_on_the_volume_is_an_existing_node() {
    let root = tempfile::tempdir().unwrap();
    touch(&init_transaction_marker_path(root.path()));
    assert!(kind(root.path()) == StartKind::Existing);
}

#[test]
fn a_root_with_no_key_and_no_identity_state_is_a_first_run() {
    let root = tempfile::tempdir().unwrap();
    touch(
        &root
            .path()
            .join(ryeos_engine::AI_DIR)
            .join("node/layout-marker"),
    );
    assert!(!key_file(root.path()).exists());
    assert!(kind(root.path()) == StartKind::First);
}

#[test]
fn a_root_a_supplied_key_first_run_left_without_blockers_is_resumed() {
    let root = tempfile::tempdir().unwrap();
    touch(&root.path().join(ryeos_engine::AI_DIR).join("state/runtime"));
    assert!(!key_file(root.path()).exists());
    assert!(kind(root.path()) == StartKind::Resume);
}

#[test]
fn a_root_with_no_key_and_a_ledger_is_refused_as_incomplete() {
    let root = tempfile::tempdir().unwrap();
    touch(
        &root
            .path()
            .join(ryeos_engine::AI_DIR)
            .join("state")
            .join(ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME),
    );
    let error = classify_start(&opts(root.path()), InitAuthority::OperatorProcess)
        .err()
        .expect("a ledger blocks a resume");
    assert!(
        format!("{error:#}").starts_with("init_incomplete_root:"),
        "{error:#}"
    );
}

#[test]
fn a_finished_node_with_its_key_on_the_volume_stays_an_existing_node() {
    let root = tempfile::tempdir().unwrap();
    touch(&key_file(root.path()));
    touch(&init_completion_path(root.path()));
    assert!(kind(root.path()) == StartKind::Existing);
}

#[test]
fn a_root_a_failed_run_left_with_a_key_on_the_volume_is_resumed() {
    let root = tempfile::tempdir().unwrap();
    touch(&key_file(root.path()));
    assert!(kind(root.path()) == StartKind::Resume);
}

fn make_opts(state: &Path) -> InitOptions {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|p| p.join("bundles").is_dir())
        .expect("workspace root with bundles/ directory")
        .to_path_buf();
    InitOptions {
        source_dir: workspace.join("bundles"),
        trust_files: vec![workspace.join(".dev-keys/PUBLISHER_DEV_TRUST.toml")],
        node_profile: Some("standard".to_owned()),
        host_class: Some("local".to_owned()),
        substrate_identity: Some(
            SubstrateIdentity::new(
                format!("sha256:{}", "1".repeat(64)),
                1,
                Some("standard".to_owned()),
                Some("local".to_owned()),
            )
            .unwrap(),
        ),
        ..opts(state)
    }
}

#[test]
fn a_supplied_key_first_run_that_failed_midway_completes_when_run_again() {
    use ryeos_node_runtime::condition::KeyCustody;
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let held = tmp.path().join("operator.pem");
    lillux::crypto::create_signing_key(&held).expect("held key");
    let ceremony = || {
        let supplied = SuppliedOperatorKey::read(&held, &state)
            .unwrap()
            .with_custody(KeyCustody::File);
        InitOperatorCeremony {
            profile: InitOperatorProfile::default(),
            entropy_contribution: None,
            supplied_key: Some(supplied),
            holders: Vec::new(),
        }
    };
    // The failure of a run whose journal is off, as in a run from before the
    // journal: the identity, keys and registry stay on disk.
    {
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        run_init_under_lock_on_storage(
            &make_opts(&state),
            InitAuthority::OperatorProcess,
            Some(ceremony()),
            &lock,
            None,
            lillux::process_control::RootStorageFacts::observe,
            |progress| {
                if progress.phase == InitPhase::DiscoveringBundles {
                    bail!("simulated failure before the bundles install");
                }
                Ok(())
            },
        )
        .expect_err("the first run fails before its bundles install");
    }
    assert!(
        PriorNodeState::observe(&state)
            .unwrap()
            .identity_state_present,
        "the failed run left the node's identity state"
    );
    assert!(
        kind_of(&make_opts(&state)) == StartKind::Resume,
        "a supplied-key root a failed run left is resumed"
    );
    let report = run_init_with_operator_ceremony(&make_opts(&state), ceremony(), |_| Ok(()))
        .expect("the run left by the failed first run completes");
    assert!(!report.user_key_fingerprint.is_empty());
    assert!(init_completion_path(&state).exists());
}
