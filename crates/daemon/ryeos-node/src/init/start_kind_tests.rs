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

fn kind(state: &Path) -> StartKind {
    classify_start(&opts(state), InitAuthority::OperatorProcess).unwrap()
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
fn a_first_run_that_crashed_with_a_supplied_key_is_still_a_first_run() {
    let root = tempfile::tempdir().unwrap();
    touch(&root.path().join(ryeos_engine::AI_DIR).join("state/ledger"));
    assert!(!key_file(root.path()).exists());
    assert!(kind(root.path()) == StartKind::First);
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
