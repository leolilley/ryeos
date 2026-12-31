//! A running node reads a role in its own space only as its authority log's
//! head records it: an older node-signed role file put back, with or without
//! the older head beside it, is refused, and so are a logged role file
//! deleted and a node-signed role file the log does not record; a real role
//! change is read at once and moves the floor a head put back is judged
//! against.

use ryeos_api::test_support as test_state;

use ryeos_app::state::AppState;
use ryeos_node_runtime::role::Role;

const NARROW: &str = "capabilities:\n  - name: ryeos.execute.service.trust/list\n    scope: any\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: true\nleaver_role: none\n";
const WIDER: &str = "capabilities:\n  - name: ryeos.execute.service.trust/list\n    scope: any\n  - name: ryeos.execute.service.vault/list\n    scope: any\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: true\nleaver_role: none\n";
const VAULT: &str = "ryeos.execute.service.vault/list";

fn plant(state: &AppState, body: &str) {
    test_state::plant_node_role(
        state,
        "member",
        &lillux::signature::sign_content(body, state.identity.signing_key(), "#", None),
    );
}

fn role_file(state: &AppState) -> std::path::PathBuf {
    state
        .config
        .app_root
        .join(ryeos_node_runtime::authority_log::node_roles::NODE_ROLES_DIR)
        .join("member.yaml")
}

fn head_file(state: &AppState) -> std::path::PathBuf {
    ryeos_node_runtime::authority_log::authority_log_dir(&state.config.app_root).join("head.json")
}

fn read(state: &AppState) -> Result<Role, ryeos_node_runtime::role_gate::RoleRefusal> {
    Role::read_live(&state.engine, "member", state.identity.fingerprint())
}

fn holds(role: &Role, capability: &str) -> bool {
    role.capabilities.iter().any(|held| held.name == capability)
}

/// The wider role and its head, then the narrower role logged over it.
fn narrowed(state: &AppState) -> (Vec<u8>, Vec<u8>) {
    plant(state, WIDER);
    assert!(holds(&read(state).unwrap(), VAULT));
    let older = (
        std::fs::read(role_file(state)).unwrap(),
        std::fs::read(head_file(state)).unwrap(),
    );
    plant(state, NARROW);
    assert!(!holds(&read(state).unwrap(), VAULT));
    older
}

fn refused_not_logged(state: &AppState) -> String {
    let refused = read(state).unwrap_err();
    assert_eq!(refused.code(), "node_space_role_not_logged", "{refused}");
    refused.to_string()
}

/// Refused as a head behind one this process verified, naming both.
fn refused_rollback(state: &AppState) {
    let refused = read(state).unwrap_err();
    assert_eq!(refused.code(), "authority_log_rollback", "{refused}");
    let shown = refused.to_string();
    assert!(shown.contains("behind"), "{shown}");
}

#[test]
fn an_older_role_file_and_head_put_back_on_a_running_node_are_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    let (role, head) = narrowed(&state);
    // The older, wider file alone.
    std::fs::write(role_file(&state), &role).unwrap();
    refused_not_logged(&state);
    // And the older head beside it, which records that file.
    std::fs::write(head_file(&state), &head).unwrap();
    refused_rollback(&state);
}

#[test]
fn an_older_role_file_and_head_put_back_while_stopped_are_refused_after_the_start() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    let (role, head) = narrowed(&state);
    std::fs::write(role_file(&state), &role).unwrap();
    std::fs::write(head_file(&state), &head).unwrap();
    // The start opens the log with its whole chain verified and signs the
    // head again at its last entry, which records the narrower file.
    ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: Some(&state.config.authorized_keys_dir),
        app_root: &state.config.app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: None,
        now: lillux::time::unix_secs_now(),
    }
    .head()
    .unwrap();
    refused_not_logged(&state);
}

#[test]
fn a_role_change_is_read_at_once_and_a_head_from_before_it_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    plant(&state, NARROW);
    let before = std::fs::read(head_file(&state)).unwrap();
    assert!(!holds(&read(&state).unwrap(), VAULT));
    plant(&state, WIDER);
    assert!(holds(&read(&state).unwrap(), VAULT));
    std::fs::write(head_file(&state), &before).unwrap();
    refused_rollback(&state);
}

#[test]
fn a_logged_role_file_deleted_on_a_running_node_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    plant(&state, NARROW);
    read(&state).unwrap();
    std::fs::remove_file(role_file(&state)).unwrap();
    refused_not_logged(&state);
}

#[test]
fn a_node_signed_role_file_the_log_does_not_record_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    let unlogged = role_file(&state).with_file_name("unlogged.yaml");
    std::fs::create_dir_all(unlogged.parent().unwrap()).unwrap();
    std::fs::write(
        &unlogged,
        lillux::signature::sign_content(NARROW, state.identity.signing_key(), "#", None),
    )
    .unwrap();
    let refused =
        Role::read_live(&state.engine, "unlogged", state.identity.fingerprint()).unwrap_err();
    assert_eq!(refused.code(), "node_space_role_not_logged", "{refused}");
}

#[test]
fn a_head_that_cannot_be_read_for_the_machine_is_unavailable_not_unlogged() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    plant(&state, NARROW);
    std::fs::remove_file(head_file(&state)).unwrap();
    std::fs::create_dir(head_file(&state)).unwrap();
    let refused = read(&state).unwrap_err();
    // An I/O failure of the machine is asked to be retried, not judged as a
    // head or role that is bad.
    assert_eq!(refused.code(), "role_unavailable", "{refused}");
    assert!(refused.to_string().contains("head.json"), "{refused}");
}
