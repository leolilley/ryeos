use super::*;
use ryeos_engine::role_source::NodeRoleRecord as _;

fn role_path(app_root: &Path) -> std::path::PathBuf {
    app_root.join(NODE_ROLES_DIR).join("member.yaml")
}

fn node_key() -> PublicKey {
    lillux::crypto::signing_key_from_seed(&[7; 32]).public_key()
}

#[test]
fn a_head_that_cannot_be_read_is_unreadable_with_its_cause() {
    let app = tempfile::tempdir().unwrap();
    let dir = super::super::authority_log_dir(app.path());
    std::fs::create_dir_all(dir.join("head.json")).unwrap();
    let record = LoggedNodeRoles::new(app.path(), node_key());
    match record.recorded(&role_path(app.path())) {
        Err(NodeRoleRecordError::Unreadable(cause)) => {
            assert!(cause.contains("head.json"), "{cause}")
        }
        other => panic!("expected an unreadable head, got {other:?}"),
    }
    assert!(matches!(
        record.records_role("member"),
        Err(NodeRoleRecordError::Unreadable(_))
    ));
}

#[test]
fn a_log_that_does_not_open_on_a_stopped_node_keeps_its_cause() {
    let app = tempfile::tempdir().unwrap();
    let dir = super::super::authority_log_dir(app.path());
    std::fs::create_dir_all(dir.join("log.jsonl")).unwrap();
    let record = OpenedLogRoles::open(app.path(), &node_key());
    match record.recorded(&role_path(app.path())) {
        Err(NodeRoleRecordError::Unreadable(cause)) => {
            assert!(cause.contains("log.jsonl"), "{cause}")
        }
        other => panic!("expected the log's cause, got {other:?}"),
    }
}

#[test]
fn a_head_behind_the_floor_is_a_typed_rollback_naming_both_positions() {
    let app = tempfile::tempdir().unwrap();
    raise_head_floor(app.path(), 9);
    assert_eq!(
        head_floor(app.path(), 4),
        Err(NodeRoleRecordError::Rollback {
            head_seq: 4,
            verified_seq: 9
        })
    );
    assert_eq!(head_floor(app.path(), 9), Ok(()));
    assert_eq!(head_floor(app.path(), 12), Ok(()));
    assert!(matches!(
        head_floor(app.path(), 11),
        Err(NodeRoleRecordError::Rollback {
            head_seq: 11,
            verified_seq: 12
        })
    ));
}
