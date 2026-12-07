//! The daemon mark is process-wide and cannot be undone, so it is exercised
//! in this test binary of its own and in one test, where it cannot change
//! what any other test sees.

use ryeos_node_runtime::identity::{
    NODE_IDENTITY_NOT_ESTABLISHED, NodeIdentity, NodeIdentityRefusal,
    establish_opened_node_identity, mark_daemon_process, node_fingerprint_for_trust,
};

/// A node root holding a key file and its self-signed public identity.
fn node_root() -> (tempfile::TempDir, NodeIdentity) {
    let root = tempfile::tempdir().unwrap();
    let key_path =
        ryeos_engine::roots::RuntimeRoot::new(root.path().to_path_buf()).node_signing_key_path();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    let identity = NodeIdentity::create(&key_path).unwrap();
    identity
        .write_public_identity(&ryeos_engine::trust::node_public_identity_path(root.path()))
        .unwrap();
    (root, identity)
}

#[test]
fn a_marked_daemon_serves_its_held_key_and_refuses_any_other_root() {
    let (held_root, held) = node_root();
    let (other_root, other) = node_root();
    establish_opened_node_identity(held_root.path(), &held).unwrap();
    // Before the mark, a root this process does not hold is the
    // cross-checked unopened read.
    assert_eq!(
        node_fingerprint_for_trust(other_root.path()).unwrap(),
        other.fingerprint()
    );

    mark_daemon_process();
    assert_eq!(
        node_fingerprint_for_trust(held_root.path()).unwrap(),
        held.fingerprint()
    );
    // After the mark the same untampered root is refused: the daemon never
    // falls back to a file read.
    let refused = node_fingerprint_for_trust(other_root.path()).unwrap_err();
    assert_eq!(
        NodeIdentityRefusal::find(&refused).map(NodeIdentityRefusal::code),
        Some(NODE_IDENTITY_NOT_ESTABLISHED),
        "{refused:#}"
    );
}
