use super::*;
use ryeos_state::project_identity::ProjectName;

fn identity() -> ProjectIdentity {
    ProjectIdentity::new(
        format!("pid:v1:{}", "ab".repeat(32)).parse().unwrap(),
        ProjectName::new("demo").unwrap(),
    )
}

struct Node {
    root: tempfile::TempDir,
    identity: NodeIdentity,
}

fn node() -> Node {
    let root = tempfile::tempdir().unwrap();
    let identity = NodeIdentity::create(&root.path().join("node.key")).unwrap();
    Node { root, identity }
}

fn register_at(node: &Node, path: &str, digest: &str) -> RegistrationOutcome {
    register(&RegistrationChange {
        app_root: node.root.path(),
        node: &node.identity,
        request_digest: digest,
        path: Path::new(path),
        identity: &identity(),
    })
    .unwrap()
}

fn digest(byte: char) -> String {
    byte.to_string().repeat(64)
}

#[test]
fn a_registered_checkout_gets_an_id_and_registering_it_again_keeps_it() {
    let node = node();
    let first = register_at(&node, "/work/demo", &digest('1'));
    let id = first.checkout_id.clone().expect("the checkout has an id");
    assert_eq!(id.len(), 32);
    let again = register_at(&node, "/work/demo", &digest('2'));
    assert!(!again.changed);
    assert_eq!(again.checkout_id.as_deref(), Some(id.as_str()));
}

#[test]
fn two_checkouts_of_one_project_have_two_ids() {
    let node = node();
    let a = register_at(&node, "/work/a", &digest('1'));
    let b = register_at(&node, "/work/b", &digest('2'));
    assert_ne!(a.checkout_id, b.checkout_id);
    assert_eq!(b.paths.len(), 2);
}

#[test]
fn a_move_keeps_the_checkouts_id_and_changes_its_path() {
    let node = node();
    let before = register_at(&node, "/work/demo", &digest('1'));
    let moved = move_checkout(&RegistrationMove {
        app_root: node.root.path(),
        node: &node.identity,
        request_digest: &digest('3'),
        from: Path::new("/work/demo"),
        to: Path::new("/elsewhere/demo"),
        identity: &identity(),
    })
    .unwrap();
    assert!(moved.changed);
    assert_eq!(moved.checkout_id, before.checkout_id);
    assert_eq!(moved.paths, vec![PathBuf::from("/elsewhere/demo")]);
    // Registered again at the old path it is a new checkout with a new id.
    let again = register_at(&node, "/work/demo", &digest('4'));
    assert_ne!(again.checkout_id, before.checkout_id);
}

#[test]
fn a_move_from_an_unregistered_path_or_onto_a_registered_one_is_refused() {
    let node = node();
    register_at(&node, "/work/a", &digest('1'));
    register_at(&node, "/work/b", &digest('2'));
    let attempt = |from: &str, to: &str| {
        move_checkout(&RegistrationMove {
            app_root: node.root.path(),
            node: &node.identity,
            request_digest: &digest('5'),
            from: Path::new(from),
            to: Path::new(to),
            identity: &identity(),
        })
    };
    assert!(attempt("/work/missing", "/work/c").is_err());
    assert!(attempt("/work/a", "/work/b").is_err());
    let same = attempt("/work/a", "/work/a").unwrap();
    assert!(!same.changed);
}

fn heads(node: &Node) -> ryeos_node_runtime::item_revision::RevisionHeads {
    ryeos_node_runtime::item_revision::RevisionHeads::for_writer(node.root.path(), &node.identity)
        .with_keys(std::sync::Arc::new(
            ryeos_app::project_registry::RegistryKeys::new(
                node.root.path(),
                node.identity.verifying_key().clone(),
            ),
        ))
}

#[test]
fn a_folder_move_leaves_the_revision_head_in_place() {
    use ryeos_node_runtime::item_revision::ProjectHead;
    let node = node();
    let work = tempfile::tempdir().unwrap();
    let old = work.path().join("demo");
    std::fs::create_dir(&old).unwrap();
    let old = std::fs::canonicalize(&old).unwrap();
    register_at(&node, old.to_str().unwrap(), &digest('1'));
    let heads = heads(&node);
    heads
        .record(&old, "directive:greet", 3, &"d".repeat(64))
        .unwrap();
    let key = heads.key_for(&old).unwrap();
    assert!(key.is_registered(), "{key}");

    let new = work.path().join("renamed");
    std::fs::rename(&old, &new).unwrap();
    let new = std::fs::canonicalize(&new).unwrap();
    move_checkout(&RegistrationMove {
        app_root: node.root.path(),
        node: &node.identity,
        request_digest: &digest('2'),
        from: &old,
        to: &new,
        identity: &identity(),
    })
    .unwrap();

    assert_eq!(heads.key_for(&new).unwrap(), key);
    assert_eq!(heads.checkout_of(&key), Some(new.clone()));
    match heads.read(&new).unwrap() {
        ProjectHead::Present(items) => assert_eq!(items["directive:greet"].seq, 3),
        other => panic!("the head did not follow the move: {other:?}"),
    }
}

#[test]
fn an_unregistered_folder_is_named_by_its_path_and_carries_no_identity() {
    let node = node();
    let work = tempfile::tempdir().unwrap();
    let folder = std::fs::canonicalize(work.path()).unwrap();
    let key = heads(&node).key_for(&folder).unwrap();
    assert!(!key.is_registered());
    assert_eq!(key.as_str(), folder.to_str().unwrap());
}
