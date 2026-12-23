use super::*;

fn node_key(seed: u8) -> lillux::crypto::Ed25519SigningKey {
    lillux::crypto::signing_key_from_seed(&[seed; 32])
}

fn installer() -> PrincipalId {
    format!("pid:v1:{}", "ab".repeat(32)).parse().unwrap()
}

fn bundle_with(commands: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in commands {
        let path = dir.path().join(COMMANDS_DIR).join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    dir
}

fn write_record(app_root: &Path, act: &Act) {
    let write = &act.writes[0];
    let target = app_root.join(&write.target);
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let crate::act_applier::Change::Put(bytes) = &write.change else {
        panic!("a record is put");
    };
    std::fs::write(target, bytes).unwrap();
}

#[test]
fn a_record_admits_exactly_the_digests_it_lists() {
    let key = node_key(1);
    let app = tempfile::tempdir().unwrap();
    let bundle = bundle_with(&[("a.yaml", "one"), ("sub/b.yaml", "two")]);
    let act = admission_act(app.path(), &key, "core", bundle.path(), installer(), &[]).unwrap();
    assert_eq!(act.kind, BUNDLE_INSTALL_KIND);
    write_record(app.path(), &act);
    let admitted = admitted_digests(app.path(), "core", &key.public_key());
    assert_eq!(admitted.len(), 2);
    assert!(admitted.contains(&lillux::cas::sha256_hex(b"one")));
    assert!(admitted.contains(&lillux::cas::sha256_hex(b"two")));
    // A swapped file's digest is not listed.
    assert!(!admitted.contains(&lillux::cas::sha256_hex(b"three")));
}

#[test]
fn no_record_admits_nothing() {
    let app = tempfile::tempdir().unwrap();
    let key = node_key(1);
    assert!(admitted_digests(app.path(), "core", &key.public_key()).is_empty());
}

#[test]
fn a_record_signed_by_another_key_admits_nothing() {
    let app = tempfile::tempdir().unwrap();
    let bundle = bundle_with(&[("a.yaml", "one")]);
    let act = admission_act(
        app.path(),
        &node_key(2),
        "core",
        bundle.path(),
        installer(),
        &[],
    )
    .unwrap();
    write_record(app.path(), &act);
    assert!(admitted_digests(app.path(), "core", &node_key(1).public_key()).is_empty());
}

#[test]
fn a_record_for_another_bundle_admits_nothing() {
    let key = node_key(1);
    let app = tempfile::tempdir().unwrap();
    let bundle = bundle_with(&[("a.yaml", "one")]);
    let act = admission_act(app.path(), &key, "core", bundle.path(), installer(), &[]).unwrap();
    write_record(app.path(), &act);
    std::fs::rename(
        app.path().join(record_relative_path("core")),
        app.path().join(record_relative_path("other")),
    )
    .unwrap();
    assert!(admitted_digests(app.path(), "other", &key.public_key()).is_empty());
}

#[test]
fn a_bundle_with_no_command_item_admits_an_empty_list() {
    let key = node_key(1);
    let app = tempfile::tempdir().unwrap();
    let bundle = tempfile::tempdir().unwrap();
    let act = admission_act(app.path(), &key, "core", bundle.path(), installer(), &[]).unwrap();
    assert_eq!(act.act["commands"], serde_json::json!([]));
}
