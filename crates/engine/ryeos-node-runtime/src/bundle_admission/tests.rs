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

mod install {
    use std::collections::BTreeMap;

    use super::*;
    use crate::authority_log::trim::Retention;
    use crate::state_lock::{StateLock, default_lock_path};

    const RETENTION: Retention = Retention {
        body_retention_secs: 1_000,
        envelope_retention_secs: 1_000,
        max_bytes: 1 << 30,
    };

    fn authority(named: &[&str]) -> CommandRegistrationAuthority {
        CommandRegistrationAuthority {
            claim_rules: Vec::new(),
            system_source_caps: Vec::new(),
            bundle_source_caps: named
                .iter()
                .map(|name| ((*name).to_owned(), Vec::new()))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    struct Node {
        dir: tempfile::TempDir,
        lock: StateLock,
        key: lillux::crypto::Ed25519SigningKey,
    }

    fn node() -> Node {
        let dir = tempfile::tempdir().unwrap();
        let lock = StateLock::acquire(&default_lock_path(dir.path())).unwrap();
        Node {
            dir,
            lock,
            key: node_key(1),
        }
    }

    impl Node {
        fn admit(
            &self,
            authority: &CommandRegistrationAuthority,
            bundle: &Path,
        ) -> Result<Envelope, ActRefusal> {
            let applier = Applier {
                app_root: self.dir.path(),
                held: &self.lock,
                node_key: &self.key,
                retention: Some(&RETENTION),
                now: 10,
            };
            admit_installed_bundle(
                &applier,
                Admission::Gated,
                installer(),
                authority,
                "core",
                bundle,
            )
        }

        fn digests(&self) -> BTreeSet<String> {
            admitted_digests(self.dir.path(), "core", &self.key.public_key())
        }
    }

    #[test]
    fn a_named_bundle_is_admitted_by_one_logged_act() {
        let node = node();
        let bundle = bundle_with(&[("a.yaml", "one")]);
        let envelope = node.admit(&authority(&["core"]), bundle.path()).unwrap();
        assert_eq!(envelope.kind, BUNDLE_INSTALL_KIND);
        assert!(node.digests().contains(&lillux::cas::sha256_hex(b"one")));
    }

    #[test]
    fn a_bundle_with_a_command_the_policy_does_not_name_writes_nothing() {
        let node = node();
        let bundle = bundle_with(&[("a.yaml", "one")]);
        let refusal = node.admit(&authority(&[]), bundle.path()).unwrap_err();
        assert!(
            matches!(&refusal, ActRefusal::Refused { code, .. } if *code == NOT_AUTHORIZED),
            "{refusal:?}"
        );
        assert!(node.digests().is_empty());
        assert!(!node.dir.path().join(record_relative_path("core")).exists());
    }

    #[test]
    fn a_bundle_with_no_command_installs_whether_or_not_the_policy_names_it() {
        let node = node();
        let bundle = tempfile::tempdir().unwrap();
        node.admit(&authority(&[]), bundle.path()).unwrap();
        assert!(node.digests().is_empty());
        assert!(node.dir.path().join(record_relative_path("core")).is_file());
    }
}
