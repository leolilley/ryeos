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
    use super::*;
    use crate::authority_log::trim::Retention;
    use crate::state_lock::{StateLock, default_lock_path};
    use ryeos_runtime::command::CommandRegistrationRule;
    use ryeos_runtime::grant_check::{EntrySource, GrantEntry, Judged};

    const RETENTION: Retention = Retention {
        body_retention_secs: 1_000,
        envelope_retention_secs: 1_000,
        max_bytes: 1 << 30,
    };

    const DEMO: &str = "tokens: [\"demo\"]\ndescription: A demo command\ndispatch:\n  kind: execute_ref\n  execute: service:demo\n";
    const PLAIN: &str = "tokens: [\"plain\"]\ndescription: A plain command\ndispatch:\n  kind: execute_ref\n  execute: service:plain\n";
    const NEEDED: &str = "test.register.command.root.demo";

    /// A policy that protects the claim to the root token `demo`.
    fn policy() -> CommandRegistrationPolicy {
        CommandRegistrationPolicy {
            claim_rules: vec![CommandRegistrationRule {
                claim: ryeos_runtime::command::CommandRegistrationClaimPattern {
                    kind: "command.root".to_owned(),
                    value: "demo".to_owned(),
                },
                required_caps: vec![NEEDED.to_owned()],
            }],
            system_source_caps: Vec::new(),
        }
    }

    fn installer_holding(entries: &[(&str, Scope)]) -> Installer {
        Installer {
            identity: installer(),
            grant: CallerGrant {
                identity: Some(installer()),
                entries: entries
                    .iter()
                    .map(|(name, scope)| GrantEntry {
                        capability: (*name).to_owned(),
                        scope: scope.clone(),
                        resources: None,
                        conditions: Judged::Met,
                        source: EntrySource::Direct,
                    })
                    .collect(),
            },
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
        fn admit(&self, installer: &Installer, bundle: &Path) -> Result<Envelope, ActRefusal> {
            let applier = Applier {
                authorized_keys_dir: None,
                app_root: self.dir.path(),
                held: &self.lock,
                node_key: &self.key,
                retention: Some(&RETENTION),
                now: 10,
            };
            admit_installed_bundle(
                &applier,
                Admission::Gated,
                installer,
                &policy(),
                "core",
                bundle,
                &[],
                &[],
            )
        }

        fn digests(&self) -> BTreeSet<String> {
            admitted_digests(self.dir.path(), "core", &self.key.public_key())
        }
    }

    #[test]
    fn an_installer_holding_what_a_command_needs_admits_it_by_one_logged_act() {
        let node = node();
        let bundle = bundle_with(&[("a.yaml", DEMO)]);
        let installer = installer_holding(&[(NEEDED, Scope::Any)]);
        let envelope = node.admit(&installer, bundle.path()).unwrap();
        assert_eq!(envelope.kind, BUNDLE_INSTALL_KIND);
        assert!(
            node.digests()
                .contains(&lillux::cas::sha256_hex(DEMO.as_bytes()))
        );
    }

    #[test]
    fn an_installer_lacking_a_capability_is_refused_naming_it_and_the_item_and_nothing_is_written()
    {
        let node = node();
        let bundle = bundle_with(&[("a.yaml", DEMO)]);
        for held in [
            installer_holding(&[]),
            installer_holding(&[("test.register.command.root.other", Scope::Any)]),
            installer_holding(&[(NEEDED, Scope::Own)]),
        ] {
            let refusal = node.admit(&held, bundle.path()).unwrap_err();
            let ActRefusal::Refused { code, detail } = &refusal else {
                panic!("{refusal:?}");
            };
            assert_eq!(*code, CAPABILITY_MISSING);
            assert!(
                detail.contains(NEEDED) && detail.contains("a.yaml"),
                "{detail}"
            );
            assert!(node.digests().is_empty());
            assert!(!node.dir.path().join(record_relative_path("core")).exists());
        }
    }

    #[test]
    fn an_entry_whose_condition_is_unmet_is_refused_naming_the_condition() {
        let node = node();
        let bundle = bundle_with(&[("a.yaml", DEMO)]);
        let mut held = installer_holding(&[("*", Scope::Any)]);
        held.grant.entries[0].conditions = Judged::Unmet {
            fact: "custody".to_owned(),
            wanted: "file".to_owned(),
            found: "unknown".to_owned(),
        };
        let refusal = node.admit(&held, bundle.path()).unwrap_err();
        let ActRefusal::Refused { code, detail } = &refusal else {
            panic!("{refusal:?}");
        };
        assert_eq!(*code, CAPABILITY_MISSING);
        assert!(detail.contains("custody"), "{detail}");
    }

    #[test]
    fn a_wildcard_entry_at_scope_any_holds_what_a_command_needs() {
        let node = node();
        let bundle = bundle_with(&[("a.yaml", DEMO)]);
        let installer = installer_holding(&[("*", Scope::Any)]);
        node.admit(&installer, bundle.path()).unwrap();
    }

    #[test]
    fn a_command_whose_claims_no_rule_protects_installs_for_an_installer_holding_nothing() {
        let node = node();
        let bundle = bundle_with(&[("a.yaml", PLAIN)]);
        node.admit(&installer_holding(&[]), bundle.path()).unwrap();
        assert!(!node.digests().is_empty());
    }

    #[test]
    fn a_bundle_with_no_command_installs_for_an_installer_holding_nothing() {
        let node = node();
        let bundle = tempfile::tempdir().unwrap();
        node.admit(&installer_holding(&[]), bundle.path()).unwrap();
        assert!(node.digests().is_empty());
        assert!(node.dir.path().join(record_relative_path("core")).is_file());
    }

    #[test]
    fn the_status_names_what_an_init_would_do() {
        let node = node();
        let bundle = bundle_with(&[("a.yaml", DEMO)]);
        let key = node.key.public_key();
        let status = |holder: &Installer| {
            admission_status(
                &policy(),
                holder,
                node.dir.path(),
                "core",
                bundle.path(),
                &key,
            )
            .unwrap()
        };
        let holder = installer_holding(&[(NEEDED, Scope::Any)]);
        assert_eq!(status(&holder), AdmissionStatus::WouldAdmit);
        assert!(matches!(
            status(&installer_holding(&[])),
            AdmissionStatus::CapabilityMissing(detail) if detail.contains(NEEDED)
        ));
        node.admit(&holder, bundle.path()).unwrap();
        assert_eq!(status(&installer_holding(&[])), AdmissionStatus::Current);
    }
}

#[test]
fn the_repair_for_a_first_holder_with_no_usable_grant_depends_on_why() {
    use super::{Unavailability, unavailable_repair};
    let absent = unavailable_repair(Unavailability::Absent, true, Some("fp-two"));
    assert!(
        absent.contains("fp-two, whose grant holds")
            && absent.contains("re-installs the bundle with `ryeos bundle install`")
            && absent.contains("`ryeos authorize-client`")
            && !absent.contains("renew-key"),
        "{absent}"
    );
    let revoked = unavailable_repair(Unavailability::Revoked, true, Some("fp-two"));
    assert_eq!(revoked, absent);
    let lapsed_genesis = unavailable_repair(Unavailability::Lapsed, true, Some("fp-two"));
    assert!(
        lapsed_genesis.contains("genesis grant cannot be renewed")
            && lapsed_genesis.contains("re-installs the bundle")
            && !lapsed_genesis.contains("renew-key"),
        "{lapsed_genesis}"
    );
    let lapsed = unavailable_repair(Unavailability::Lapsed, false, Some("fp-two"));
    assert!(
        lapsed.contains("the identity that granted it renews it with `ryeos renew-key`")
            && lapsed.contains("cannot renew its own grant"),
        "{lapsed}"
    );
    for why in [
        Unavailability::Absent,
        Unavailability::Revoked,
        Unavailability::Lapsed,
    ] {
        let alone = unavailable_repair(why, true, None);
        assert!(
            alone.contains("no other identity on this node holds a usable grant")
                && !alone.contains("`ryeos "),
            "{alone}"
        );
    }
}
