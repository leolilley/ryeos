use super::*;

fn key(seed: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[seed; 32])
}

fn fp(key: &Ed25519SigningKey) -> String {
    format!(
        "fp:{}",
        ryeos_engine::trust::compute_fingerprint(&key.public_key())
    )
}

fn identity(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .unwrap()
}

fn genesis(
    node: &Ed25519SigningKey,
    holders: &[(&Ed25519SigningKey, char, KeyCustody)],
) -> NodeGenesis {
    NodeGenesis {
        schema: NODE_GENESIS_SCHEMA.to_owned(),
        node: GenesisNode {
            identity: identity('e'),
            key: fp(node),
            role: "node-own".to_owned(),
        },
        holders: holders
            .iter()
            .map(|(key, digit, custody)| GenesisHolder {
                identity: identity(*digit),
                key: fp(key),
                role: "full".to_owned(),
                custody: *custody,
            })
            .collect(),
    }
}

fn code(error: &anyhow::Error) -> String {
    format!("{error:#}")
        .split(':')
        .next()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn the_record_round_trips_under_the_node_key_and_names_two_holders() {
    let (node, a, b) = (key(1), key(2), key(3));
    let root = tempfile::tempdir().unwrap();
    let written = genesis(
        &node,
        &[
            (&a, 'a', KeyCustody::NodeVolumeFile),
            (&b, 'b', KeyCustody::HardwareStore),
        ],
    );
    write_node_genesis(root.path(), &node, &written).unwrap();
    let read = read_node_genesis(root.path(), &node.public_key())
        .unwrap()
        .unwrap();
    assert_eq!(read, written);
    assert!(
        read_node_genesis(root.path(), &key(9).public_key()).is_err(),
        "a genesis is read only under the node key that signed it"
    );
}

#[test]
fn a_genesis_naming_no_holder_is_refused_typed_and_nothing_is_written() {
    let node = key(1);
    let root = tempfile::tempdir().unwrap();
    let error = write_node_genesis(root.path(), &node, &genesis(&node, &[])).unwrap_err();
    assert_eq!(code(&error), "genesis_no_holder");
    assert!(!node_genesis_path(root.path()).exists());
}

#[test]
fn a_holder_stating_no_known_custody_is_refused_typed() {
    let (node, a) = (key(1), key(2));
    let root = tempfile::tempdir().unwrap();
    let error = write_node_genesis(
        root.path(),
        &node,
        &genesis(&node, &[(&a, 'a', KeyCustody::Unknown)]),
    )
    .unwrap_err();
    assert_eq!(code(&error), "genesis_holder_custody_missing");
}

#[test]
fn the_same_genesis_again_is_kept_and_a_different_one_is_refused() {
    let (node, a, b) = (key(1), key(2), key(3));
    let root = tempfile::tempdir().unwrap();
    let first = genesis(&node, &[(&a, 'a', KeyCustody::NodeVolumeFile)]);
    write_node_genesis(root.path(), &node, &first).unwrap();
    write_node_genesis(root.path(), &node, &first).unwrap();
    let error = write_node_genesis(
        root.path(),
        &node,
        &genesis(&node, &[(&b, 'b', KeyCustody::NodeVolumeFile)]),
    )
    .unwrap_err();
    assert_eq!(code(&error), "genesis_mismatch");
    assert_eq!(
        read_node_genesis(root.path(), &node.public_key())
            .unwrap()
            .unwrap(),
        first
    );
}

#[test]
fn each_genesis_grant_names_its_role_and_the_genesis_rule_and_states_the_holders_custody() {
    let (node, a, b) = (key(1), key(2), key(3));
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("authorized_keys");
    let written = genesis(
        &node,
        &[
            (&a, 'a', KeyCustody::NodeVolumeFile),
            (&b, 'b', KeyCustody::HardwareStore),
        ],
    );
    // A role's rule, whatever it accepts, is what each holder's grant states.
    let rule = Condition::Custody {
        accepted: vec![KeyCustody::HardwareStore, KeyCustody::NodeVolumeFile],
    };
    write_genesis_grants(
        &dir,
        &written,
        &[a.public_key(), b.public_key()],
        Some(&rule),
        &node,
        &[],
    )
    .unwrap();
    let node_identity =
        ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node.clone()).unwrap();
    for (holder, custody) in [
        (&a, KeyCustody::NodeVolumeFile),
        (&b, KeyCustody::HardwareStore),
    ] {
        let hex = ryeos_engine::trust::compute_fingerprint(&holder.public_key());
        let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
            &hex,
            &dir,
            &node_identity,
        )
        .unwrap()
        .expect("a grant for every holder");
        assert_eq!(grant.content.roles, ["full"]);
        assert_eq!(
            grant.content.capabilities,
            super::first_holder_offline_capabilities()
        );
        assert_eq!(grant.content.conditions, vec![rule.clone()]);
        assert_eq!(
            grant.issued,
            Issuance::genesis(identity('e')).with_receiver_custody(custody)
        );
        assert_eq!(grant.expires_at, GrantExpiry::None);
    }
    let node_hex = ryeos_engine::trust::compute_fingerprint(&node.public_key());
    let own = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &node_hex,
        &dir,
        &node_identity,
    )
    .unwrap()
    .expect("a grant for the node's own key");
    assert_eq!(own.content.roles, ["node-own"]);
    assert!(own.content.capabilities.is_empty());
    assert!(own.content.conditions.is_empty());
}

#[test]
fn a_public_key_that_is_not_the_holders_is_refused() {
    let (node, a, b) = (key(1), key(2), key(3));
    let root = tempfile::tempdir().unwrap();
    let error = write_genesis_grants(
        &root.path().join("authorized_keys"),
        &genesis(&node, &[(&a, 'a', KeyCustody::NodeVolumeFile)]),
        &[b.public_key()],
        None,
        &node,
        &[],
    )
    .unwrap_err();
    assert_eq!(code(&error), "genesis_invalid");
}

fn role(yaml: &str) -> Role {
    Role::parse("planted", &serde_yaml::from_str(yaml).unwrap()).unwrap()
}

#[test]
fn a_first_holders_rule_is_the_custody_condition_its_role_names() {
    let one = role(
        "capabilities:\n  - name: \"*\"\n    scope: any\n    conditions:\n      - fact: custody\n        accepted: [hardware_store]\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
    );
    assert_eq!(
        first_holder_custody_rule(&one).unwrap(),
        Some(Condition::Custody {
            accepted: vec![KeyCustody::HardwareStore]
        })
    );
    let none = role(
        "capabilities:\n  - name: \"*\"\n    scope: any\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
    );
    assert_eq!(first_holder_custody_rule(&none).unwrap(), None);
    let two = role(
        "capabilities:\n  - name: ryeos.execute.service.health/status\n    scope: any\n    conditions:\n      - fact: custody\n        accepted: [file]\n  - name: ryeos.execute.service.vault/list\n    scope: any\n    conditions:\n      - fact: custody\n        accepted: [hardware_store]\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
    );
    let error = first_holder_custody_rule(&two).unwrap_err();
    assert_eq!(code(&error), "profile_genesis_role_custody_ambiguous");
}

#[test]
fn a_first_holder_entry_needs_the_local_socket_exactly_when_the_table_says_so() {
    use ryeos_node_runtime::condition::Condition;
    let capabilities = super::first_holder_offline_capabilities();
    for spec in crate::offline_operation::table::operations() {
        let entries: Vec<_> = capabilities
            .iter()
            .filter(|capability| capability.name == spec.scope())
            .collect();
        assert_eq!(entries.len(), 1, "one entry for {}", spec.id);
        let entry = entries[0];
        assert_eq!(
            entry.conditions,
            if spec.local_socket_only {
                vec![Condition::LocalSocket {}]
            } else {
                Vec::new()
            },
            "{}",
            spec.id
        );
        assert_eq!(entry.pass_on, !spec.local_socket_only, "{}", spec.id);
    }
    let unlock: Vec<_> = capabilities
        .iter()
        .filter(|capability| capability.name == super::KEY_UNLOCK_SCOPE)
        .collect();
    assert_eq!(unlock.len(), 1);
    assert_eq!(unlock[0].conditions, vec![Condition::LocalSocket {}]);
    assert!(!unlock[0].pass_on);
}

#[test]
fn a_first_holder_holds_each_exact_grant_service_on_the_local_socket_only() {
    use ryeos_node_runtime::condition::Condition;
    let capabilities = super::first_holder_offline_capabilities();
    for name in super::EXACT_LOCAL_SERVICE_CAPABILITIES {
        let entries: Vec<_> = capabilities
            .iter()
            .filter(|capability| capability.name == name)
            .collect();
        assert_eq!(entries.len(), 1, "one entry for {name}");
        assert_eq!(
            entries[0].conditions,
            vec![Condition::LocalSocket {}],
            "{name}"
        );
        assert!(!entries[0].pass_on, "{name}");
    }
}

#[test]
fn the_exact_grant_names_genesis_writes_are_the_shipped_items_that_declare_one() {
    fn collect(dir: &std::path::Path, found: &mut std::collections::BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                let text = std::fs::read_to_string(&path).unwrap();
                if text
                    .lines()
                    .any(|line| line.trim_end() == "exact_grant: true")
                {
                    let body: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
                    for name in body["required_caps"].as_sequence().unwrap() {
                        found.insert(name.as_str().unwrap().to_owned());
                    }
                }
            }
        }
    }
    let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
    let mut declared = std::collections::BTreeSet::new();
    for bundle in std::fs::read_dir(bundles).unwrap() {
        let services = bundle.unwrap().path().join(".ryeos/services");
        if services.is_dir() {
            collect(&services, &mut declared);
        }
    }
    let written: std::collections::BTreeSet<String> = super::EXACT_LOCAL_SERVICE_CAPABILITIES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(declared, written);
}

#[test]
fn a_first_holder_holds_the_role_change_scope_exactly_and_kept() {
    use ryeos_node_runtime::condition::Condition;
    let capabilities = super::first_holder_offline_capabilities();
    let entries: Vec<_> = capabilities
        .iter()
        .filter(|capability| capability.name == super::ROLE_CHANGE_SCOPE)
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].conditions, vec![Condition::LocalSocket {}]);
    assert!(!entries[0].pass_on);
    assert!(
        super::ROLE_CHANGE_SCOPE
            .starts_with(ryeos_node_runtime::identity::OFFLINE_OPERATION_SCOPE_PREFIX)
    );
}

#[test]
fn the_bundle_set_update_scope_is_kept_by_the_first_holder_and_never_passed_on() {
    use ryeos_node_runtime::condition::Condition;
    let entry = super::first_holder_offline_capabilities()
        .into_iter()
        .find(|capability| capability.name == "ryeos.offline.node.bundle-set.update")
        .expect("a first holder holds the bundle-set update");
    assert!(!entry.pass_on, "the entry is kept: it cannot be passed on");
    assert_eq!(entry.conditions, vec![Condition::LocalSocket {}]);
}

#[test]
fn the_registration_reissue_scope_is_kept_by_the_first_holder_and_never_passed_on() {
    use ryeos_node_runtime::condition::Condition;
    let entry = super::first_holder_offline_capabilities()
        .into_iter()
        .find(|capability| capability.name == "ryeos.offline.node.registrations.reissue")
        .expect("a first holder holds the registration re-issue");
    assert!(!entry.pass_on, "the entry is kept: it cannot be passed on");
    assert_eq!(entry.conditions, vec![Condition::LocalSocket {}]);
}

#[test]
fn the_rename_scope_is_held_by_the_first_holder_and_may_be_passed_on() {
    let entry = super::first_holder_offline_capabilities()
        .into_iter()
        .find(|capability| capability.name == "ryeos.offline.node.rename")
        .expect("a first holder holds the node rename");
    assert!(
        entry.pass_on,
        "a name changes nothing the node trusts, so the entry is not kept"
    );
    assert!(
        entry.conditions.is_empty(),
        "the rename is not local-socket-only, so its entry carries no condition"
    );
}

#[test]
fn a_fresh_first_holder_holds_the_bundle_event_reset_scope_without_a_condition() {
    let entry = super::first_holder_offline_capabilities()
        .into_iter()
        .find(|capability| capability.name == "ryeos.offline.node.reset.bundle-events")
        .expect("a first holder holds the bundle-event reset");
    assert!(
        entry.conditions.is_empty(),
        "the reset is not local-socket-only, so its entry carries no condition"
    );
}
