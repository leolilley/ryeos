use super::*;
use crate::act_applier::{Admission, Applier};
use crate::authority_log::trim::Retention;
use crate::bundle_admission::{CommandRegistrationPolicy, admit_installed_bundle};
use crate::grant_body::PrincipalId;
use crate::state_lock::{StateLock, default_lock_path};
use ryeos_runtime::grant_check::{CallerGrant, EntrySource, GrantEntry, Judged};

const RETENTION: Retention = Retention {
    body_retention_secs: 1_000,
    envelope_retention_secs: 1_000,
    max_bytes: 1 << 30,
};

fn identity() -> PrincipalId {
    format!("pid:v1:{}", "cd".repeat(32)).parse().unwrap()
}

fn installer_holding(entries: &[(&str, Scope)]) -> Installer {
    Installer {
        identity: identity(),
        grant: CallerGrant {
            identity: Some(identity()),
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

fn bundle_with_roles(roles: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let roles_dir = dir.path().join(BUNDLE_ROLES_DIR);
    std::fs::create_dir_all(&roles_dir).unwrap();
    for (name, text) in roles {
        std::fs::write(roles_dir.join(name), text).unwrap();
    }
    dir
}

fn digest(text: &str) -> Option<String> {
    Some(lillux::cas::sha256_hex(text.as_bytes()))
}

#[test]
fn an_update_lists_each_added_changed_and_removed_role_by_its_digests() {
    let installed =
        bundle_with_roles(&[("kept.yaml", "a"), ("edited.yaml", "b"), ("gone.yaml", "c")]);
    let incoming =
        bundle_with_roles(&[("kept.yaml", "a"), ("edited.yaml", "B"), ("new.yaml", "d")]);
    let changes = role_changes(Some(installed.path()), incoming.path()).unwrap();
    assert_eq!(
        changes,
        vec![
            RoleChange {
                role: "edited.yaml".into(),
                change: RoleChangeKind::Changed,
                before: digest("b"),
                after: digest("B"),
            },
            RoleChange {
                role: "gone.yaml".into(),
                change: RoleChangeKind::Removed,
                before: digest("c"),
                after: None,
            },
            RoleChange {
                role: "new.yaml".into(),
                change: RoleChangeKind::Added,
                before: None,
                after: digest("d"),
            },
        ]
    );
}

#[test]
fn a_first_install_adds_every_role_and_a_bundle_without_roles_changes_none() {
    let incoming = bundle_with_roles(&[("full.yaml", "x")]);
    let changes = role_changes(None, incoming.path()).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].change, RoleChangeKind::Added);
    let plain = tempfile::tempdir().unwrap();
    assert!(role_changes(None, plain.path()).unwrap().is_empty());
    assert!(
        role_changes(Some(incoming.path()), incoming.path())
            .unwrap()
            .is_empty(),
        "an update that leaves every role file as it is changes none"
    );
}

#[test]
fn a_role_entry_that_is_not_a_regular_file_is_refused_naming_it() {
    let incoming = bundle_with_roles(&[]);
    std::fs::create_dir(incoming.path().join(BUNDLE_ROLES_DIR).join("nested")).unwrap();
    let error = role_changes(None, incoming.path()).unwrap_err();
    assert!(format!("{error:#}").contains("`nested`"), "{error:#}");
}

#[test]
fn a_role_change_needs_the_role_change_capability_at_scope_any() {
    let capability = role_change_capability();
    assert_eq!(capability, "ryeos.offline.node.role-change");
    let incoming = bundle_with_roles(&[("full.yaml", "x")]);
    let changes = role_changes(None, incoming.path()).unwrap();

    let holder = installer_holding(&[(&capability, Scope::Any)]);
    judge_role_changes(&holder, &changes).expect("a holder at scope any changes roles");

    for lacking in [
        installer_holding(&[]),
        installer_holding(&[(&capability, Scope::Own)]),
        // A wildcard never meets role change, however wide.
        installer_holding(&[("*", Scope::Any)]),
        installer_holding(&[("ryeos.offline.*", Scope::Any)]),
        installer_holding(&[("ryeos.offline.node.*", Scope::Any)]),
    ] {
        let ActRefusal::Refused { code, detail } =
            judge_role_changes(&lacking, &changes).unwrap_err()
        else {
            panic!("a typed refusal");
        };
        assert_eq!(code, ROLE_CHANGE_NOT_AUTHORIZED);
        assert!(detail.contains("`full.yaml` (added)"), "{detail}");
        assert!(detail.contains(&capability), "{detail}");
        assert!(detail.contains("this node's own machine"), "{detail}");
    }
    // No change needs nothing.
    judge_role_changes(&installer_holding(&[]), &[]).unwrap();
}

#[test]
fn the_install_act_logs_the_role_changes_it_was_given_and_a_refusal_logs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let lock = StateLock::acquire(&default_lock_path(dir.path())).unwrap();
    let key = lillux::crypto::signing_key_from_seed(&[1; 32]);
    let applier = Applier {
        authorized_keys_dir: None,
        app_root: dir.path(),
        held: &lock,
        node_key: &key,
        retention: Some(&RETENTION),
        now: 10,
    };
    let bundle = bundle_with_roles(&[("full.yaml", "x")]);
    let changes = role_changes(None, bundle.path()).unwrap();
    let policy = CommandRegistrationPolicy {
        claim_rules: Vec::new(),
        system_source_caps: Vec::new(),
    };
    let admit = |installer: &Installer| {
        admit_installed_bundle(
            &applier,
            Admission::Gated,
            installer,
            &policy,
            "demo",
            bundle.path(),
            &changes,
            &[],
        )
    };

    let refused = admit(&installer_holding(&[])).unwrap_err();
    assert!(matches!(
        refused,
        ActRefusal::Refused {
            code: ROLE_CHANGE_NOT_AUTHORIZED,
            ..
        }
    ));
    assert!(
        applier.entries().unwrap().is_empty(),
        "a refusal logs nothing"
    );

    admit(&installer_holding(&[(
        &role_change_capability(),
        Scope::Any,
    )]))
    .unwrap();
    let entries = applier.entries().unwrap();
    assert_eq!(entries.len(), 1);
    let body = entries[0].body.as_ref().expect("the body is kept");
    let logged: Vec<RoleChange> = serde_json::from_value(body.act[ROLES_FIELD].clone()).unwrap();
    assert_eq!(logged, changes);
}

#[test]
fn a_note_never_replaces_the_logged_roles() {
    let dir = tempfile::tempdir().unwrap();
    let lock = StateLock::acquire(&default_lock_path(dir.path())).unwrap();
    let key = lillux::crypto::signing_key_from_seed(&[1; 32]);
    let applier = Applier {
        authorized_keys_dir: None,
        app_root: dir.path(),
        held: &lock,
        node_key: &key,
        retention: Some(&RETENTION),
        now: 10,
    };
    let bundle = bundle_with_roles(&[("full.yaml", "x")]);
    let changes = role_changes(None, bundle.path()).unwrap();
    let policy = CommandRegistrationPolicy {
        claim_rules: Vec::new(),
        system_source_caps: Vec::new(),
    };
    let mut note = serde_json::Map::new();
    note.insert(ROLES_FIELD.to_owned(), serde_json::json!([]));
    note.insert("phase".to_owned(), serde_json::json!("first"));
    crate::bundle_admission::admit_installed_bundle_noting(
        &applier,
        Admission::Gated,
        &installer_holding(&[(&role_change_capability(), Scope::Any)]),
        &policy,
        "demo",
        bundle.path(),
        &changes,
        &[],
        Some(&note),
    )
    .unwrap();
    let entries = applier.entries().unwrap();
    let body = entries[0].body.as_ref().expect("the body is kept");
    let logged: Vec<RoleChange> = serde_json::from_value(body.act[ROLES_FIELD].clone()).unwrap();
    assert_eq!(
        logged, changes,
        "the note's roles did not replace the act's"
    );
    assert_eq!(
        body.act["phase"], "first",
        "the note's own fields are added"
    );
}
