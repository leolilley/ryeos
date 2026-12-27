//! A second first holder, whose key is not on the node's volume, tops up its
//! own grant: its key signs the statement and is never taken for the node's
//! operator key.

use super::tests::{a_table_scope, set_up_naming, set_up_options};
use super::*;
use ryeos_engine::trust::compute_fingerprint;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A second holder named at genesis: its private key stays outside the app
/// root, only its public key is given to the first init.
fn second_holder(dir: &Path) -> (PathBuf, Ed25519SigningKey, String) {
    let private = dir.join("second.pem");
    let key = lillux::crypto::create_signing_key(&private).unwrap();
    let public = dir.join("second.pub.pem");
    std::fs::write(&public, key.public_key().to_public_key_pem().unwrap()).unwrap();
    let fingerprint = compute_fingerprint(&key.public_key());
    (private, key, fingerprint)
}

fn named(dir: &Path, root: &Path) -> super::super::genesis::GenesisHolderKey {
    super::super::genesis::GenesisHolderKey::read(
        &format!("{}=hardware_store", dir.join("second.pub.pem").display()),
        root,
    )
    .unwrap()
}

/// Every file under `root` and its hash.
fn tree(root: &Path) -> BTreeMap<PathBuf, String> {
    fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                walk(&path, out);
            } else if kind.is_file() {
                out.insert(
                    path.clone(),
                    lillux::sha256_hex(&std::fs::read(&path).unwrap()),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, &mut out);
    out
}

fn changed(before: &BTreeMap<PathBuf, String>, after: &BTreeMap<PathBuf, String>) -> Vec<PathBuf> {
    before
        .keys()
        .chain(after.keys())
        .filter(|path| before.get(*path) != after.get(*path))
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn ceremony(
    supplied: Option<(&Path, &Path)>,
    confirm: Option<&str>,
) -> super::super::InitOperatorCeremony {
    super::super::InitOperatorCeremony {
        profile: Default::default(),
        entropy_contribution: None,
        supplied_key: supplied.map(|(private, root)| {
            super::super::SuppliedOperatorKey::read(private, root)
                .unwrap()
                .with_custody(ryeos_node_runtime::condition::KeyCustody::HardwareStore)
        }),
        holders: Vec::new(),
        node_name: None,
        confirm_first_holder_scope_additions: confirm.map(str::to_owned),
    }
}

#[test]
fn a_second_holders_confirmed_init_changes_its_grant_and_the_log_and_nothing_else() {
    let keys = tempfile::tempdir().unwrap();
    let (private, _key, second) = second_holder(keys.path());
    // The holder's file is read once the root is known; the root is made by
    // the node, so name the holder against the path it will have.
    let probe_root = keys.path().join("probe");
    let node = set_up_naming(vec![named(keys.path(), &probe_root)]);
    let scope = a_table_scope(false);
    node.without_for(&second, &scope);
    let opts = set_up_options(&node.root);
    let again = |confirm: Option<&str>, supplied: bool| {
        super::super::run_init_with_operator_ceremony(
            &opts,
            ceremony(
                supplied.then_some((private.as_path(), node.root.as_path())),
                confirm,
            ),
            |_| Ok(()),
        )
    };
    // What a bare init over this node writes anyway, run twice to learn it.
    again(None, false).expect("a bare init");
    let first = tree(&node.root);
    again(None, false).expect("a bare init again");
    let second_pass = tree(&node.root);
    let noise = changed(&first, &second_pass);
    // What a bare init rewrites anyway is never an identity record: not the
    // operator key, the operator genesis, the signer registry or a grant.
    let runtime = ryeos_engine::roots::RuntimeRoot::new(node.root.clone());
    let identity_records = [
        runtime.operator_signing_key_path(),
        runtime.operator_genesis_path(),
        node.root
            .join(ryeos_engine::AI_DIR)
            .join(ryeos_engine::trust::NODE_TRUST_DIR),
        crate::offline_operation::authorized_keys_dir(&node.root),
    ];
    for path in &noise {
        assert!(
            !identity_records
                .iter()
                .any(|record| path.starts_with(record)),
            "a bare init rewrites {}",
            path.display()
        );
    }

    // A bare run with the second key lists its additions and writes only what
    // a bare init writes.
    let bare = again(None, true).expect("a bare run with the second key");
    let shown = bare.first_holder_scope_additions.expect("a list");
    assert!(!shown.applied);
    assert_eq!(shown.holder, second);
    assert_eq!(bare.user_key_fingerprint, node.holder);
    let after_bare = tree(&node.root);
    // Every init appends one record to the node journal, a new file each time.
    let journal = node
        .root
        .join(ryeos_engine::AI_DIR)
        .join("state/node-journal");
    for path in changed(&second_pass, &after_bare) {
        assert!(
            noise.contains(&path) || path.starts_with(&journal),
            "{} changed",
            path.display()
        );
    }

    let confirm = shown.confirmation;
    let report = again(Some(&confirm), true).expect("the confirmed top-up");
    assert!(
        report
            .first_holder_scope_additions
            .expect("applied")
            .applied
    );
    assert_eq!(report.user_key_fingerprint, node.holder);
    let after = tree(&node.root);
    let grants = crate::offline_operation::authorized_keys_dir(&node.root);
    let grant = grants.join(format!("{second}.toml"));
    let log = ryeos_node_runtime::authority_log::authority_log_dir(&node.root);
    for path in changed(&after_bare, &after) {
        assert!(
            noise.contains(&path)
                || path == grant
                || path.starts_with(&log)
                || path.starts_with(&journal),
            "{} changed",
            path.display()
        );
    }
    assert!(changed(&after_bare, &after).contains(&grant));
    assert_ne!(node.file_digest(&second), node.file_digest(&node.holder));
    // The first holder's grant is the file it was.
    let first_grant = grants.join(format!("{}.toml", node.holder));
    assert_eq!(after_bare.get(&first_grant), after.get(&first_grant));
}

#[test]
fn a_key_with_no_grant_on_the_node_is_refused_and_nothing_is_written() {
    let keys = tempfile::tempdir().unwrap();
    let node = set_up_naming(Vec::new());
    let (private, _key, _) = second_holder(keys.path());
    let opts = set_up_options(&node.root);
    let before = tree(&node.root);
    let error = super::super::run_init_with_operator_ceremony(
        &opts,
        ceremony(Some((private.as_path(), node.root.as_path())), None),
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("first_holder_key_unavailable"),
        "{error:#}"
    );
    assert_eq!(tree(&node.root), before);
}

#[test]
fn an_unreadable_operator_genesis_is_refused_typed_and_nothing_is_written() {
    let keys = tempfile::tempdir().unwrap();
    let (private, _key, _) = second_holder(keys.path());
    let node = set_up_naming(vec![named(keys.path(), &keys.path().join("probe"))]);
    let genesis = ryeos_engine::roots::RuntimeRoot::new(node.root.clone()).operator_genesis_path();
    std::fs::write(&genesis, b"not json").unwrap();
    let before = tree(&node.root);
    let error = super::super::run_init_with_operator_ceremony(
        &set_up_options(&node.root),
        ceremony(Some((private.as_path(), node.root.as_path())), None),
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("operator_genesis_unreadable"),
        "{error:#}"
    );
    assert_eq!(tree(&node.root), before);
}

/// A node naming a second holder whose grant lacks a table capability, with
/// the node's operator key supplied at its first run and not on its volume.
fn off_volume_node(keys: &Path) -> (super::tests::SetUp, PathBuf, String) {
    let (private, _key, second) = second_holder(keys);
    let node = set_up_naming(vec![named(keys, &keys.join("probe"))]);
    node.without_for(&second, &a_table_scope(false));
    let runtime = ryeos_engine::roots::RuntimeRoot::new(node.root.clone());
    std::fs::remove_file(runtime.operator_signing_key_path()).unwrap();
    (node, private, second)
}

#[test]
fn a_second_holders_confirmed_init_over_a_node_whose_operator_key_is_off_its_volume_changes_its_grant_and_the_log_and_nothing_else()
 {
    let keys = tempfile::tempdir().unwrap();
    let (node, private, second) = off_volume_node(keys.path());
    let opts = set_up_options(&node.root);
    let again = |confirm: Option<&str>| {
        super::super::run_init_with_operator_ceremony(
            &opts,
            ceremony(Some((private.as_path(), node.root.as_path())), confirm),
            |_| Ok(()),
        )
    };
    let before = tree(&node.root);
    // A run without the confirmation lists the additions and writes nothing.
    let bare = again(None).expect("a bare run with the second key");
    let shown = bare.first_holder_scope_additions.expect("a list");
    assert!(!shown.applied);
    assert_eq!(shown.holder, second);
    assert_eq!(bare.user_key_fingerprint, node.holder);
    assert!(bare.bundles_installed.is_empty());
    assert_eq!(tree(&node.root), before);

    let report = again(Some(&shown.confirmation)).expect("the confirmed top-up");
    assert!(
        report
            .first_holder_scope_additions
            .expect("applied")
            .applied
    );
    assert_eq!(report.user_key_fingerprint, node.holder);
    assert_eq!(report.operator_key, "supplied");
    let after = tree(&node.root);
    let grants = crate::offline_operation::authorized_keys_dir(&node.root);
    let grant = grants.join(format!("{second}.toml"));
    let log = ryeos_node_runtime::authority_log::authority_log_dir(&node.root);
    let moved = changed(&before, &after);
    for path in &moved {
        assert!(
            *path == grant || path.starts_with(&log),
            "{} changed",
            path.display()
        );
    }
    assert!(moved.contains(&grant));
    assert!(moved.iter().any(|path| path.starts_with(&log)));
    // The operator key stays off the volume: none is made by the run.
    let runtime = ryeos_engine::roots::RuntimeRoot::new(node.root.clone());
    assert!(!runtime.operator_signing_key_path().exists());
    // Nothing is left to add, and the first holder's grant is the file it was.
    let first_grant = grants.join(format!("{}.toml", node.holder));
    assert_eq!(before.get(&first_grant), after.get(&first_grant));
    let again_bare = again(None).expect("a bare run after the top-up");
    assert!(again_bare.first_holder_scope_additions.is_none());
}

#[test]
fn over_a_node_whose_operator_key_is_off_its_volume_a_key_with_no_grant_is_refused_and_nothing_is_written()
 {
    let keys = tempfile::tempdir().unwrap();
    let (node, _private, _second) = off_volume_node(keys.path());
    let strangers = tempfile::tempdir().unwrap();
    let (stranger, _key, _) = second_holder(strangers.path());
    let before = tree(&node.root);
    let error = super::super::run_init_with_operator_ceremony(
        &set_up_options(&node.root),
        ceremony(Some((stranger.as_path(), node.root.as_path())), None),
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("first_holder_key_unavailable"),
        "{error:#}"
    );
    assert_eq!(tree(&node.root), before);
}

#[test]
fn over_a_node_whose_operator_key_is_off_its_volume_an_init_with_no_key_is_still_refused_and_writes_nothing()
 {
    let keys = tempfile::tempdir().unwrap();
    let (node, _private, _second) = off_volume_node(keys.path());
    let before = tree(&node.root);
    let error = super::super::run_init_with_operator_ceremony(
        &set_up_options(&node.root),
        ceremony(None, None),
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("operator_key_required"),
        "{error:#}"
    );
    assert_eq!(tree(&node.root), before);
}

#[test]
fn over_a_node_whose_operator_key_is_off_its_volume_a_wrong_confirmation_is_refused_and_writes_nothing()
 {
    let keys = tempfile::tempdir().unwrap();
    let (node, private, _second) = off_volume_node(keys.path());
    let before = tree(&node.root);
    let error = super::super::run_init_with_operator_ceremony(
        &set_up_options(&node.root),
        ceremony(
            Some((private.as_path(), node.root.as_path())),
            Some("not-the-digest"),
        ),
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("top_up_confirmation_mismatch"),
        "{error:#}"
    );
    assert_eq!(tree(&node.root), before);
}

#[test]
fn a_genesis_that_names_no_operator_is_unreadable_not_absent() {
    let node = set_up_naming(Vec::new());
    let genesis = ryeos_engine::roots::RuntimeRoot::new(node.root.clone()).operator_genesis_path();
    std::fs::write(&genesis, b"{}").unwrap();
    let error = super::super::recorded_operator_fingerprint(&node.root).unwrap_err();
    assert!(
        format!("{error:#}").contains("operator_genesis_unreadable"),
        "{error:#}"
    );
    std::fs::remove_file(&genesis).unwrap();
    assert_eq!(
        super::super::recorded_operator_fingerprint(&node.root).unwrap(),
        None
    );
}
