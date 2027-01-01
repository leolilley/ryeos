use std::path::Path;

use super::own_install::*;
use super::own_space_tests::{directory, kinds_after_boot, plant};

const BIG: OwnInstallLimits = OwnInstallLimits {
    max_count: 8,
    max_bytes: 64 << 20,
    node_total_bytes: 4 << 30,
};

struct Node {
    _root: tempfile::TempDir,
    people: std::path::PathBuf,
    person: std::path::PathBuf,
    trust: ryeos_engine::trust::TrustStore,
    kinds: ryeos_engine::kind_registry::KindRegistry,
}

fn signing_key() -> lillux::crypto::Ed25519SigningKey {
    lillux::crypto::Ed25519SigningKey::from_seed(&[9u8; 32])
}

/// The signed manifest a run reads, naming the bundle `name`.
fn sign_manifest(source: &Path, name: &str) -> u64 {
    let body = format!(
        "name: {name}\nversion: \"1.0.0\"\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n"
    );
    let signed = lillux::signature::sign_content(&body, &signing_key(), "#", None);
    let dir = source.join(ryeos_engine::AI_DIR);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("manifest.yaml"), &signed).unwrap();
    signed.len() as u64
}

fn node() -> Node {
    let verifying = signing_key().public_key();
    let root = tempfile::tempdir().unwrap();
    let people = root.path().join("own-bundles");
    let person = people.join("pid-v1-aaaa");
    Node {
        trust: ryeos_engine::trust::TrustStore::from_signers(vec![
            ryeos_engine::trust::TrustedSigner {
                fingerprint: ryeos_engine::trust::compute_fingerprint(&verifying),
                verifying_key: verifying,
                label: None,
            },
        ]),
        kinds: kinds_after_boot(),
        _root: root,
        people,
        person,
    }
}

fn source_with(kinds: &ryeos_engine::kind_registry::KindRegistry, kind: &str) -> tempfile::TempDir {
    let source = tempfile::tempdir().unwrap();
    plant(
        source.path(),
        &format!("{}/item.txt", directory(kinds, kind)),
    );
    source
}

fn install<'a>(
    node: &'a Node,
    name: &'a str,
    source: &'a Path,
    limits: OwnInstallLimits,
    node_names: &'a [String],
) -> anyhow::Result<StagedOwnBundle> {
    // What the person's registrations hold: every directory placed so far.
    let registered: Vec<String> = std::fs::read_dir(&node.person)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
                .filter(|name| !name.starts_with('.'))
                .collect()
        })
        .unwrap_or_default();
    sign_manifest(source, name);
    stage_own_bundle(&OwnInstall {
        name,
        source,
        person_dir: &node.person,
        all_people_dir: &node.people,
        node_bundle_names: node_names,
        registered_names: &registered,
        limits,
        node_trust: &node.trust,
        kinds: &node.kinds,
    })
}

fn code(error: &anyhow::Error) -> String {
    match error.downcast_ref::<ryeos_app::handler_error::HandlerError>() {
        Some(ryeos_app::handler_error::HandlerError::Structured { code, .. }) => code.clone(),
        other => panic!("expected a structured refusal, got {other:?}: {error:#}"),
    }
}

#[test]
fn a_tool_bundle_installs_into_the_persons_directory() {
    let node = node();
    let source = source_with(&node.kinds, "tool");
    let staged = install(&node, "mine", source.path(), BIG, &[]).unwrap();
    assert_eq!(staged.path, node.person.join("mine"));
    assert!(staged.bytes > 0);
    assert!(!node.person.join(".mine.staging").exists());
}

#[test]
fn a_handler_item_is_refused_by_the_sealed_registry_and_leaves_nothing() {
    let node = node();
    let source = source_with(&node.kinds, "handler");
    let error = install(&node, "mine", source.path(), BIG, &[]).unwrap_err();
    assert_eq!(code(&error), OWN_BUNDLE_ITEM_NOT_RUN_RESOLVED_CODE);
    assert!(!node.person.join("mine").exists());
    assert!(!node.person.join(".mine.staging").exists());
}

const OWN_BUNDLE_ITEM_NOT_RUN_RESOLVED_CODE: &str =
    super::own_space::OWN_BUNDLE_ITEM_NOT_RUN_RESOLVED;

#[test]
fn a_node_bundles_name_and_ones_own_are_refused() {
    let node = node();
    let source = source_with(&node.kinds, "tool");
    let taken = vec!["core".to_owned()];
    assert_eq!(
        code(&install(&node, "core", source.path(), BIG, &taken).unwrap_err()),
        OWN_BUNDLE_NAME_TAKEN
    );
    install(&node, "mine", source.path(), BIG, &taken).unwrap();
    assert_eq!(
        code(&install(&node, "mine", source.path(), BIG, &taken).unwrap_err()),
        OWN_BUNDLE_NAME_TAKEN
    );
}

#[test]
fn the_count_limit_holds_at_its_edge_and_zero_refuses_all() {
    let node = node();
    let source = source_with(&node.kinds, "tool");
    let two = OwnInstallLimits {
        max_count: 2,
        ..BIG
    };
    install(&node, "a", source.path(), two, &[]).unwrap();
    install(&node, "b", source.path(), two, &[]).unwrap();
    assert_eq!(
        code(&install(&node, "c", source.path(), two, &[]).unwrap_err()),
        OWN_BUNDLE_COUNT_LIMIT
    );
    let none = OwnInstallLimits {
        max_count: 0,
        ..BIG
    };
    let fresh = self::node();
    assert_eq!(
        code(&install(&fresh, "a", source.path(), none, &[]).unwrap_err()),
        OWN_BUNDLE_COUNT_LIMIT
    );
}

#[test]
fn the_byte_limits_hold_at_their_edge() {
    let node = node();
    let source = source_with(&node.kinds, "tool");
    let size = std::fs::metadata(
        source
            .path()
            .join(ryeos_engine::AI_DIR)
            .join(directory(&node.kinds, "tool"))
            .join("item.txt"),
    )
    .unwrap()
    .len()
        + sign_manifest(source.path(), "a");
    let exact = OwnInstallLimits {
        max_bytes: size,
        ..BIG
    };
    install(&node, "a", source.path(), exact, &[]).unwrap();
    assert_eq!(
        code(&install(&node, "b", source.path(), exact, &[]).unwrap_err()),
        OWN_BUNDLE_BYTES_LIMIT
    );
    let node_small = OwnInstallLimits {
        node_total_bytes: size,
        ..BIG
    };
    assert_eq!(
        code(&install(&node, "c", source.path(), node_small, &[]).unwrap_err()),
        OWN_BUNDLES_NODE_TOTAL_LIMIT
    );
    let zero = OwnInstallLimits {
        max_bytes: 0,
        ..BIG
    };
    let fresh = self::node();
    assert_eq!(
        code(&install(&fresh, "a", source.path(), zero, &[]).unwrap_err()),
        OWN_BUNDLE_BYTES_LIMIT
    );
}

#[cfg(unix)]
#[test]
fn a_source_carrying_a_symbolic_link_is_refused() {
    let node = node();
    let source = source_with(&node.kinds, "tool");
    std::os::unix::fs::symlink("/etc", source.path().join("escape")).unwrap();
    let error = install(&node, "mine", source.path(), BIG, &[]).unwrap_err();
    assert_eq!(code(&error), OWN_BUNDLE_SOURCE_HAS_LINK);
    assert!(!node.person.join("mine").exists());
}

#[test]
fn a_discarded_install_leaves_the_directory_as_it_was() {
    let node = node();
    let source = source_with(&node.kinds, "tool");
    let staged = install(&node, "mine", source.path(), BIG, &[]).unwrap();
    discard_staged(&staged);
    assert!(!node.person.join("mine").exists());
}

#[test]
fn what_an_unfinished_install_left_behind_is_swept_before_the_next() {
    let node = node();
    let source = source_with(&node.kinds, "tool");
    let orphan = node.person.join("orphan");
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("x"), vec![0u8; 100]).unwrap();
    std::fs::write(node.person.join("stray-file"), "x").unwrap();
    sign_manifest(source.path(), "mine");
    let staged = stage_own_bundle(&OwnInstall {
        name: "mine",
        source: source.path(),
        person_dir: &node.person,
        all_people_dir: &node.people,
        node_bundle_names: &[],
        registered_names: &[],
        limits: BIG,
        node_trust: &node.trust,
        kinds: &node.kinds,
    })
    .unwrap();
    assert!(staged.path.exists());
    assert!(!orphan.exists());
    assert!(!node.person.join("stray-file").exists());
}

#[test]
fn an_io_failure_is_not_a_refusal_of_the_bundle_and_leaves_nothing() {
    let node = node();
    let source = source_with(&node.kinds, "tool");
    // The people's directory cannot be made: a file stands where it would be.
    std::fs::write(&node.people, b"not a directory").unwrap();
    let error = install(&node, "mine", source.path(), BIG, &[]).unwrap_err();
    assert!(
        error
            .downcast_ref::<ryeos_app::handler_error::HandlerError>()
            .is_none(),
        "an I/O failure carries no refusal: {error:#}"
    );
    assert!(
        error
            .chain()
            .any(|cause| cause.downcast_ref::<std::io::Error>().is_some()),
        "the I/O error stays in the chain, so the handler answers 5xx: {error:#}"
    );
    assert!(std::fs::metadata(&node.people).unwrap().is_file());
}

#[test]
fn a_manifest_that_does_not_name_the_bundle_is_refused_and_leaves_nothing() {
    let node = node();
    let source = source_with(&node.kinds, "tool");
    sign_manifest(source.path(), "other");
    let error = stage_own_bundle(&OwnInstall {
        name: "mine",
        source: source.path(),
        person_dir: &node.person,
        all_people_dir: &node.people,
        node_bundle_names: &[],
        registered_names: &[],
        limits: BIG,
        node_trust: &node.trust,
        kinds: &node.kinds,
    })
    .unwrap_err();
    assert_eq!(code(&error), OWN_BUNDLE_MANIFEST_REFUSED);
    assert!(!node.person.join("mine").exists());
    assert!(!node.person.join(".mine.staging").exists());
}

#[test]
fn a_manifest_the_node_cannot_read_is_not_a_refusal_of_the_bundle_and_leaves_nothing() {
    let node = node();
    let source = source_with(&node.kinds, "tool");
    // A file stands where the bundle's `.ryeos` directory would: the stat of
    // the manifest fails with an I/O error, not with "missing".
    let other = tempfile::tempdir().unwrap();
    std::fs::write(other.path().join(ryeos_engine::AI_DIR), b"not a directory").unwrap();
    let error = stage_own_bundle(&OwnInstall {
        name: "mine",
        source: other.path(),
        person_dir: &node.person,
        all_people_dir: &node.people,
        node_bundle_names: &[],
        registered_names: &[],
        limits: BIG,
        node_trust: &node.trust,
        kinds: &node.kinds,
    })
    .unwrap_err();
    drop(source);
    assert!(
        error
            .downcast_ref::<ryeos_app::handler_error::HandlerError>()
            .is_none(),
        "an I/O fault must not be a typed refusal: {error:#}"
    );
    assert!(
        error
            .chain()
            .any(|c| c.downcast_ref::<std::io::Error>().is_some())
    );
    assert!(!node.person.join("mine").exists());
    assert!(!node.person.join(".mine.staging").exists());
}

/// A signed item whose signer the node revoked is refused by the one standing
/// check every install runs, typed, and nothing is left behind.
#[test]
fn a_bundle_signed_by_a_revoked_publisher_is_refused_typed_and_leaves_nothing() {
    use ryeos_engine::trust::{SignerRecord, SignerRole, SignerScope, SignerStatus, TrustStore};

    let publisher = lillux::crypto::Ed25519SigningKey::from_seed(&[61u8; 32]);
    let fingerprint = lillux::signature::compute_fingerprint(&publisher.public_key());
    let record = |status| {
        SignerRecord::new(
            &publisher.public_key(),
            "demo-publisher",
            SignerRole::Publisher,
            SignerScope::publisher_default(),
            status,
        )
    };
    let standing = |status| {
        TrustStore::from_registry(signing_key().public_key(), vec![record(status)]).unwrap()
    };
    let mut node = node();
    let source = source_with(&node.kinds, "tool");
    // One item carries the publisher's signature header.
    let item = source
        .path()
        .join(ryeos_engine::AI_DIR)
        .join(directory(&node.kinds, "tool"))
        .join("signed.txt");
    std::fs::write(
        &item,
        format!(
            "# ryeos:signed:2026-01-01T00:00:00Z:{}:c2ln:{fingerprint}\nbody\n",
            "b".repeat(64)
        ),
    )
    .unwrap();
    sign_manifest(source.path(), "mine");

    node.trust = standing(SignerStatus::Revoked);
    let error = install(&node, "mine", source.path(), BIG, &[]).unwrap_err();
    let refusal = error
        .downcast_ref::<crate::bundle_staging::apply::ApplyRefusal>()
        .expect("the typed standing refusal");
    assert_eq!(
        refusal.code(),
        crate::bundle_staging::apply::ApplyRefusalCode::PublisherStandingRefused
    );
    assert!(error.to_string().contains("(signer_revoked)"), "{error}");
    assert!(!node.person.join("mine").exists());
    assert!(!node.person.join(".mine.staging").exists());
}
