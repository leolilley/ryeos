use super::*;
use ryeos_engine::trust::TrustedSigner;
use std::path::Path;

struct Node {
    _dir: tempfile::TempDir,
    root: PathBuf,
    identity: NodeIdentity,
    other: NodeIdentity,
    trust: TrustStore,
}

fn signer_of(identity: &NodeIdentity) -> TrustedSigner {
    TrustedSigner {
        fingerprint: identity.fingerprint().to_owned(),
        verifying_key: identity.signing_key().public_key(),
        label: None,
    }
}

fn identity_at(dir: &Path, name: &str) -> NodeIdentity {
    std::fs::create_dir_all(dir).unwrap();
    NodeIdentity::create(&dir.join(name)).unwrap()
}

/// A node whose control directory was renamed by hand: bundles live under
/// `.ryeos/bundles/`, registrations under `.ryeos/node/bundles/` still name
/// `.ai/bundles/`.
fn renamed_node(names: &[&str]) -> Node {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let identity = identity_at(&root.join(".ryeos/node/identity"), "private_key.pem");
    let other = identity_at(&root.join("elsewhere"), "other.pem");
    let trust = TrustStore::from_signers(vec![signer_of(&identity), signer_of(&other)]);
    std::fs::create_dir_all(root.join(".ryeos/node/bundles")).unwrap();
    for name in names {
        std::fs::create_dir_all(root.join(".ryeos/bundles").join(name)).unwrap();
        write_registration(
            &root,
            name,
            &identity,
            serde_json::json!({
                "kind": "node",
                "path": root.join(".ai/bundles").join(name),
                "lane": "lane-a",
                "future_field": {"b": [1, 2], "a": "kept"},
            }),
        );
    }
    Node {
        _dir: dir,
        root,
        identity,
        other,
        trust,
    }
}

fn write_registration(root: &Path, name: &str, signer: &NodeIdentity, body: serde_json::Value) {
    let yaml = serde_yaml::to_string(&body).unwrap();
    std::fs::write(
        root.join(".ryeos/node/bundles")
            .join(format!("{name}.yaml")),
        lillux::signature::sign_content(&yaml, signer.signing_key(), "#", None),
    )
    .unwrap();
}

fn read_body(node: &Node, name: &str) -> (serde_json::Value, String) {
    let dir = node.root.join(".ryeos/node/bundles");
    let file = scan_yaml_files(&dir, false)
        .unwrap()
        .into_iter()
        .find(|file| {
            file.path()
                .file_name()
                .is_some_and(|n| n == format!("{name}.yaml").as_str())
        })
        .unwrap();
    let verified = verify_and_parse(&file, &dir, "bundles", &node.trust).unwrap();
    (
        verified.body().clone(),
        verified.signer_fingerprint().to_owned(),
    )
}

fn bytes(node: &Node, name: &str) -> Vec<u8> {
    std::fs::read(
        node.root
            .join(".ryeos/node/bundles")
            .join(format!("{name}.yaml")),
    )
    .unwrap()
}

fn code_of(error: &anyhow::Error) -> String {
    format!("{error:#}")
}

#[test]
fn every_registration_moves_to_the_new_root_signed_by_the_node_and_nothing_else_changes() {
    let node = renamed_node(&["core", "extra"]);
    let before = (read_body(&node, "core").0, bytes(&node, "extra"));

    let planned = reissue_with_trust(&node.root, &node.identity, &node.trust, true).unwrap();
    assert_eq!(planned.reissued.len(), 2);
    assert_eq!(bytes(&node, "extra"), before.1, "a dry run writes nothing");

    let done = reissue_with_trust(&node.root, &node.identity, &node.trust, false).unwrap();
    assert_eq!(done, planned);
    for name in ["core", "extra"] {
        let (body, signer) = read_body(&node, name);
        assert_eq!(signer, node.identity.fingerprint());
        assert_eq!(
            body["path"],
            serde_json::json!(node.root.join(".ryeos/bundles").join(name))
        );
        // Every other field comes back exactly as it was, unknown ones included.
        assert_eq!(body["lane"], before.0["lane"]);
        assert_eq!(body["kind"], before.0["kind"]);
        assert_eq!(body["future_field"], before.0["future_field"]);
        let mut rest = body.clone();
        rest.as_object_mut().unwrap().remove("path");
        let mut original = before.0.clone();
        original.as_object_mut().unwrap().remove("path");
        assert_eq!(rest, original);
    }

    // A second run re-signs nothing: the files do not change.
    let settled = (bytes(&node, "core"), bytes(&node, "extra"));
    let again = reissue_with_trust(&node.root, &node.identity, &node.trust, false).unwrap();
    assert!(again.reissued.is_empty());
    assert_eq!(again.already_current.len(), 2);
    assert_eq!((bytes(&node, "core"), bytes(&node, "extra")), settled);
}

#[test]
fn a_root_that_still_has_only_the_old_directory_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".ai")).unwrap();
    let identity = identity_at(&dir.path().join("keys"), "k.pem");
    let trust = TrustStore::from_signers(vec![signer_of(&identity)]);
    let error = reissue_with_trust(dir.path(), &identity, &trust, false).unwrap_err();
    assert!(
        code_of(&error).starts_with(CONTROL_DIRECTORY_NOT_RENAMED),
        "{error:#}"
    );
}

#[test]
fn a_registration_outside_the_old_root_or_signed_by_another_key_refuses_and_nothing_is_written() {
    let node = renamed_node(&["core", "extra"]);
    let untouched = (bytes(&node, "core"), bytes(&node, "extra"));

    // A path that is not under the old control directory.
    write_registration(
        &node.root,
        "extra",
        &node.identity,
        serde_json::json!({
            "kind": "node",
            "path": "/somewhere/else/extra",
        }),
    );
    let error = reissue_with_trust(&node.root, &node.identity, &node.trust, false).unwrap_err();
    assert!(
        code_of(&error).starts_with(REGISTRATION_PATH_NOT_UNDER_OLD_ROOT),
        "{error:#}"
    );
    assert_eq!(
        bytes(&node, "core"),
        untouched.0,
        "the good one was not written"
    );

    // A registration signed by a key that is trusted but is not the node's.
    write_registration(
        &node.root,
        "extra",
        &node.other,
        serde_json::json!({
            "kind": "node",
            "path": node.root.join(".ai/bundles/extra"),
        }),
    );
    let error = reissue_with_trust(&node.root, &node.identity, &node.trust, false).unwrap_err();
    assert!(
        code_of(&error).starts_with(REGISTRATION_NOT_NODE_SIGNED),
        "{error:#}"
    );
    assert_eq!(bytes(&node, "core"), untouched.0);

    // A target that is not a directory.
    std::fs::remove_dir_all(node.root.join(".ryeos/bundles/extra")).unwrap();
    write_registration(
        &node.root,
        "extra",
        &node.identity,
        serde_json::json!({
            "kind": "node",
            "path": node.root.join(".ai/bundles/extra"),
        }),
    );
    let error = reissue_with_trust(&node.root, &node.identity, &node.trust, false).unwrap_err();
    assert!(
        code_of(&error).starts_with(REGISTRATION_NEW_PATH_MISSING),
        "{error:#}"
    );
    assert_eq!(bytes(&node, "core"), untouched.0);
}

#[test]
fn re_issuing_checks_only_the_shape_of_the_target_and_admits_nothing() {
    // A directory with no manifest and no signed item is re-pointed all the
    // same: the node's admission scan judges what is in it when the node
    // loads, and sets aside a bundle no installer vouched for.
    let node = renamed_node(&["planted"]);
    std::fs::write(node.root.join(".ryeos/bundles/planted/unsigned.txt"), b"x").unwrap();
    let done = reissue_with_trust(&node.root, &node.identity, &node.trust, false).unwrap();
    assert_eq!(done.reissued, ["planted.yaml"]);
    let source =
        std::fs::read_to_string(node.root.join(".ryeos/node/bundles/planted.yaml")).unwrap();
    assert!(source.contains("ryeos:signed"), "{source}");
    assert!(
        !node
            .root
            .join(".ryeos/bundles/planted/manifest.yaml")
            .exists(),
        "re-issue wrote nothing into the bundle"
    );
}

#[test]
fn a_planted_bundle_that_is_re_pointed_is_still_not_admitted_when_the_node_loads() {
    // Load the registrations the way boot does (the bootstrap loader, then the
    // manifest planner over what it returned). The planted bundle holds an
    // unsigned item and no signed manifest, as a bundle placed by someone who
    // is not an installer would.
    let node = renamed_node(&["planted"]);
    let item = node
        .root
        .join(".ryeos/bundles/planted/.ryeos/tools/planted.yaml");
    std::fs::create_dir_all(item.parent().unwrap()).unwrap();
    std::fs::write(&item, b"kind: tool\nname: planted\n").unwrap();

    // The real loader refuses unknown registration fields, so this registration
    // carries only the fields boot reads.
    write_registration(
        &node.root,
        "planted",
        &node.identity,
        serde_json::json!({
            "kind": "node",
            "path": node.root.join(".ai/bundles/planted"),
        }),
    );
    reissue_with_trust(&node.root, &node.identity, &node.trust, false).unwrap();

    let loader = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root: &node.root,
        trust_store: &node.trust,
    };
    let (records, skipped) = loader.load_bundle_section_reporting_skipped().unwrap();
    assert!(skipped.is_empty());
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].path,
        std::fs::canonicalize(node.root.join(".ryeos/bundles/planted")).unwrap(),
        "the registration now points at the new directory"
    );
    let registered: Vec<_> = records
        .into_iter()
        .map(|record| ryeos_bundle::installed::RegisteredBundle {
            name: record.name,
            registration_path: record.source_file,
            bundle_root: record.path,
        })
        .collect();
    let planned = ryeos_bundle::installed::plan_inputs_from_registrations(&registered, &node.trust);
    assert!(
        planned.is_err(),
        "a bundle no installer signed contributes no item and is refused: {planned:?}"
    );
    assert_eq!(
        std::fs::read(&item).unwrap(),
        b"kind: tool\nname: planted\n",
        "the item was not touched"
    );
}
