use std::fs;
use std::path::Path;

use ryeos_engine::trust::TrustStore;

use super::guards::*;
use super::plan::*;
use super::replace::*;
use super::request::*;
use super::test_support::*;

#[test]
fn install_planning_refuses_a_registration_signed_by_another_pinned_key() {
    let root = tempfile::tempdir().unwrap();
    // The node has its own key; the registration is signed by another.
    std::fs::create_dir_all(root.path().join(".ryeos/node/identity")).unwrap();
    ryeos_node_runtime::identity::NodeIdentity::create(
        &root.path().join(".ryeos/node/identity/private_key.pem"),
    )
    .unwrap();
    let publisher = lillux::crypto::create_signing_key(&root.path().join("publisher.pem")).unwrap();
    ryeos_engine::test_support::pin_signer(
        root.path(),
        &publisher.public_key(),
        "publisher",
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerScope::everywhere(),
    );
    let bundle = root.path().join(".ryeos/bundles/core");
    std::fs::create_dir_all(&bundle).unwrap();
    let registrations = root.path().join(".ryeos/node/bundles");
    std::fs::create_dir_all(&registrations).unwrap();
    let yaml =
        serde_yaml::to_string(&serde_json::json!({ "kind": "node", "path": bundle })).unwrap();
    std::fs::write(
        registrations.join("core.yaml"),
        lillux::signature::sign_content(&yaml, &publisher, "#", None),
    )
    .unwrap();
    let candidate = root.path().join("candidate");
    std::fs::create_dir_all(&candidate).unwrap();

    let error = build_prospective_bundle_plan(root.path(), "extra", &candidate, false).unwrap_err();
    let refusal = ryeos_node_runtime::bundle_bootstrap::BundleRegistrationRefusal::find(&error)
        .unwrap_or_else(|| panic!("no typed refusal in {error:#}"));
    assert_eq!(
        refusal.code,
        ryeos_node_runtime::bundle_bootstrap::BUNDLE_REGISTRATION_NOT_NODE_SIGNED
    );
}

#[test]
fn a_plan_depending_on_a_laned_bundle_that_boot_skips_is_refused() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join(".ryeos/node/identity")).unwrap();
    let identity = ryeos_node_runtime::identity::NodeIdentity::create(
        &root.path().join(".ryeos/node/identity/private_key.pem"),
    )
    .unwrap();
    let publisher = lillux::crypto::create_signing_key(&root.path().join("publisher.pem")).unwrap();
    ryeos_engine::test_support::pin_signer(
        root.path(),
        &publisher.public_key(),
        "publisher",
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerScope::everywhere(),
    );

    let registrations = root.path().join(".ryeos/node/bundles");
    std::fs::create_dir_all(&registrations).unwrap();
    let lane = ryeos_engine::trust::BundleLane::publication(
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64),
        "1.0.0",
    );
    for (name, provided_kind, lane) in [
        ("base", "config", None),
        ("pulled", "pulled-kind", Some(lane)),
    ] {
        let bundle = root.path().join(".ryeos/bundles").join(name);
        let schema_dir = bundle.join(".ryeos/node/engine/kinds").join(provided_kind);
        std::fs::create_dir_all(&schema_dir).unwrap();
        let schema = format!(
            "location:\n  directory: {provided_kind}\neffective_trust:\n  include_references: false\nresolution: []\nformats:\n  - extensions: [\".yaml\", \".yml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\ncomposer: handler:ryeos/core/identity\ncomposed_value_contract:\n  root_type: mapping\n  required: {{}}\n"
        );
        std::fs::write(
            schema_dir.join(format!("{provided_kind}.kind-schema.yaml")),
            lillux::signature::sign_content(&schema, &publisher, "#", None),
        )
        .unwrap();
        let manifest = format!(
            "name: {name}\nversion: \"1.0.0\"\nprovides_kinds: [{provided_kind}]\nrequires_kinds: []\nuses_kinds: []\n"
        );
        std::fs::write(
            bundle.join(".ryeos/manifest.yaml"),
            lillux::signature::sign_content(&manifest, &publisher, "#", None),
        )
        .unwrap();

        let mut registration = serde_json::json!({ "kind": "node", "path": &bundle });
        if let Some(lane) = lane {
            registration["lane"] = serde_json::to_value(lane).unwrap();
        }
        let yaml = serde_yaml::to_string(&registration).unwrap();
        std::fs::write(
            registrations.join(format!("{name}.yaml")),
            lillux::signature::sign_content(&yaml, identity.signing_key(), "#", None),
        )
        .unwrap();
    }

    let trust_store = TrustStore::load_node_registry(root.path()).unwrap();
    let loader = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root: root.path(),
        trust_store: &trust_store,
    };
    let (loaded, skipped) = loader.load_bundle_section_reporting_skipped().unwrap();
    assert_eq!(
        loaded.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        vec!["base"]
    );
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].name, "pulled");
    assert_eq!(skipped[0].code, "publication_lane_policy_unavailable");
    // A bundle skipped at load because its lane policy is unavailable
    // keeps its registration: the raw registration set still holds its
    // name and lane, so a later boot with the policy loads it again.
    let registered = loader.load_registrations().unwrap();
    assert!(
        registered
            .iter()
            .any(|record| record.name == "pulled" && record.lane.is_some()),
        "raw registrations: {registered:?}"
    );

    let write_candidate = |directory: &Path, required_kind: &str| {
        std::fs::create_dir_all(directory.join(".ryeos")).unwrap();
        let manifest = format!(
            "name: extra\nversion: \"1.0.0\"\nprovides_kinds: []\nrequires_kinds: [{required_kind}]\nuses_kinds: []\n"
        );
        std::fs::write(
            directory.join(".ryeos/manifest.yaml"),
            lillux::signature::sign_content(&manifest, &publisher, "#", None),
        )
        .unwrap();
    };
    let candidate = root.path().join("candidate");
    write_candidate(&candidate, "pulled-kind");
    let error = build_prospective_bundle_plan(root.path(), "extra", &candidate, false).unwrap_err();
    let message = format!("{error:#}");
    // Planning has no typed missing-provider code; assert the exact
    // no-provider reason rather than only the kind name appearing somewhere.
    assert!(
        message.contains(
            "bundle 'extra' requires/uses kind 'pulled-kind' but no bundle in the effective graph provides it"
        ),
        "{message}"
    );

    let native_candidate = root.path().join("native-candidate");
    write_candidate(&native_candidate, "config");
    build_prospective_bundle_plan(root.path(), "extra", &native_candidate, false).unwrap();
}

#[test]
fn staged_binding_refusal_is_a_typed_conflict() {
    let admitted = AdmittedStaging {
        snapshot: ryeos_app::node_config::NodeConfigSnapshot {
            stale_bindings: Vec::new(),
            unadmitted_commands: Vec::new(),
            external_execution: Vec::new(),
            runtime_snapshot_production: Vec::new(),
            guest_runtime_materialization: Vec::new(),
            runtime_snapshot_qualification: Vec::new(),
            bundles: Vec::new(),
            routes: Vec::new(),
            commands: Vec::new(),
        },
        current: Vec::new(),
        prospective: Vec::new(),
    };
    let request: Request = serde_json::from_value(serde_json::json!({
        "name": "adapters",
        "source_path": "/nonexistent",
        "replace": true,
        "invalidate_bindings": ["runtime_snapshot_production/render-snapshot"],
    }))
    .unwrap();
    let trust = TrustStore::empty();
    // Nothing is pinned, so nothing is stranded: naming a binding is refused.
    let error = check_staged_bindings(&admitted, &trust, &request.invalidate_bindings).unwrap_err();
    let Some(ryeos_app::handler_error::HandlerError::Structured { code, status, body }) =
        ryeos_app::handler_error::extract_handler_error(&error)
    else {
        panic!("typed refusal: {error:#}");
    };
    assert_eq!(
        code,
        ryeos_app::node_config::coherence::INVALIDATED_BINDING_NOT_STRANDED
    );
    assert_eq!(status, 409);
    assert_eq!(
        body["not_stranded"],
        serde_json::json!(["runtime_snapshot_production/render-snapshot"])
    );
    assert!(
        check_staged_bindings(&admitted, &trust, &[])
            .unwrap()
            .is_empty()
    );

    let malformed = serde_json::from_value::<Request>(serde_json::json!({
        "name": "adapters",
        "source_path": "/nonexistent",
        "invalidate_bindings": ["bundles/core"],
    }));
    assert!(malformed.is_err());
}

#[test]
fn validate_name_rejects_empty() {
    assert!(validate_name("").is_err());
}

#[test]
fn validate_name_rejects_slashes() {
    assert!(validate_name("foo/bar").is_err());
}

#[test]
fn validate_name_rejects_dots() {
    assert!(validate_name("foo.bar").is_err());
}

#[test]
fn validate_name_rejects_uppercase() {
    assert!(validate_name("Foo").is_err());
}

#[test]
fn validate_name_rejects_spaces() {
    assert!(validate_name("foo bar").is_err());
}

#[test]
fn validate_name_refuses_the_reserved_node_bundle_id() {
    let error = validate_name("ryeos-node").unwrap_err();
    assert!(
        format!("{error:?}").contains("bundle_id_reserved"),
        "{error:?}"
    );
    assert!(validate_name("ryeos-node-extras").is_ok());
}

#[test]
fn validate_name_accepts_valid() {
    assert!(validate_name("my-bundle_v2").is_ok());
    assert!(validate_name("core").is_ok());
    assert!(validate_name("knowledge").is_ok());
}

#[test]
fn copy_dir_copies_nested_files() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(src.join("a/b")).unwrap();
    fs::write(src.join("top.txt"), b"top").unwrap();
    fs::write(src.join("a/mid.txt"), b"mid").unwrap();
    fs::write(src.join("a/b/leaf.txt"), b"leaf").unwrap();

    copy_dir_recursive(&src, &dst).unwrap();

    assert_eq!(fs::read(dst.join("top.txt")).unwrap(), b"top");
    assert_eq!(fs::read(dst.join("a/mid.txt")).unwrap(), b"mid");
    assert_eq!(fs::read(dst.join("a/b/leaf.txt")).unwrap(), b"leaf");
}

#[test]
fn replace_dir_replaces_existing_tree_and_cleans_staging() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let bundles = tmp.path().join(".ryeos/bundles");
    let target = bundles.join("ryeos-ui");
    fs::create_dir_all(src.join("new")).unwrap();
    fs::create_dir_all(target.join("old")).unwrap();
    fs::write(src.join("new/file.txt"), b"new").unwrap();
    fs::write(target.join("old/file.txt"), b"old").unwrap();

    replace_for_test(&src, &target, false);

    assert_eq!(fs::read(target.join("new/file.txt")).unwrap(), b"new");
    assert!(!target.join("old/file.txt").exists());
    assert!(!bundles.join(".ryeos-ui.staging").exists());
}

#[test]
fn replace_dir_preserves_runtime_artifacts_when_source_is_sparse() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let bundles = tmp.path().join(".ryeos/bundles");
    let target = bundles.join("ryeos-ui");
    fs::create_dir_all(src.join(".ryeos/node/commands")).unwrap();
    fs::create_dir_all(target.join(".ryeos/bin/x86_64-unknown-linux-gnu")).unwrap();
    fs::create_dir_all(target.join(".ryeos/objects/blobs")).unwrap();
    fs::create_dir_all(target.join(".ryeos/refs/bundles")).unwrap();
    fs::write(src.join(".ryeos/node/commands/web.yaml"), b"web").unwrap();
    fs::write(
        target.join(".ryeos/bin/x86_64-unknown-linux-gnu/web"),
        b"bin",
    )
    .unwrap();
    fs::write(target.join(".ryeos/objects/blobs/blob"), b"blob").unwrap();
    fs::write(target.join(".ryeos/refs/bundles/manifest"), b"ref").unwrap();

    replace_for_test(&src, &target, true);

    assert_eq!(
        fs::read(target.join(".ryeos/node/commands/web.yaml")).unwrap(),
        b"web"
    );
    assert_eq!(
        fs::read(target.join(".ryeos/bin/x86_64-unknown-linux-gnu/web")).unwrap(),
        b"bin"
    );
    assert_eq!(
        fs::read(target.join(".ryeos/objects/blobs/blob")).unwrap(),
        b"blob"
    );
    assert_eq!(
        fs::read(target.join(".ryeos/refs/bundles/manifest")).unwrap(),
        b"ref"
    );
}

#[test]
fn replacement_validates_completed_staging_before_activation() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let bundles = tmp.path().join(".ryeos/bundles");
    let target = bundles.join("demo");
    fs::create_dir_all(src.join(".ryeos/node/commands")).unwrap();
    fs::create_dir_all(target.join(".ryeos/refs/bundles")).unwrap();
    fs::write(src.join(".ryeos/node/commands/new.yaml"), b"new").unwrap();
    fs::write(target.join(".ryeos/refs/bundles/manifest"), b"preserved").unwrap();
    fs::write(target.join("old.txt"), b"old").unwrap();
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(tmp.path()).unwrap();
    let transaction =
        ryeos_app::bundle_transaction::BundleMutationTransaction::acquire(&registry_lock, "demo")
            .unwrap();
    let validation_called = std::cell::Cell::new(false);

    let error = replace_dir_atomic(
        &src,
        &target,
        true,
        &transaction,
        serde_json::json!({ "kind": "node", "path": target }),
        |staging| {
            validation_called.set(true);
            assert_eq!(
                fs::read(staging.join(".ryeos/refs/bundles/manifest")).unwrap(),
                b"preserved"
            );
            anyhow::bail!("completed staging rejected")
        },
        |_| Ok(()),
    )
    .expect_err("failed completed-staging preflight must prevent activation");

    assert!(validation_called.get());
    assert!(error.to_string().contains("completed staging rejected"));
    assert_eq!(fs::read(target.join("old.txt")).unwrap(), b"old");
    assert!(!target.join(".ryeos/node/commands/new.yaml").exists());
    assert!(!bundles.join(".demo.staging").exists());
}
