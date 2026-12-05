//! Integration test: `run_publish` supports declarative bundles with no `.ryeos/bin`.

use std::path::{Path, PathBuf};

use lillux::crypto::SigningKey;
use ryeos_engine::trust::{TrustStore, TrustedSigner, compute_fingerprint};

fn host_triple() -> String {
    let output = std::process::Command::new("rustc")
        .args(["-vV"])
        .output()
        .expect("rustc -vV");
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .find(|line| line.starts_with("host:"))
        .expect("host triple in rustc -vV")
        .strip_prefix("host:")
        .unwrap()
        .trim()
        .to_string()
}

fn workspace_root() -> PathBuf {
    ryeos_engine::test_support::workspace_root()
}

fn dev_key_path() -> PathBuf {
    workspace_root().join(".dev-keys").join("PUBLISHER_DEV.pem")
}

fn core_bundle() -> PathBuf {
    workspace_root().join("bundles").join("core")
}

fn load_dev_signing_key() -> SigningKey {
    ryeos_engine::trust::load_known_public_signing_key(&dev_key_path())
        .expect("dev signing key not found — run from workspace root")
}

fn create_declarative_bundle(root: &Path) -> PathBuf {
    let bundle = root.join("ryeos-ui");
    let ai_dir = bundle.join(ryeos_engine::AI_DIR);
    std::fs::create_dir_all(&ai_dir).unwrap();
    std::fs::write(
        ai_dir.join("manifest.source.yaml"),
        r#"name: ryeos-ui
version: "0.1.0"
description: "Declarative ryeos-ui bundle test fixture"
requires_kinds: []
"#,
    )
    .unwrap();
    bundle
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            std::fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

fn stage_core_handler_binaries(registry: &Path) {
    let triple = host_triple();
    let bin_dir = registry.join(ryeos_engine::AI_DIR).join("bin").join(triple);
    std::fs::create_dir_all(&bin_dir).unwrap();
    for name in [
        "rye-parser-yaml-document",
        "rye-parser-yaml-header-document",
        "rye-parser-regex-kv",
        "rye-composer-identity",
        "ryeos-core-tools",
    ] {
        let path = bin_dir.join(name);
        let script = if name == "rye-parser-yaml-document" {
            r###"#!/bin/sh
request="$(cat)"
case "$request" in
  *'"command":"validate_parser_config"'*)
    response='{"schema_version":@SCHEMA@,"response":{"result":"validate_ok"}}'
    ;;
  *)
    response='{"schema_version":@SCHEMA@,"response":{"result":"parse_ok","value":{"version":"1"}}}'
    ;;
esac
printf '%s\n' "$response"
"###
            .replace(
                "@SCHEMA@",
                &ryeos_handler_protocol::HANDLER_PROTOCOL_SCHEMA_VERSION.to_string(),
            )
        } else {
            format!("#!/bin/sh\necho test {name}\n")
        };
        std::fs::write(&path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
    }
}

fn prepare_core_registry(root: &Path, key: &SigningKey) -> PathBuf {
    let registry = root.join("core");
    copy_dir_recursive(&core_bundle(), &registry);
    stage_core_handler_binaries(&registry);
    ryeos_core_tools::actions::build_bundle::rebuild_bundle_manifest(&registry, key)
        .unwrap_or_else(|e| panic!("prepare core registry failed: {e:#}"));
    registry
}

fn run_publish_once(
    bundle_dir: &Path,
    registry_root: &Path,
    key: &SigningKey,
) -> ryeos_core_tools::actions::publish::PublishReport {
    run_publish_once_with_trust(bundle_dir, registry_root, key, None)
}

fn run_publish_once_with_trust(
    bundle_dir: &Path,
    registry_root: &Path,
    key: &SigningKey,
    base_trust_store: Option<TrustStore>,
) -> ryeos_core_tools::actions::publish::PublishReport {
    let opts = ryeos_core_tools::actions::publish::PublishOptions {
        bundle_source: bundle_dir.to_path_buf(),
        registry_roots: vec![registry_root.to_path_buf()],
        signing_key: key.clone(),
        base_trust_store,
        owner: "test".to_string(),
        name: None,
        skip_unsignable: false,
        allow_namespace_mismatch: false,
        emit_trust_doc: false,
    };
    ryeos_core_tools::actions::publish::run_publish(&opts)
        .unwrap_or_else(|e| panic!("publish failed: {e:#}"))
}

fn trust_store_for_key(key: &SigningKey, label: &str) -> TrustStore {
    let verifying_key = key.verifying_key();
    TrustStore::from_signers(vec![TrustedSigner {
        fingerprint: compute_fingerprint(&verifying_key),
        verifying_key,
        label: Some(label.to_string()),
    }])
}

#[test]
fn declarative_publish_rebuilds_an_empty_closed_manifest_and_signs_manifest() {
    if !core_bundle().join(ryeos_engine::AI_DIR).is_dir() {
        eprintln!("skipping: bundles/core not found");
        return;
    }
    let key = load_dev_signing_key();
    let tmp = tempfile::tempdir().unwrap();
    let bundle = create_declarative_bundle(tmp.path());
    let registry = prepare_core_registry(tmp.path(), &key);

    let report = run_publish_once(&bundle, &registry, &key);

    let rebuild = report
        .rebuild_report
        .as_ref()
        .expect("a declarative bundle publishes the same closed manifest as any bundle");
    assert!(
        rebuild.entries.is_empty(),
        "a declarative bundle's source manifest has no binary entries"
    );
    assert!(report.sign_report.failed.is_empty());

    let manifest = bundle.join(ryeos_engine::AI_DIR).join("manifest.yaml");
    assert!(manifest.is_file(), "manifest.yaml should be generated");
    let manifest_content = std::fs::read_to_string(&manifest).unwrap();
    let first_line = manifest_content.lines().next().unwrap_or_default();
    assert!(
        lillux::signature::parse_signature_line(first_line, "#", None).is_some(),
        "manifest.yaml should have a valid RyeOS signature header"
    );

    assert!(
        !bundle.join(ryeos_engine::AI_DIR).join("bin").exists(),
        "publish must not invent a binary root for a declarative bundle"
    );
}

#[test]
fn declarative_publish_requires_trust_for_registry_signed_by_different_key() {
    if !core_bundle().join(ryeos_engine::AI_DIR).is_dir() {
        eprintln!("skipping: bundles/core not found");
        return;
    }
    let registry_key = load_dev_signing_key();
    let author_key = SigningKey::from_bytes(&[99u8; 32]);
    let tmp = tempfile::tempdir().unwrap();
    let bundle = create_declarative_bundle(tmp.path());
    let registry = prepare_core_registry(tmp.path(), &registry_key);

    let err = ryeos_core_tools::actions::publish::run_publish(
        &ryeos_core_tools::actions::publish::PublishOptions {
            bundle_source: bundle.to_path_buf(),
            registry_roots: vec![registry.to_path_buf()],
            signing_key: author_key.clone(),
            base_trust_store: None,
            owner: "test".to_string(),
            name: None,
            skip_unsignable: false,
            allow_namespace_mismatch: false,
            emit_trust_doc: false,
        },
    )
    .expect_err("publish should reject untrusted dependency registry signer");
    let err = format!("{err:#}");
    assert!(err.contains("untrusted signer"), "unexpected error: {err}");

    let report = run_publish_once_with_trust(
        &bundle,
        &registry,
        &author_key,
        Some(trust_store_for_key(&registry_key, "registry")),
    );

    assert!(report.sign_report.failed.is_empty());
    assert_eq!(
        report.author_fingerprint,
        compute_fingerprint(&author_key.verifying_key()),
        "bundle source should be signed by the author key, not the registry key"
    );
    assert!(
        bundle
            .join(ryeos_engine::AI_DIR)
            .join("manifest.yaml")
            .is_file(),
        "manifest.yaml should be generated when dependency registry trust is supplied"
    );
}

/// Bundle publication authors declarative node configuration, but must never
/// sweep signing secrets into the sign report. Project/operator signing uses a
/// narrower ownership boundary and continues to exclude node-owned paths.
#[test]
fn publish_signs_bundle_node_configuration_and_excludes_secrets() {
    if !core_bundle().join(ryeos_engine::AI_DIR).is_dir() {
        eprintln!("skipping: bundles/core not found");
        return;
    }
    let key = load_dev_signing_key();
    let tmp = tempfile::tempdir().unwrap();
    let bundle = create_declarative_bundle(tmp.path());
    let registry = prepare_core_registry(tmp.path(), &key);

    // Seed bundle-authored node configuration and secret material. Declarative
    // node items must be publisher-signed; secrets must remain outside the walk.
    let ai = bundle.join(ryeos_engine::AI_DIR);
    for (rel, body) in [
        ("node/schedules/nightly.yaml", "version: \"1\"\n"),
        ("node/routes/inbound.yaml", "version: \"1\"\n"),
        ("node/bundles/core.yaml", "version: \"1\"\n"),
    ] {
        let path = ai.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
    }
    let secret = ai.join("node/identity/private_key.yaml");
    std::fs::create_dir_all(secret.parent().unwrap()).unwrap();
    std::fs::write(&secret, "version: \"1\"\n").unwrap();

    let report = run_publish_once(&bundle, &registry, &key);

    let mut refs: Vec<&str> = Vec::new();
    for outcome in report
        .sign_report
        .validated
        .iter()
        .chain(report.sign_report.signed.iter())
        .chain(report.sign_report.failed.iter())
    {
        refs.push(outcome.item_ref.as_str());
    }
    for expected in [
        "node:schedules/nightly",
        "node:routes/inbound",
        "node:bundles/core",
    ] {
        assert!(
            refs.contains(&expected),
            "bundle-authored node item `{expected}` missing from sign report: {refs:?}"
        );
    }
    assert!(
        refs.iter()
            .all(|item_ref| !item_ref.contains("private_key")),
        "secret material leaked into sign report: {refs:?}"
    );
    assert!(
        report.sign_report.warnings.is_empty(),
        "bundle node configuration should leave the namespace lint clean, got: {:?}",
        report.sign_report.warnings
    );
    for rel in [
        "node/schedules/nightly.yaml",
        "node/routes/inbound.yaml",
        "node/bundles/core.yaml",
    ] {
        let body = std::fs::read_to_string(ai.join(rel)).unwrap();
        assert!(
            lillux::signature::parse_signature_line(
                body.lines().next().unwrap_or_default(),
                "#",
                None
            )
            .is_some(),
            "bundle-authored node configuration `{rel}` must be signed"
        );
    }
    let secret_body = std::fs::read_to_string(secret).unwrap();
    assert!(
        lillux::signature::parse_signature_line(
            secret_body.lines().next().unwrap_or_default(),
            "#",
            None
        )
        .is_none(),
        "signing secret must remain unsigned"
    );
}

/// A populated item directory whose kind is not in the loaded registry roots
/// must hard-fail the publish instead of silently skipping those items.
#[test]
fn publish_hard_fails_on_uncovered_item_dir() {
    if !core_bundle().join(ryeos_engine::AI_DIR).is_dir() {
        eprintln!("skipping: bundles/core not found");
        return;
    }
    let key = load_dev_signing_key();
    let tmp = tempfile::tempdir().unwrap();
    let bundle = create_declarative_bundle(tmp.path());
    let registry = prepare_core_registry(tmp.path(), &key);

    let kdir = bundle
        .join(ryeos_engine::AI_DIR)
        .join("unknown_kind")
        .join("app");
    std::fs::create_dir_all(&kdir).unwrap();
    std::fs::write(kdir.join("notes.md"), "# notes\n").unwrap();

    let opts = ryeos_core_tools::actions::publish::PublishOptions {
        bundle_source: bundle.to_path_buf(),
        registry_roots: vec![registry.to_path_buf()],
        signing_key: key.clone(),
        base_trust_store: None,
        owner: "test".to_string(),
        name: None,
        skip_unsignable: false,
        allow_namespace_mismatch: false,
        emit_trust_doc: false,
    };

    let err = ryeos_core_tools::actions::publish::run_publish(&opts)
        .expect_err("uncovered item dir must hard-fail the publish");
    let err = format!("{err:#}");
    assert!(
        err.contains("unknown_kind/") && err.contains("no registered kind"),
        "unexpected error: {err}"
    );
}

#[test]
fn direct_rebuild_without_bin_directory_is_an_empty_closed_manifest() {
    let key = load_dev_signing_key();
    let tmp = tempfile::tempdir().unwrap();
    let bundle = create_declarative_bundle(tmp.path());

    let report = ryeos_core_tools::actions::build_bundle::rebuild_bundle_manifest(&bundle, &key)
        .expect("a bundle without .ryeos/bin rebuilds to an empty source manifest");

    assert!(report.entries.is_empty());
    assert!(
        !bundle.join(ryeos_engine::AI_DIR).join("bin").exists(),
        "rebuild must not invent a binary root"
    );
}

#[test]
fn declarative_publish_is_idempotent_without_bin_directory() {
    if !core_bundle().join(ryeos_engine::AI_DIR).is_dir() {
        eprintln!("skipping: bundles/core not found");
        return;
    }
    let key = load_dev_signing_key();
    let tmp = tempfile::tempdir().unwrap();
    let bundle = create_declarative_bundle(tmp.path());
    let registry = prepare_core_registry(tmp.path(), &key);

    let report1 = run_publish_once(&bundle, &registry, &key);
    let manifest = bundle.join(ryeos_engine::AI_DIR).join("manifest.yaml");
    let manifest1 = std::fs::read_to_string(&manifest).unwrap();

    let report2 = run_publish_once(&bundle, &registry, &key);
    let manifest2 = std::fs::read_to_string(&manifest).unwrap();

    assert_eq!(
        manifest1, manifest2,
        "second publish should leave manifest unchanged"
    );
    assert_eq!(
        report1.rebuild_report.as_ref().unwrap().manifest_hash,
        report2.rebuild_report.as_ref().unwrap().manifest_hash,
        "the empty source manifest is content-addressed and stable"
    );
    assert!(!report2.manifest_changed);
    assert!(report2.sign_report.failed.is_empty());
}

#[test]
fn a_file_added_after_the_publish_consent_is_not_signed_and_the_run_refuses() {
    if !core_bundle().join(ryeos_engine::AI_DIR).is_dir() {
        eprintln!("skipping: bundles/core not found");
        return;
    }
    let key = load_dev_signing_key();
    let tmp = tempfile::tempdir().unwrap();
    let bundle = create_declarative_bundle(tmp.path());
    let registry = prepare_core_registry(tmp.path(), &key);
    let consented =
        ryeos_core_tools::actions::sign_bundle::bundle_signing_targets(&bundle, &["manifest.yaml"])
            .unwrap();
    // The person consented to this list; one more file appears afterwards.
    let late = bundle.join(ryeos_engine::AI_DIR).join("late-addition.yaml");
    std::fs::write(&late, "late: true\n").unwrap();
    let opts = ryeos_core_tools::actions::publish::PublishOptions {
        bundle_source: bundle.clone(),
        registry_roots: vec![registry],
        signing_key: key.clone(),
        base_trust_store: None,
        owner: "test".to_string(),
        name: None,
        skip_unsignable: false,
        allow_namespace_mismatch: false,
        emit_trust_doc: false,
    };
    let refused = ryeos_core_tools::actions::publish::run_publish_consented(
        &opts,
        &consented,
        &["manifest.yaml"],
    )
    .unwrap_err();
    assert!(
        format!("{refused:#}").contains("item_signing_tree_changed"),
        "{refused:#}"
    );
    assert_eq!(std::fs::read_to_string(&late).unwrap(), "late: true\n");
    assert!(
        !bundle
            .join(ryeos_engine::AI_DIR)
            .join("manifest.yaml")
            .exists(),
        "nothing was signed or generated"
    );
}
