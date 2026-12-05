//! Re-signing a bundle source tree under a replacement key: the second
//! generation is signed by the new key alone. Every item and the executor
//! manifest verify under it, and no signature of the old key is left. Keys are
//! throwaway; the development key only signs the stand-in registry root.

use std::path::{Path, PathBuf};

use lillux::crypto::SigningKey;

fn core_bundle() -> PathBuf {
    ryeos_engine::test_support::workspace_root()
        .join("bundles")
        .join("core")
}

fn host_triple() -> String {
    let output = std::process::Command::new("rustc")
        .args(["-vV"])
        .output()
        .expect("rustc -vV");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host:"))
        .expect("host triple in rustc -vV")
        .trim()
        .to_string()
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

/// A copy of the core bundle whose manifest is signed by `key`, standing in
/// for the registry root a bundle is validated against.
fn registry_signed_by(root: &Path, key: &SigningKey) -> PathBuf {
    let registry = root.join("core");
    copy_dir_recursive(&core_bundle(), &registry);
    let bin_dir = registry
        .join(ryeos_engine::AI_DIR)
        .join("bin")
        .join(host_triple());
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
            format!(
                "#!/bin/sh\nrequest=\"$(cat)\"\ncase \"$request\" in\n  \
                 *'\"command\":\"validate_parser_config\"'*)\n    \
                 response='{{\"schema_version\":{v},\"response\":{{\"result\":\"validate_ok\"}}}}'\n    ;;\n  \
                 *)\n    \
                 response='{{\"schema_version\":{v},\"response\":{{\"result\":\"parse_ok\",\"value\":{{\"version\":\"1\"}}}}}}'\n    ;;\nesac\nprintf '%s\\n' \"$response\"\n",
                v = ryeos_handler_protocol::HANDLER_PROTOCOL_SCHEMA_VERSION
            )
        } else {
            format!("#!/bin/sh\necho test {name}\n")
        };
        std::fs::write(&path, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
    }
    ryeos_core_tools::actions::build_bundle::rebuild_bundle_manifest(&registry, key)
        .unwrap_or_else(|e| panic!("prepare registry failed: {e:#}"));
    registry
}

fn fingerprint(key: &SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.verifying_key())
}

fn trusting(keys: &[&SigningKey]) -> ryeos_engine::trust::TrustStore {
    let entries: Vec<ryeos_engine::trust::TrustedSignerEntry> = keys
        .iter()
        .map(|key| ryeos_engine::trust::TrustedSignerEntry {
            fingerprint: fingerprint(key),
            public_key: format!(
                "ed25519:{}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    key.verifying_key().as_bytes()
                )
            ),
            label: "test".to_string(),
            scope: ryeos_engine::trust::SignerScope::everywhere(),
            endorsements: None,
        })
        .collect();
    ryeos_engine::trust::TrustStore::from_signer_entries(&entries).unwrap()
}

/// Every file under `root` with its bytes.
fn snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    all_files(root)
        .into_iter()
        .map(|path| {
            let bytes = std::fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}

fn all_files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn a_tree_resigned_under_a_new_key_verifies_under_it_and_carries_no_old_signature() {
    if !core_bundle().join(ryeos_engine::AI_DIR).is_dir() {
        eprintln!("skipping: bundles/core not found");
        return;
    }
    let dev = lillux::crypto::load_signing_key(
        &ryeos_engine::test_support::workspace_root()
            .join(".dev-keys")
            .join("PUBLISHER_DEV.pem"),
    )
    .expect("development publisher key");
    let key_a = lillux::crypto::generate_signing_key();
    let key_b = lillux::crypto::generate_signing_key();
    let (fp_a, fp_b) = (fingerprint(&key_a), fingerprint(&key_b));
    assert_ne!(fp_a, fp_b);

    let tmp = tempfile::tempdir().unwrap();
    let registry = registry_signed_by(tmp.path(), &dev);

    let bundle = tmp.path().join("fixture");
    let ai = bundle.join(ryeos_engine::AI_DIR);
    std::fs::create_dir_all(&ai).unwrap();
    std::fs::write(
        ai.join("manifest.source.yaml"),
        "name: fixture\nversion: \"0.1.0\"\ndescription: \"fixture\"\nrequires_kinds: []\n",
    )
    .unwrap();
    let item = ai.join("node/schedules/nightly.yaml");
    std::fs::create_dir_all(item.parent().unwrap()).unwrap();
    std::fs::write(&item, "version: \"1\"\n").unwrap();
    let bin = ai.join("bin").join(host_triple());
    std::fs::create_dir_all(&bin).unwrap();
    lillux::atomic_fs::atomic_write_with_mode(
        &bin.join("fixture-tool"),
        b"#!/bin/sh\necho fixture\n",
        0o755,
    )
    .unwrap();

    let app_root = tmp.path().join("app");
    let node_state = app_root.join(".ryeos").join("node");
    std::fs::create_dir_all(node_state.join("identity")).unwrap();
    std::fs::write(node_state.join("identity/public.txt"), b"node").unwrap();
    let read_only_before = (snapshot(&app_root), snapshot(&registry));

    // The first generation is signed by A, as a publisher's current tree is.
    let first = ryeos_core_tools::actions::sign_bundle::run_bundle_sign_with_trust(
        &app_root,
        &bundle,
        vec![registry.clone()],
        &key_a,
        &trusting(&[&dev, &key_a]),
    )
    .unwrap_or_else(|e| panic!("first sign failed: {e:#}"));
    assert!(first.is_total_success());
    let item_text = std::fs::read_to_string(&item).unwrap();
    assert!(item_text.lines().next().unwrap().contains(&fp_a));

    // The second generation is signed by B alone.
    let second = ryeos_core_tools::actions::sign_bundle::run_bundle_sign_with_trust(
        &app_root,
        &bundle,
        vec![registry],
        &key_b,
        &trusting(&[&dev, &key_a]),
    )
    .unwrap_or_else(|e| panic!("re-sign failed: {e:#}"));
    assert!(second.is_total_success());
    assert!(second.validated.is_empty(), "every item must be re-signed");
    assert_eq!(second.total(), first.total());

    let item_text = std::fs::read_to_string(&item).unwrap();
    assert!(item_text.lines().next().unwrap().contains(&fp_b));

    // The executor manifest verifies with B as its signer, and with B alone.
    let manifest = std::fs::read_to_string(ai.join("refs/bundles/manifest")).unwrap();
    let verifying_b = key_b.verifying_key();
    let verified = ryeos_engine::executor_resolution::verify_signed_executor_manifest_ref(
        &manifest,
        |candidate| (candidate == fp_b).then_some(verifying_b),
        ryeos_engine::resolution::TrustClass::TrustedBundle,
    )
    .unwrap();
    assert_eq!(verified.signer_fingerprint, fp_b);

    // The app root (with its node state) and the registry root are unchanged,
    // and the only thing left beside the source is the publisher lock
    // namespace in its parent directory.
    assert_eq!(
        (snapshot(&app_root), snapshot(&registry)),
        read_only_before,
        "the app root and the registry root must be byte-for-byte unchanged"
    );
    let mut beside: Vec<String> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    beside.sort();
    assert_eq!(beside, [".publisher-locks", "app", "core", "fixture"]);

    // No file of the tree still names the old key.
    for file in all_files(&bundle) {
        let bytes = std::fs::read(&file).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains(&fp_a),
            "{} still carries the old key's signature",
            file.display()
        );
    }
}
