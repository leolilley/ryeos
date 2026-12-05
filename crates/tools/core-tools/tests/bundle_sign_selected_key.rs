//! `run_bundle_sign` signs a bundle with exactly the key its caller passes. It
//! has no key path of its own to read.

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

#[test]
fn bundle_sign_signs_a_fixture_bundle_with_the_key_it_is_given() {
    if !core_bundle().join(ryeos_engine::AI_DIR).is_dir() {
        eprintln!("skipping: bundles/core not found");
        return;
    }
    // The development publisher key signed the core bundle's kind schemas, so
    // the signer can verify them with only the key it is given. The key is
    // public by design and read from the workspace, never from the app root.
    let key = ryeos_engine::trust::load_known_public_signing_key(
        &ryeos_engine::test_support::workspace_root()
            .join(".dev-keys")
            .join("PUBLISHER_DEV.pem"),
    )
    .expect("development publisher key");
    let fingerprint = lillux::signature::compute_fingerprint(&key.verifying_key());
    let tmp = tempfile::tempdir().unwrap();
    let registry = registry_signed_by(tmp.path(), &key);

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

    // The app root is an empty directory: no node identity, no key file. The
    // only key in play is the one passed in.
    let app_root = tmp.path().join("app");
    std::fs::create_dir_all(&app_root).unwrap();

    let report = ryeos_core_tools::actions::sign_bundle::run_bundle_sign(
        &app_root,
        &bundle,
        vec![registry],
        &key,
    )
    .unwrap_or_else(|e| panic!("bundle sign failed: {e:#}"));
    assert!(report.is_total_success());

    let body = std::fs::read_to_string(&item).unwrap();
    let first_line = body.lines().next().unwrap_or_default();
    assert!(
        lillux::signature::parse_signature_line(first_line, "#", None).is_some(),
        "the item must carry a signature line: {first_line}"
    );
    assert!(
        first_line.contains(&fingerprint),
        "the item must be signed by the passed key {fingerprint}: {first_line}"
    );
}
