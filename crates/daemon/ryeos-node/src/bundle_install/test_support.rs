use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde_json::Value;

use ryeos_engine::trust::TrustStore;

use super::atomic::*;
use super::guards::*;
use super::install::*;
use super::replace::*;
use super::request::*;

pub fn replace_for_test(src: &Path, target: &Path, preserve: bool) {
    let app_root = target.ancestors().nth(3).unwrap();
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(app_root).unwrap();
    let transaction = ryeos_app::bundle_transaction::BundleMutationTransaction::acquire(
        &registry_lock,
        target.file_name().unwrap().to_str().unwrap(),
    )
    .unwrap();
    replace_dir_atomic(
        src,
        target,
        preserve,
        &transaction,
        serde_json::json!({ "kind": "node", "path": target }),
        |_| Ok(()),
        |_| Ok(()),
    )
    .unwrap();
}

pub fn test_limits() -> crate::bundle_staging::TreeLimits {
    crate::bundle_staging::TreeLimits {
        max_files: 1024,
        max_bytes: 1024 * 1024,
    }
}

/// A small bundle tree whose directories are exactly 0o755, and its tree
/// digest under the name `demo`.
pub fn digest_tree(root: &Path) -> String {
    fs::create_dir_all(root.join(".ryeos/node")).unwrap();
    fs::write(root.join("a.txt"), b"alpha").unwrap();
    fs::write(root.join(".ryeos/node/b.txt"), b"beta").unwrap();
    lillux::set_tree_directory_modes(root).unwrap();
    crate::bundle_staging::tree_digest_from_dir("demo", root, &test_limits())
        .unwrap()
        .digest
}

pub fn atomic_fixture(
    tmp: &Path,
) -> (PathBuf, PathBuf, PathBuf, lillux::crypto::Ed25519SigningKey) {
    let src = tmp.join("src");
    let bundles = tmp.join(".ryeos/bundles");
    fs::create_dir_all(&bundles).unwrap();
    fs::create_dir_all(tmp.join(".ryeos/node/bundles")).unwrap();
    (
        src,
        bundles.clone(),
        bundles.join("demo"),
        lillux::crypto::Ed25519SigningKey::from_seed(&[3; 32]),
    )
}

pub fn acquire<'a>(
    tmp: &Path,
    lock: &'a ryeos_node_runtime::registry::BundleRegistryMutationLock,
) -> ryeos_app::bundle_transaction::BundleMutationTransaction<'a> {
    let _ = tmp;
    ryeos_app::bundle_transaction::BundleMutationTransaction::acquire(lock, "demo").unwrap()
}

pub fn no_admission(
    _: &Path,
    _: bool,
) -> Result<Vec<ryeos_app::node_config::coherence::BindingRef>> {
    panic!("a recovered install is not admitted again")
}

pub fn recovery_request(src: &Path) -> Request {
    Request {
        name: "demo".to_owned(),
        source_path: src.to_path_buf(),
        replace: false,
        preserve_runtime_artifacts: false,
        invalidate_bindings: Vec::new(),
        schedules: Vec::new(),
        operator_key: None,
    }
}

/// Leave an install that died after the tree was activated and before the
/// registration was committed: the journal says `activated`.
pub fn crash_after_activation(tmp: &Path, src: &Path, target: &Path) {
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(tmp).unwrap();
    let transaction = acquire(tmp, &registry_lock);
    install_dir_atomic(
        src,
        target,
        &transaction,
        serde_json::json!({ "kind": "node", "path": target }),
        |_| Ok(()),
        |_| Ok(()),
    )
    .unwrap();
}

/// A node identity, a trust store that holds it, and a native
/// registration of `demo` whose installed tree holds `old.txt`.
pub fn node_with_a_native_demo(
    tmp: &Path,
    target: &Path,
) -> (ryeos_node_runtime::identity::NodeIdentity, TrustStore) {
    fs::create_dir_all(tmp.join(".ryeos/node/identity")).unwrap();
    let identity = ryeos_node_runtime::identity::NodeIdentity::create(
        &tmp.join(".ryeos/node/identity/private_key.pem"),
    )
    .unwrap();
    let trust = TrustStore::from_signers(vec![ryeos_engine::trust::TrustedSigner {
        fingerprint: identity.fingerprint().to_owned(),
        verifying_key: identity.signing_key().public_key(),
        label: None,
    }]);
    fs::create_dir_all(target).unwrap();
    fs::write(target.join("old.txt"), b"old").unwrap();
    let yaml =
        serde_yaml::to_string(&serde_json::json!({ "kind": "node", "path": target })).unwrap();
    fs::write(
        tmp.join(".ryeos/node/bundles/demo.yaml"),
        lillux::signature::sign_content(&yaml, identity.signing_key(), "#", None),
    )
    .unwrap();
    (identity, trust)
}

pub fn lane_install() -> LaneInstall {
    LaneInstall {
        marker: ryeos_engine::trust::BundleLane::publication(
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "1.0.0",
        ),
        grants: ryeos_bundle::lane::LaneGrants::invoked_only(),
    }
}

/// Write a manifest for `name` requiring `requires`, signed by `key`,
/// under `root`.
pub fn write_manifest(
    root: &Path,
    name: &str,
    requires: &[&str],
    key: &lillux::crypto::Ed25519SigningKey,
) {
    write_manifest_version(root, name, "1.0.0", requires, key);
}

/// [`write_manifest`] at `version`.
pub fn write_manifest_version(
    root: &Path,
    name: &str,
    version: &str,
    requires: &[&str],
    key: &lillux::crypto::Ed25519SigningKey,
) {
    let mut body =
        format!("name: {name}\nversion: {version}\nprovides_kinds: []\nrequires_kinds: []\n");
    if !requires.is_empty() {
        body.push_str("requires_bundles:\n");
        for required in requires {
            body.push_str(&format!("  - name: {required}\n    version: ^1\n"));
        }
    }
    fs::create_dir_all(root.join(".ryeos")).unwrap();
    fs::write(
        root.join(".ryeos/manifest.yaml"),
        lillux::signature::sign_content(&body, key, "#", None),
    )
    .unwrap();
}

/// A node identity, a trust store that holds it, and each of `registered`
/// (name, laned, what its manifest requires) installed and registered.
pub fn node_registering(
    tmp: &Path,
    registered: &[(&str, bool, &[&str])],
) -> (ryeos_node_runtime::identity::NodeIdentity, TrustStore) {
    fs::create_dir_all(tmp.join(".ryeos/node/identity")).unwrap();
    let identity = ryeos_node_runtime::identity::NodeIdentity::create(
        &tmp.join(".ryeos/node/identity/private_key.pem"),
    )
    .unwrap();
    let trust = TrustStore::from_signers(vec![ryeos_engine::trust::TrustedSigner {
        fingerprint: identity.fingerprint().to_owned(),
        verifying_key: identity.signing_key().public_key(),
        label: None,
    }]);
    for (name, laned, requires) in registered {
        let target = tmp.join(".ryeos/bundles").join(name);
        write_manifest(&target, name, requires, identity.signing_key());
        fs::write(target.join("old.txt"), b"old").unwrap();
        let mut registration = serde_json::json!({ "kind": "node", "path": target });
        if *laned {
            registration["lane"] = serde_json::to_value(lane_install().marker).unwrap();
        }
        let yaml = serde_yaml::to_string(&registration).unwrap();
        fs::write(
            tmp.join(".ryeos/node/bundles").join(format!("{name}.yaml")),
            lillux::signature::sign_content(&yaml, identity.signing_key(), "#", None),
        )
        .unwrap();
    }
    (identity, trust)
}

/// Install `demo` from a source whose manifest requires `requires`, laned
/// or native, with the lane rule on requirements read from the node.
pub fn install_requiring(
    tmp: &Path,
    identity: &ryeos_node_runtime::identity::NodeIdentity,
    trust: &TrustStore,
    requires: &[&str],
    replace: bool,
    laned: bool,
) -> Result<Value> {
    let src = tmp.join("src");
    write_manifest(&src, "demo", requires, identity.signing_key());
    fs::write(src.join("new.txt"), b"new").unwrap();
    let guard = |staging: &Path, laned: bool| {
        lane_requirement_guard(tmp, trust, "demo", staging, laned, None)
    };
    install_core(
        &Request {
            replace,
            ..recovery_request(&src)
        },
        &InstallEnv {
            app_root: tmp,
            node_signing_key: identity.signing_key(),
            generation_changed: &|_| {},
            admit: &|_, _| Ok(Vec::new()),
            refuse_replace: &|_, _| Ok(()),
            refuse_lane_requirement: &guard,
            refuse_update: &|_, _, _| Ok(()),
            seal: &|| Ok(()),
        },
        &InstallChecks {
            lane: laned.then(lane_install),
            ..InstallChecks::none()
        },
    )
}

pub fn handler_code(error: &anyhow::Error) -> Option<String> {
    ryeos_app::handler_error::extract_handler_error(error).map(|error| match error {
        ryeos_app::handler_error::HandlerError::Structured { code, .. } => code,
        _ => String::new(),
    })
}

pub fn public_route(id: &str, root: &str) -> ryeos_engine::route_raw::RawRouteSpec {
    let mut raw: ryeos_engine::route_raw::RawRouteSpec = serde_yaml::from_str(&format!(
        "id: {id}\npath: /{id}\nmethods: [GET]\nauth: none\nlimits:\n  body_bytes_max: 0\nresponse:\n  mode: static\n  status: 200\n  content_type: text/plain\n  body_b64: aGVsbG8=\n"
    ))
    .unwrap();
    raw.source_file = std::path::PathBuf::from(format!("{root}/.ryeos/node/routes/{id}.yaml"));
    raw
}

pub fn naming(
    ids: &[&str],
) -> ryeos_node_runtime::node_policy::sections::public_routes::PublicRoutesPolicy {
    use ryeos_node_runtime::node_policy::sections::public_routes::{
        PublicRouteLimits, PublicRoutesPolicy,
    };
    let mut policy = PublicRoutesPolicy::as_shipped();
    for id in ids {
        policy.routes.insert(
            (*id).to_owned(),
            PublicRouteLimits {
                daily_bytes: Some(1),
                concurrent_max: 1,
            },
        );
    }
    policy
}

pub fn refusal(error: &anyhow::Error) -> (String, serde_json::Value) {
    let Some(ryeos_app::handler_error::HandlerError::Structured { code, status, body }) =
        ryeos_app::handler_error::extract_handler_error(error)
    else {
        panic!("typed refusal: {error:#}");
    };
    assert_eq!(status, 422);
    (code, body)
}

pub fn keyed_route(id: &str, root: &str) -> ryeos_engine::route_raw::RawRouteSpec {
    let mut raw = public_route(id, root);
    raw.auth = "browser_session".into();
    raw
}

// ---- updating a publication-lane bundle in place ----
