//! A bundle installed by `ryeos init` and by `ryeos bundle install` leaves the
//! same registration and the same admission record.
//!
//! One node is made by `ryeos init` with a profile that names the scheduling
//! bundle, so init installs it. A second node, started once and stopped, has
//! `ryeos bundle install` install the same source. Each driven step is the
//! built `ryeos` binary. What differs legitimately is ignored: the time on the
//! registration's signature line, each node's own root path, and the key that
//! installed the bundle, which is each node's own first holder.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use std::process::Output;

const BUNDLE: &str = "scheduling";

fn ryeos(app_root: &Path, home: &Path, key: &Path, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .env("RYEOS_APP_ROOT", app_root)
        .env("RYEOS_CLIENT_KEY", key)
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos")
}

fn printed(output: &Output) -> String {
    format!(
        "exit={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

fn init(app_root: &Path, home: &Path, key: &Path, profile: &str) {
    let bundles = common::workspace_root().join("bundles");
    let trust = common::workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
    let digest = format!("sha256:{}", "a".repeat(64));
    let output = ryeos(
        app_root,
        home,
        key,
        &[
            "init",
            "--app-root",
            text(app_root),
            "--source",
            text(&bundles),
            "--node-profile",
            profile,
            "--host-class",
            "local",
            "--trust-file",
            text(&trust),
            "--substrate-image-digest",
            &digest,
            "--substrate-protocol",
            "1",
            "--operator-key",
            text(key),
            "--operator-custody",
            "file",
            "--confirm-plan",
            "--json",
        ],
    );
    assert!(output.status.success(), "init failed: {}", printed(&output));
}

#[tokio::test(flavor = "multi_thread")]
async fn init_and_bundle_install_leave_the_same_registration_and_admission_record() {
    common::require_bundles_prepared(&["core"]).expect("bundles prepared");
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key = held.path().join("operator.pem");
    lillux::crypto::create_signing_key(&key).expect("operator key");
    let by_init = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    init(by_init.path(), home.path(), &key, "core-scheduling");

    let (mut node, _fixture) = DaemonHarness::start_fast_core_only_prepared()
        .await
        .expect("start the node once");
    node.stop_gracefully().await.expect("stop it");
    let source = common::workspace_root().join("bundles").join(BUNDLE);
    let installed = std::process::Command::new(common::ryeos_binary())
        .args(["bundle", "install", BUNDLE, text(&source)])
        .env("RYEOS_APP_ROOT", &node.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", node.user_space.path())
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos");
    assert!(
        installed.status.success(),
        "bundle install failed: {}",
        printed(&installed)
    );

    let (init_registration, init_record) =
        common::bundle_left_behind::left_behind(by_init.path(), BUNDLE);
    let (install_registration, install_record) =
        common::bundle_left_behind::left_behind(&node.state_path, BUNDLE);
    assert_eq!(
        init_registration, install_registration,
        "the registration differs between init and bundle install"
    );
    assert_eq!(
        init_record, install_record,
        "the admission record differs between init and bundle install"
    );
}

/// One revoked publisher, refused by the one standing check on the installed
/// command route too: the node pins a second publisher, revokes it, and
/// `bundle install` of a tree that publisher signed is refused with the shared
/// typed code, naming the revocation, and leaves nothing installed.
#[tokio::test(flavor = "multi_thread")]
async fn bundle_install_refuses_a_revoked_publishers_tree_typed_and_installs_nothing() {
    common::require_bundles_prepared(&["core"]).expect("bundles prepared");
    let (mut node, _fixture) = DaemonHarness::start_fast_core_only_prepared()
        .await
        .expect("start the node once");
    node.stop_gracefully().await.expect("stop it");

    let publisher = lillux::crypto::Ed25519SigningKey::from_seed(&[0x62; 32]);
    let fingerprint = common::pin_signer(
        &node.state_path,
        &publisher.public_key(),
        ryeos_engine::trust::SignerRole::Publisher,
        ryeos_engine::trust::SignerScope::everywhere(),
    );
    ryeos_engine::test_support::set_signer_status(
        &node.state_path,
        &fingerprint,
        ryeos_engine::trust::SignerStatus::Revoked,
    );

    let source = tempfile::tempdir().expect("source tree");
    std::fs::create_dir_all(source.path().join(".ryeos")).unwrap();
    let manifest = "name: revoked-install-demo\nversion: 1.0.0\ndescription: synthetic\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n";
    std::fs::write(
        source.path().join(".ryeos/manifest.yaml"),
        lillux::signature::sign_content(manifest, &publisher, "#", None),
    )
    .unwrap();
    let refused = std::process::Command::new(common::ryeos_binary())
        .args([
            "bundle",
            "install",
            "revoked-install-demo",
            text(source.path()),
        ])
        .env("RYEOS_APP_ROOT", &node.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", node.user_space.path())
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos");
    let shown = printed(&refused);
    assert!(
        !refused.status.success(),
        "a revoked publisher's tree installed: {shown}"
    );
    assert!(
        shown.contains("publisher_standing_refused") || shown.contains("signer_revoked"),
        "the refusal does not name the revocation: {shown}"
    );
    assert!(
        !node
            .state_path
            .join(".ryeos/bundles/revoked-install-demo")
            .exists(),
        "a bundle was left behind: {shown}"
    );
}

/// A node-wide install needs the capability at scope any. On the stopped-node
/// `bundle install`, the operator's stored grant is judged: a grant holding
/// `bundle/install` at scope own is refused, typed, and nothing is installed;
/// the same grant at scope any installs.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_wide_install_needs_the_capability_at_scope_any() {
    use ryeos_node_runtime::grant_body::{GrantCapability, GrantScope};

    common::require_bundles_prepared(&["core"]).expect("bundles prepared");
    let (mut node, _fixture) = DaemonHarness::start_fast_core_only_prepared()
        .await
        .expect("start the node once");
    node.stop_gracefully().await.expect("stop it");
    let operator = node.user_key.clone().expect("the operator key");
    let node_key = node.node_key.clone().expect("the node key");
    let install_capability = "ryeos.execute.service.bundle/install";
    let grant_at = |scope: GrantScope| {
        common::fast_fixture::write_authorized_key_with_capabilities(
            &node.state_path,
            &operator,
            &node_key,
            &[
                GrantCapability {
                    scope,
                    ..GrantCapability::any(install_capability)
                },
                common::fast_fixture::stopped_node_install_seal_capability(),
            ],
        )
        .expect("rewrite the operator's grant");
        // The node judges only a grant its authority log holds.
        common::fast_fixture::log_grant_as_it_stands(&node.state_path, &operator, &node_key)
            .expect("log the operator's grant");
    };
    let source = common::workspace_root().join("bundles").join(BUNDLE);
    let install = || {
        std::process::Command::new(common::ryeos_binary())
            .args(["bundle", "install", BUNDLE, text(&source)])
            .env("RYEOS_APP_ROOT", &node.state_path)
            .env("RYEOSD_BIN", common::ryeosd_binary())
            .env("HOME", node.user_space.path())
            .env("NO_COLOR", "1")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run ryeos")
    };
    let registration = node
        .state_path
        .join(".ryeos/node/bundles")
        .join(format!("{BUNDLE}.yaml"));

    grant_at(GrantScope::Own);
    let refused = install();
    let shown = printed(&refused);
    assert!(
        !refused.status.success(),
        "scope own installed a bundle node-wide: {shown}"
    );
    // The refusal is the gate's typed `scope_outside`: it names the capability
    // and the scope the caller holds it at, which does not reach a node-wide
    // install (no owner).
    assert!(
        shown.contains("scope_outside")
            && shown.contains(install_capability)
            && shown.contains("at scope own"),
        "the refusal does not name the capability and the scope it is held at: {shown}"
    );
    assert!(
        !registration.exists() && !node.state_path.join(".ryeos/bundles").join(BUNDLE).exists(),
        "a refused node-wide install left a bundle behind: {shown}"
    );

    grant_at(GrantScope::Any);
    let installed = install();
    assert!(
        installed.status.success(),
        "scope any did not install: {}",
        printed(&installed)
    );
    assert!(registration.exists(), "the install left no registration");
}

/// A stopped-node install and removal reseal the node's init completion under
/// the operator's own key, judged on the node before anything is written: a
/// grant that holds the service but not the reseal's offline operation is
/// refused, typed, and leaves the registrations, the authority log and the
/// completion as they were; with it, the completion names the operator's key.
/// The key can also be given with `--operator-key`.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_node_install_and_removal_are_sealed_by_the_operators_own_judged_key() {
    use ryeos_node_runtime::grant_body::GrantCapability;

    common::require_bundles_prepared(&["core"]).expect("bundles prepared");
    let (mut node, _fixture) = DaemonHarness::start_fast_core_only_prepared()
        .await
        .expect("start the node once");
    node.stop_gracefully().await.expect("stop it");
    let operator = node.user_key.clone().expect("the operator key");
    let node_key = node.node_key.clone().expect("the node key");
    let operator_fp = lillux::signature::compute_fingerprint(&operator.public_key());
    let install_seal = common::fast_fixture::stopped_node_install_seal_capability();
    let remove_seal = GrantCapability::any("ryeos.offline.node.bundle-set.update")
        .kept()
        .when(ryeos_node_runtime::condition::Condition::LocalSocket {});
    let grant = |capabilities: &[GrantCapability]| {
        common::fast_fixture::write_authorized_key_with_capabilities(
            &node.state_path,
            &operator,
            &node_key,
            capabilities,
        )
        .expect("rewrite the operator's grant");
        common::fast_fixture::log_grant_as_it_stands(&node.state_path, &operator, &node_key)
            .expect("log the operator's grant");
    };
    let source = common::workspace_root().join("bundles").join(BUNDLE);
    let run = |args: &[&str]| {
        std::process::Command::new(common::ryeos_binary())
            .args(args)
            .env("RYEOS_APP_ROOT", &node.state_path)
            .env("RYEOSD_BIN", common::ryeosd_binary())
            .env("HOME", node.user_space.path())
            .env("NO_COLOR", "1")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run ryeos")
    };
    let registrations = node.state_path.join(".ryeos/node/bundles");
    let completion = node
        .state_path
        .join(".ryeos/config/onboarding/init-completion.json");
    let listing = || {
        let mut names: Vec<String> = std::fs::read_dir(&registrations)
            .expect("list the registrations")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    };
    let log_len = || {
        ryeos_node_runtime::authority_log::AuthorityLog::open_read(
            &node.state_path,
            &node_key.public_key(),
        )
        .expect("read the authority log")
        .entries()
        .len()
    };
    let signed_by = || -> serde_json::Value {
        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&completion).expect("read the completion"))
                .expect("the completion is JSON");
        document
            .pointer("/body/authority")
            .or_else(|| document.pointer("/authority"))
            .cloned()
            .unwrap_or(serde_json::Value::Null)
    };
    let install_capability = GrantCapability::any("ryeos.execute.service.bundle/install");
    let remove_capability = GrantCapability::any("ryeos.execute.service.bundle/remove");

    // The service alone: refused before anything is written.
    grant(&[install_capability.clone(), remove_capability.clone()]);
    let (names, entries, sealed) = (listing(), log_len(), std::fs::read(&completion).unwrap());
    let refused = run(&["bundle", "install", BUNDLE, text(&source)]);
    let shown = printed(&refused);
    assert!(
        !refused.status.success(),
        "installed without the reseal's operation: {shown}"
    );
    assert!(
        shown.contains("capability_missing")
            && shown.contains("ryeos.offline.node.bundle.apply-staged"),
        "the refusal does not name the reseal's operation: {shown}"
    );
    assert_eq!(
        listing(),
        names,
        "a refused install changed the registrations"
    );
    assert_eq!(log_len(), entries, "a refused install logged an act");
    assert_eq!(
        std::fs::read(&completion).unwrap(),
        sealed,
        "a refused install resealed"
    );
    assert!(!node.state_path.join(".ryeos/bundles").join(BUNDLE).exists());

    // With it, the install is sealed under the operator's own key, given here
    // with --operator-key from a file off the node's volume.
    grant(&[
        install_capability.clone(),
        remove_capability.clone(),
        install_seal.clone(),
    ]);
    let off_volume = tempfile::tempdir().expect("a directory off the volume");
    let key_file = off_volume.path().join("operator.pem");
    std::fs::write(
        &key_file,
        operator
            .to_pkcs8_pem()
            .expect("encode the operator key")
            .as_bytes(),
    )
    .expect("write the operator key");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let installed = run(&[
        "bundle",
        "install",
        BUNDLE,
        text(&source),
        "--operator-key",
        text(&key_file),
    ]);
    assert!(
        installed.status.success(),
        "the install failed: {}",
        printed(&installed)
    );
    assert_eq!(signed_by()["signed_by"], "key", "{}", signed_by());
    assert_eq!(
        signed_by()["key_fingerprint"],
        operator_fp.as_str(),
        "{}",
        signed_by()
    );

    // Removal: without its reseal's operation it is refused and changes nothing.
    let (names, entries, sealed) = (listing(), log_len(), std::fs::read(&completion).unwrap());
    let refused = run(&["bundle", "remove", BUNDLE]);
    let shown = printed(&refused);
    assert!(
        !refused.status.success(),
        "removed without the reseal's operation: {shown}"
    );
    assert!(
        shown.contains("capability_missing")
            && shown.contains("ryeos.offline.node.bundle-set.update"),
        "the refusal does not name the reseal's operation: {shown}"
    );
    assert_eq!(
        listing(),
        names,
        "a refused removal changed the registrations"
    );
    assert_eq!(log_len(), entries, "a refused removal logged an act");
    assert_eq!(
        std::fs::read(&completion).unwrap(),
        sealed,
        "a refused removal resealed"
    );

    // With it, the key on the volume removes the bundle and seals.
    grant(&[
        install_capability,
        remove_capability,
        install_seal,
        remove_seal,
    ]);
    let removed = run(&["bundle", "remove", BUNDLE]);
    assert!(
        removed.status.success(),
        "the removal failed: {}",
        printed(&removed)
    );
    assert!(!registrations.join(format!("{BUNDLE}.yaml")).exists());
    assert_eq!(signed_by()["signed_by"], "key", "{}", signed_by());
    assert_eq!(
        signed_by()["key_fingerprint"],
        operator_fp.as_str(),
        "{}",
        signed_by()
    );
}
