//! A bundle install that changes a role is judged for the role-change
//! capability, and its logged act names each role file by its digests.
//!
//! One stopped node, one publisher pinned for a synthetic bundle carrying one
//! role. The operator's grant is rewritten between installs: with the
//! role-change capability (kept, on the node's own machine) the first install
//! adds the role; without it an update that rewrites the role is refused,
//! typed, and leaves the role file and the log as they were; with it again the
//! same update installs, and its `bundle_install` act holds the before and
//! after digests of the files themselves. Each driven step is the built
//! `ryeos` binary.

use ryeosd::test_support as common;

use std::path::Path;
use std::process::Output;

use common::DaemonHarness;
use ryeos_node_runtime::bundle_admission::{
    BUNDLE_ROLES_DIR, ROLE_CHANGE_NOT_AUTHORIZED, ROLES_FIELD, RoleChange, RoleChangeKind,
    role_change_capability,
};
use ryeos_node_runtime::grant_body::GrantCapability;

const BUNDLE: &str = "role-change-demo";
const ROLE_FILE: &str = "demo-reader.yaml";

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

/// The role body: the health status capability, and `extra` when given.
fn role_body(extra: Option<&str>) -> String {
    let mut body = String::from(
        "capabilities:\n  - name: ryeos.execute.service.health/status\n    scope: any\n",
    );
    if let Some(extra) = extra {
        body.push_str(&format!("  - name: {extra}\n    scope: any\n"));
    }
    body.push_str(
        "expiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\n\
         allow_short_notice_end: false\nleaver_role: none\n",
    );
    body
}

/// A source tree of the bundle whose one role file has `role` as its body,
/// signed by `publisher`.
fn source(
    publisher: &lillux::crypto::Ed25519SigningKey,
    version: &str,
    role: &str,
) -> tempfile::TempDir {
    let source = tempfile::tempdir().expect("source tree");
    let ai = source.path().join(".ryeos");
    std::fs::create_dir_all(source.path().join(BUNDLE_ROLES_DIR)).unwrap();
    let manifest = format!(
        "name: {BUNDLE}\nversion: {version}\ndescription: synthetic\nprovides_kinds: []\n\
         requires_kinds:\n- role\nuses_kinds: []\n"
    );
    std::fs::write(
        ai.join("manifest.yaml"),
        lillux::signature::sign_content(&manifest, publisher, "#", None),
    )
    .unwrap();
    std::fs::write(
        source.path().join(BUNDLE_ROLES_DIR).join(ROLE_FILE),
        lillux::signature::sign_content(role, publisher, "#", None),
    )
    .unwrap();
    source
}

fn install(node: &DaemonHarness, source: &Path, replace: bool) -> Output {
    let mut args = vec!["bundle", "install", BUNDLE, text(source)];
    if replace {
        args.push("--replace");
    }
    std::process::Command::new(common::ryeos_binary())
        .args(&args)
        .env("RYEOS_APP_ROOT", &node.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", node.user_space.path())
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos")
}

/// The role lists the node's `bundle_install` acts for the bundle logged, in
/// log order.
fn logged_role_changes(
    node: &DaemonHarness,
    node_key: &lillux::crypto::Ed25519SigningKey,
) -> Vec<Vec<RoleChange>> {
    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        &node.state_path,
        &node_key.public_key(),
    )
    .expect("read the authority log");
    log.entries()
        .iter()
        .filter(|entry| {
            entry.envelope.kind == ryeos_node_runtime::bundle_admission::BUNDLE_INSTALL_KIND
        })
        .filter_map(|entry| entry.body.as_ref())
        .filter(|body| body.act["bundle"] == BUNDLE)
        .map(|body| match body.act.get(ROLES_FIELD) {
            Some(listed) => serde_json::from_value(listed.clone()).expect("a role list"),
            None => Vec::new(),
        })
        .collect()
}

fn file_digest(path: &Path) -> String {
    lillux::cas::sha256_hex(&std::fs::read(path).expect("read the role file"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_changing_install_needs_the_role_change_capability_and_logs_both_digests() {
    common::require_bundles_prepared(&["core"]).expect("bundles prepared");
    let (mut node, _fixture) = DaemonHarness::start_fast_core_only_prepared()
        .await
        .expect("start the node once");
    node.stop_gracefully().await.expect("stop it");
    let operator = node.user_key.clone().expect("the operator key");
    let node_key = node.node_key.clone().expect("the node key");
    let publisher = lillux::crypto::Ed25519SigningKey::from_seed(&[0x63; 32]);
    common::pin_signer(
        &node.state_path,
        &publisher.public_key(),
        ryeos_engine::trust::SignerRole::Publisher,
        ryeos_engine::trust::SignerScope::everywhere(),
    );
    let grant_with = |role_change: bool, seal: bool, logged: bool| {
        let mut capabilities = vec![GrantCapability::any("ryeos.execute.service.bundle/install")];
        if seal {
            capabilities.push(common::fast_fixture::stopped_node_install_seal_capability());
        }
        if role_change {
            // The first holder's shipped shape: kept, and counted only on
            // this node's own machine, which a stopped-node call is.
            capabilities.push(
                GrantCapability::any(role_change_capability())
                    .kept()
                    .when(ryeos_node_runtime::condition::Condition::LocalSocket {}),
            );
        }
        common::fast_fixture::write_authorized_key_with_capabilities(
            &node.state_path,
            &operator,
            &node_key,
            &capabilities,
        )
        .expect("rewrite the operator's grant");
        if logged {
            common::fast_fixture::log_grant_as_it_stands(&node.state_path, &operator, &node_key)
                .expect("log the operator's grant");
        }
    };
    let grant = |role_change: bool| grant_with(role_change, true, true);
    let installed_role = node
        .state_path
        .join(".ryeos/bundles")
        .join(BUNDLE)
        .join(BUNDLE_ROLES_DIR)
        .join(ROLE_FILE);

    // A first install adds the role: the holder of the capability installs it.
    grant(true);
    let first = source(&publisher, "1.0.0", &role_body(None));
    let added = install(&node, first.path(), false);
    assert!(
        added.status.success(),
        "the first install failed: {}",
        printed(&added)
    );
    let first_digest = file_digest(&installed_role);
    assert_eq!(
        logged_role_changes(&node, &node_key),
        vec![vec![RoleChange {
            role: ROLE_FILE.to_owned(),
            change: RoleChangeKind::Added,
            before: None,
            after: Some(first_digest.clone()),
        }]],
        "the first install's act names the added role by the file's digest"
    );

    // Without the capability, an update that rewrites the role is refused,
    // typed, naming the role and the capability, and changes nothing.
    grant(false);
    let wider = source(
        &publisher,
        "1.1.0",
        &role_body(Some("ryeos.execute.service.identity/public_key")),
    );
    let refused = install(&node, wider.path(), true);
    let shown = printed(&refused);
    assert!(
        !refused.status.success(),
        "a role change installed without the capability: {shown}"
    );
    assert!(
        shown.contains(ROLE_CHANGE_NOT_AUTHORIZED)
            && shown.contains(ROLE_FILE)
            && shown.contains(&role_change_capability())
            && shown.contains("this node's own machine"),
        "the refusal does not name the code, the role and the capability: {shown}"
    );
    assert_eq!(
        file_digest(&installed_role),
        first_digest,
        "the refused update changed the role file"
    );
    assert_eq!(
        logged_role_changes(&node, &node_key).len(),
        1,
        "the refused update logged an act"
    );

    // With the role change allowed, the seal's own judgement still refuses a
    // key that may not seal the completion, or whose grant the log does not
    // hold, and the refusal changes nothing on the node.
    let completion = node
        .state_path
        .join(".ryeos/config/onboarding/init-completion.json");
    let bundles_dir = node.state_path.join(".ryeos/bundles");
    let listing = |dir: &std::path::Path| {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .map(|entry| {
                        entry
                            .expect("read an entry")
                            .file_name()
                            .to_string_lossy()
                            .into_owned()
                    })
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    };
    for (seal, logged, code) in [
        (false, true, "capability_missing"),
        (true, false, "completion_root_grant_unrecorded"),
    ] {
        let completion_before = std::fs::read(&completion).expect("read the completion");
        let bundles_before = listing(&bundles_dir);
        let registrations_before = listing(&node.state_path.join(".ryeos/node/bundles"));
        grant_with(true, seal, logged);
        let refused = install(&node, wider.path(), true);
        let shown = printed(&refused);
        assert!(
            !refused.status.success() && shown.contains(code),
            "a role change the installer may make, under a key the seal refuses, was not refused with {code}: {shown}"
        );
        if !seal {
            assert!(
                shown.contains("ryeos.offline.node.bundle.apply-staged"),
                "the refusal does not name the seal's capability: {shown}"
            );
        }
        assert_eq!(
            file_digest(&installed_role),
            first_digest,
            "{code}: the role file changed"
        );
        assert_eq!(
            logged_role_changes(&node, &node_key).len(),
            1,
            "{code}: an act was logged"
        );
        assert_eq!(
            std::fs::read(&completion).expect("read the completion"),
            completion_before,
            "{code}: the completion changed"
        );
        assert_eq!(
            listing(&bundles_dir),
            bundles_before,
            "{code}: the bundles dir changed"
        );
        assert_eq!(
            listing(&node.state_path.join(".ryeos/node/bundles")),
            registrations_before,
            "{code}: the registrations changed"
        );
    }

    // With the capability again, the same update installs, and its act holds
    // the files' own before and after digests.
    grant(true);
    let changed = install(&node, wider.path(), true);
    assert!(
        changed.status.success(),
        "the update failed: {}",
        printed(&changed)
    );
    let second_digest = file_digest(&installed_role);
    assert_ne!(second_digest, first_digest);
    let logged = logged_role_changes(&node, &node_key);
    assert_eq!(
        logged.last().expect("the update's act"),
        &vec![RoleChange {
            role: ROLE_FILE.to_owned(),
            change: RoleChangeKind::Changed,
            before: Some(first_digest),
            after: Some(second_digest),
        }]
    );
    let answer = String::from_utf8_lossy(&changed.stdout);
    assert!(
        answer.contains(ROLES_FIELD) && answer.contains(ROLE_FILE),
        "the install's answer does not show the role change: {}",
        printed(&changed)
    );
}
