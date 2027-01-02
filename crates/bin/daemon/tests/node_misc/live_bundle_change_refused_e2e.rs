//! A running node refuses a bundle install or removal, typed, and names the
//! staged path that changes its bundles while it runs: the registrations and
//! the sealed completion are left as they were.

use ryeosd::test_support as common;

use common::DaemonHarness;
use std::path::Path;

/// Every file under the registrations directory, by relative path, with the
/// digest of its bytes.
fn registration_set(app_root: &Path) -> Vec<(String, String)> {
    let root = app_root.join(".ryeos/node/bundles");
    let mut found = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("list the registrations") {
            let path = entry.expect("read a registration entry").path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let relative = path
                    .strip_prefix(&root)
                    .expect("under the registrations")
                    .to_string_lossy()
                    .into_owned();
                let bytes = std::fs::read(&path).expect("read a registration");
                found.push((relative, lillux::cas::sha256_hex(&bytes)));
            }
        }
    }
    found.sort();
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn a_running_node_refuses_a_bundle_install_or_removal_typed_naming_the_staged_path() {
    common::require_bundles_prepared(&["core"]).expect("bundles prepared");
    let (node, _fixture) = DaemonHarness::start_fast_core_only_prepared()
        .await
        .expect("start the node");
    let completion = node
        .state_path
        .join(".ryeos/config/onboarding/init-completion.json");
    let registrations = registration_set(&node.state_path);
    assert!(
        !registrations.is_empty(),
        "the node has no registrations to keep"
    );
    let sealed = std::fs::read(&completion).expect("read the completion");
    let source = tempfile::tempdir().expect("a source directory");

    let calls = [
        (
            "service:bundle/install",
            serde_json::json!({
                "name": "np-live",
                "source_path": source.path(),
            }),
            vec!["ryeos pull", "ryeos node bundle-staging apply --now"],
        ),
        (
            "service:bundle/remove",
            serde_json::json!({ "name": "core" }),
            vec![
                "ryeos node bundle-set update",
                "ryeos node bundle-staging apply --now",
            ],
        ),
    ];
    for (service, params, named) in calls {
        let (status, body) = node
            .post_execute(service, ".", params)
            .await
            .expect("post /execute");
        assert!(
            !status.is_success(),
            "{service} ran on a running node: {status}: {body}"
        );
        assert_eq!(
            body["code"], "service_requires_stopped_node",
            "{service}: {body}"
        );
        let text = body.to_string();
        for command in named {
            assert!(
                text.contains(command),
                "{service}: the refusal does not name `{command}`: {body}"
            );
        }
        assert_eq!(
            registration_set(&node.state_path),
            registrations,
            "{service}: the registrations changed"
        );
        assert_eq!(
            std::fs::read(&completion).expect("read the completion"),
            sealed,
            "{service}: the completion changed"
        );
    }
}
