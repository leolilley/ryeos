//! End to end: an operator grants command-registration caps to a laned
//! bundle on a running node, and the registry swaps without a restart.
//!
//! The bundle is registered in the publication lane, so the node recorded a
//! publisher for it. After the daemon is up the publisher ships a command in
//! the bundle; the command claims a dispatch kind that needs a capability the
//! bundle does not hold. The grant adds that capability from the policy's own
//! vocabulary and the command appears for new calls; a native bundle and an
//! unknown cap are refused with the old registry intact, and a revocation
//! succeeds while the command still ships, leaving the command out.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture, register_config_fixture_bundle};
use lillux::crypto::SigningKey;
use serde_json::{Value, json};

const BUNDLE: &str = "grant-lane";
const COMMAND_FILE: &str = ".ryeos/node/commands/lane-demo.yaml";
const COMMAND_TOKEN: &str = "lane-demo";
/// The capability the policy requires of a command that dispatches by item
/// ref; the policy service lists it among the grantable caps.
const DISPATCH_CAP: &str = "ryeos.register.command.dispatch.direct_execute_item_ref";

const COMMAND_BODY: &str = "tokens: [lane-demo]\ndescription: a command shipped by a laned bundle\nforms:\n  - slots:\n      - field: item_ref\n        matcher: canonical_ref\nparameter_binding:\n  mode: tail_object\n  flag_key_normalization: hyphen_to_underscore\ndispatch:\n  kind: direct_execute_item_ref\n  item_ref_arg: item_ref\n  item_kinds: [tool]\n  validate_only: false\n  availability: daemon\n";

async fn execute_with(
    h: &DaemonHarness,
    key: &SigningKey,
    item_ref: &str,
    params: Value,
) -> (u16, Value) {
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let body = json!({
        "item_ref": item_ref,
        "ref_bindings": {},
        "project_path": null,
        "parameters": params,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body).unwrap();
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("post /execute");
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or_else(|_| json!({})))
}

/// A service call signed by the node's own operator.
async fn service(h: &DaemonHarness, service: &str, params: Value) -> (u16, Value) {
    let key = h.user_key.clone().expect("fast fixture operator key");
    execute_with(h, &key, service, params).await
}

fn bundle_root(h: &DaemonHarness) -> std::path::PathBuf {
    h.state_path.join(".ryeos/bundles").join(BUNDLE)
}

fn sign_as_publisher(fixture: &FastFixture, body: &str) -> String {
    lillux::signature::sign_content_at(body, &fixture.publisher, "#", None, FAST_FIXTURE_TIME)
}

/// A node with one laned bundle of plain items: its registration carries the
/// lane marker naming the fixture publisher, as a publication pull writes it.
async fn start_node() -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_with(
        |state_path: &Path, _, fixture| {
            let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
            let note_source = "---\ncategory: lane/demo\ntags: [demo]\nversion: \"1.0.0\"\ndescription: >\n  A note carried by a publication-lane bundle.\n---\n\n# Demo note\n";
            let tool_source =
                std::fs::read_to_string(repo.join("bundles/web/.ryeos/tools/rye/web/fetch.yaml"))?;
            register_config_fixture_bundle(state_path, BUNDLE, fixture, |root| {
                let tool = root.join(".ryeos/tools/rye/web/fetch.yaml");
                std::fs::create_dir_all(tool.parent().expect("a parent directory"))?;
                std::fs::write(
                    tool,
                    lillux::signature::sign_content_at(
                        &lillux::signature::strip_signature_lines(&tool_source),
                        &fixture.publisher,
                        "#",
                        None,
                        FAST_FIXTURE_TIME,
                    ),
                )?;
                let note = root.join(".ryeos/knowledge/lane/demo/note.md");
                std::fs::create_dir_all(note.parent().expect("a parent directory"))?;
                std::fs::write(
                    note,
                    lillux::signature::sign_content_at(
                        note_source,
                        &fixture.publisher,
                        "<!--",
                        Some("-->"),
                        FAST_FIXTURE_TIME,
                    ),
                )?;
                Ok(())
            })?;
            let root = state_path.join(".ryeos/bundles").join(BUNDLE);
            std::fs::write(
                root.join(".ryeos/manifest.yaml"),
                lillux::signature::sign_content_at(
                    &format!(
                        "name: {BUNDLE}\nversion: 1.0.0\ndescription: items only\nprovides_kinds: []\nrequires_kinds:\n  - tool\n  - knowledge\nuses_kinds: []\n"
                    ),
                    &fixture.publisher,
                    "#",
                    None,
                    FAST_FIXTURE_TIME,
                ),
            )?;
            // The registration the pull would have written: the same record
            // with the lane marker, signed by the node.
            let publisher = lillux::signature::compute_fingerprint(&fixture.publisher.verifying_key());
            let node = lillux::signature::compute_fingerprint(&fixture.node.verifying_key());
            let body = format!(
                "kind: node\npath: {}\nlane:\n  name: publication\n  publisher_fingerprint: {publisher}\n  record_hash: {}\n  node_fingerprint: {node}\n  bundle_version: 1.0.0\n",
                root.canonicalize()?.display(),
                "cd".repeat(32),
            );
            std::fs::write(
                state_path.join(".ryeos/node/bundles").join(format!("{BUNDLE}.yaml")),
                lillux::signature::sign_content_at(&body, &fixture.node, "#", None, FAST_FIXTURE_TIME),
            )?;
            Ok(())
        },
        |_| {},
    )
    .await
    .expect("start the node with a laned bundle")
}

async fn command_names(h: &DaemonHarness) -> Vec<String> {
    let (status, listed) = service(h, "service:commands/list", json!({})).await;
    assert_eq!(status, 200, "{listed:#}");
    listed["result"]["commands"]
        .as_array()
        .expect("a commands array")
        .iter()
        .filter_map(|command| command["name"].as_str().map(str::to_owned))
        .collect()
}

async fn lane_command_resolves(h: &DaemonHarness) -> bool {
    let (status, answer) = service(
        h,
        "service:commands/dispatch",
        json!({ "tokens": [COMMAND_TOKEN], "ref_bindings": {} }),
    )
    .await;
    !(status >= 400 && answer.to_string().contains("unresolved command"))
}

#[tokio::test]
async fn command_registration_grant_e2e() {
    let (h, fixture) = start_node().await;

    // The policy names the grantable vocabulary.
    let (status, policy) = service(&h, "service:command-registration/policy", json!({})).await;
    assert_eq!(status, 200, "{policy:#}");
    assert!(
        policy["result"]["grantable_caps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|cap| cap == DISPATCH_CAP),
        "{policy:#}"
    );

    // The publisher ships a command after the node is up. Nothing loads it
    // until a grant rebuilds the registry.
    std::fs::write(
        bundle_root(&h).join(COMMAND_FILE),
        sign_as_publisher(&fixture, COMMAND_BODY),
    )
    .unwrap();
    assert!(
        !command_names(&h)
            .await
            .iter()
            .any(|name| name == COMMAND_TOKEN)
    );
    assert!(!lane_command_resolves(&h).await);

    // An unknown cap, a native bundle and an empty list are refused, and
    // the command is still absent.
    let (status, refused) = service(
        &h,
        "service:command-registration/grant",
        json!({ "bundle": BUNDLE, "caps": ["not.a.cap"] }),
    )
    .await;
    assert!(status >= 400, "{refused:#}");
    assert!(
        refused
            .to_string()
            .contains("command_registration_cap_unknown"),
        "{refused:#}"
    );
    let (status, refused) = service(
        &h,
        "service:command-registration/grant",
        json!({ "bundle": "core", "caps": [DISPATCH_CAP] }),
    )
    .await;
    assert!(status >= 400, "{refused:#}");
    assert!(
        refused
            .to_string()
            .contains("command_registration_grant_publisher_unknown"),
        "{refused:#}"
    );
    assert!(!lane_command_resolves(&h).await);

    // The grant swaps the registry with no restart.
    let (status, granted) = service(
        &h,
        "service:command-registration/grant",
        json!({ "bundle": BUNDLE, "caps": [DISPATCH_CAP] }),
    )
    .await;
    assert_eq!(status, 200, "{granted:#}");
    let report = &granted["result"];
    assert_eq!(report["change"], "grant");
    assert_eq!(report["running_snapshots_continue"], true);
    let grant_id = report["grant_id"].as_str().expect("a grant id").to_owned();
    assert!(
        command_names(&h)
            .await
            .iter()
            .any(|name| name == COMMAND_TOKEN)
    );
    assert!(lane_command_resolves(&h).await);

    // The listing shows the grant in force.
    let (status, listed) = service(&h, "service:command-registration/list", json!({})).await;
    assert_eq!(status, 200, "{listed:#}");
    assert_eq!(listed["result"]["count"], 1);
    assert_eq!(listed["result"]["void"], 0);
    assert_eq!(listed["result"]["grants"][0]["grant_id"], grant_id.as_str());

    // The revocation succeeds while the bundle still ships the command: the
    // command stops dispatching for new calls, the bundle's other items stay,
    // and the report names the excluded command and the revoked grant.
    assert!(bundle_root(&h).join(COMMAND_FILE).is_file());
    let (status, revoked) = service(
        &h,
        "service:command-registration/revoke",
        json!({ "grant_id": grant_id, "reason": "no longer wanted" }),
    )
    .await;
    assert_eq!(status, 200, "{revoked:#}");
    assert_eq!(revoked["result"]["change"], "revoke");
    assert_eq!(revoked["result"]["running_snapshots_continue"], true);
    let excluded = revoked["result"]["excluded_commands"]
        .as_array()
        .expect("an excluded_commands array");
    assert_eq!(excluded.len(), 1, "{revoked:#}");
    assert_eq!(excluded[0]["code"], "bundle_command_registration_revoked");
    assert_eq!(excluded[0]["bundle"], BUNDLE);
    assert_eq!(excluded[0]["command"], "lane-demo");
    assert_eq!(excluded[0]["grant_ids"][0], grant_id.as_str());
    assert!(
        !command_names(&h)
            .await
            .iter()
            .any(|name| name == COMMAND_TOKEN)
    );
    assert!(!lane_command_resolves(&h).await);
    let (_, listed) = service(&h, "service:command-registration/list", json!({})).await;
    assert_eq!(listed["result"]["count"], 0);
}
