//! A caller with no key acts under the role the node's `caller_roles` policy
//! names, end to end through the daemon over HTTP.
//!
//! The fast fixture runs the standard composition, which ships the wide no-key
//! role (`no-key-ui`). The narrow case signs the section again, with the node
//! key, naming the core `no-key` role.
//!
//!   * Under both roles, keyless `/health` and `/public-key` answer 200 with
//!     exactly the fields their items disclose.
//!   * `/ui/launch/{token}` reaches `ui/launch`, which only the wide role
//!     holds. Under the narrow role the keyless caller is asked to
//!     authenticate (401) before anything runs; under the wide role it is
//!     not.
//!   * A keyless route that lends a capability neither role holds, for
//!     `system/routes`, `threads/list` or the grant-writing
//!     `identity/authorize-key`, is set aside when routes load, with
//!     `route_lends_beyond_no_key_role`, and is not served. No grant is
//!     written.
//!   * A node-signed section that omits `no_key` keeps the daemon from
//!     starting, with `caller_roles_field_missing`.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture, register_presigned_fixture_bundle};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

const BUNDLE: &str = "no-key-roles-fixture";
const NARROW: &str = "no-key";
const WIDE: &str = "no-key-ui";

/// The three services no shipped keyless route reaches, each with a route
/// name, and the capability a keyless route to it would lend.
const UNREACHED: &[(&str, &str)] = &[
    ("routes", "system/routes"),
    ("threads", "threads/list"),
    ("authorize", "identity/authorize-key"),
];

fn unsigned(text: &str) -> String {
    text.lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .map(|line| format!("{line}\n"))
        .collect()
}

fn caller_roles_path(state: &Path) -> std::path::PathBuf {
    state.join(".ryeos/node/policies/caller_roles.yaml")
}

/// Sign the node's `caller_roles` section again with `no_key` set to `role`,
/// or removed for `None`, as the node signs its policy.
fn set_no_key(state: &Path, node: &Ed25519SigningKey, role: Option<&str>) -> anyhow::Result<()> {
    let path = caller_roles_path(state);
    let mut section: Value = serde_yaml::from_str(&unsigned(&std::fs::read_to_string(&path)?))?;
    match role {
        Some(role) => section["no_key"] = json!(role),
        None => {
            section
                .as_object_mut()
                .expect("the section is a map")
                .remove("no_key");
        }
    }
    std::fs::write(
        path,
        lillux::signature::sign_content(&serde_yaml::to_string(&section)?, node, "#", None),
    )?;
    Ok(())
}

/// A registered bundle with one keyless route per unreached service, each
/// lending that service's capability, which its manifest backs.
fn plant_lending_routes(state: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let bundle = state.join(".ryeos/bundles").join(BUNDLE);
    let routes = bundle.join(".ryeos/node/routes");
    std::fs::create_dir_all(&routes)?;
    let sign = |body: &str| {
        lillux::signature::sign_content_at(body, &fixture.publisher, "#", None, FAST_FIXTURE_TIME)
    };
    for (name, service) in UNREACHED {
        let body = format!(
            "id: {BUNDLE}/{name}\npath: /{BUNDLE}/{name}\nmethods:\n  - GET\nauth: none\nlimits:\n  body_bytes_max: 0\n  timeout_ms: 5000\n  concurrent_max: 4\nresponse:\n  mode: json\n  source: service:{service}\nauthority:\n  capabilities:\n    - ryeos.execute.service.{service}\n"
        );
        std::fs::write(routes.join(format!("{name}.yaml")), sign(&body))?;
    }
    std::fs::write(
        bundle.join(".ryeos/manifest.yaml"),
        sign(&format!(
            "name: {BUNDLE}\nversion: 1.0.0\ndescription: keyless routes lending what no no-key role holds\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\nruntime_authority:\n  route_capabilities:\n    - ryeos.execute.service.*\n"
        )),
    )?;
    register_presigned_fixture_bundle(state, BUNDLE, &bundle, fixture)
}

async fn start(role: &'static str) -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_with(
        move |state, _, fixture| {
            plant_lending_routes(state, fixture)?;
            common::public_routes::name_planted_keyless_routes(state, &fixture.node)?;
            set_no_key(state, &fixture.node, Some(role))
        },
        |_| {},
    )
    .await
    .unwrap_or_else(|error| panic!("start a node whose no-key role is {role}: {error:#}"))
}

async fn keyless_get(h: &DaemonHarness, path: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .get(format!("http://{}{path}", h.bind))
        .send()
        .await
        .expect("request");
    let status = response.status().as_u16();
    let text = response.text().await.expect("body");
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

fn keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {value}"))
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

fn authorized_keys(state: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(state.join(".ryeos/node/auth/authorized_keys"))
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

async fn answers_under(role: &'static str) {
    let (h, _fixture) = start(role).await;
    let keys_before = authorized_keys(&h.state_path);

    let (status, health) = keyless_get(&h, "/health").await;
    assert_eq!(status, 200, "{role}: {health}");
    assert_eq!(keys(&health), ["liveness"], "{role}: {health}");
    let (status, public_key) = keyless_get(&h, "/public-key").await;
    assert_eq!(status, 200, "{role}: {public_key}");
    assert_eq!(
        keys(&public_key),
        [
            "fingerprint",
            "node_name",
            "principal_id",
            "signing_key",
            "site_id",
            "vault_fingerprint"
        ],
        "{role}: {public_key}"
    );

    // `ui/launch` needs a capability only the wide role holds. A keyless
    // caller whose role does not cover a service is asked to authenticate
    // (401) before anything runs; once the role covers it, the role no
    // longer refuses it.
    let (status, body) = keyless_get(&h, "/ui/launch/no-such-token").await;
    if role == NARROW {
        assert_eq!(status, 401, "{role}: /ui/launch is refused: {body}");
    } else {
        assert_ne!(status, 401, "{role}: the wide role holds ui/launch: {body}");
    }

    let (status, routes) = h
        .post_execute("service:system/routes", ".", json!({}))
        .await
        .expect("post system/routes");
    assert_eq!(status, reqwest::StatusCode::OK, "{routes:#}");
    let skipped = routes["result"]["skipped_public_routes"]
        .as_array()
        .unwrap_or_else(|| panic!("skipped routes missing: {routes:#}"));
    for (name, service) in UNREACHED {
        let id = format!("{BUNDLE}/{name}");
        let entry = skipped
            .iter()
            .find(|entry| entry["id"] == id.as_str())
            .unwrap_or_else(|| panic!("{role}: `{id}` is not set aside: {skipped:?}"));
        assert_eq!(
            entry["code"], "route_lends_beyond_no_key_role",
            "{role}: {id} lends ryeos.execute.service.{service}: {entry}"
        );
        let (status, body) = keyless_get(&h, &format!("/{id}")).await;
        assert_eq!(status, 404, "{role}: {id} is not served: {body}");
    }
    assert_eq!(
        authorized_keys(&h.state_path),
        keys_before,
        "{role}: no grant was written"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_keyless_caller_gets_the_narrow_no_key_role_and_no_more() {
    answers_under(NARROW).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_keyless_caller_gets_the_wide_no_key_role_and_no_more() {
    answers_under(WIDE).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_roles_section_with_no_no_key_keeps_the_daemon_from_starting() {
    let result = DaemonHarness::start_fast_with(
        |state, _, fixture| set_no_key(state, &fixture.node, None),
        |_| {},
    )
    .await;
    let error = match result {
        Ok(_) => panic!("a node whose caller_roles omits no_key started"),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        error.contains("caller_roles_field_missing"),
        "the start is refused naming the missing field: {error}"
    );
    assert!(
        !error.contains("never became ready") && !error.contains("never published"),
        "the daemon refused promptly rather than hanging: {error}"
    );
}
