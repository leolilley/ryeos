//! `GET /published/node`: a stranger fetches the descriptor the operator
//! issued, and only that. The route reads a stored document and never signs.

use ryeos_api::remote::descriptor::{RemoteDescriptor, descriptor_id};
use ryeosd::test_support as common;
use ryeosd::test_support::DaemonHarness;
use ryeosd::test_support::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, register_presigned_fixture_bundle,
};
use serde_json::{Value, json};

/// The no-key role of a node that serves its descriptor: the shipped core
/// no-key role with the node descriptor shape added.
const NODE_ROLE: &str = "no-key-published-node";

fn node_role_body() -> String {
    let shipped = std::fs::read_to_string(
        common::workspace_root().join("bundles/core/.ryeos/node/roles/no-key.yaml"),
    )
    .expect("the shipped no-key role");
    let body: String = shipped
        .lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .map(|line| format!("{line}\n"))
        .collect();
    body.replace(
        "expiry_required:",
        "  - name: ryeos.read.published.node\n    scope: any\nexpiry_required:",
    )
}

/// A synthetic bundle carrying [`NODE_ROLE`], and the policy that names it as
/// the no-key role, both before the init completion seals the generation.
fn name_node_role(state_path: &std::path::Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let bundle = state_path.join(".ryeos/bundles/published-node-fixture");
    let roles = bundle.join(".ryeos/node/roles");
    std::fs::create_dir_all(&roles)?;
    std::fs::write(
        roles.join(format!("{NODE_ROLE}.yaml")),
        lillux::signature::sign_content_at(
            &node_role_body(),
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    let manifest = "name: published-node-fixture\nversion: 1.0.0\ndescription: a no-key role that also reads the node descriptor\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n";
    std::fs::write(
        bundle.join(".ryeos/manifest.yaml"),
        lillux::signature::sign_content_at(
            manifest,
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    register_presigned_fixture_bundle(state_path, "published-node-fixture", &bundle, fixture)?;
    crate::public_page_e2e::name_no_key_role(state_path, &fixture.node, NODE_ROLE)
}

/// A daemon whose no-key role holds the node descriptor shape.
async fn start_serving() -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_with(
        |state_path, _, fixture| name_node_role(state_path, fixture),
        |_| {},
    )
    .await
    .expect("start daemon")
}

async fn get(h: &DaemonHarness, path: &str) -> (u16, Vec<u8>) {
    let (status, _, body) = h
        .raw_request(reqwest::Method::GET, path)
        .await
        .expect("GET");
    (status.as_u16(), body)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_fetches_the_issued_descriptor_and_nothing_before_it_is_issued() {
    let (h, _fixture) = start_serving().await;

    // Nothing is issued: the route answers one typed refusal and signs nothing.
    let (status, body) = get(&h, "/published/node").await;
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (status, &value["error"]["code"]),
        (404, &json!("node_descriptor_not_issued"))
    );

    // Building a descriptor without `issue` keeps nothing.
    let (status, built) = h
        .post_execute(
            "service:remote/descriptor",
            ".",
            json!({ "name": "home", "serves": ["publication"] }),
        )
        .await
        .expect("post /execute");
    assert_eq!(status.as_u16(), 200, "{built:#}");
    assert_eq!(built["result"]["issued"], json!(false));
    let (status, _) = get(&h, "/published/node").await;
    assert_eq!(status, 404);

    // An unknown lane is refused and nothing is kept.
    let (status, refused) = h
        .post_execute(
            "service:remote/descriptor",
            ".",
            json!({ "name": "home", "serves": ["telemetry"], "issue": true }),
        )
        .await
        .expect("post /execute");
    assert_ne!(status.as_u16(), 200, "{refused:#}");
    let (status, _) = get(&h, "/published/node").await;
    assert_eq!(status, 404);

    // Issuing keeps it, and the stranger reads exactly the signed text.
    let (status, issued) = h
        .post_execute(
            "service:remote/descriptor",
            ".",
            json!({ "name": "home", "serves": ["publication"], "issue": true }),
        )
        .await
        .expect("post /execute");
    assert_eq!(status.as_u16(), 200, "{issued:#}");
    let yaml = issued["result"]["yaml"].as_str().unwrap().to_owned();
    assert_eq!(issued["result"]["issued"], json!(true));
    assert_eq!(
        issued["result"]["descriptor_id"],
        json!(descriptor_id(&yaml))
    );

    let (status, served) = get(&h, "/published/node").await;
    assert_eq!(status, 200);
    let served = String::from_utf8(served).unwrap();
    assert_eq!(served, yaml);
    assert_eq!(descriptor_id(&served), descriptor_id(&yaml));
    let descriptor = RemoteDescriptor::parse_signed(&served).expect("verifies under its own key");
    assert_eq!(descriptor.serves, ["publication"]);
    assert_eq!(descriptor.version, 3);
}

/// The remotes a node has pinned, as `remote/list` reports them.
async fn remotes(h: &DaemonHarness) -> Value {
    let (status, listed) = h
        .post_execute("service:remote/list", ".", json!({}))
        .await
        .expect("post /execute");
    assert_eq!(status.as_u16(), 200, "{listed:#}");
    listed["result"]["remotes"].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn another_node_fetches_the_descriptor_and_checks_the_pinned_fingerprint_and_keeps_nothing() {
    let (mut a, _a_fixture) = start_serving().await;
    let (b, _b_fixture) = DaemonHarness::start_fast().await.expect("start B");
    let origin = format!("http://{}", a.bind);
    let fetch = |fingerprint: String, url: String| {
        let b = &b;
        async move {
            b.post_execute(
                "service:remote/descriptor",
                ".",
                json!({ "fetch_url": url, "expect_fingerprint": fingerprint }),
            )
            .await
            .expect("post /execute")
        }
    };

    // A has issued nothing: B is told the fetch failed, with A's typed code.
    let (status, refused) = fetch("f".repeat(64), origin.clone()).await;
    assert_ne!(status.as_u16(), 200, "{refused:#}");
    assert!(
        refused.to_string().contains("node_descriptor_not_issued"),
        "{refused:#}"
    );

    let (status, issued) = a
        .post_execute(
            "service:remote/descriptor",
            ".",
            json!({ "name": "origin", "serves": ["publication"], "issue": true }),
        )
        .await
        .expect("post /execute");
    assert_eq!(status.as_u16(), 200, "{issued:#}");
    let fingerprint = issued["result"]["descriptor"]["node"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();

    // The right fingerprint returns the very text A issued.
    let (status, fetched) = fetch(fingerprint.clone(), origin.clone()).await;
    assert_eq!(status.as_u16(), 200, "{fetched:#}");
    assert_eq!(fetched["result"]["yaml"], issued["result"]["yaml"]);
    assert_eq!(
        fetched["result"]["descriptor_id"],
        issued["result"]["descriptor_id"]
    );
    assert_eq!(fetched["result"]["fetched"], json!(true));

    // A valid descriptor of a node other than the pinned one is refused,
    // typed, and the fp: prefix is accepted on the right one.
    let (status, refused) = fetch("e".repeat(64), origin.clone()).await;
    assert_ne!(status.as_u16(), 200, "{refused:#}");
    assert!(
        refused
            .to_string()
            .contains("remote_descriptor_fingerprint_unpinned"),
        "{refused:#}"
    );
    let (status, ok) = fetch(format!("fp:{fingerprint}"), origin.clone()).await;
    assert_eq!(status.as_u16(), 200, "{ok:#}");

    // A fetch needs the expected fingerprint.
    let (status, refused) = b
        .post_execute(
            "service:remote/descriptor",
            ".",
            json!({ "fetch_url": origin }),
        )
        .await
        .expect("post /execute");
    assert_ne!(status.as_u16(), 200, "{refused:#}");
    assert!(
        refused
            .to_string()
            .contains("remote_descriptor_fingerprint_required"),
        "{refused:#}"
    );

    // Nothing was kept on B: it serves no descriptor of its own, and the
    // fetches above stored no pin.
    // Its no-key role does not hold the node shape, so the route is refused.
    let (status, _) = get(&b, "/published/node").await;
    assert_eq!(status, 403);
    assert_eq!(remotes(&b).await, json!([]));

    // Pinning the fetched text is the operator's separate act. The pin names
    // A's node and carries the tagged vault fingerprint, and it gains nothing
    // from `serves`: the pin's record has no such field.
    let descriptor_file = tempfile::NamedTempFile::new().expect("descriptor file");
    std::fs::write(
        descriptor_file.path(),
        fetched["result"]["yaml"].as_str().unwrap(),
    )
    .expect("write the fetched descriptor");
    let (status, pinned) = b
        .post_execute(
            "service:remote/pin",
            ".",
            json!({ "remote": "origin", "descriptor": descriptor_file.path() }),
        )
        .await
        .expect("post /execute");
    assert_eq!(status.as_u16(), 200, "{pinned:#}");
    assert_eq!(
        pinned["result"]["principal_id"],
        json!(format!("fp:{fingerprint}"))
    );
    assert!(
        pinned["result"]["vault_fingerprint"]
            .as_str()
            .is_some_and(|vault| vault.starts_with("sha256:")),
        "{pinned:#}"
    );
    assert!(pinned["result"].get("serves").is_none(), "{pinned:#}");
    let listed = remotes(&b).await;
    assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed:#}");
    assert_eq!(listed[0]["name"], json!("origin"));
    assert!(listed[0].get("serves").is_none(), "{listed:#}");

    // After A restarts, it serves the very descriptor it issued.
    a.restart().await.expect("restart A");
    let (status, served) = get(&a, "/published/node").await;
    assert_eq!(status, 200);
    assert_eq!(
        descriptor_id(&String::from_utf8(served).unwrap()),
        fetched["result"]["descriptor_id"].as_str().unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_route_serves_only_where_the_no_key_role_holds_the_node_shape() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    // Issued, but the shipped no-key role does not hold the node shape.
    let (status, issued) = h
        .post_execute(
            "service:remote/descriptor",
            ".",
            json!({ "name": "home", "serves": ["publication"], "issue": true }),
        )
        .await
        .expect("post /execute");
    assert_eq!(status.as_u16(), 200, "{issued:#}");
    // Refused typed, naming the capability, whether or not a descriptor was
    // issued; a path that is no route at all stays a plain not found.
    let (off_status, off_body) = get(&h, "/published/node").await;
    let (none_status, _) = get(&h, "/published/node/extra").await;
    assert_eq!(off_status, 403);
    let refusal: Value =
        serde_json::from_slice::<Value>(&off_body).expect("a JSON refusal")["error"].clone();
    assert_eq!(refusal["code"], "missing_required_capability", "{refusal}");
    assert_eq!(
        refusal["required"],
        json!(["ryeos.read.published.node"]),
        "{refusal}"
    );
    assert_eq!(none_status, 404);
}
