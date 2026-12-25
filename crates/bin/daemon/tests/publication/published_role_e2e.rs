//! Which `/published` shapes serve is only what the node's live no-key role
//! holds. A role that holds none of the four read shapes is refused for every
//! path of a shape, before any lookup: the refusal names the missing
//! capability and is the same for a real publication and for nothing, so it
//! never shows whether a publication exists. A path that is no shape stays a
//! plain not found.

use ryeosd::test_support as common;

use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, register_presigned_fixture_bundle, register_workflow_bundles,
};
use serde_json::{Value, json};

use crate::publication_e2e::{freeze, get, publish, record};

const ROLE: &str = "no-key-published-none";

/// The shipped core no-key role without its four `/published` read shapes.
fn role_body() -> String {
    let shipped = std::fs::read_to_string(
        common::workspace_root().join("bundles/core/.ryeos/node/roles/no-key.yaml"),
    )
    .expect("the shipped no-key role");
    let lines: Vec<&str> = shipped
        .lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .collect();
    let mut kept = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        if lines[at].starts_with("  - name: ryeos.read.published.") {
            at += 2;
        } else {
            kept.push(lines[at]);
            at += 1;
        }
    }
    kept.iter().map(|line| format!("{line}\n")).collect()
}

fn plant_role(state_path: &std::path::Path, fixture: &FastFixture) -> anyhow::Result<()> {
    register_workflow_bundles(state_path, fixture)?;
    let bundle = state_path.join(".ryeos/bundles/published-none-fixture");
    let roles = bundle.join(".ryeos/node/roles");
    std::fs::create_dir_all(&roles)?;
    std::fs::write(
        roles.join(format!("{ROLE}.yaml")),
        lillux::signature::sign_content_at(
            &role_body(),
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    let manifest = "name: published-none-fixture\nversion: 1.0.0\ndescription: a no-key role that reads no publication\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n";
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
    register_presigned_fixture_bundle(state_path, "published-none-fixture", &bundle, fixture)?;
    crate::public_page_e2e::name_no_key_role(state_path, &fixture.node, ROLE)
}

#[test]
fn the_role_body_holds_every_other_capability_of_the_shipped_role() {
    let body = role_body();
    assert!(!body.contains("ryeos.read.published."), "{body}");
    assert!(body.contains("ryeos.execute.service.health/status"));
    assert!(body.contains("expiry_required: false"));
}

fn refusal(status: u16, body: &[u8]) -> (u16, Value) {
    (
        status,
        serde_json::from_slice(body).expect("a refusal is JSON"),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_without_the_read_shapes_refuses_each_path_alike_whether_or_not_it_names_a_publication()
 {
    let (h, fixture): (DaemonHarness, FastFixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| plant_role(state_path, fixture),
        |_| {},
    )
    .await
    .expect("start a node whose no-key role reads no publication");

    // A real publication exists: it is published by its owner.
    let frozen = freeze(&h).await;
    let record = record(&frozen, 0x21, 3600);
    let id = record.id.clone();
    let (status, published) = publish(&h, &record, &fixture.user).await;
    assert_eq!(status, 200, "{published:#}");
    let absent = "f".repeat(32);
    let wrong_hash = "e".repeat(64);

    let mut answers = Vec::new();
    for (shape, path, capability) in [
        ("list", "/published".to_owned(), "ryeos.read.published.list"),
        (
            "index",
            "/published/index".to_owned(),
            "ryeos.read.published.index",
        ),
        (
            "describe",
            format!("/published/{id}"),
            "ryeos.read.published.describe",
        ),
        (
            "blob",
            format!("/published/{id}/blob/{}", frozen.manifest_hash),
            "ryeos.read.published.blob",
        ),
        (
            "node",
            "/published/node".to_owned(),
            "ryeos.read.published.node",
        ),
    ] {
        let (status, body) = get(&h, &path).await;
        let (status, body) = refusal(status, &body);
        assert_eq!(status, 403, "{shape}: {body}");
        assert_eq!(
            body["code"], "missing_required_capability",
            "{shape}: {body}"
        );
        assert_eq!(body["required"], json!([capability]), "{shape}: {body}");
        answers.push((shape, body));
    }

    // Two paths of one shape, one naming a real publication (and a real
    // blob) and one naming nothing, get byte-identical answers.
    let real_describe = get(&h, &format!("/published/{id}")).await;
    let none_describe = get(&h, &format!("/published/{absent}")).await;
    assert_eq!(real_describe, none_describe);
    let real_blob = get(
        &h,
        &format!("/published/{id}/blob/{}", frozen.manifest_hash),
    )
    .await;
    let none_blob = get(&h, &format!("/published/{absent}/blob/{wrong_hash}")).await;
    assert_eq!(real_blob, none_blob);
    // A malformed id is the same refusal too: the shape is judged first.
    let malformed = get(&h, "/published/not-an-id").await;
    assert_eq!(malformed, real_describe);

    // A path that matches no shape is a plain not found.
    let (status, _) = get(&h, "/published/node/extra").await;
    assert_eq!(status, 404);
    let (status, _) = get(&h, &format!("/published/{id}/blob")).await;
    assert_eq!(status, 404);
}

const LIVE_ROLE: &str = "no-key-published-live";

/// The shipped core no-key role, as the node's own signed role item, with the
/// read shapes named in `without` left out.
fn live_role_body(without: &[&str]) -> String {
    let shipped = std::fs::read_to_string(
        common::workspace_root().join("bundles/core/.ryeos/node/roles/no-key.yaml"),
    )
    .expect("the shipped no-key role");
    let lines: Vec<&str> = shipped
        .lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .collect();
    let mut kept = String::new();
    let mut at = 0;
    while at < lines.len() {
        let drops = without
            .iter()
            .any(|shape| lines[at] == format!("  - name: ryeos.read.published.{shape}"));
        if drops {
            at += 2;
        } else {
            kept.push_str(lines[at]);
            kept.push('\n');
            at += 1;
        }
    }
    kept
}

fn write_live_role(
    state_path: &std::path::Path,
    node: &lillux::crypto::Ed25519SigningKey,
    without: &[&str],
) -> anyhow::Result<()> {
    let roles = state_path.join(".ryeos/node/roles");
    std::fs::create_dir_all(&roles)?;
    std::fs::write(
        roles.join(format!("{LIVE_ROLE}.yaml")),
        lillux::signature::sign_content(&live_role_body(without), node, "#", None),
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_a_read_shape_from_the_role_stops_it_on_the_next_request_with_no_restart() {
    let (h, fixture): (DaemonHarness, FastFixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            write_live_role(state_path, &fixture.node, &[])?;
            crate::public_page_e2e::name_no_key_role(state_path, &fixture.node, LIVE_ROLE)
        },
        |_| {},
    )
    .await
    .expect("start a node whose no-key role is the node's own item");

    // With nothing published the shapes serve and name no publication.
    let (status, listed) = crate::publication_e2e::get(&h, "/published").await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&listed));
    let (status, _) = crate::publication_e2e::get(&h, "/published/index").await;
    assert_eq!(status, 200);
    let pid = h.child.id();

    // The role item is signed again without the list shape while the node
    // runs: the next list request is refused, the index still serves, and the
    // daemon is the same process.
    write_live_role(&h.state_path, &fixture.node, &["list"]).expect("sign the role again");
    let (status, body) = crate::publication_e2e::get(&h, "/published").await;
    let (status, body) = refusal(status, &body);
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("missing_required_capability")),
        "{body}"
    );
    assert_eq!(body["required"], json!(["ryeos.read.published.list"]));
    let (status, _) = crate::publication_e2e::get(&h, "/published/index").await;
    assert_eq!(status, 200);
    assert_eq!(h.child.id(), pid, "the daemon was not restarted");

    // And back: the next request serves again.
    write_live_role(&h.state_path, &fixture.node, &[]).expect("sign the role again");
    let (status, _) = crate::publication_e2e::get(&h, "/published").await;
    assert_eq!(status, 200);
}
