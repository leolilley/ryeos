//! The shipped `ryeos-public` page serves at `/`.
//!
//! `ryeos-public` is in no shipped bundle set, and the test harness refuses to
//! register a published bundle no shipped profile selects, so the page's signed
//! route item is copied byte for byte into a synthetic bundle. On a node whose
//! `public_routes` policy names the page's route, `GET /`
//! with no key answers the signed page, and the response carries exactly the
//! headers a static public page sends: nothing names the node, its operator,
//! its version or a principal, and no cookie is set. `HEAD /` answers the same
//! headers with no body. A node without the bundle answers `/` as an unknown
//! path.

use ryeosd::test_support as common;

use std::path::Path;

use ryeos_node_runtime::identity::NodeIdentity;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture, register_presigned_fixture_bundle};
use lillux::crypto::Ed25519SigningKey;
use serde_json::json;

const FRONT: &str = "public/front";

const FRONT_ITEM: &str = ".ryeos/node/routes/public/front.yaml";

/// The signed no-key role `ryeos-public` ships, named by its one step.
const SHIPPED_ROLE: &str = "no-key-public";

const SHIPPED_ROLE_ITEM: &str = ".ryeos/node/roles/no-key-public.yaml";

/// The name the fixture node carries, a word the page does not use, so the
/// check that it is not served can fail.
const NODE_NAME: &str = "front-page-node";

/// A synthetic bundle carrying the shipped, signed page route item and the
/// shipped, signed no-key role, each unchanged.
fn plant_shipped_page(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let bundle = state_path.join(".ryeos/bundles/public-page-fixture");
    let item = bundle.join(FRONT_ITEM);
    std::fs::create_dir_all(item.parent().expect("the item has a parent"))?;
    std::fs::copy(
        common::workspace_root()
            .join("bundles/ryeos-public")
            .join(FRONT_ITEM),
        &item,
    )?;
    let manifest = "name: public-page-fixture\nversion: 1.0.0\ndescription: the shipped public page route\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n";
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
    let role = bundle.join(SHIPPED_ROLE_ITEM);
    std::fs::create_dir_all(role.parent().expect("the role has a parent"))?;
    std::fs::copy(
        common::workspace_root()
            .join("bundles/ryeos-public")
            .join(SHIPPED_ROLE_ITEM),
        &role,
    )?;
    register_presigned_fixture_bundle(state_path, "public-page-fixture", &bundle, fixture)
}

/// Give the fixture node a name, signed into its public identity document.
fn name_the_node(state_path: &Path) -> anyhow::Result<()> {
    let identity_dir = state_path.join(".ryeos/node/identity");
    NodeIdentity::load(&identity_dir.join("private_key.pem"))?.write_named_public_identity_at(
        &identity_dir.join("public-identity.json"),
        FAST_FIXTURE_TIME,
        Some(NODE_NAME),
    )
}

/// The words that would name this node, its version or its host, in the order
/// the check reports them.
fn words_naming_the_node(state_path: &Path) -> anyhow::Result<Vec<String>> {
    let fingerprint = NodeIdentity::load(&state_path.join(".ryeos/node/identity/private_key.pem"))?
        .fingerprint()
        .to_owned();
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| {
            std::process::Command::new("hostname")
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        })?
        .trim()
        .to_owned();
    anyhow::ensure!(!host.is_empty(), "the host has a name to look for");
    Ok(vec![
        fingerprint.clone(),
        format!("fp:{fingerprint}"),
        NODE_NAME.to_owned(),
        env!("CARGO_PKG_VERSION").to_owned(),
        host,
    ])
}

fn name_front_route(state_path: &Path, node: &Ed25519SigningKey) -> anyhow::Result<()> {
    edit_public_routes(state_path, node, &[(FRONT, Some(1_048_576), 8)], &[])
}

pub(crate) use common::public_routes::edit_public_routes;

/// The role a keyless caller holds on a node that serves a test page of its
/// own: the UI node's no-key role and the capability to read `route_id`'s
/// route, carried in the same bundle as that route. The shipped page's own
/// route uses the role `ryeos-public` ships.
pub(crate) const PUBLIC_PAGE_ROLE: &str = "no-key-public-page";

/// The body of [`PUBLIC_PAGE_ROLE`] (unsigned), read from the shipped UI
/// no-key role with the page's capability added.
pub(crate) fn public_page_role_body(route_id: &str) -> String {
    let shipped = std::fs::read_to_string(
        common::workspace_root().join("bundles/ryeos-ui/.ryeos/node/roles/no-key-ui.yaml"),
    )
    .expect("the shipped UI no-key role");
    let body: String = shipped
        .lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .map(|line| format!("{line}\n"))
        .collect();
    body.replace(
        "expiry_required:",
        &format!("  - name: ryeos.serve.route.{route_id}\n    scope: any\nexpiry_required:"),
    )
}

/// Name [`PUBLIC_PAGE_ROLE`] as the role of a caller with no key, keeping the
/// rest of the node's `caller_roles` section as it is.
pub(crate) fn name_public_page_role(
    state_path: &Path,
    node: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    name_no_key_role(state_path, node, PUBLIC_PAGE_ROLE)
}

/// Name `role` as the role of a caller with no key, keeping the rest of the
/// node's `caller_roles` section as it is.
pub(crate) fn name_no_key_role(
    state_path: &Path,
    node: &Ed25519SigningKey,
    role: &str,
) -> anyhow::Result<()> {
    let path = state_path.join(".ryeos/node/policies/caller_roles.yaml");
    let mut section: serde_json::Value = match std::fs::read_to_string(&path) {
        Ok(text) => serde_yaml::from_str(
            &text
                .lines()
                .filter(|line| !line.starts_with("# ryeos:signed:"))
                .map(|line| format!("{line}\n"))
                .collect::<String>(),
        )?,
        Err(_) => json!({
            "schema": 1,
            "no_key": "none",
            "unknown_key": {"token": null, "listed": null, "open": null},
        }),
    };
    section["no_key"] = json!(role);
    std::fs::write(
        path,
        lillux::signature::sign_content(&serde_yaml::to_string(&section)?, node, "#", None),
    )?;
    Ok(())
}

async fn request(
    h: &DaemonHarness,
    method: reqwest::Method,
    path: &str,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let response = reqwest::Client::new()
        .request(method, format!("http://{}{path}", h.bind))
        .send()
        .await
        .expect("request");
    let status = response.status().as_u16();
    let mut headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .filter(|(name, _)| *name != reqwest::header::DATE)
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    headers.sort();
    let body = response.bytes().await.expect("body").to_vec();
    (status, headers, body)
}

fn header_names(headers: &[(String, String)]) -> Vec<&str> {
    headers.iter().map(|(name, _)| name.as_str()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_public_page_serves_at_the_root_with_exactly_its_headers() {
    let (h, _fixture): (DaemonHarness, FastFixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            plant_shipped_page(state_path, fixture)?;
            name_front_route(state_path, &fixture.node)?;
            name_no_key_role(state_path, &fixture.node, SHIPPED_ROLE)?;
            name_the_node(state_path)
        },
        |_| {},
    )
    .await
    .expect("start a node with the public page");
    let naming = words_naming_the_node(&h.state_path).expect("the words that name the node");

    let (status, headers, body) = request(&h, reqwest::Method::GET, "/").await;
    assert_eq!(status, 200, "{headers:?}");
    let page = String::from_utf8(body).expect("utf-8 page");
    assert!(page.contains("<h1>RyeOS</h1>"), "{page}");

    // Exactly these headers, and nothing else (Date aside).
    assert_eq!(
        header_names(&headers),
        [
            "accept-ranges",
            "cache-control",
            "content-length",
            "content-security-policy",
            "content-type",
            "etag",
            "referrer-policy",
            "vary",
            "x-content-type-options",
        ],
        "{headers:?}"
    );
    let value = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .unwrap()
    };
    // Every route answer varies by the request's origin.
    assert_eq!(value("vary").to_ascii_lowercase(), "origin");
    assert_eq!(value("content-type"), "text/html; charset=utf-8");
    assert_eq!(value("cache-control"), "no-cache");
    assert_eq!(value("x-content-type-options"), "nosniff");
    assert_eq!(value("referrer-policy"), "same-origin");
    assert_eq!(value("accept-ranges"), "bytes");
    assert_eq!(value("content-length"), page.len().to_string());

    // Nothing in the headers or the body names the node: not its fingerprint
    // or principal, its name, its version or its host.
    let everything = format!("{headers:?}\n{page}");
    for word in &naming {
        assert!(
            !everything.contains(word.as_str()),
            "the answer names the node by {word:?}: {everything}"
        );
    }
    assert!(
        headers.iter().all(|(name, _)| name != "set-cookie"),
        "{headers:?}"
    );

    // HEAD answers the same headers with no body.
    let (status, head_headers, head_body) = request(&h, reqwest::Method::HEAD, "/").await;
    assert_eq!(status, 200);
    assert!(head_body.is_empty());
    assert_eq!(header_names(&head_headers), header_names(&headers));

    // A node without the bundle answers the root as an unknown path.
    let (bare, _bare_fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {})
        .await
        .expect("start a node without the public page");
    let (status, _, _) = request(&bare, reqwest::Method::GET, "/").await;
    assert_eq!(status, 404);
}

/// A node that has the page's bundle and names its route, but does not name the
/// shipped role, answers `/` as a request the keyless caller may not make: the
/// role lends the capability, and the node's owner takes one step to lend it.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_does_not_name_the_shipped_role_answers_the_root_403() {
    let (h, _fixture): (DaemonHarness, FastFixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            plant_shipped_page(state_path, fixture)?;
            name_front_route(state_path, &fixture.node)
        },
        |_| {},
    )
    .await
    .expect("start a node with the page and without the role named");
    let (status, _, body) = request(&h, reqwest::Method::GET, "/").await;
    assert_eq!(status, 403, "{}", String::from_utf8_lossy(&body));
}
