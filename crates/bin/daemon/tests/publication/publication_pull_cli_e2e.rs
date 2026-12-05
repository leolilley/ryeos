//! End to end through the CLI: an operator runs `ryeos publish` on one node
//! and `ryeos pull` on another.
//!
//! Every case drives the built `ryeos` binary, the way an operator does, and
//! reads what it prints and how it exits. The success case stages the bundle.
//! Each refusal exits non-zero, names its typed code, and stages nothing:
//! a retired publication, an expired one, a publisher whose daily read cap is
//! spent, a manifest in a format this node does not read, and a non-https URL.
//! The pull by name pins the publisher as a registry with `ryeos registry
//! add`, restarts to apply it, and stages `<bundle>@<version>` through the
//! registry's index.
//!
//! The publisher's own refusals (retired, expired, quota) reach the puller as
//! `publication_fetch_failed` carrying the publisher's code, because the pull
//! reports the node's answer to the fetch it made.

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};
use std::process::Output;

use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, authorize_fixture_bundle, register_workflow_bundles,
    set_fixture_bundle_modes,
};
use lillux::crypto::SigningKey;
use serde_json::{Value, json};

/// A bundle with no command registration, which the publisher installs.
const BUNDLE: &str = "ryeos-docs";

fn ryeos(h: &DaemonHarness, args: &[&str]) -> Output {
    // The node is named by RYEOS_APP_ROOT alone: a flag after the verb of a
    // command that binds its flags as parameters is sent as a parameter.
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .arg("--json")
        .env("RYEOS_APP_ROOT", &h.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", h.user_space.path())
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

/// The JSON a successful command printed.
fn succeeded(output: &Output, what: &str) -> Value {
    assert!(
        output.status.success(),
        "{what} failed: {}",
        printed(output)
    );
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{what} printed no JSON ({error}): {}", printed(output)))
}

/// A field of the command's answer, whether the CLI printed the service's
/// result alone or the whole `/execute` answer around it.
fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    match value.get(name) {
        Some(found) => found,
        None => &value["result"][name],
    }
}

/// The command was refused: it exits non-zero and names every code given.
fn assert_refused(output: &Output, codes: &[&str]) {
    assert!(
        !output.status.success(),
        "the pull should have been refused: {}",
        printed(output)
    );
    let text = printed(output);
    for code in codes {
        assert!(
            text.contains(code),
            "the refusal does not name {code}: {text}"
        );
    }
}

/// Nothing was staged, installed or registered on the pulling node.
fn assert_nothing_staged(b: &DaemonHarness) {
    assert_nothing_staged_named(b, BUNDLE);
}

fn assert_nothing_staged_named(b: &DaemonHarness, bundle: &str) {
    let staging = b.state_path.join(".ryeos/state/bundle-staging");
    let stages: Vec<String> = std::fs::read_dir(&staging)
        .map(|read| {
            read.map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    assert!(stages.is_empty(), "a refused pull left a stage: {stages:?}");
    assert!(
        !ryeos_node_runtime::bundle_store::is_registered(&b.state_path, bundle),
        "a refused pull left a bundle behind"
    );
    assert!(
        !b.state_path
            .join(".ryeos/node/bundles")
            .join(format!("{bundle}.yaml"))
            .exists(),
        "a refused pull registered a bundle"
    );
}

async fn start_publisher() -> (DaemonHarness, FastFixture) {
    start_publisher_with(|_, _| Ok(())).await
}

async fn start_publisher_with<F>(plant: F) -> (DaemonHarness, FastFixture)
where
    F: FnOnce(&Path, &FastFixture) -> anyhow::Result<()>,
{
    DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            register_workflow_bundles(state_path, fixture)?;
            plant(state_path, fixture)
        },
        |_| {},
    )
    .await
    .expect("start the publishing node")
}

/// A second node with its own node and operator keys and only the
/// Core-knowledge profile: it has never seen the published bundle.
async fn start_puller() -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_core_knowledge_with_node_and_user_keys(
        SigningKey::from_bytes(&[0x6b; 32]),
        SigningKey::from_bytes(&[0x6c; 32]),
    )
    .await
    .expect("start the pulling node")
}

/// What `ryeos publish` hands the operator to share.
struct Shared {
    id: String,
    url: String,
    node: String,
    expect: String,
    version: String,
}

fn publish(a: &DaemonHarness, not_after: &str) -> Shared {
    publish_named(a, BUNDLE, not_after)
}

fn publish_named(a: &DaemonHarness, bundle: &str, not_after: &str) -> Shared {
    let published = succeeded(
        &ryeos(a, &["publish", bundle, "--not-after", not_after]),
        "ryeos publish",
    );
    let share = field(&published, "share");
    let text = |value: &Value, name: &str| {
        value[name]
            .as_str()
            .unwrap_or_else(|| panic!("publish printed no {name}: {published:#}"))
            .to_owned()
    };
    Shared {
        id: field(&published, "id")
            .as_str()
            .unwrap_or_else(|| panic!("publish printed no id: {published:#}"))
            .to_owned(),
        url: format!("http://{}{}", a.bind, text(share, "path")),
        node: text(share, "node"),
        expect: text(share, "expect"),
        version: field(&published, "version")
            .as_str()
            .unwrap_or_else(|| panic!("publish printed no version: {published:#}"))
            .to_owned(),
    }
}

fn instant(unix_secs: u64) -> String {
    lillux::time::iso8601_from_unix_secs(unix_secs)
}

fn an_hour_from_now() -> String {
    instant(lillux::time::unix_secs_now() + 3600)
}

fn pull(b: &DaemonHarness, url: &str, shared: &Shared) -> Output {
    ryeos(
        b,
        &[
            "pull",
            url,
            "--node",
            &shared.node,
            "--expect",
            &shared.expect,
        ],
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_stages_what_ryeos_publish_shared() {
    let (a, _a_fixture) = start_publisher().await;
    let (b, _b_fixture) = start_puller().await;
    let shared = publish(&a, &an_hour_from_now());

    let staged = succeeded(&pull(&b, &shared.url, &shared), "ryeos pull");
    assert_eq!(field(&staged, "status"), "staged", "{staged:#}");
    assert_eq!(field(&staged, "installed"), false, "{staged:#}");
    assert_eq!(
        field(&staged, "receipt"),
        "fetched and verified; staged; takes effect at the next start by a signed operation",
        "{staged:#}"
    );
    let digest = field(&staged, "tree_digest")
        .as_str()
        .unwrap_or_else(|| panic!("no tree digest: {staged:#}"))
        .to_owned();
    assert!(
        b.state_path
            .join(".ryeos/state/bundle-staging")
            .join(&digest)
            .join("stage.record")
            .is_file(),
        "the pull printed a stage that is not on disk"
    );

    // `ryeos bundle list` shows it staged and not installed.
    let listed = succeeded(&ryeos(&b, &["bundle", "list"]), "ryeos bundle list");
    let staged_entries = field(&listed, "staged")
        .as_array()
        .unwrap_or_else(|| panic!("bundle list shows no staged list: {listed:#}"));
    let entry = staged_entries
        .iter()
        .find(|entry| entry["name"] == BUNDLE)
        .unwrap_or_else(|| panic!("the stage is not listed: {listed:#}"));
    assert_eq!(entry["status"], "staged", "{listed:#}");
    assert_eq!(entry["tree_digest"], digest, "{listed:#}");
    assert!(
        !field(&listed, "bundles")
            .as_array()
            .into_iter()
            .flatten()
            .any(|entry| entry["name"] == BUNDLE),
        "a staged bundle is listed as installed: {listed:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_of_a_retired_publication_is_refused_and_stages_nothing() {
    let (a, _a_fixture) = start_publisher().await;
    let (b, _b_fixture) = start_puller().await;
    let shared = publish(&a, &an_hour_from_now());
    succeeded(
        &ryeos(&a, &["publication", "retire", "--id", &shared.id]),
        "ryeos publication retire",
    );

    assert_refused(
        &pull(&b, &shared.url, &shared),
        &["publication_fetch_failed", "publication_retired"],
    );
    assert_nothing_staged(&b);
}

#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_of_an_expired_publication_is_refused_and_stages_nothing() {
    let (a, _a_fixture) = start_publisher().await;
    let (b, _b_fixture) = start_puller().await;
    // Expiry is real time: publish with a not_after a little ahead, and pull
    // only once it has passed, so the case has no race.
    let not_after = lillux::time::unix_secs_now() + 15;
    let shared = publish(&a, &instant(not_after));
    while lillux::time::unix_secs_now() <= not_after + 1 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }

    assert_refused(
        &pull(&b, &shared.url, &shared),
        &["publication_fetch_failed", "publication_expired"],
    );
    assert_nothing_staged(&b);
}

/// Rewrite the node-signed publication policy so the day's read cap is
/// `bytes`, before the init completion seals the generation.
fn set_daily_cap(state_path: &Path, node: &SigningKey, bytes: u64) -> anyhow::Result<()> {
    let path = state_path.join(".ryeos/node/policies/publication.yaml");
    let raw = std::fs::read_to_string(&path)?;
    let body = lillux::signature::strip_signature_lines(&raw);
    let mut policy: serde_yaml::Value = serde_yaml::from_str(&body)?;
    policy["daily_bytes"] = bytes.into();
    let signed = lillux::signature::sign_content_at(
        &serde_yaml::to_string(&policy)?,
        node,
        "#",
        None,
        FAST_FIXTURE_TIME,
    );
    std::fs::write(&path, signed)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_from_a_publisher_whose_day_is_spent_is_refused_and_stages_nothing() {
    // A one-byte cap: every read of `/published` is over it.
    let (a, _a_fixture) =
        start_publisher_with(|state_path, fixture| set_daily_cap(state_path, &fixture.node, 1))
            .await;
    let (b, _b_fixture) = start_puller().await;
    let shared = publish(&a, &an_hour_from_now());

    assert_refused(
        &pull(&b, &shared.url, &shared),
        &["publication_fetch_failed", "publication_quota_exhausted"],
    );
    assert_nothing_staged(&b);
}

/// Serve the publisher's own publication with its manifest rewritten to name a
/// manifest format this node does not read, on a loopback port of its own. The
/// record is rebuilt to name the rewritten manifest and countersigned with the
/// publisher's node key, so every check before the format check passes: the
/// answer differs from the real node's only in the manifest's schema. Returns
/// the stub's address and the rebuilt record's hash, which the pull must pin.
async fn serve_publication_with_an_unread_manifest(
    a: &DaemonHarness,
    node: &SigningKey,
    id: &str,
) -> (std::net::SocketAddr, String) {
    use base64::Engine as _;
    use lillux::crypto::Signer as _;
    use ryeos_engine::trust::{NODE_DOMAIN, PublicationRecord};

    let key_doc: Value = reqwest::get(format!("http://{}/public-key", a.bind))
        .await
        .expect("GET the publisher's /public-key")
        .json()
        .await
        .expect("the publisher's /public-key is JSON");
    let mut described: Value = reqwest::get(format!("http://{}/published/{id}", a.bind))
        .await
        .expect("GET the publication")
        .json()
        .await
        .expect("the publication answer is JSON");

    described["manifest"]["schema"] = json!("ryeos.publication.bundle-export-manifest/v9");
    let canonical = lillux::canonical_json(&described["manifest"]).expect("canonical manifest");
    described["record"]["root"]["manifest_hash"] = json!(lillux::sha256_hex(canonical.as_bytes()));
    let record: PublicationRecord =
        serde_json::from_value(described["record"].clone()).expect("the served record");
    let record_hash = record.body_hash().expect("record hash");
    let operator_digest = described["operator_signature_digest"]
        .as_str()
        .expect("the answer carries the operator signature digest")
        .to_owned();
    // The digest is of the operator signature the node verified; the puller
    // does not recompute it, so it stays as served.
    let text = format!(
        "{NODE_DOMAIN}\n{}\n{record_hash}\n{operator_digest}",
        record.node_fingerprint
    );
    described["record_hash"] = json!(record_hash);
    described["node_signature"] = json!(
        base64::engine::general_purpose::STANDARD.encode(node.sign(text.as_bytes()).to_bytes())
    );

    let app = axum::Router::new()
        .route(
            "/public-key",
            axum::routing::get({
                let key_doc = key_doc.clone();
                move || {
                    let key_doc = key_doc.clone();
                    async move { axum::Json(key_doc) }
                }
            }),
        )
        .route(
            "/published/:id",
            axum::routing::get(move || {
                let described = described.clone();
                async move { axum::Json(described) }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the stub");
    let addr = listener.local_addr().expect("stub address");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve the stub");
    });
    (addr, record_hash)
}

#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_of_a_manifest_in_an_unread_format_is_refused_and_stages_nothing() {
    let (a, a_fixture) = start_publisher().await;
    let (b, _b_fixture) = start_puller().await;
    let shared = publish(&a, &an_hour_from_now());
    let (stub, expect) =
        serve_publication_with_an_unread_manifest(&a, &a_fixture.node, &shared.id).await;
    let rewritten = Shared {
        id: shared.id.clone(),
        url: format!("http://{stub}/published/{}", shared.id),
        node: shared.node.clone(),
        expect,
        version: shared.version.clone(),
    };

    let output = pull(&b, &rewritten.url, &rewritten);
    assert_refused(
        &output,
        &[
            "publication_format_unsupported",
            "publication manifest",
            "bundle-export-manifest/v9",
            "bundle-export-manifest/v2",
        ],
    );
    assert_nothing_staged(&b);
}

#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_of_a_url_that_is_not_https_is_refused_and_stages_nothing() {
    let (a, _a_fixture) = start_publisher().await;
    let (b, _b_fixture) = start_puller().await;
    let shared = publish(&a, &an_hour_from_now());

    assert_refused(
        &pull(
            &b,
            &format!("http://example.com/published/{}", shared.id),
            &shared,
        ),
        &["publication_insecure_url"],
    );
    assert_nothing_staged(&b);
}

/// Install on the publisher a bundle holding only its manifest, signed by the
/// fixture publisher, and register it with the node key.
fn plant_bundle(
    state_path: &Path,
    fixture: &FastFixture,
    name: &str,
    manifest_body: &str,
) -> anyhow::Result<()> {
    let root = build_bundle(state_path, fixture, name, manifest_body)?;
    register_built_bundle(state_path, fixture, name, &root)
}

fn build_bundle(
    state_path: &Path,
    fixture: &FastFixture,
    name: &str,
    manifest_body: &str,
) -> anyhow::Result<PathBuf> {
    let root = state_path.join(".ryeos/bundle-built").join(name);
    std::fs::create_dir_all(root.join(".ryeos"))?;
    std::fs::write(
        root.join(".ryeos/manifest.yaml"),
        lillux::signature::sign_content_at(
            manifest_body,
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    set_fixture_bundle_modes(&root)?;
    Ok(root)
}

/// Put a built tree in the store and register it under the node key.
fn register_built_bundle(
    state_path: &Path,
    fixture: &FastFixture,
    name: &str,
    root: &Path,
) -> anyhow::Result<()> {
    let folder = ryeos_node_runtime::bundle_store::adopt_tree(state_path, root)?;
    let registrations = state_path.join(".ryeos/node/bundles");
    std::fs::create_dir_all(&registrations)?;
    std::fs::write(
        registrations.join(format!("{name}.yaml")),
        lillux::signature::sign_content_at(
            &format!("kind: node\npath: {}\n", folder.display()),
            &fixture.node,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    authorize_fixture_bundle(state_path, name, &fixture.node)
}

/// The pulling node has core and knowledge only. A bundle that uses the
/// `graph` kind is refused when its manifest is read, before any other blob.
#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_of_a_bundle_needing_a_kind_this_node_lacks_is_refused_and_stages_nothing() {
    const NEEDY: &str = "needs-graph";
    let (a, _a_fixture) = start_publisher_with(|state_path, fixture| {
        plant_bundle(
            state_path,
            fixture,
            NEEDY,
            "name: needs-graph\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds:\n- graph\n",
        )
    })
    .await;
    let (b, _b_fixture) = start_puller().await;
    let shared = publish_named(&a, NEEDY, &an_hour_from_now());

    assert_refused(
        &pull(&b, &shared.url, &shared),
        &["missing_kind", "`graph`"],
    );
    assert_nothing_staged_named(&b, NEEDY);
}

/// Bytes the publisher has reserved for reads in its served-bytes journal: every
/// `/published` answer and every blob it serves reserves its size first.
fn served_bytes(publisher: &DaemonHarness) -> u64 {
    std::fs::read_to_string(ryeos_engine::trust::served_ledger_path(
        &publisher.state_path,
    ))
    .unwrap_or_default()
    .lines()
    .filter_map(|line| line.split(' ').nth(1)?.parse::<u64>().ok())
    .sum()
}

/// Plant `name` with `manifest_body` and one signed knowledge item of
/// `PAYLOAD_BYTES`, so a pull that fetched the payload would show it in the
/// publisher's served bytes.
fn plant_bundle_with_payload(
    state_path: &Path,
    fixture: &FastFixture,
    name: &str,
    manifest_body: &str,
) -> anyhow::Result<()> {
    let root = build_bundle(state_path, fixture, name, manifest_body)?;
    let item = root
        .join(".ryeos/knowledge")
        .join(name)
        .join("payload.md");
    std::fs::create_dir_all(item.parent().expect("the item has a directory"))?;
    let body = format!("# Payload\n\n{}\n", "x".repeat(PAYLOAD_BYTES));
    std::fs::write(
        &item,
        lillux::signature::sign_content_at(
            &body,
            &fixture.publisher,
            "<!--",
            Some("-->"),
            FAST_FIXTURE_TIME,
        ),
    )?;
    set_fixture_bundle_modes(&root)?;
    register_built_bundle(state_path, fixture, name, &root)
}

const PAYLOAD_BYTES: usize = 64 * 1024;

/// The pulling node has core and knowledge (whose kind schema is 1.0.0). A
/// bundle needing a kind it lacks, and a bundle needing `knowledge@^99`, are
/// each refused when the bundle manifest is read: the publisher serves fewer
/// bytes for the whole pull than the payload alone, so no payload object was
/// fetched, and nothing is staged.
#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_of_a_bundle_whose_kind_requirement_this_node_cannot_meet_fetches_no_payload() {
    const MISSING: &str = "needs-graph-payload";
    const TOO_NEW: &str = "needs-knowledge-99";
    let (a, _a_fixture) = start_publisher_with(|state_path, fixture| {
        plant_bundle_with_payload(
            state_path,
            fixture,
            MISSING,
            "name: needs-graph-payload\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds:\n- knowledge\nuses_kinds:\n- graph\n",
        )?;
        plant_bundle_with_payload(
            state_path,
            fixture,
            TOO_NEW,
            "name: needs-knowledge-99\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds:\n- knowledge@^99\n",
        )
    })
    .await;
    let (b, _b_fixture) = start_puller().await;

    for (bundle, refusal) in [
        (MISSING, vec!["missing_kind", "`graph`"]),
        (
            TOO_NEW,
            vec![
                "kind_version_unsatisfiable",
                "kind `knowledge` ^99",
                "version 1.0.0",
            ],
        ),
    ] {
        let shared = publish_named(&a, bundle, &an_hour_from_now());
        let before = served_bytes(&a);
        assert_refused(&pull(&b, &shared.url, &shared), &refusal);
        let served = served_bytes(&a) - before;
        assert!(
            served > 0 && served < PAYLOAD_BYTES as u64,
            "{bundle}: the publisher served {served} bytes for a refused pull; the payload alone is {PAYLOAD_BYTES}"
        );
        assert_nothing_staged_named(&b, bundle);
    }
}

/// A bundle requiring a version of an installed bundle that this node does
/// not have is refused before any other blob, naming the installed version.
#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_of_a_bundle_whose_required_version_is_not_installed_is_refused_and_stages_nothing()
 {
    const NEEDY: &str = "needs-new-knowledge";
    let (a, _a_fixture) = start_publisher_with(|state_path, fixture| {
        plant_bundle(
            state_path,
            fixture,
            NEEDY,
            "name: needs-new-knowledge\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nrequires_bundles:\n- name: knowledge\n  version: ^99\n",
        )
    })
    .await;
    let (b, _b_fixture) = start_puller().await;
    let shared = publish_named(&a, NEEDY, &an_hour_from_now());

    assert_refused(
        &pull(&b, &shared.url, &shared),
        &["dependency_unsatisfiable", "`knowledge` ^99", "0.5.0"],
    );
    assert_nothing_staged_named(&b, NEEDY);
}

/// An operator pins the publisher as a registry with `ryeos registry add`,
/// which queues the signed request; the next start applies it; then
/// `ryeos pull <bundle>@<version>` stages the bundle the registry's signed
/// index names, through the same pull a link takes.
#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_by_name_through_a_registry_stages_the_bundle() {
    const REGISTRY: &str = "pull-pub";
    let (a, _a_fixture) = start_publisher().await;
    let (mut b, _b_fixture) = start_puller().await;
    let shared = publish(&a, &an_hour_from_now());
    let by_name = format!("{BUNDLE}@{}", shared.version);
    let pin = b
        .state_path
        .join(".ryeos/node/registries")
        .join(format!("{REGISTRY}.yaml"));

    let queued = succeeded(
        &ryeos(
            &b,
            &[
                "registry",
                "add",
                REGISTRY,
                &format!("http://{}", a.bind),
                "--node",
                &shared.node,
            ],
        ),
        "ryeos registry add",
    );
    assert_eq!(field(&queued, "status"), "queued", "{queued:#}");
    assert_eq!(
        field(&queued, "operation"),
        "node.registry.pin",
        "{queued:#}"
    );
    // Nothing is pinned until the node's next start applies the request.
    assert!(!pin.exists(), "the pin was written before the start");
    assert_refused(
        &ryeos(&b, &["pull", &by_name, "--from", REGISTRY]),
        &["registry_not_pinned"],
    );
    assert_nothing_staged(&b);

    b.stop_gracefully().await.expect("stop the pulling node");
    b.respawn_with(|_| {})
        .await
        .expect("the pulling node boots");
    assert!(pin.is_file(), "the start did not apply the registry pin");

    // A bare name is refused: a version is always required.
    assert_refused(
        &ryeos(&b, &["pull", BUNDLE]),
        &["publication_request_form_invalid"],
    );
    assert_nothing_staged(&b);

    // `--from` may be left out: this node pins exactly one registry.
    let answer = succeeded(&ryeos(&b, &["pull", &by_name]), "ryeos pull by name");
    assert_eq!(field(&answer, "registry"), REGISTRY, "{answer:#}");
    let plan = field(&answer, "plan").as_array().expect("the plan");
    assert_eq!(plan.len(), 1, "{answer:#}");
    assert_eq!(plan[0]["name"], BUNDLE, "{answer:#}");
    let stages = field(&answer, "stages").as_array().expect("the stages");
    assert_eq!(stages.len(), 1, "{answer:#}");
    let staged = &stages[0];
    assert_eq!(field(staged, "status"), "staged", "{staged:#}");
    assert_eq!(field(staged, "installed"), false, "{staged:#}");
    assert_eq!(field(staged, "registry"), REGISTRY, "{staged:#}");
    assert_eq!(field(staged, "record_hash"), shared.expect.as_str());
    assert_eq!(field(staged, "index_entry_id"), shared.id.as_str());
    assert!(field(staged, "index_sequence").is_u64(), "{staged:#}");
}

const CHAIN: [&str; 3] = ["chain-base", "chain-mid", "chain-top"];

/// Three bundles in a chain on the publisher, each requiring the one before,
/// and a puller pinning it as a registry. `ryeos pull` of the top one by name
/// plans all three before fetching, dependencies first, and stages each.
/// Returns the puller (the publisher must outlive it) and one
/// `<name>:<tree digest>:<record hash>` per stage, in plan order.
async fn a_chain_pulled_by_name() -> (DaemonHarness, DaemonHarness, Vec<String>) {
    const REGISTRY: &str = "pull-pub";
    let (a, _a_fixture) = start_publisher_with(|state_path, fixture| {
        plant_bundle(
            state_path,
            fixture,
            CHAIN[0],
            "name: chain-base\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\n",
        )?;
        plant_bundle(
            state_path,
            fixture,
            CHAIN[1],
            "name: chain-mid\nversion: 1.2.0\nprovides_kinds: []\nrequires_kinds: []\nrequires_bundles:\n- name: chain-base\n  version: ^1\n",
        )?;
        plant_bundle(
            state_path,
            fixture,
            CHAIN[2],
            "name: chain-top\nversion: 2.0.0\nprovides_kinds: []\nrequires_kinds: []\nrequires_bundles:\n- name: chain-mid\n  version: ^1\n",
        )
    })
    .await;
    let (mut b, _b_fixture) = start_puller().await;
    let published: Vec<Shared> = CHAIN
        .iter()
        .map(|name| publish_named(&a, name, &an_hour_from_now()))
        .collect();

    succeeded(
        &ryeos(
            &b,
            &[
                "registry",
                "add",
                REGISTRY,
                &format!("http://{}", a.bind),
                "--node",
                &published[0].node,
            ],
        ),
        "ryeos registry add",
    );
    b.stop_gracefully().await.expect("stop the pulling node");
    b.respawn_with(|_| {})
        .await
        .expect("the pulling node boots");

    let top = format!("{}@{}", CHAIN[2], published[2].version);
    let answer = succeeded(&ryeos(&b, &["pull", &top]), "ryeos pull of the chain's top");
    let plan: Vec<&str> = field(&answer, "plan")
        .as_array()
        .expect("the plan")
        .iter()
        .map(|entry| entry["name"].as_str().expect("a planned name"))
        .collect();
    assert_eq!(plan, CHAIN, "{answer:#}");
    assert!(
        field(&answer, "met_by_installed")
            .as_array()
            .expect("met_by_installed")
            .is_empty(),
        "{answer:#}"
    );
    let stages = field(&answer, "stages").as_array().expect("the stages");
    assert_eq!(stages.len(), CHAIN.len(), "{answer:#}");
    let mut stage_flags = Vec::new();
    for (stage, (name, shared)) in stages.iter().zip(CHAIN.iter().zip(&published)) {
        assert_eq!(stage["bundle_name"], *name, "{answer:#}");
        assert_eq!(stage["status"], "staged", "{answer:#}");
        assert_eq!(stage["record_hash"], shared.expect.as_str(), "{answer:#}");
        let digest = stage["tree_digest"].as_str().expect("a tree digest");
        stage_flags.push(format!("{name}:{digest}:{}", shared.expect));
    }
    for name in CHAIN {
        assert!(
            !ryeos_node_runtime::bundle_store::is_registered(&b.state_path, name),
            "a staged pull put `{name}` in the bundle root"
        );
    }
    (a, b, stage_flags)
}

/// `ryeos node bundle-staging apply-plan` queues the signed plan, and the
/// next start installs the three in that order.
#[tokio::test(flavor = "multi_thread")]
async fn ryeos_pull_by_name_stages_a_chain_and_apply_plan_installs_it_in_order() {
    let (_a, mut b, stage_flags) = a_chain_pulled_by_name().await;
    let mut args = vec!["node", "bundle-staging", "apply-plan"];
    for flag in &stage_flags {
        args.push("--stage");
        args.push(flag);
    }
    let queued = succeeded(&ryeos(&b, &args), "ryeos node bundle-staging apply-plan");
    assert_eq!(field(&queued, "status"), "queued", "{queued:#}");
    assert_eq!(
        field(&queued, "operation"),
        "node.bundle.apply-staged-plan",
        "{queued:#}"
    );
    b.stop_gracefully().await.expect("stop the pulling node");
    b.respawn_with(|_| {})
        .await
        .expect("the pulling node boots and applies the plan");

    let (status, listed) = b
        .post_execute("service:bundle/list", ".", json!({}))
        .await
        .expect("post /execute");
    assert_eq!(status.as_u16(), 200, "{listed:#}");
    let installed = listed["result"]["bundles"].as_array().expect("bundles");
    let staged = listed["result"]["staged"].as_array().expect("staged");
    for name in CHAIN {
        assert!(
            installed.iter().any(|entry| entry["name"] == name),
            "`{name}` is not installed: {listed:#}"
        );
        assert!(
            !staged.iter().any(|entry| entry["name"] == name),
            "`{name}` is still staged: {listed:#}"
        );
    }
}

/// The top stage applied alone, without the stages its plan put before it, is
/// refused at the start: its required bundle is not installed, and nothing
/// is installed.
#[tokio::test(flavor = "multi_thread")]
async fn the_top_of_a_chain_applied_alone_is_refused_and_installs_nothing() {
    let (_a, mut b, stage_flags) = a_chain_pulled_by_name().await;
    let digest = stage_flags[2].split(':').nth(1).expect("the top's digest");
    let queued = succeeded(
        &ryeos(
            &b,
            &[
                "node",
                "bundle-staging",
                "apply",
                "--name",
                CHAIN[2],
                "--digest",
                digest,
            ],
        ),
        "ryeos node bundle-staging apply",
    );
    let request = field(&queued, "request_digest")
        .as_str()
        .expect("the request digest")
        .to_owned();
    b.stop_gracefully().await.expect("stop the pulling node");
    b.respawn_with(|_| {})
        .await
        .expect("the pulling node boots without the bundle");

    let status = succeeded(
        &ryeos(&b, &["node", "offline-operation", "list"]),
        "ryeos node offline-operation list",
    );
    let receipt = field(&status, "receipts")
        .as_array()
        .expect("receipts")
        .iter()
        .find(|receipt| receipt["request_digest"] == request.as_str())
        .unwrap_or_else(|| panic!("no receipt for {request}: {status:#}"))
        .clone();
    assert_eq!(receipt["outcome"], "refused", "{receipt:#}");
    assert_eq!(receipt["code"], "lane_refused", "{receipt:#}");

    let (status, listed) = b
        .post_execute("service:bundle/list", ".", json!({}))
        .await
        .expect("post /execute");
    assert_eq!(status.as_u16(), 200, "{listed:#}");
    let installed = listed["result"]["bundles"].as_array().expect("bundles");
    for name in CHAIN {
        assert!(
            !installed.iter().any(|entry| entry["name"] == name),
            "`{name}` was installed: {listed:#}"
        );
    }
    assert!(
        !b.state_path
            .join(".ryeos/node/bundles/chain-top.yaml")
            .exists(),
        "the refused apply registered the bundle"
    );
}

/// A registry in front of a real publishing node, for these tests only. It
/// forwards every GET to the publisher unchanged, records each path, and
/// answers `/published/index` with the publisher's index after `alter` has
/// edited it and the publisher's node key has signed it again, so the edited
/// index verifies under the key the puller pins.
struct AlteringRegistry {
    upstream: String,
    client: reqwest::Client,
    node: SigningKey,
    alter: Box<dyn Fn(&mut ryeos_engine::trust::ServedIndex) + Send + Sync>,
    requested: std::sync::Mutex<Vec<String>>,
}

impl AlteringRegistry {
    /// Start the registry on a loopback port; returns its address and the
    /// handle that reads the recorded request paths.
    async fn start<F>(
        a: &DaemonHarness,
        node: SigningKey,
        alter: F,
    ) -> (std::net::SocketAddr, std::sync::Arc<Self>)
    where
        F: Fn(&mut ryeos_engine::trust::ServedIndex) + Send + Sync + 'static,
    {
        let registry = std::sync::Arc::new(Self {
            upstream: format!("http://{}", a.bind),
            client: reqwest::Client::new(),
            node,
            alter: Box::new(alter),
            requested: std::sync::Mutex::new(Vec::new()),
        });
        let app = axum::Router::new()
            .fallback(Self::forward)
            .with_state(registry.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the registry");
        let addr = listener.local_addr().expect("registry address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve the registry");
        });
        (addr, registry)
    }

    async fn forward(
        axum::extract::State(registry): axum::extract::State<std::sync::Arc<Self>>,
        uri: axum::http::Uri,
    ) -> axum::response::Response {
        use axum::http::{StatusCode, header::CONTENT_TYPE};
        let path = uri.path().to_owned();
        registry.requested.lock().unwrap().push(path.clone());
        let answered = registry
            .client
            .get(format!("{}{path}", registry.upstream))
            .send()
            .await
            .expect("forward to the publisher");
        let status = StatusCode::from_u16(answered.status().as_u16()).expect("a status");
        let content_type = answered
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let mut body = answered
            .bytes()
            .await
            .expect("the publisher's body")
            .to_vec();
        if path == "/published/index" && status == StatusCode::OK {
            let mut index: ryeos_engine::trust::ServedIndex =
                serde_json::from_slice(&body).expect("the publisher's index parses");
            (registry.alter)(&mut index);
            let resigned = ryeos_engine::trust::ServedIndex::sign(index.body, &registry.node)
                .expect("sign the altered index");
            body = serde_json::to_vec(&resigned).expect("encode the altered index");
        }
        axum::response::Response::builder()
            .status(status)
            .header(CONTENT_TYPE, content_type)
            .body(axum::body::Body::from(body))
            .expect("build the registry's answer")
    }

    fn blob_paths(&self) -> Vec<String> {
        self.requested
            .lock()
            .unwrap()
            .iter()
            .filter(|path| path.contains("/blob/"))
            .cloned()
            .collect()
    }
}

/// Publish `ryeos-docs`, pin an altering registry in front of the publisher on
/// a fresh puller, and pull `ryeos-docs@<version>` by name through it. Returns
/// the puller, the registry handle, the pull's output and the hash of the
/// bundle manifest's blob in the publication.
async fn pull_through_altering_registry<F>(
    alter: F,
) -> (
    DaemonHarness,
    DaemonHarness,
    std::sync::Arc<AlteringRegistry>,
    Output,
    String,
)
where
    F: Fn(&mut ryeos_engine::trust::ServedIndex) + Send + Sync + 'static,
{
    const REGISTRY: &str = "altered-pub";
    let (a, a_fixture) = start_publisher().await;
    let (mut b, _b_fixture) = start_puller().await;
    let shared = publish(&a, &an_hour_from_now());
    let described: Value = reqwest::get(format!("http://{}/published/{}", a.bind, shared.id))
        .await
        .expect("GET the publication")
        .json()
        .await
        .expect("the publication answer is JSON");
    let manifest_blob = described["manifest"]["entries"]
        .as_array()
        .expect("the manifest's entries")
        .iter()
        .find(|entry| entry["path"] == ".ryeos/manifest.yaml")
        .and_then(|entry| entry["hash"].as_str())
        .expect("the publication lists the bundle manifest")
        .to_owned();

    let (addr, registry) = AlteringRegistry::start(&a, a_fixture.node.clone(), alter).await;
    succeeded(
        &ryeos(
            &b,
            &[
                "registry",
                "add",
                REGISTRY,
                &format!("http://{addr}"),
                "--node",
                &shared.node,
            ],
        ),
        "ryeos registry add",
    );
    b.stop_gracefully().await.expect("stop the pulling node");
    b.respawn_with(|_| {})
        .await
        .expect("the pulling node boots");

    let output = ryeos(
        &b,
        &[
            "pull",
            &format!("{BUNDLE}@{}", shared.version),
            "--from",
            REGISTRY,
        ],
    );
    (a, b, registry, output, manifest_blob)
}

/// Nothing of the bundle is staged: no stage directory, no listed stage.
fn assert_no_stage_for_bundle(b: &DaemonHarness) {
    assert_nothing_staged(b);
    let listed = succeeded(&ryeos(b, &["bundle", "list"]), "ryeos bundle list");
    assert!(
        !field(&listed, "staged")
            .as_array()
            .into_iter()
            .flatten()
            .any(|entry| entry["name"] == BUNDLE),
        "a refused pull left a listed stage: {listed:#}"
    );
}

/// The index entry's `not_after` differs from the verified record's, so the
/// pull is refused when the record is checked, before the manifest blob or
/// any other blob is requested.
#[tokio::test(flavor = "multi_thread")]
async fn a_registry_whose_index_entry_differs_from_the_record_is_refused_before_any_blob() {
    let (_a, b, registry, output, _manifest_blob) = pull_through_altering_registry(|index| {
        let entry = index
            .body
            .entries
            .iter_mut()
            .find(|entry| entry.name == BUNDLE)
            .expect("the index lists the bundle");
        let secs =
            lillux::time::unix_secs_from_iso8601(&entry.not_after).expect("the entry's not_after");
        entry.not_after = instant(secs - 60);
    })
    .await;

    assert_refused(&output, &["index_entry_differs_from_manifest", "not_after"]);
    assert_no_stage_for_bundle(&b);
    let blobs = registry.blob_paths();
    assert!(
        blobs.is_empty(),
        "a blob was requested after the index entry differed from the record: {blobs:?}"
    );
}

/// The index entry names a requirement the bundle's own manifest does not
/// carry. The record and publication agree with the entry, so the pull reads
/// the one manifest blob, finds the difference, and requests no payload blob.
#[tokio::test(flavor = "multi_thread")]
async fn a_registry_whose_index_entry_differs_from_the_manifest_is_refused_before_any_payload() {
    let (_a, b, registry, output, manifest_blob) = pull_through_altering_registry(|index| {
        let entry = index
            .body
            .entries
            .iter_mut()
            .find(|entry| entry.name == BUNDLE)
            .expect("the index lists the bundle");
        entry.requires = vec![ryeos_engine::bundle_requirement::BundleRequirement {
            name: "knowledge".to_owned(),
            version: "^0.5".to_owned(),
        }];
    })
    .await;

    assert_refused(&output, &["index_entry_differs_from_manifest", "requires"]);
    assert_no_stage_for_bundle(&b);
    let blobs = registry.blob_paths();
    assert_eq!(
        blobs.len(),
        1,
        "only the manifest blob may be read: {blobs:?}"
    );
    assert!(
        blobs[0].ends_with(&format!("/blob/{manifest_blob}")),
        "the one blob read is not the bundle manifest's: {blobs:?}"
    );
}

const UPDATED: &str = "upd-demo";

fn updated_manifest(version: &str) -> String {
    format!("name: {UPDATED}\nversion: {version}\nprovides_kinds: []\nrequires_kinds: []\n")
}

/// Replace the publisher's installed copy of `UPDATED` with one whose manifest
/// declares `version`, signed by the fixture publisher, so the next
/// `ryeos publish` offers that version.
fn bump_published_bundle(a: &DaemonHarness, fixture: &FastFixture, version: &str) {
    common::fast_fixture::edit_registered_bundle(&a.state_path, UPDATED, fixture, |root| {
        std::fs::write(
            root.join(".ryeos/manifest.yaml"),
            lillux::signature::sign_content_at(
                &updated_manifest(version),
                &fixture.publisher,
                "#",
                None,
                FAST_FIXTURE_TIME,
            ),
        )?;
        set_fixture_bundle_modes(root)
    })
    .expect("rewrite the published bundle's manifest");
}

async fn restart(b: &mut DaemonHarness) {
    b.stop_gracefully().await.expect("stop the pulling node");
    b.respawn_with(|_| {})
        .await
        .expect("the pulling node boots and applies what was queued");
}

/// Stage names left in the pulling node's staging area.
fn staged_digests(b: &DaemonHarness) -> Vec<String> {
    std::fs::read_dir(b.state_path.join(".ryeos/state/bundle-staging"))
        .map(|read| {
            read.map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// The installed bundle's registration, as the node wrote it, and its tree's
/// own manifest: what a start applied.
fn installed_state(b: &DaemonHarness) -> (String, String) {
    (
        std::fs::read_to_string(
            b.state_path
                .join(".ryeos/node/bundles")
                .join(format!("{UPDATED}.yaml")),
        )
        .expect("the bundle's registration"),
        std::fs::read_to_string(
            ryeos_node_runtime::bundle_store::installed_bundle_root(&b.state_path, UPDATED)
                .unwrap()
                .join(".ryeos/manifest.yaml"),
        )
        .expect("the installed manifest"),
    )
}

/// The marker and tree say `version` from the record `expect`.
fn assert_installed_as(b: &DaemonHarness, version: &str, expect: &str) {
    let (registration, manifest) = installed_state(b);
    assert!(
        registration.contains(expect),
        "the marker does not hold record {expect}: {registration}"
    );
    assert!(
        registration.contains(&format!("bundle_version: {version}"))
            || registration.contains(&format!("bundle_version: '{version}'")),
        "the marker does not say version {version}: {registration}"
    );
    assert!(
        manifest.contains(&format!("version: {version}")),
        "the installed tree is not {version}: {manifest}"
    );
}

/// The `<name>:<tree digest>:<record hash>` stage of a pull's one stage.
fn stage_of(answer: &Value, expect: &str) -> String {
    let stages = field(answer, "stages").as_array().expect("the stages");
    assert_eq!(stages.len(), 1, "{answer:#}");
    let digest = stages[0]["tree_digest"].as_str().expect("a tree digest");
    format!("{UPDATED}:{digest}:{expect}")
}

/// Pull 1.0.0 and 1.1.0 of one bundle by name. An installed name is refused
/// without `--replace`; with it the 1.1.0 stage is an update, applied by a
/// signed apply-plan stage with replace at the next start, which rewrites the
/// marker. A `--replace` pull of 1.0.0 is then refused as a rollback, and
/// staged and applied only with `--allow-rollback` stated on the stage too.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_replaces_a_pulled_bundle_in_place_and_refuses_a_rollback() {
    const REGISTRY: &str = "pull-pub";
    let (mut a, a_fixture) = start_publisher_with(|state_path, fixture| {
        plant_bundle(state_path, fixture, UPDATED, &updated_manifest("1.0.0"))
    })
    .await;
    let (mut b, _b_fixture) = start_puller().await;
    let first = publish_named(&a, UPDATED, &an_hour_from_now());
    assert_eq!(first.version, "1.0.0");

    succeeded(
        &ryeos(
            &b,
            &[
                "registry",
                "add",
                REGISTRY,
                &format!("http://{}", a.bind),
                "--node",
                &first.node,
            ],
        ),
        "ryeos registry add",
    );
    restart(&mut b).await;

    // Pull 1.0.0 and apply it as a first install.
    let one = succeeded(
        &ryeos(&b, &["pull", &format!("{UPDATED}@1.0.0")]),
        "ryeos pull 1.0.0",
    );
    let stage = stage_of(&one, &first.expect);
    succeeded(
        &ryeos(
            &b,
            &["node", "bundle-staging", "apply-plan", "--stage", &stage],
        ),
        "ryeos node bundle-staging apply-plan",
    );
    restart(&mut b).await;
    assert_installed_as(&b, "1.0.0", &first.expect);
    assert!(
        staged_digests(&b).is_empty(),
        "the first apply left a stage"
    );

    // The publisher offers 1.1.0. A running node's registered bundle never
    // changes under it, so the publisher's copy is rewritten while it is
    // stopped and the next start reads it; 1.0.0's publication stays frozen.
    a.stop_gracefully().await.expect("stop the publishing node");
    bump_published_bundle(&a, &a_fixture, "1.1.0");
    a.respawn_with(|_| {})
        .await
        .expect("the publishing node boots with 1.1.0");
    let second = publish_named(&a, UPDATED, &an_hour_from_now());
    assert_eq!(second.version, "1.1.0");

    // An installed name is still refused without `--replace`.
    assert_refused(
        &ryeos(&b, &["pull", &format!("{UPDATED}@1.1.0")]),
        &["bundle_already_installed"],
    );
    assert!(staged_digests(&b).is_empty());
    // `allow_rollback` is only an update's.
    assert_refused(
        &ryeos(
            &b,
            &[
                "pull",
                &format!("{UPDATED}@1.1.0"),
                "--allow-rollback",
                "true",
            ],
        ),
        &["publication_request_form_invalid"],
    );

    // With `--replace` the pull stages an update and changes nothing installed.
    let two = succeeded(
        &ryeos(
            &b,
            &["pull", &format!("{UPDATED}@1.1.0"), "--replace", "true"],
        ),
        "ryeos pull 1.1.0 --replace",
    );
    let staged = &field(&two, "stages").as_array().expect("the stages")[0];
    assert_eq!(field(staged, "status"), "staged", "{two:#}");
    assert_eq!(staged["update"]["from_version"], "1.0.0", "{two:#}");
    assert_eq!(staged["update"]["to_version"], "1.1.0", "{two:#}");
    let receipt = staged["receipt"].as_str().expect("a receipt");
    assert!(
        receipt.contains("from 1.0.0 to 1.1.0")
            && receipt.contains("signed apply-plan stage with replace"),
        "{receipt}"
    );
    assert_installed_as(&b, "1.0.0", &first.expect);
    let stage = stage_of(&two, &second.expect);

    // The update takes effect only through a signed stage that states replace.
    succeeded(
        &ryeos(
            &b,
            &[
                "node",
                "bundle-staging",
                "apply-plan",
                "--stage",
                &stage,
                "--replace",
                UPDATED,
            ],
        ),
        "ryeos node bundle-staging apply-plan --replace",
    );
    restart(&mut b).await;
    assert_installed_as(&b, "1.1.0", &second.expect);
    assert!(staged_digests(&b).is_empty(), "the update left a stage");

    // 1.0.0 does not order above 1.1.0: refused before anything is fetched.
    assert_refused(
        &ryeos(
            &b,
            &["pull", &format!("{UPDATED}@1.0.0"), "--replace", "true"],
        ),
        &["update_rollback_refused"],
    );
    assert!(staged_digests(&b).is_empty(), "a refused update staged");
    assert_installed_as(&b, "1.1.0", &second.expect);

    // The installed record again is already current, and stages nothing.
    let current = succeeded(
        &ryeos(
            &b,
            &["pull", &format!("{UPDATED}@1.1.0"), "--replace", "true"],
        ),
        "ryeos pull 1.1.0 --replace again",
    );
    assert_eq!(field(&current, "update")["status"], "already_current");
    assert!(
        field(&current, "stages")
            .as_array()
            .expect("the stages")
            .is_empty(),
        "{current:#}"
    );
    assert!(staged_digests(&b).is_empty());

    // With `--allow-rollback` the pull stages 1.0.0; the stage must state it too.
    let back = succeeded(
        &ryeos(
            &b,
            &[
                "pull",
                &format!("{UPDATED}@1.0.0"),
                "--replace",
                "true",
                "--allow-rollback",
                "true",
            ],
        ),
        "ryeos pull 1.0.0 --replace --allow-rollback",
    );
    let stage = stage_of(&back, &first.expect);
    assert_refused(
        &ryeos(
            &b,
            &[
                "node",
                "bundle-staging",
                "apply-plan",
                "--stage",
                &stage,
                "--allow-rollback",
                UPDATED,
            ],
        ),
        &["--replace"],
    );
    succeeded(
        &ryeos(
            &b,
            &[
                "node",
                "bundle-staging",
                "apply-plan",
                "--stage",
                &stage,
                "--replace",
                UPDATED,
                "--allow-rollback",
                UPDATED,
            ],
        ),
        "ryeos node bundle-staging apply-plan --replace --allow-rollback",
    );
    restart(&mut b).await;
    assert_installed_as(&b, "1.0.0", &first.expect);
}
