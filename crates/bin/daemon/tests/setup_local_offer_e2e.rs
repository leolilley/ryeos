//! End to end through the CLI: `ryeos setup local` runs a confirmed plan for
//! a test-support setup offer, step by step, on a real node.
//!
//! Node A publishes a small bundle carrying an activation config, the config
//! item that consumes its content, and a provider record. Node B pins node A
//! as a registry and carries a test-support offer naming that bundle and its
//! one archive. The archive is a real gzip tar served over TLS from a
//! loopback listener, under the loopback test certificate a test-support
//! build's archive downloads trust; its digest, byte bound and tree digest
//! are the real ones.
//!
//! Until node B's operator lifts the publication lane for the bundle, setup
//! refuses the offer, names the lane entry that would admit it, and fetches
//! nothing. Once the lift is signed and the node starts under it, the plan
//! alone does nothing, a wrong digest is refused and does nothing,
//! and the confirmed plan then pulls the bundle by name and version through
//! the registry, queues its apply, restarts the node so the apply runs, runs
//! the activation job to completion and only then writes the route for
//! `general`. No worker answers on that route here; running a directive on it
//! is not part of this test.

use ryeosd::test_support as common;

use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, authorize_fixture_bundle, register_workflow_bundles,
    set_fixture_bundle_modes,
};
use lillux::crypto::SigningKey;
use serde_json::Value;

/// The bundle node A publishes and the offer names.
const FIXTURE: &str = "setup-local-fixture";
const FIXTURE_VERSION: &str = "1.0.0";
/// The bundle on node B that carries the offer.
const OFFER_BUNDLE: &str = "setup-local-offer";
/// The offer's id: its record's file name.
const OFFER_ID: &str = "setup-local-fixture";
const ACTIVATION_REF: &str = "config:ryeos-runtime/setup-local-fixture-activation";
const REGISTRY: &str = "setup-pub";
/// The one file the activated tree holds.
const HELLO: &[u8] = b"activated over loopback\n";
/// The byte bound the activation config and the offer both state.
const MAX_ARCHIVE_BYTES: u64 = 65_536;

fn ryeos(h: &DaemonHarness, args: &[&str]) -> Output {
    // The node is named by RYEOS_APP_ROOT alone. A node the CLI starts again
    // inherits this environment, so it carries the harness's stack size and
    // host name.
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .arg("--json")
        .env("RYEOS_APP_ROOT", &h.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", h.user_space.path())
        .env("HOSTNAME", "testhost")
        .env(
            "RUST_MIN_STACK",
            std::env::var_os("RUST_MIN_STACK").unwrap_or_else(|| "4194304".into()),
        )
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

fn assert_refused(output: &Output, codes: &[&str]) {
    assert!(
        !output.status.success(),
        "expected a refusal: {}",
        printed(output)
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for code in codes {
        assert!(text.contains(code), "{code} missing: {}", printed(output));
    }
}

fn nothing_staged_or_installed(b: &DaemonHarness) {
    let staging = b.state_path.join(".ryeos/state/bundle-staging");
    let stages: Vec<String> = std::fs::read_dir(&staging)
        .map(|read| {
            read.map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    assert!(stages.is_empty(), "something was staged: {stages:?}");
    assert!(
        !b.state_path
            .join(".ryeos/node/bundles")
            .join(format!("{FIXTURE}.yaml"))
            .exists(),
        "the fixture bundle was registered"
    );
}

fn route_path(b: &DaemonHarness) -> std::path::PathBuf {
    b.state_path
        .join(".ryeos/config/ryeos-runtime/model_routing.yaml")
}

// ── The archive and its loopback TLS server ────────────────────────

/// The archive's bytes, its sha256, and the manifest digest of the tree it
/// activates into.
struct Archive {
    bytes: Vec<u8>,
    sha256: String,
    tree_digest: String,
}

fn fixture_archive() -> Archive {
    let bytes = ryeos_api::test_support::tar_gz(
        &["fixture-v1/"],
        &[("fixture-v1/hello.txt", HELLO, 0o644)],
    )
    .expect("build the archive");
    assert!(bytes.len() as u64 <= MAX_ARCHIVE_BYTES);
    // The tree the whole-archive-tree component materializes: the prefix is
    // removed, and a regular file that is not executable is kept at 0644.
    let manifest = ryeos_state::objects::ExternalContentManifestObject {
        schema: ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA.to_owned(),
        kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.to_owned(),
        entries: vec![ryeos_state::objects::ExternalContentManifestEntry {
            path: "hello.txt".to_owned(),
            kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
            mode: Some(0o644),
            blob_hash: Some(lillux::sha256_hex(HELLO)),
            size: Some(HELLO.len() as u64),
            target: None,
        }],
        entry_count: 1,
        total_bytes: HELLO.len() as u64,
    };
    manifest.validate().expect("a valid tree manifest");
    let tree_digest = lillux::sha256_hex(
        lillux::canonical_json(&serde_json::to_value(&manifest).unwrap())
            .unwrap()
            .as_bytes(),
    );
    Archive {
        sha256: lillux::sha256_hex(&bytes),
        bytes,
        tree_digest,
    }
}

/// Serves the archive at `/fixture.tar.gz` over TLS on 127.0.0.1 with the
/// loopback test server certificate, and counts the fetches.
struct ArchiveServer {
    port: u16,
    fetches: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ArchiveServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ArchiveServer {
    async fn start(body: Vec<u8>) -> Self {
        use base64::Engine as _;
        use ryeos_app::managed_external_content::loopback_test_tls;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let decode = |value: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(value)
                .expect("loopback test TLS material")
        };
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(decode(
                loopback_test_tls::SERVER_DER_BASE64,
            ))],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                decode(loopback_test_tls::SERVER_KEY_DER_BASE64),
            )),
        )
        .expect("loopback server identity");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the archive server");
        let port = listener.local_addr().expect("local address").port();
        let fetches = Arc::new(AtomicUsize::new(0));
        let counted = fetches.clone();
        let body = Arc::new(body);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let body = body.clone();
                let counted = counted.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut request = Vec::new();
                    let mut buffer = [0u8; 1024];
                    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                        match tls.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => request.extend_from_slice(&buffer[..read]),
                        }
                        if request.len() > 16 * 1024 {
                            return;
                        }
                    }
                    let found = request.starts_with(b"GET /fixture.tar.gz ");
                    let head = if found {
                        counted.fetch_add(1, Ordering::SeqCst);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/gzip\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    };
                    let _ = tls.write_all(head.as_bytes()).await;
                    if found {
                        let _ = tls.write_all(&body).await;
                    }
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self {
            port,
            fetches,
            task,
        }
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}/fixture.tar.gz", self.port)
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
}

// ── Planted bundles ────────────────────────────────────────────────

/// Install a bundle of signed files under the node's bundles and register
/// it, as the pull e2e's planted bundles are.
fn install_bundle(
    state_path: &Path,
    fixture: &FastFixture,
    name: &str,
    files: &[(&str, String)],
) -> anyhow::Result<()> {
    let root = state_path.join(".ryeos/bundles").join(name);
    for (relative, body) in files {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("a file under the bundle"))?;
        std::fs::write(
            &path,
            lillux::signature::sign_content_at(
                body,
                &fixture.publisher,
                "#",
                None,
                FAST_FIXTURE_TIME,
            ),
        )?;
    }
    set_fixture_bundle_modes(&root)?;
    let registrations = state_path.join(".ryeos/node/bundles");
    std::fs::create_dir_all(&registrations)?;
    std::fs::write(
        registrations.join(format!("{name}.yaml")),
        lillux::signature::sign_content_at(
            &format!("kind: node\npath: {}\n", root.canonicalize()?.display()),
            &fixture.node,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    authorize_fixture_bundle(state_path, name, &fixture.node)
}

fn manifest(name: &str) -> String {
    format!(
        "name: {name}\nversion: {FIXTURE_VERSION}\nprovides_kinds: []\nrequires_kinds:\n- config\nuses_kinds: []\n"
    )
}

/// The provider record the offered model routes to: the shipped CPU Qwen
/// record's protocol and setup data under this bundle's own worker ref. No
/// such worker exists here; nothing in this test runs it.
fn provider_record() -> anyhow::Result<String> {
    let shipped = std::fs::read_to_string(common::workspace_root().join(
        "bundles/local-inference/.ryeos/config/ryeos-runtime/model-providers/qwen3-0.6b-cpu-2048.yaml",
    ))?;
    let body = lillux::signature::strip_signature_lines(&shipped);
    anyhow::ensure!(body.contains("worker:local-inference/qwen3-0.6b-cpu-2048"));
    Ok(body.replace(
        "worker:local-inference/qwen3-0.6b-cpu-2048",
        &format!("worker:{FIXTURE}/none"),
    ))
}

/// The bundle node A publishes: the activation config, the config item whose
/// pinned tree it fills, and the provider record.
fn plant_fixture_bundle(
    state_path: &Path,
    fixture: &FastFixture,
    url: &str,
    archive: &Archive,
) -> anyhow::Result<()> {
    let activation = format!(
        r#"category: "ryeos-runtime"
schema: ryeos.external_content_activation.v3
consumer_ref: config:{FIXTURE}/content
sources:
  - id: fixture_archive
    url: "{url}"
    sha256: "{sha256}"
    maximum_compressed_bytes: {MAX_ARCHIVE_BYTES}
    maximum_expanded_bytes: {MAX_ARCHIVE_BYTES}
    maximum_entries: 4
    archive_format: tar_gzip
components:
  - id: fixture
    storage: content
    shape:
      kind: whole_archive_tree
      source: fixture_archive
      prefix: fixture-v1
      bounds:
        maximum_entries: 3
        maximum_depth: 2
        maximum_file_bytes: 1024
        maximum_total_bytes: 1024
"#,
        sha256 = archive.sha256,
    );
    let consumer = format!(
        r#"category: "{FIXTURE}"
external_content:
  - id: fixture
    kind: tree
    mode: pinned
    digest: "{tree}"
    metadata_hint: "setup-local-fixture-v1"
    mount_root: project
    mount: fixture
"#,
        tree = archive.tree_digest,
    );
    install_bundle(
        state_path,
        fixture,
        FIXTURE,
        &[
            (".ryeos/manifest.yaml", manifest(FIXTURE)),
            (
                ".ryeos/config/ryeos-runtime/setup-local-fixture-activation.yaml",
                activation,
            ),
            (".ryeos/config/setup-local-fixture/content.yaml", consumer),
            (
                ".ryeos/config/ryeos-runtime/model-providers/setup-local-fixture.yaml",
                provider_record()?,
            ),
        ],
    )
}

/// The test-support offer node B carries, naming node A's bundle and the one
/// archive its activation fetches.
fn plant_offer_bundle(
    state_path: &Path,
    fixture: &FastFixture,
    url: &str,
    archive: &Archive,
) -> anyhow::Result<()> {
    let offer = format!(
        r#"category: "ryeos-runtime/setup-offers"
schema: ryeos.setup_offer.v1
display_name: "Qwen3 0.6B CPU / nproc 2048"
test_support: true
bundle:
  name: {FIXTURE}
  version: "{FIXTURE_VERSION}"
  publisher_fingerprint: "{publisher}"
provider:
  id: {FIXTURE}
  model: qwen3-0.6b
  context_window: 2048
  signed_free: true
host_classes: [local, local_unconfined]
lane_lifts:
  kinds: [config]
  facets: []
activation:
  config_ref: "{ACTIVATION_REF}"
  archives:
    - id: fixture_archive
      url: "{url}"
      bytes: {MAX_ARCHIVE_BYTES}
      sha256: "{sha256}"
  redirect_hosts: []
"#,
        publisher = fixture.publisher_fp(),
        sha256 = archive.sha256,
    );
    let offer_path = format!(".ryeos/config/ryeos-runtime/setup-offers/{OFFER_ID}.yaml");
    install_bundle(
        state_path,
        fixture,
        OFFER_BUNDLE,
        &[
            (".ryeos/manifest.yaml", manifest(OFFER_BUNDLE)),
            (offer_path.as_str(), offer),
        ],
    )
}

/// Rewrite one of node B's signed policy members and re-sign it with the
/// node key before initialization is sealed, so the node loads it through the
/// real policy load.
fn rewrite_policy_member(
    state_path: &Path,
    fixture: &FastFixture,
    member: &str,
    edit: impl FnOnce(&mut Value) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let path = state_path
        .join(".ryeos/node/policies")
        .join(format!("{member}.yaml"));
    anyhow::ensure!(path.is_file(), "the profile wrote no {member} member");
    let source = std::fs::read_to_string(&path)?;
    let mut body: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(&source))?;
    edit(&mut body)?;
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&body)?,
            &fixture.node,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

/// What node B's operator states before setup runs: managed activation may
/// download from the loopback archive host.
fn admit_loopback_downloads(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    rewrite_policy_member(state_path, fixture, "external_content", |member| {
        member["managed_activation"]["limits"]["allowed_https_hosts"]
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("the member lists no activation hosts"))?
            .push(Value::from("127.0.0.1"));
        Ok(())
    })
}

/// The operator's lift: the publication lane admits the `config` kind for
/// the fixture bundle, whose activation config, content consumer and
/// provider record are config items the node loads. Written on the stopped
/// node and sealed again, as the offline policy-apply operation leaves it.
fn lift_the_fixture_in_the_lane(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    rewrite_policy_member(state_path, fixture, "publication_lane", |member| {
        let mut named = serde_json::Map::new();
        named.insert(
            FIXTURE.to_owned(),
            serde_json::json!({ "kinds": ["config"] }),
        );
        member["named_bundles"] = Value::Object(named);
        Ok(())
    })?;
    common::fast_fixture::seal_initialized_state(state_path)
}

#[tokio::test(flavor = "multi_thread")]
async fn setup_local_pulls_applies_and_activates_a_test_support_offer_before_routing() {
    let archive = fixture_archive();
    let server = ArchiveServer::start(archive.bytes.clone()).await;
    let url = server.url();

    let (a, _a_fixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            register_workflow_bundles(state_path, fixture)?;
            plant_fixture_bundle(state_path, fixture, &url, &archive)
        },
        |_| {},
    )
    .await
    .expect("start the publishing node");
    let (mut b, b_fixture) =
        DaemonHarness::start_fast_core_knowledge_with_node_and_user_keys_and_plant(
            SigningKey::from_bytes(&[0x71; 32]),
            SigningKey::from_bytes(&[0x72; 32]),
            |state_path, _, fixture| {
                admit_loopback_downloads(state_path, fixture)?;
                plant_offer_bundle(state_path, fixture, &url, &archive)
            },
        )
        .await
        .expect("start the node that runs setup");

    // Node A publishes the bundle; node B pins it as a registry, which the
    // next start applies.
    let not_after = lillux::time::iso8601_from_unix_secs(lillux::time::unix_secs_now() + 3600);
    let published = succeeded(
        &ryeos(&a, &["publish", FIXTURE, "--not-after", &not_after]),
        "ryeos publish",
    );
    assert_eq!(
        field(&published, "version").as_str(),
        Some(FIXTURE_VERSION),
        "{published:#}"
    );
    let node = field(&published, "share")["node"]
        .as_str()
        .unwrap_or_else(|| panic!("publish printed no node: {published:#}"))
        .to_owned();
    succeeded(
        &ryeos(
            &b,
            &[
                "registry",
                "add",
                REGISTRY,
                &format!("http://{}", a.bind),
                "--node",
                &node,
            ],
        ),
        "ryeos registry add",
    );
    b.stop_gracefully().await.expect("stop the setup node");
    b.respawn_with(|_| {})
        .await
        .expect("the setup node boots with the registry pinned");

    let route = route_path(&b);
    assert!(!route.exists(), "a route existed before setup");
    let high_water = ryeos_api::registry_pin::high_water_path(&b.state_path, REGISTRY)
        .expect("the registry's high-water path");

    // Before the operator lifts the lane for the bundle, setup refuses the
    // offer, names the entry, and asks nothing of the registry or the
    // archive host.
    let refused = ryeos(&b, &["setup", "local", OFFER_ID]);
    assert_refused(
        &refused,
        &[
            "setup_publication_lane_refuses",
            &format!("named_bundles.{FIXTURE} = {{ kinds: [config], facets: [] }}"),
        ],
    );
    nothing_staged_or_installed(&b);
    assert!(
        !high_water.exists(),
        "the refused setup read the registry's index"
    );
    assert_eq!(server.fetches(), 0, "the refused setup fetched the archive");
    assert!(!route.exists(), "the refused setup wrote a route");

    // The operator signs the lift and the node starts under it.
    b.stop_gracefully().await.expect("stop the setup node");
    lift_the_fixture_in_the_lane(&b.state_path, &b_fixture).expect("lift the lane");
    b.respawn_with(|_| {})
        .await
        .expect("the setup node boots under the lifted lane");

    // The plan alone does nothing.
    let planned = succeeded(&ryeos(&b, &["setup", "local", OFFER_ID]), "the plan");
    assert_eq!(planned["status"], "plan", "{planned:#}");
    let digest = planned["digest"]
        .as_str()
        .unwrap_or_else(|| panic!("the plan printed no digest: {planned:#}"))
        .to_owned();
    let lines = planned["lines"].to_string();
    for named in [
        format!("{FIXTURE}@{FIXTURE_VERSION}"),
        format!("registry `{REGISTRY}`"),
        url.clone(),
        archive.sha256.clone(),
        "restarts once".to_owned(),
    ] {
        assert!(
            lines.contains(&named),
            "the plan does not name {named}: {lines}"
        );
    }
    nothing_staged_or_installed(&b);
    assert!(!route.exists(), "the plan alone wrote a route");
    assert_eq!(server.fetches(), 0, "the plan alone fetched the archive");

    // A digest that is not the plan's is refused, and nothing is done.
    assert_refused(
        &ryeos(
            &b,
            &[
                "setup",
                "local",
                OFFER_ID,
                "--confirm-plan",
                &"0".repeat(64),
            ],
        ),
        &["setup_plan_digest_mismatch"],
    );
    nothing_staged_or_installed(&b);
    assert!(!route.exists(), "a refused confirm wrote a route");
    assert_eq!(server.fetches(), 0, "a refused confirm fetched the archive");

    // The confirmed plan runs every step, in order.
    let ran = ryeos(&b, &["setup", "local", OFFER_ID, "--confirm-plan", &digest]);
    let progress = String::from_utf8_lossy(&ran.stderr).into_owned();
    let done = succeeded(&ran, "setup local with the confirmed plan");
    assert_eq!(done["status"], "routed", "{done:#}");
    let mut last = 0;
    for step in [
        "setup: pulling ",
        "setup: queueing the signed apply",
        "setup: restarting the node to apply the bundle",
        "setup: activating the model",
        "setup: activation completed",
        "setup: saving the signed route",
    ] {
        let at = progress
            .find(step)
            .unwrap_or_else(|| panic!("no `{step}` step: {}", printed(&ran)));
        assert!(at >= last, "`{step}` ran out of order: {progress}");
        last = at;
    }

    // The restart applied the stage, the archive was fetched once, and the
    // route names the offered model.
    assert!(
        b.state_path
            .join(".ryeos/node/bundles")
            .join(format!("{FIXTURE}.yaml"))
            .is_file(),
        "the restart did not apply the staged bundle"
    );
    assert_eq!(
        server.fetches(),
        1,
        "the archive was not fetched exactly once"
    );
    let written = std::fs::read_to_string(&route).expect("the route exists after activation");
    let body = lillux::signature::strip_signature_lines(&written);
    let routing: Value = serde_yaml::from_str(&body).expect("route yaml");
    assert_eq!(routing["tiers"]["general"]["provider"], FIXTURE, "{body}");
    assert_eq!(routing["tiers"]["general"]["model"], "qwen3-0.6b", "{body}");

    // The activation really completed: asked again, the node answers from
    // its completed job and fetches nothing.
    let again = succeeded(
        &ryeos(
            &b,
            &["external-content", "activate", ACTIVATION_REF, "online"],
        ),
        "repeat the activation",
    );
    assert_eq!(field(&again, "state"), "completed", "{again:#}");
    assert_eq!(field(&again, "idempotent"), true, "{again:#}");
    assert_eq!(server.fetches(), 1, "a completed activation fetched again");

    // The CLI started the node again outside the harness; stop it the same way.
    let stopped = ryeos(&b, &["stop"]);
    assert!(
        stopped.status.success(),
        "stop the node setup restarted: {}",
        printed(&stopped)
    );
}
