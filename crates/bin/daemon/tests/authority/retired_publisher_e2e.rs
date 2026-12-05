//! End to end: a retired publisher key on a real node.
//!
//! A retired publisher admits nothing new, and the content it signed still
//! verifies only when the node held it at the moment the key was retired: the
//! retiring trust change writes a node-signed holdings record of those
//! digests. The test installs a bundle signed by a test publisher, retires the
//! publisher on the stopped node through the same registry writer the
//! `ryeos trust retire` operation applies, plants a new validly signed item in
//! the installed bundle, and restarts the node. The node boots and lists the
//! bundle, the held item resolves, the planted one is refused
//! `trust_signer_retired_unheld`, and installing another bundle signed by the
//! retired key is refused `trust_signer_retired`.

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result};
use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, authorize_fixture_bundle, register_standard_composition,
};
use lillux::crypto::SigningKey;
use ryeos_engine::trust::{SignerRole, SignerScope, compute_fingerprint};
use ryeos_node::trust_registry::{Actor, Change, apply_change};
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};
use serde_json::{Value, json};

/// The bundle installed while its publisher is active.
const HELD_BUNDLE: &str = "retiring-items";
/// A bundle signed by the same key, offered after it is retired.
const SUCCESSOR_BUNDLE: &str = "successor-items";
/// The item `HELD_BUNDLE` ships.
const HELD_REF: &str = "knowledge:retiring/held/note";
const HELD_PATH: &str = ".ryeos/knowledge/retiring/held/note.md";
/// The item planted in the installed `HELD_BUNDLE` after retirement.
const PLANTED_REF: &str = "knowledge:retiring/held/planted";
const PLANTED_PATH: &str = ".ryeos/knowledge/retiring/held/planted.md";

/// The test publisher: pinned active, then retired.
fn publisher_key() -> SigningKey {
    SigningKey::from_bytes(&[0x7a; 32])
}

/// A knowledge note under `category`, signed by `key`.
fn signed_note(key: &SigningKey, category: &str, title: &str) -> String {
    lillux::signature::sign_content_at(
        &format!(
            "---\ncategory: {category}\ntags: [retired-publisher]\nversion: \"1.0.0\"\ndescription: >\n  A note signed by the test publisher.\n---\n\n# {title}\n"
        ),
        key,
        "<!--",
        Some("-->"),
        FAST_FIXTURE_TIME,
    )
}

/// An items-only manifest naming `name`, signed by `key`.
fn signed_manifest(key: &SigningKey, name: &str) -> String {
    lillux::signature::sign_content_at(
        &format!(
            "name: {name}\nversion: 1.0.0\ndescription: items signed by a test publisher\nprovides_kinds: []\nrequires_kinds:\n  - knowledge\nuses_kinds: []\n"
        ),
        key,
        "#",
        None,
        FAST_FIXTURE_TIME,
    )
}

/// Create `path` with `bytes` and mode `mode`, creating its parent
/// directories with mode 0755. Fails when the file already exists.
fn write_new_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write as _;
    let parent = path.parent().context("a file path has a parent")?;
    let mut missing = Vec::new();
    let mut cursor = parent;
    while !cursor.exists() {
        missing.push(cursor.to_path_buf());
        cursor = cursor.parent().context("an existing ancestor")?;
    }
    for dir in missing.iter().rev() {
        std::fs::create_dir(dir).with_context(|| format!("create {}", dir.display()))?;
        lillux::tree_entry::test_support::set_mode(dir, 0o755)
            .with_context(|| format!("set the mode of {}", dir.display()))?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    lillux::set_open_regular_file_mode(&file, mode)?;
    file.write_all(bytes)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// A bundle source tree in a fresh temp dir: an items-only manifest and one
/// knowledge note at `note_path` under `category`, all signed by `key`.
fn bundle_source(
    key: &SigningKey,
    name: &str,
    note_path: &str,
    category: &str,
) -> Result<tempfile::TempDir> {
    let source = tempfile::tempdir().context("bundle source tempdir")?;
    lillux::tree_entry::test_support::set_mode(source.path(), 0o755)?;
    write_new_file(
        &source.path().join(".ryeos/manifest.yaml"),
        signed_manifest(key, name).as_bytes(),
        0o644,
    )?;
    write_new_file(
        &source.path().join(note_path),
        signed_note(key, category, name).as_bytes(),
        0o644,
    )?;
    Ok(source)
}

/// Apply one signer-registry change to the stopped node under its state lock,
/// through the writer the offline `node.trust.*` operations apply.
fn apply_trust_change(
    app_root: &Path,
    fixture: &FastFixture,
    request: &str,
    change: &Change,
) -> Result<()> {
    let lock = StateLock::acquire(&default_lock_path(app_root))
        .context("take the stopped node's state lock")?;
    let operator = fixture.user_fp();
    let request_digest = lillux::sha256_hex(request.as_bytes());
    apply_change(
        app_root,
        &lock,
        &Actor {
            node_key: &fixture.node,
            operator: &operator,
            request_digest: &request_digest,
        },
        change,
    )
    .with_context(|| format!("apply trust change {request}"))?;
    Ok(())
}

/// `ryeosd run-service <service_ref> --params <json>` against the stopped
/// node, as an operator runs a stopped-node service.
async fn run_service(
    h: &DaemonHarness,
    service_ref: &str,
    params: Value,
) -> Result<std::process::Output> {
    tokio::process::Command::new(common::ryeosd_binary())
        .arg("--app-root")
        .arg(&h.state_path)
        .arg("--uds-path")
        .arg(&h.uds_path)
        .arg("run-service")
        .arg(service_ref)
        .arg("--params")
        .arg(params.to_string())
        .env(
            "RUST_MIN_STACK",
            std::env::var_os("RUST_MIN_STACK").unwrap_or_else(|| "4194304".into()),
        )
        .env("HOSTNAME", "testhost")
        .env("RYEOS_APP_ROOT", &h.state_path)
        .env("HOME", h.user_space.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .with_context(|| format!("spawn ryeosd run-service {service_ref}"))
}

/// Install the bundle at `source` as `name` on the stopped node.
async fn install(h: &DaemonHarness, name: &str, source: &Path) -> Result<std::process::Output> {
    run_service(
        h,
        "service:bundle/install",
        json!({ "name": name, "source_path": source.to_str().context("utf-8 path")? }),
    )
    .await
}

/// The names `service:bundle/list` reports from the running node.
async fn listed_bundles(h: &DaemonHarness) -> Result<Vec<String>> {
    let (status, body) = h
        .post_execute("service:bundle/list", ".", json!({}))
        .await?;
    anyhow::ensure!(status.as_u16() == 200, "bundle/list: {status} {body:#}");
    Ok(body["result"]["bundles"]
        .as_array()
        .with_context(|| format!("bundle/list carried no bundles: {body:#}"))?
        .iter()
        .filter_map(|entry| entry["name"].as_str().map(str::to_owned))
        .collect())
}

/// Resolve `item_ref` through `service:items/effective` on the running node.
async fn effective(h: &DaemonHarness, item_ref: &str) -> Result<(u16, Value)> {
    let (status, body) = h
        .post_execute(
            "service:items/effective",
            ".",
            json!({ "canonical_ref": item_ref }),
        )
        .await?;
    Ok((status.as_u16(), body))
}

fn whole_file_digest(path: &Path) -> Result<String> {
    Ok(lillux::cas::sha256_hex(
        &std::fs::read(path).with_context(|| format!("read {}", path.display()))?,
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_boots_with_a_retired_publisher_bundle_and_refuses_its_successor() -> Result<()> {
    // Both bundle names hold command-registration authority in the sealed
    // node policy, so the only reason either install can be refused is the
    // content itself.
    let (mut h, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user_space, fixture| {
            register_standard_composition(state_path, fixture)?;
            authorize_fixture_bundle(state_path, HELD_BUNDLE, &fixture.node)?;
            authorize_fixture_bundle(state_path, SUCCESSOR_BUNDLE, &fixture.node)?;
            Ok(())
        },
        |_| {},
    )
    .await
    .context("start the node")?;
    h.stop_gracefully().await.context("first orderly stop")?;
    let app_root: PathBuf = h.state_path.clone();

    // 1. Pin the test publisher as an active publisher and install a bundle
    //    it signed; the node boots and the bundle's item resolves.
    let publisher = publisher_key();
    let publisher_fp = compute_fingerprint(&publisher.verifying_key());
    apply_trust_change(
        &app_root,
        &fixture,
        "retired-publisher-e2e/pin",
        &Change::Pin {
            key: publisher.verifying_key(),
            label: "retiring test publisher".to_owned(),
            role: SignerRole::Publisher,
            scope: SignerScope::publisher_default()
                .with_publisher_claims(&[HELD_BUNDLE, SUCCESSOR_BUNDLE], &[]),
        },
    )?;
    let held_source = bundle_source(&publisher, HELD_BUNDLE, HELD_PATH, "retiring/held")?;
    let installed = install(&h, HELD_BUNDLE, held_source.path()).await?;
    assert!(
        installed.status.success(),
        "installing a bundle signed by an active publisher: stdout={} stderr={}",
        String::from_utf8_lossy(&installed.stdout),
        String::from_utf8_lossy(&installed.stderr)
    );
    let bundle_root = app_root.join(".ryeos/bundles").join(HELD_BUNDLE);
    let held_item = bundle_root.join(HELD_PATH);
    assert!(
        held_item.is_file(),
        "install copied {}",
        held_item.display()
    );

    h.restart()
        .await
        .context("the node boots with the bundle installed")?;
    let (status, body) = effective(&h, HELD_REF).await?;
    assert_eq!(
        status, 200,
        "the active publisher's item resolves: {body:#}"
    );
    h.stop_gracefully()
        .await
        .context("stop before retiring the publisher")?;

    // 2. Retire the publisher on the stopped node. The retirement writes the
    //    node-signed holdings record of everything the key signed that the
    //    node holds now, which includes the installed item.
    apply_trust_change(
        &app_root,
        &fixture,
        "retired-publisher-e2e/retire",
        &Change::Retire {
            fingerprint: publisher_fp.clone(),
        },
    )?;
    let holdings_file =
        ryeos_engine::trust::holdings_dir(&app_root).join(format!("{publisher_fp}.yaml"));
    assert!(
        holdings_file.is_file(),
        "retiring writes the holdings record at {}",
        holdings_file.display()
    );
    let holdings = ryeos_engine::trust::load_retired_holdings(
        &app_root,
        &ryeos_engine::trust::load_node_verifying_key(&app_root)?,
        &publisher_fp,
    )
    .context("the holdings record verifies under the node key")?;
    assert!(
        holdings.digests.contains(&whole_file_digest(&held_item)?),
        "the installed item is held: {:?}",
        holdings.digests
    );
    assert!(
        holdings.digests.contains(&whole_file_digest(
            &bundle_root.join(".ryeos/manifest.yaml")
        )?),
        "the installed manifest is held"
    );

    // 3. Plant a new item in the installed bundle, validly signed by the
    //    retired key but never held. The installed directory's mode is put
    //    back exactly as install left it.
    let planted = bundle_root.join(PLANTED_PATH);
    let planted_dir = planted.parent().context("planted item directory")?;
    let dir_mode = lillux::permission_mode_for_test(planted_dir)? & 0o7777;
    lillux::tree_entry::test_support::set_mode(planted_dir, dir_mode | 0o700)?;
    write_new_file(
        &planted,
        signed_note(&publisher, "retiring/held", "planted").as_bytes(),
        0o644,
    )?;
    lillux::tree_entry::test_support::set_mode(planted_dir, dir_mode)?;
    assert!(
        !holdings.digests.contains(&whole_file_digest(&planted)?),
        "the planted item is not held"
    );

    // 4. The node boots and still lists the bundle; the held item resolves
    //    under the retired key and the planted one is refused.
    h.restart()
        .await
        .context("the node boots with a retired publisher's held bundle")?;
    let names = listed_bundles(&h).await?;
    assert!(
        names.iter().any(|name| name == HELD_BUNDLE),
        "the retired publisher's bundle stays listed: {names:?}"
    );
    let (status, body) = effective(&h, HELD_REF).await?;
    assert_eq!(
        status, 200,
        "content held at retirement still verifies: {body:#}"
    );
    let (status, body) = effective(&h, PLANTED_REF).await?;
    let text = body.to_string();
    assert_ne!(status, 200, "the planted item must not resolve: {body:#}");
    assert!(
        text.contains("trust_signer_retired_unheld"),
        "the planted item is refused as unheld content of a retired signer: {status} {body:#}"
    );
    assert!(
        text.contains(&publisher_fp),
        "the refusal names the retired signer: {body:#}"
    );
    h.stop_gracefully()
        .await
        .context("stop before offering the successor bundle")?;

    // 5. A new bundle signed by the retired key is refused at install.
    let successor_source = bundle_source(
        &publisher,
        SUCCESSOR_BUNDLE,
        ".ryeos/knowledge/successor/items/note.md",
        "successor/items",
    )?;
    let refused = install(&h, SUCCESSOR_BUNDLE, successor_source.path()).await?;
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success(),
        "a retired publisher admits nothing new: stdout={} stderr={stderr}",
        String::from_utf8_lossy(&refused.stdout)
    );
    assert!(
        stderr.contains("trust_signer_retired: ") && stderr.contains(&publisher_fp),
        "install names the retired signer refusal:\n{stderr}"
    );
    assert!(
        !app_root
            .join(".ryeos/bundles")
            .join(SUCCESSOR_BUNDLE)
            .exists(),
        "the refused bundle was not installed"
    );
    assert!(
        !app_root
            .join(".ryeos/node/bundles")
            .join(format!("{SUCCESSOR_BUNDLE}.yaml"))
            .exists(),
        "the refused bundle was not registered"
    );
    Ok(())
}

/// A bundle whose first id segment the publisher's pin does not claim is
/// refused at a native install, typed, and nothing is installed or registered.
#[tokio::test(flavor = "multi_thread")]
async fn a_native_install_outside_the_publishers_namespaces_is_refused_and_installs_nothing()
-> Result<()> {
    let (mut h, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user_space, fixture| {
            register_standard_composition(state_path, fixture)?;
            authorize_fixture_bundle(state_path, HELD_BUNDLE, &fixture.node)?;
            Ok(())
        },
        |_| {},
    )
    .await
    .context("start the node")?;
    h.stop_gracefully().await.context("orderly stop")?;
    let app_root: PathBuf = h.state_path.clone();

    let publisher = publisher_key();
    apply_trust_change(
        &app_root,
        &fixture,
        "namespace-e2e/pin",
        &Change::Pin {
            key: publisher.verifying_key(),
            label: "namespace test publisher".to_owned(),
            role: SignerRole::Publisher,
            scope: SignerScope::publisher_default()
                .with_publisher_claims(&["claimed-elsewhere"], &[]),
        },
    )?;
    let source = bundle_source(&publisher, HELD_BUNDLE, HELD_PATH, "retiring/held")?;
    let refused = install(&h, HELD_BUNDLE, source.path()).await?;
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success(),
        "an unclaimed namespace admits nothing: stdout={} stderr={stderr}",
        String::from_utf8_lossy(&refused.stdout)
    );
    assert!(stderr.contains("bundle_namespace_not_claimed"), "{stderr}");
    assert!(
        !app_root.join(".ryeos/bundles").join(HELD_BUNDLE).exists(),
        "the refused bundle was not installed"
    );
    assert!(
        !app_root
            .join(".ryeos/node/bundles")
            .join(format!("{HELD_BUNDLE}.yaml"))
            .exists(),
        "the refused bundle was not registered"
    );
    Ok(())
}
