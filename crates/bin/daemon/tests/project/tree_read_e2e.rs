//! `tree/list` and `blob/read` over a daemon: they read the caller's own
//! project head.
//!
//! The operator pushes a project. The operator, and a second key of the same
//! identity (added by its pinned record), read the same entries and bytes. A
//! key of another identity naming the same project gets `project_head_absent`,
//! byte for byte the answer it gets for a name nobody pushed, and none of the
//! first identity's entries or bytes.

use crate::project_push;
use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use common::DaemonHarness;
use common::fast_fixture::{FastFixture, write_authorized_key_with_scopes};
use lillux::crypto::Ed25519SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const PROJECT: &str = "tree-read-project";
const NOTES: &str = ".ryeos/knowledge/scope/notes.md";
const READ_SCOPES: &[&str] = &[
    "ryeos.execute.service.tree/list",
    "ryeos.execute.service.blob/read",
];

/// A second key of the operator's identity.
fn second_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x81_u8; 32])
}

/// A key of another identity.
fn other_identity() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x82_u8; 32])
}

async fn start() -> Result<DaemonHarness> {
    let (second, other) = (second_key(), other_identity());
    let plant = move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> Result<()> {
        write_authorized_key_with_scopes(state_path, &second, &fixture.node, READ_SCOPES)?;
        write_authorized_key_with_scopes(state_path, &other, &fixture.node, READ_SCOPES)?;
        ryeos_engine::trust::pin_principal_record_for_tests(
            state_path,
            &fixture.node,
            &fixture.user,
            &[&second],
        )
        .map_err(|error| anyhow::anyhow!("pin the record that adds the key: {error}"))?;
        Ok(())
    };
    let (harness, _fixture) = DaemonHarness::start_fast_with(plant, |_| {}).await?;
    Ok(harness)
}

/// Call `service` with `params` through a signed `/execute` as `key`.
async fn call(
    harness: &DaemonHarness,
    key: &Ed25519SigningKey,
    service: &str,
    params: Value,
) -> Result<(StatusCode, Value)> {
    let body = json!({
        "item_ref": service,
        "ref_bindings": {},
        "project_path": null,
        "parameters": params,
        "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
    });
    let bytes = serde_json::to_vec(&body)?;
    let node_key = harness.node_key.as_ref().context("fast fixture node key")?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", harness.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send()).await??;
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    Ok((status, value))
}

fn root(name: &str) -> Value {
    json!({"kind": "project_head", "project": {"kind": "named", "name": name}})
}

fn source_project() -> Result<tempfile::TempDir> {
    let source = tempfile::tempdir()?;
    let directory = source.path().join(".ryeos/knowledge/scope");
    std::fs::create_dir_all(&directory)?;
    std::fs::write(directory.join("notes.md"), "alpha")?;
    std::fs::write(
        source.path().join(".ryeos/manifest.yaml"),
        format!("name: {PROJECT}\n"),
    )?;
    Ok(source)
}

fn live_project() -> Result<(tempfile::TempDir, String)> {
    let live = tempfile::tempdir()?;
    std::fs::create_dir_all(live.path().join(".ryeos"))?;
    std::fs::write(
        live.path().join(".ryeos/manifest.yaml"),
        format!("name: {PROJECT}\n"),
    )?;
    let path = live
        .path()
        .canonicalize()?
        .to_str()
        .context("live project path is not UTF-8")?
        .to_owned();
    Ok((live, path))
}

fn result(status: StatusCode, body: &Value, what: &str) -> Result<Value> {
    ensure!(status == StatusCode::OK, "{what}: {status} {body}");
    body.get("result")
        .cloned()
        .with_context(|| format!("{what}: the answer has no result: {body}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_head_is_read_by_its_identitys_keys_and_by_no_other_identity() -> Result<()> {
    let harness = start().await?;
    let operator = harness.user_key.clone().context("operator key")?;
    let (_live, live_path) = live_project()?;
    let source = source_project()?;
    let captured = project_push::capture_ai_only_snapshot(source.path(), None)?;
    project_push::push_snapshot(&harness, &live_path, &captured).await?;

    let listing = json!({"root": root(PROJECT), "path": ".ryeos/knowledge/scope"});
    let reading = json!({"root": root(PROJECT), "path": NOTES});

    // The owner lists the directory and reads the file.
    let (status, body) = call(&harness, &operator, "service:tree/list", listing.clone()).await?;
    let listed = result(status, &body, "tree/list by the owner")?;
    assert_eq!(listed["truncated"], false);
    let entries = listed["entries"].as_array().context("entries")?;
    assert_eq!(entries.len(), 1, "{listed}");
    assert_eq!(entries[0]["name"], "notes.md");
    assert_eq!(entries[0]["kind"], "file");
    assert_eq!(entries[0]["size"], 5);
    let (status, body) = call(&harness, &operator, "service:blob/read", reading.clone()).await?;
    let read = result(status, &body, "blob/read by the owner")?;
    assert_eq!(read["digest"], lillux::sha256_hex(b"alpha"));
    assert_eq!(
        base64::engine::general_purpose::STANDARD.decode(read["data"].as_str().context("data")?)?,
        b"alpha"
    );

    // A second key of the same identity reads the same entries and bytes.
    let (status, body) = call(
        &harness,
        &second_key(),
        "service:tree/list",
        listing.clone(),
    )
    .await?;
    assert_eq!(result(status, &body, "tree/list by a second key")?, listed);
    let (status, body) = call(
        &harness,
        &second_key(),
        "service:blob/read",
        reading.clone(),
    )
    .await?;
    assert_eq!(result(status, &body, "blob/read by a second key")?, read);

    // Another identity naming the same project reaches its own, empty head:
    // the answer is the typed absence, the same bytes as for a name nobody
    // pushed, and none of the owner's entries or bytes.
    for (service, owners_request, nobodys_request) in [
        (
            "service:tree/list",
            listing,
            json!({"root": root("never-pushed"), "path": ".ryeos/knowledge/scope"}),
        ),
        (
            "service:blob/read",
            reading,
            json!({"root": root("never-pushed"), "path": NOTES}),
        ),
    ] {
        let (status, body) = call(&harness, &other_identity(), service, owners_request).await?;
        let (nobody_status, nobody_body) =
            call(&harness, &other_identity(), service, nobodys_request).await?;
        assert!(status.is_client_error(), "{service}: {status} {body}");
        assert!(
            body.to_string().contains("project_head_absent"),
            "{service}: {body}"
        );
        assert_eq!((status, &body), (nobody_status, &nobody_body), "{service}");
        let text = body.to_string();
        assert!(
            !text.contains("notes.md") && !text.contains("alpha"),
            "{service} leaks the owner's head: {body}"
        );
    }
    Ok(())
}

/// The service's `max_result_bytes`, as its item declares it.
const READ_LIMIT: usize = 1_048_576;

#[tokio::test(flavor = "multi_thread")]
async fn a_blob_over_the_limit_is_refused_naming_its_size_and_one_at_the_limit_is_read()
-> Result<()> {
    let harness = start().await?;
    let operator = harness.user_key.clone().context("operator key")?;
    let (_live, live_path) = live_project()?;
    let source = source_project()?;
    let directory = source.path().join(".ryeos/knowledge/scope");
    std::fs::write(directory.join("at-limit.md"), vec![b'a'; READ_LIMIT])?;
    std::fs::write(directory.join("over-limit.md"), vec![b'b'; READ_LIMIT + 1])?;
    let captured = project_push::capture_ai_only_snapshot(source.path(), None)?;
    project_push::push_snapshot(&harness, &live_path, &captured).await?;

    // A file of exactly the limit is read whole.
    let at_limit = json!({"root": root(PROJECT), "path": ".ryeos/knowledge/scope/at-limit.md"});
    let (status, body) = call(&harness, &operator, "service:blob/read", at_limit).await?;
    let read = result(status, &body, "blob/read of a blob at the limit")?;
    assert_eq!(read["size"], READ_LIMIT);
    // The label is the type the item declares for the `.md` extension.
    assert_eq!(read["media_type"], "text/markdown");
    // A read by digest alone has no name, so it takes the declared default.
    let by_digest = json!({"root": root(PROJECT), "digest": read["digest"]});
    let (status, body) = call(&harness, &operator, "service:blob/read", by_digest).await?;
    let read = result(status, &body, "blob/read by digest alone")?;
    assert_eq!(read["media_type"], "application/octet-stream");

    // One byte more is refused with its size and the limit, and none of its
    // bytes are sent.
    let over = json!({"root": root(PROJECT), "path": ".ryeos/knowledge/scope/over-limit.md"});
    let (status, body) = call(&harness, &operator, "service:blob/read", over).await?;
    assert!(status.is_client_error(), "{status} {body}");
    let text = body.to_string();
    assert!(text.contains("blob_read_over_limit"), "{body}");
    assert!(text.contains(&(READ_LIMIT + 1).to_string()), "{body}");
    assert!(text.contains(&READ_LIMIT.to_string()), "{body}");
    assert!(!text.contains("bbbbbbbb"), "{body}");
    assert!(!text.contains("\"data\""), "{body}");
    Ok(())
}
