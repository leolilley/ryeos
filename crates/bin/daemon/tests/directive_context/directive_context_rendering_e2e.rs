//! Knowledge runtime E2E: directive with context block triggers child
//! knowledge-runtime compose thread, producing rendered contexts in the
//! parent directive's composed view.
//!
//! This test proves the full loop:
//!   1. User plants a knowledge item + directive with context block
//!   2. Daemon resolves the directive, runs compose_context_positions augmentation
//!   3. Augmentation pre-resolves knowledge refs, dispatches child thread
//!   4. Child knowledge-runtime composes the content
//!   5. Rendered strings appear in parent's composed_view.derived["rendered_contexts"]
//!   6. Directive runtime reads rendered_contexts instead of resolving knowledge itself

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse};
use lillux::crypto::Ed25519SigningKey;

fn plant_mock_provider(
    user_space: &Path,
    mock_base_url: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = user_space.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"family: chat_completions
capabilities: {{seed: true, temperature: true}}
reviewed: unreviewed
transport:
  kind: remote_http
  base_url: "{mock_base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth: {{}}
headers: {{}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
pricing:
  input_per_million: "0.0"
  output_per_million: "0.0"
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
    Ok(())
}

fn plant_model_routing(user_space: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let dir = user_space.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let body = r#"tiers:
  general:
    provider: mock
    model: mock-model
    context_window: 200000
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("model_routing.yaml"), signed)?;
    Ok(())
}

/// Plant a knowledge item at `<user>/.ryeos/knowledge/<rel>.md`.
/// Knowledge items use ```yaml code fences for metadata (parsed by
/// parser:ryeos/core/markdown/frontmatter), not --- frontmatter.
fn plant_knowledge_item(
    user_space: &Path,
    rel_path: &str,
    extra_yaml: &str,
    body: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let path = user_space.join(format!(".ryeos/knowledge/{rel_path}.md"));
    std::fs::create_dir_all(path.parent().expect("knowledge parent dir"))?;
    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(rel_path);
    let dir_relative = Path::new(rel_path)
        .parent()
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let content = format!(
        r#"```yaml
name: {stem}
category: "{dir_relative}"
{extra_yaml}```

{body}
"#
    );
    // Knowledge .md files use the `<!--` envelope
    let signed = lillux::signature::sign_content(&content, signer, "<!--", Some("-->"));
    std::fs::write(&path, signed)?;
    Ok(())
}

/// Plant a directive with a `context:` block referencing knowledge items.
fn plant_directive_with_context(
    user_space: &Path,
    rel_path: &str,
    body_text: &str,
    context_system: &[&str],
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let path = user_space.join(format!(".ryeos/directives/{rel_path}.md"));
    std::fs::create_dir_all(path.parent().expect("directive parent dir"))?;

    let context_block = if context_system.is_empty() {
        String::new()
    } else {
        let refs = context_system
            .iter()
            .map(|r| format!("    - \"{r}\"\n"))
            .collect::<String>();
        format!("context:\n  system:\n{refs}")
    };

    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(rel_path);
    let dir_relative = Path::new(rel_path)
        .parent()
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let body = format!(
        r#"---
name: {stem}
category: "{dir_relative}"
description: "Knowledge context rendering e2e fixture"
inputs:
  - name: name
    type: string
    required: true
model:
  tier: general
{context_block}---
{body_text}
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "<!--", Some("-->"));
    std::fs::write(&path, signed)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_directive_with_knowledge_context_succeeds() {
    // Mock LLM returns a simple text response.
    let mock = MockProvider::start(vec![MockResponse::Text("Context was loaded.".into())]).await;
    let mock_url = mock.base_url.clone();

    // Items resolve from the project space (project → bundles); the user
    // space is no longer a resolution tier. Plant into the project dir that
    // is passed to /execute.
    let project = tempfile::tempdir().expect("temp project dir");
    let project_path = project.path().to_path_buf();
    let plant =
        |state_path: &Path, _user_space: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_config_fixture_bundle(
                state_path,
                "fixture-context-model-config",
                fixture,
                |bundle_root| plant_mock_provider(bundle_root, &mock_url, &fixture.publisher),
            )?;
            plant_model_routing(&project_path, &fixture.publisher)?;

            // Plant a knowledge item with a distinctive body.
            plant_knowledge_item(
                &project_path,
                "test/important_fact",
                "", // no extra frontmatter
                "The sky is blue on a clear day.",
                &fixture.publisher,
            )?;

            // Plant a directive that references the knowledge item in its
            // context block.
            plant_directive_with_context(
                &project_path,
                "test/ctx_dir",
                "Repeat whatever context was provided.",
                &["knowledge:test/important_fact"],
                &fixture.publisher,
            )?;

            Ok(())
        };

    let (mut h, _fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env("RUST_LOG", "info");
    })
    .await
    .expect("daemon should start");
    let (status, body) = match tokio::time::timeout(
        std::time::Duration::from_secs(60),
        h.post_execute(
            "directive:test/ctx_dir",
            project.path().to_str().unwrap(),
            serde_json::json!({"name": "test"}),
        ),
    )
    .await
    .expect("execute timed out")
    {
        Ok(pair) => pair,
        Err(e) => {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!("post_execute failed: {e:#}\n--- daemon stderr ---\n{stderr}");
        }
    };

    assert_eq!(status, reqwest::StatusCode::OK, "response body: {body:?}");

    let result = body.get("result").expect("result field");
    let success = result.get("success").and_then(|v| v.as_bool());
    assert_eq!(success, Some(true), "result: {result:#?}");

    drop(project);
    drop(mock);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_directive_without_context_still_works() {
    // Regression: directives WITHOUT context blocks must still work
    // after the render_context_position deletion.
    let mock = MockProvider::start(vec![MockResponse::Text("Hello!".into())]).await;
    let mock_url = mock.base_url.clone();

    // Items resolve from the project space (project → bundles); plant into
    // the project dir that is passed to /execute.
    let project = tempfile::tempdir().expect("temp project dir");
    let project_path = project.path().to_path_buf();
    let plant =
        |state_path: &Path, _user_space: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_config_fixture_bundle(
                state_path,
                "fixture-context-model-config",
                fixture,
                |bundle_root| plant_mock_provider(bundle_root, &mock_url, &fixture.publisher),
            )?;
            plant_model_routing(&project_path, &fixture.publisher)?;

            // Directive with NO context block.
            plant_directive_with_context(
                &project_path,
                "test/no_ctx",
                "Say hello.",
                &[], // empty — no context
                &fixture.publisher,
            )?;

            Ok(())
        };

    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env("RUST_LOG", "info");
    })
    .await
    .expect("daemon should start");
    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        h.post_execute(
            "directive:test/no_ctx",
            project.path().to_str().unwrap(),
            serde_json::json!({"name": "test"}),
        ),
    )
    .await
    .expect("execute timed out")
    .expect("post_execute failed");

    assert_eq!(status, reqwest::StatusCode::OK, "response body: {body:?}");

    let result = body.get("result").expect("result field");
    let success = result.get("success").and_then(|v| v.as_bool());
    assert_eq!(success, Some(true), "result: {result:#?}");

    drop(project);
    drop(mock);
}

/// How the knowledge item a directive's context references is itself
/// signed. The context root is always signed by the pinned publisher.
enum ReferenceSigner {
    Pinned,
    Unpinned,
    /// Signed by an unpinned key, with node `launch_trust` policy admitting
    /// `untrusted_project` for the knowledge kind.
    AdmittedUnpinned,
    Unsigned,
}

/// The trust note the knowledge runtime puts in the header of an
/// operator-admitted `untrusted_project` item.
const UNTRUSTED_PROJECT_NOTE: &str =
    "(untrusted_project: no pinned key vouches for it, admitted by node policy)";

/// Replace the node-signed `launch_trust` policy section before the daemon
/// starts, as `ryeos node policy-apply launch_trust` would.
fn write_launch_trust_policy(
    state_path: &Path,
    node: &Ed25519SigningKey,
    body: &str,
) -> anyhow::Result<()> {
    let signed = lillux::signature::sign_content(body, node, "#", None);
    std::fs::write(
        state_path.join(".ryeos/node/policies/launch_trust.yaml"),
        signed,
    )?;
    Ok(())
}

/// Run `directive:test/ref_dir`, whose context root `knowledge:test/ref_root`
/// references `knowledge:test/referenced_note`. Returns the response and the
/// request bodies that reached the model.
async fn execute_with_referenced_knowledge(
    reference: ReferenceSigner,
) -> (
    reqwest::StatusCode,
    serde_json::Value,
    Vec<serde_json::Value>,
) {
    let mock = MockProvider::start(vec![MockResponse::Text("Context was loaded.".into())]).await;
    let mock_url = mock.base_url.clone();
    let project = tempfile::tempdir().expect("temp project dir");
    let project_path = project.path().to_path_buf();
    let plant = |state_path: &Path,
                 _user_space: &Path,
                 fixture: &FastFixture|
     -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_config_fixture_bundle(
            state_path,
            "fixture-context-model-config",
            fixture,
            |bundle_root| plant_mock_provider(bundle_root, &mock_url, &fixture.publisher),
        )?;
        plant_model_routing(&project_path, &fixture.publisher)?;
        plant_knowledge_item(
            &project_path,
            "test/ref_root",
            "references:\n  - \"knowledge:test/referenced_note\"\n",
            "The root note.",
            &fixture.publisher,
        )?;
        let note_body = "The referenced note.";
        match reference {
            ReferenceSigner::Pinned => plant_knowledge_item(
                &project_path,
                "test/referenced_note",
                "",
                note_body,
                &fixture.publisher,
            )?,
            ReferenceSigner::Unpinned => plant_knowledge_item(
                &project_path,
                "test/referenced_note",
                "",
                note_body,
                // A valid signature by a key no trust store pins.
                &Ed25519SigningKey::from_seed(&[0x5a; 32]),
            )?,
            ReferenceSigner::AdmittedUnpinned => {
                write_launch_trust_policy(
                    state_path,
                    &fixture.node,
                    "schema: 1\nadmit:\n  knowledge:\n    - untrusted_project\n",
                )?;
                plant_knowledge_item(
                    &project_path,
                    "test/referenced_note",
                    "",
                    note_body,
                    &Ed25519SigningKey::from_seed(&[0x5a; 32]),
                )?
            }
            ReferenceSigner::Unsigned => {
                let path = project_path.join(".ryeos/knowledge/test/referenced_note.md");
                std::fs::create_dir_all(path.parent().expect("knowledge parent dir"))?;
                std::fs::write(
                    &path,
                    format!(
                        "```yaml\nname: referenced_note\ncategory: \"test\"\n```\n\n{note_body}\n"
                    ),
                )?;
            }
        }
        plant_directive_with_context(
            &project_path,
            "test/ref_dir",
            "Repeat whatever context was provided.",
            &["knowledge:test/ref_root"],
            &fixture.publisher,
        )?;
        Ok(())
    };
    let (mut h, _fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env("RUST_LOG", "info");
    })
    .await
    .expect("daemon should start");
    let (status, body) = match tokio::time::timeout(
        std::time::Duration::from_secs(60),
        h.post_execute(
            "directive:test/ref_dir",
            project.path().to_str().unwrap(),
            serde_json::json!({"name": "test"}),
        ),
    )
    .await
    .expect("execute timed out")
    {
        Ok(pair) => pair,
        Err(e) => {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!("post_execute failed: {e:#}\n--- daemon stderr ---\n{stderr}");
        }
    };
    let model_requests = mock.captured_bodies().await;
    (status, body, model_requests)
}

fn assert_reference_refused(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
    model_requests: &[serde_json::Value],
    code: &str,
) {
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "body={body:#}");
    assert_eq!(
        body.get("code").and_then(serde_json::Value::as_str),
        Some(code),
        "body={body:#}"
    );
    assert!(
        body.to_string()
            .contains("referenced item `knowledge:test/referenced_note`"),
        "the refusal must name the referenced item: {body:#}"
    );
    assert!(
        model_requests.is_empty(),
        "a refused launch must not reach the model"
    );
}

/// Assert the directive ran and return every model request body as text.
fn assert_directive_ran(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
    model_requests: &[serde_json::Value],
) -> String {
    assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
    let success = body
        .get("result")
        .and_then(|result| result.get("success"))
        .and_then(serde_json::Value::as_bool);
    assert_eq!(success, Some(true), "body={body:#}");
    assert!(!model_requests.is_empty(), "the directive must have run");
    let requests = serde_json::Value::Array(model_requests.to_vec()).to_string();
    assert!(
        requests.contains("The referenced note."),
        "the referenced note must reach the provider request: {requests}"
    );
    requests
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_a_pinned_reference_composes_into_the_context() {
    let (status, body, model_requests) =
        execute_with_referenced_knowledge(ReferenceSigner::Pinned).await;
    let requests = assert_directive_ran(status, &body, &model_requests);
    assert!(
        !requests.contains(UNTRUSTED_PROJECT_NOTE),
        "pinned context must carry no trust note: {requests}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_an_admitted_unpinned_reference_reaches_the_model_labelled() {
    let (status, body, model_requests) =
        execute_with_referenced_knowledge(ReferenceSigner::AdmittedUnpinned).await;
    let requests = assert_directive_ran(status, &body, &model_requests);
    assert!(
        requests.contains(&format!("test/referenced_note {UNTRUSTED_PROJECT_NOTE}")),
        "the admitted reference's header must carry its trust note: {requests}"
    );
    assert!(
        !requests.contains(&format!("test/ref_root {UNTRUSTED_PROJECT_NOTE}")),
        "the pinned root must stay unlabelled: {requests}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_a_reference_from_an_unpinned_signer_is_refused_before_the_model() {
    let (status, body, model_requests) =
        execute_with_referenced_knowledge(ReferenceSigner::Unpinned).await;
    assert_reference_refused(status, &body, &model_requests, "effective_trust_refused");
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_an_unsigned_reference_is_refused_before_the_model() {
    let (status, body, model_requests) =
        execute_with_referenced_knowledge(ReferenceSigner::Unsigned).await;
    assert_reference_refused(status, &body, &model_requests, "effective_trust_unsigned");
}
