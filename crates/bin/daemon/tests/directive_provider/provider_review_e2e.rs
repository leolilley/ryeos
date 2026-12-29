//! A provider record a person wrote without the `reviewed` field is refused
//! when a directive is prepared against it, whether the record sits in the
//! node's own space or in an installed bundle (a project may not contribute
//! provider records at all). The refusal names the record and the
//! line to add; the same record with the line launches.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use lillux::crypto::Ed25519SigningKey;

const PROVIDER_DIR: &str = ".ryeos/config/ryeos-runtime/model-providers";

fn record(reviewed: bool) -> String {
    let reviewed_line = if reviewed {
        "reviewed: unreviewed\n"
    } else {
        ""
    };
    format!(
        r#"category: "ryeos-runtime/model-providers"
family: chat_completions
capabilities: {{seed: true, temperature: true}}
{reviewed_line}transport:
  kind: remote_http
  base_url: "http://127.0.0.1:9/v1"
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
    )
}

fn plant_record(root: &Path, reviewed: bool, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let dir = root.join(PROVIDER_DIR);
    std::fs::create_dir_all(&dir)?;
    let signed = lillux::signature::sign_content(&record(reviewed), signer, "#", None);
    std::fs::write(dir.join("mine.yaml"), signed)?;
    Ok(())
}

fn plant_routing_and_directive(project: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let config = project.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&config)?;
    let routing = "tiers:\n  general:\n    provider: mine\n    model: mine-model\n    context_window: 200000\n";
    std::fs::write(
        config.join("model_routing.yaml"),
        lillux::signature::sign_content(routing, signer, "#", None),
    )?;
    let directives = project.join(".ryeos/directives/test");
    std::fs::create_dir_all(&directives)?;
    let body = "---\nname: review_probe\ncategory: \"test\"\ndescription: \"provider review fixture\"\ninputs:\n  - name: name\n    type: string\n    required: true\nmodel:\n  tier: general\n---\nHello {{ name }}.\n";
    std::fs::write(
        directives.join("review_probe.md"),
        lillux::signature::sign_content(body, signer, "<!--", Some("-->")),
    )?;
    Ok(())
}

async fn validate(h: &DaemonHarness, project: &Path) -> (reqwest::StatusCode, serde_json::Value) {
    let post = h.post_json(
        "/execute",
        serde_json::json!({
            "item_ref": "directive:test/review_probe",
            "ref_bindings": { "model": "directive:test/review_probe" },
            "project_path": project,
            "parameters": { "name": "World" },
            "validate_only": true,
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
        }),
    );
    tokio::time::timeout(Duration::from_secs(30), post)
        .await
        .expect("validate-only /execute timed out")
        .expect("validate-only /execute send failed")
}

fn assert_refused_naming_the_line(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
    space: &str,
) {
    let text = body.to_string();
    assert_ne!(status, reqwest::StatusCode::OK, "body={body:#}");
    assert!(
        text.contains("ryeos-runtime/model-providers/mine")
            && text.contains(&format!("({space} space, root"))
            && text.contains("has no `reviewed` field")
            && text.contains("reviewed: unreviewed"),
        "the refusal must name the record and the line to add; body={body:#}"
    );
}

async fn node_space_run(reviewed: bool) -> (reqwest::StatusCode, serde_json::Value) {
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            plant_record(state_path, reviewed, &fixture.user)
        };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with a node-space provider record");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_routing_and_directive(project.path(), &fixture.publisher).expect("plant project items");
    validate(&h, project.path()).await
}

async fn bundle_space_run(reviewed: bool) -> (reqwest::StatusCode, serde_json::Value) {
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_config_fixture_bundle(
                state_path,
                "fixture-provider-review-config",
                fixture,
                |bundle_root| plant_record(bundle_root, reviewed, &fixture.publisher),
            )
        };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with a bundle provider record");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_routing_and_directive(project.path(), &fixture.publisher).expect("plant project items");
    validate(&h, project.path()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_record_without_the_reviewed_field_is_refused_naming_the_line() {
    let (status, body) = node_space_run(false).await;
    assert_refused_naming_the_line(status, &body, "node");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_record_with_the_reviewed_line_prepares() {
    let (status, body) = node_space_run(true).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
    assert_eq!(body.get("validated"), Some(&serde_json::json!(true)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_record_without_the_reviewed_field_is_refused_naming_the_line() {
    let (status, body) = bundle_space_run(false).await;
    assert_refused_naming_the_line(status, &body, "bundle");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_record_with_the_reviewed_line_prepares() {
    let (status, body) = bundle_space_run(true).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
    assert_eq!(body.get("validated"), Some(&serde_json::json!(true)));
}
