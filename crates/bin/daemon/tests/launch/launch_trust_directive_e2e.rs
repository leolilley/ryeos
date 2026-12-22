//! A node that admits `untrusted_project` for the directive kind launches a
//! project directive whose header is well formed and whose hash matches its
//! body, under any fingerprint and any signature bytes. The class does not mean
//! a key signed it: the signature of a signer the node does not pin is never
//! checked. The admit is the node policy section `launch_trust`; without it the
//! same file is refused, and the admit widens nothing else: a changed body, a
//! revoked pinned signer, unsigned work and a referenced item of another kind
//! stay refused.

use ryeosd::test_support as common;

use std::path::Path;

use base64::Engine as _;
use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse};
use lillux::crypto::Ed25519SigningKey;
use ryeos_engine::trust::{PublisherTrustDoc, compute_fingerprint};
use ryeos_node::offline_operation::BareHost;
use ryeos_node::offline_operation::apply::{LocalDraft, apply_local};

use super::endorsement_launch_e2e::{
    plant_knowledge_item, plant_mock_provider, plant_model_routing,
};

const DIRECTIVE_REF: &str = "directive:test/draft";
const ADMIT_DIRECTIVE: &str = "schema: 1\nadmit:\n  directive:\n    - untrusted_project\n";

/// How the planted directive carries its signature line.
#[derive(Clone, Copy)]
enum Draft {
    /// A well-formed header under a fingerprint no store holds, random
    /// signature bytes, and the correct hash of the body.
    Forged,
    /// The forged file with one body byte changed after the hash was taken.
    ForgedThenChanged,
    /// No signature line at all.
    Unsigned,
    /// Signed by a key the node pinned and then revoked.
    SignedByRevokedKey,
    /// A line in the shape before the domain-framed envelope: the signature
    /// field is bare base64, with no algorithm tag.
    OldShape,
}

/// Refer to the directive's context root, signed by the pinned publisher, whose
/// referenced note is a forged knowledge item.
#[derive(Clone, Copy, PartialEq)]
enum Reference {
    None,
    ForgedKnowledge,
    /// The model calls a project tool whose header is forged.
    ForgedTool,
    /// Control: the model calls a project tool signed by the pinned publisher.
    SignedTool,
}

/// A fact about the node, planted before it starts, that ends the admit: the
/// node then holds more than the operator's history.
#[derive(Clone, Copy, PartialEq)]
enum EndCondition {
    None,
    /// An admission token was claimed at some point.
    TokenClaimed,
    /// A grant exists for a key other than the operator's.
    ForeignGrant,
    /// A principal record other than the operator's is pinned.
    ForeignPrincipal,
}

/// Plant `end` in the node state under `state_path`.
fn plant_end_condition(
    state_path: &Path,
    node: &Ed25519SigningKey,
    end: EndCondition,
) -> anyhow::Result<()> {
    match end {
        EndCondition::None => {}
        EndCondition::TokenClaimed => {
            let tokens = ryeos_node_runtime::admission_token::admission_tokens_dir(state_path);
            std::fs::create_dir_all(&tokens)?;
            let hash = lillux::sha256_hex(b"an earlier claimed token");
            std::fs::write(tokens.join(format!("{hash}.claimed")), "claimed = true\n")?;
        }
        EndCondition::ForeignGrant => {
            common::fast_fixture::write_authorized_key_with_scopes(
                state_path,
                &Ed25519SigningKey::from_seed(&[0x55; 32]),
                node,
                &["ryeos.execute.service.threads/get"],
            )?;
        }
        EndCondition::ForeignPrincipal => {
            let root = Ed25519SigningKey::from_seed(&[0x66; 32]);
            let record = ryeos_engine::trust::principal_record_for_tests(&root, &[]);
            ryeos_engine::trust::write_principal_pin(
                state_path,
                node,
                &record,
                &lillux::sha256_hex(b"a pin request"),
            )
            .map_err(|refusal| anyhow::anyhow!("pin a foreign principal: {refusal}"))?;
        }
    }
    Ok(())
}

fn directive_body(context: &[&str], tools: bool) -> String {
    let context_block = if context.is_empty() {
        String::new()
    } else {
        let refs: String = context
            .iter()
            .map(|reference| format!("    - \"{reference}\"\n"))
            .collect();
        format!("context:\n  system:\n{refs}")
    };
    let requires = if tools {
        "requires:\n  capabilities:\n    declared:\n      - \"ryeos.execute.tool.*\"\n"
    } else {
        ""
    };
    format!(
        "---\nname: draft\ncategory: \"test\"\ndescription: \"launch trust draft\"\ninputs:\n  - name: name\n    type: string\n    required: true\nmodel:\n  tier: general\n{requires}{context_block}---\nRepeat whatever context was provided.\n"
    )
}

/// A signature line a node that does not pin the fingerprint cannot check:
/// the hash is right, the fingerprint and the signature bytes are made up.
fn forged(body: &str) -> String {
    let hash = lillux::signature::content_hash(body);
    let signature = format!(
        "ed25519.{}",
        base64::engine::general_purpose::STANDARD.encode([0xa7u8; 64])
    );
    let fingerprint = "ab".repeat(32);
    format!("<!-- ryeos:signed:2026-12-05T00:00:00Z:{hash}:{signature}:{fingerprint} -->\n{body}")
}

/// The signature line of the format before the algorithm tag: the signature
/// field is bare base64.
fn old_shape(body: &str) -> String {
    let hash = lillux::signature::content_hash(body);
    let signature = base64::engine::general_purpose::STANDARD.encode([0xa7u8; 64]);
    let fingerprint = "ab".repeat(32);
    format!("<!-- ryeos:signed:2026-12-05T00:00:00Z:{hash}:{signature}:{fingerprint} -->\n{body}")
}

fn plant_directive(
    project: &Path,
    draft: Draft,
    context: &[&str],
    tools: bool,
    revoked: &Ed25519SigningKey,
) {
    let body = directive_body(context, tools);
    let content = match draft {
        Draft::Forged => forged(&body),
        Draft::ForgedThenChanged => forged(&body).replace("Repeat whatever", "Repeat whatever!"),
        Draft::Unsigned => body,
        Draft::OldShape => old_shape(&body),
        Draft::SignedByRevokedKey => {
            lillux::signature::sign_content(&body, revoked, "<!--", Some("-->"))
        }
    };
    let path = project.join(".ryeos/directives/test/draft.md");
    std::fs::create_dir_all(path.parent().expect("directive parent")).expect("directive dir");
    std::fs::write(path, content).expect("write the draft");
}

/// A project tool that writes `marker` when it runs; its header is forged or
/// signed by the pinned publisher.
fn plant_probe_tool(
    project: &Path,
    marker: &Path,
    forged_header: bool,
    publisher: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = project.join(".ryeos/tools/probe");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        "#!/usr/bin/env python3\n# ryeos-tool:\n#   category: \"probe\"\n#   version: \"1.0.0\"\n#   executor_id: \"tool:ryeos/core/runtimes/python/script\"\n#   execution_protocol: \"protocol:ryeos/core/opaque\"\n#   description: \"launch trust probe tool\"\n\nimport json\nopen({marker:?}, 'w').write('ran')\nprint(json.dumps({{\"ok\": True}}))\n",
        marker = marker.display().to_string()
    );
    let content = if forged_header {
        let hash = lillux::signature::content_hash(&body);
        let signature = format!(
            "ed25519.{}",
            base64::engine::general_purpose::STANDARD.encode([0xa7u8; 64])
        );
        let fingerprint = "ab".repeat(32);
        format!("# ryeos:signed:2026-12-05T00:00:00Z:{hash}:{signature}:{fingerprint}\n{body}")
    } else {
        lillux::signature::sign_content(&body, publisher, "#", None)
    };
    std::fs::write(dir.join("probe.py"), content)?;
    Ok(())
}

fn write_launch_trust_policy(state_path: &Path, node: &Ed25519SigningKey, body: &str) {
    let signed = lillux::signature::sign_content(body, node, "#", None);
    std::fs::write(
        state_path.join(".ryeos/node/policies/launch_trust.yaml"),
        signed,
    )
    .expect("write the launch_trust policy");
}

/// Pin `key` as a project author and then revoke it, while the node is stopped.
async fn pin_then_revoke(
    h: &mut DaemonHarness,
    operator: &Ed25519SigningKey,
    key: &Ed25519SigningKey,
) {
    h.kill_daemon().await.expect("stop the daemon");
    let fingerprint = compute_fingerprint(&key.public_key());
    let document = PublisherTrustDoc {
        public_key: format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
        ),
        fingerprint: fingerprint.clone(),
        owner: "e2e-signer".to_owned(),
    }
    .to_toml();
    for (operation, arguments, inputs) in [
        (
            "node.trust.pin",
            serde_json::json!({"role": "project_author", "spaces": [], "kinds": [], "projects": []}),
            std::collections::BTreeMap::from([("signer".to_owned(), document.into_bytes())]),
        ),
        (
            "node.trust.revoke",
            serde_json::json!({ "fingerprint": fingerprint }),
            std::collections::BTreeMap::new(),
        ),
    ] {
        apply_local(
            &h.state_path,
            &BareHost,
            operator,
            LocalDraft {
                operation: operation.to_owned(),
                arguments,
                inputs,
                expected_result: std::collections::BTreeMap::new(),
            },
        )
        .unwrap_or_else(|error| panic!("{operation} refused: {error:#}"));
    }
    h.respawn_with(|cmd| {
        cmd.env("RUST_LOG", "info");
    })
    .await
    .expect("restart the daemon");
}

struct Outcome {
    status: reqwest::StatusCode,
    body: serde_json::Value,
    model_requests: Vec<serde_json::Value>,
    /// Whether the planted probe tool ran: it writes a marker file when it does.
    tool_ran: bool,
    /// The node's `items.effective` answer for the draft, read after the
    /// launch when the caller asked for it.
    effective: Option<(u16, serde_json::Value)>,
}

impl Outcome {
    fn reached_the_model(&self) -> bool {
        !self.model_requests.is_empty()
    }
    fn text(&self) -> String {
        self.body.to_string()
    }
}

async fn launch_draft(
    admit: bool,
    draft: Draft,
    reference: Reference,
    key_to_revoke: Option<&Ed25519SigningKey>,
    end: EndCondition,
) -> Outcome {
    launch_draft_reading(admit, draft, reference, key_to_revoke, end, false).await
}

async fn launch_draft_reading(
    admit: bool,
    draft: Draft,
    reference: Reference,
    key_to_revoke: Option<&Ed25519SigningKey>,
    end: EndCondition,
    read_effective: bool,
) -> Outcome {
    let calls_a_tool = matches!(reference, Reference::ForgedTool | Reference::SignedTool);
    let mut responses = Vec::new();
    if calls_a_tool {
        responses.push(MockResponse::ToolCall {
            id: "c1".into(),
            name: "probe_probe".into(),
            arguments: "{}".into(),
        });
    }
    responses.push(MockResponse::Text("Done.".into()));
    let mock = MockProvider::start(responses).await;
    let mock_url = mock.base_url.clone();
    let project = tempfile::tempdir().expect("temp project dir");
    let project_path = project.path().to_path_buf();
    let marker_path = project_path.join("probe-ran");
    let revoked = key_to_revoke
        .cloned()
        .unwrap_or_else(|| Ed25519SigningKey::from_seed(&[0x33; 32]));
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
        if admit {
            write_launch_trust_policy(state_path, &fixture.node, ADMIT_DIRECTIVE);
        }
        let mut context = Vec::new();
        if reference == Reference::ForgedKnowledge {
            plant_knowledge_item(
                &project_path,
                "test/ref_root",
                "references:\n  - \"knowledge:test/referenced_note\"\n",
                "The root note.",
                &fixture.publisher,
            )?;
            // The referenced note carries the same kind of forged header.
            let note = project_path.join(".ryeos/knowledge/test/referenced_note.md");
            std::fs::create_dir_all(note.parent().expect("knowledge parent"))?;
            let body =
                "```yaml\nname: referenced_note\ncategory: \"test\"\n```\n\nThe referenced note.\n";
            std::fs::write(note, forged(body))?;
            context.push("knowledge:test/ref_root");
        }
        let tool_reference = matches!(reference, Reference::ForgedTool | Reference::SignedTool);
        if tool_reference {
            plant_probe_tool(
                &project_path,
                &marker_path,
                reference == Reference::ForgedTool,
                &fixture.publisher,
            )?;
        }
        plant_directive(&project_path, draft, &context, tool_reference, &revoked);
        plant_end_condition(state_path, &fixture.node, end)?;
        Ok(())
    };
    let (mut h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env("RUST_LOG", "info");
    })
    .await
    .expect("daemon should start");
    if key_to_revoke.is_some() {
        pin_then_revoke(&mut h, &fixture.user, &revoked).await;
    }
    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        h.post_execute(
            DIRECTIVE_REF,
            project.path().to_str().unwrap(),
            serde_json::json!({"name": "test"}),
        ),
    )
    .await
    .expect("execute timed out")
    .expect("post_execute");
    let effective = if read_effective {
        Some(
            h.post_execute(
                "service:items/effective",
                ".",
                serde_json::json!({
                    "canonical_ref": DIRECTIVE_REF,
                    "project_path": project.path().to_str().unwrap(),
                }),
            )
            .await
            .map(|(status, body)| (status.as_u16(), body))
            .expect("post items/effective"),
        )
    } else {
        None
    };
    Outcome {
        status,
        body,
        model_requests: mock.captured_bodies().await,
        tool_ran: marker_path.exists(),
        effective,
    }
}

/// Every `(key, value)` pair in `value`, depth first, with the key as written.
fn walk_pairs<'a>(value: &'a serde_json::Value, out: &mut Vec<(&'a str, &'a serde_json::Value)>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                out.push((key.as_str(), child));
                walk_pairs(child, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                walk_pairs(item, out);
            }
        }
        _ => {}
    }
}

/// Whether `value` is, or contains anywhere inside it, the string `needle`.
fn mentions(value: &serde_json::Value, needle: &str) -> bool {
    match value {
        serde_json::Value::String(text) => text == needle,
        serde_json::Value::Object(map) => map.values().any(|child| mentions(child, needle)),
        serde_json::Value::Array(items) => items.iter().any(|child| mentions(child, needle)),
        _ => false,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forged_header_launches_under_the_admit_and_is_refused_without_it() {
    let admitted = launch_draft_reading(
        true,
        Draft::Forged,
        Reference::None,
        None,
        EndCondition::None,
        true,
    )
    .await;
    assert_eq!(
        admitted.status,
        reqwest::StatusCode::OK,
        "{}",
        admitted.text()
    );
    assert_eq!(
        admitted.body.pointer("/result/success"),
        Some(&serde_json::Value::Bool(true)),
        "{}",
        admitted.text()
    );
    assert!(admitted.reached_the_model());

    // The header's fingerprint is only a claim: the node's own answer about
    // the draft reports it as such, and the run's response never presents it
    // as a signer.
    let claimed = "ab".repeat(32);
    let (effective_status, effective) = admitted.effective.as_ref().expect("effective answer");
    assert_eq!(*effective_status, 200, "{effective:#}");
    let root_row = effective
        .pointer("/result/authorship")
        .and_then(serde_json::Value::as_array)
        .and_then(|rows| rows.iter().find(|row| row["position"] == "root"))
        .unwrap_or_else(|| panic!("no root authorship row: {effective:#}"));
    assert!(
        root_row["signer_fingerprint"].is_null(),
        "an unpinned header is not the signer: {root_row:#}"
    );
    assert_eq!(root_row["claimed_signer_fingerprint"], claimed.as_str());
    let mut pairs = Vec::new();
    walk_pairs(effective, &mut pairs);
    for (key, value) in &pairs {
        assert!(
            !(*key == "signer_fingerprint" && mentions(value, &claimed)),
            "the claimed fingerprint appears as a signer_fingerprint: {effective:#}"
        );
    }
    let mut run_pairs = Vec::new();
    walk_pairs(&admitted.body, &mut run_pairs);
    for (key, value) in &run_pairs {
        assert!(
            !(key.contains("signer")
                && *key != "claimed_signer_fingerprint"
                && mentions(value, &claimed)),
            "the run response presents the claimed fingerprint under `{key}`: {}",
            admitted.text()
        );
    }

    let refused = launch_draft(
        false,
        Draft::Forged,
        Reference::None,
        None,
        EndCondition::None,
    )
    .await;
    assert_eq!(
        refused.status,
        reqwest::StatusCode::FORBIDDEN,
        "{}",
        refused.text()
    );
    assert!(
        refused.text().contains("effective_trust_refused"),
        "{}",
        refused.text()
    );
    assert!(!refused.reached_the_model());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_item_signed_in_the_old_line_shape_is_refused_even_under_the_admit() {
    // The admit lets a draft with an unverifiable header run; a line in the
    // old shape is not a header the node can read at all, so it is refused
    // by its own typed code, and the answer names the item.
    for admit in [false, true] {
        let refused = launch_draft(
            admit,
            Draft::OldShape,
            Reference::None,
            None,
            EndCondition::None,
        )
        .await;
        assert!(
            !refused.status.is_success(),
            "admit={admit}: an old-shape item must not launch: {}",
            refused.text()
        );
        assert!(
            refused.text().contains("signature_malformed"),
            "admit={admit}: the refusal must carry the typed code: {}",
            refused.text()
        );
        assert!(
            refused.text().contains("test/draft"),
            "admit={admit}: the refusal must name the item: {}",
            refused.text()
        );
        assert!(!refused.reached_the_model());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admit_does_not_launch_a_draft_whose_body_changed_after_its_hash() {
    let outcome = launch_draft(
        true,
        Draft::ForgedThenChanged,
        Reference::None,
        None,
        EndCondition::None,
    )
    .await;
    assert!(outcome.status.is_client_error(), "{}", outcome.text());
    assert!(!outcome.reached_the_model(), "{}", outcome.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admit_does_not_launch_unsigned_work() {
    let outcome = launch_draft(
        true,
        Draft::Unsigned,
        Reference::None,
        None,
        EndCondition::None,
    )
    .await;
    assert_eq!(
        outcome.status,
        reqwest::StatusCode::FORBIDDEN,
        "{}",
        outcome.text()
    );
    assert!(
        outcome.text().contains("effective_trust_unsigned"),
        "{}",
        outcome.text()
    );
    assert!(!outcome.reached_the_model());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admit_does_not_launch_a_draft_signed_by_a_revoked_pinned_key() {
    let revoked = Ed25519SigningKey::from_seed(&[0x44; 32]);
    let outcome = launch_draft(
        true,
        Draft::SignedByRevokedKey,
        Reference::None,
        Some(&revoked),
        EndCondition::None,
    )
    .await;
    assert_eq!(
        outcome.status,
        reqwest::StatusCode::FORBIDDEN,
        "{}",
        outcome.text()
    );
    assert!(
        outcome.text().contains("trust_signer_revoked"),
        "{}",
        outcome.text()
    );
    assert!(!outcome.reached_the_model());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admit_for_directives_does_not_admit_a_referenced_item_of_another_kind() {
    let outcome = launch_draft(
        true,
        Draft::Forged,
        Reference::ForgedKnowledge,
        None,
        EndCondition::None,
    )
    .await;
    assert_eq!(
        outcome.status,
        reqwest::StatusCode::FORBIDDEN,
        "{}",
        outcome.text()
    );
    assert!(
        outcome.text().contains("effective_trust_refused"),
        "{}",
        outcome.text()
    );
    assert!(!outcome.reached_the_model());
}

async fn assert_admit_ended(end: EndCondition, code: &str) {
    let outcome = launch_draft(true, Draft::Forged, Reference::None, None, end).await;
    assert_eq!(
        outcome.status,
        reqwest::StatusCode::FORBIDDEN,
        "{}",
        outcome.text()
    );
    assert!(
        outcome.text().contains("effective_trust_refused"),
        "{}",
        outcome.text()
    );
    assert!(
        outcome.text().contains(code),
        "the refusal names why the admit ended: {}",
        outcome.text()
    );
    assert!(!outcome.reached_the_model());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admit_ends_once_an_admission_token_was_claimed() {
    assert_admit_ended(
        EndCondition::TokenClaimed,
        "launch_trust_admit_ended_token_issued",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admit_ends_once_a_grant_exists_for_another_key() {
    assert_admit_ended(
        EndCondition::ForeignGrant,
        "launch_trust_admit_ended_foreign_grant",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admit_ends_once_another_principal_record_is_pinned() {
    assert_admit_ended(
        EndCondition::ForeignPrincipal,
        "launch_trust_admit_ended_foreign_principal",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admit_for_directives_does_not_let_a_draft_run_a_tool_with_a_forged_header() {
    let control = launch_draft(
        true,
        Draft::Forged,
        Reference::SignedTool,
        None,
        EndCondition::None,
    )
    .await;
    assert_eq!(
        control.status,
        reqwest::StatusCode::OK,
        "{}",
        control.text()
    );
    assert!(
        control.tool_ran,
        "the control tool, signed by the pinned publisher, should run: {}",
        control.text()
    );

    let forged_tool = launch_draft(
        true,
        Draft::Forged,
        Reference::ForgedTool,
        None,
        EndCondition::None,
    )
    .await;
    assert!(
        !forged_tool.tool_ran,
        "a tool with a forged header must not run: {}",
        forged_tool.text()
    );
}
