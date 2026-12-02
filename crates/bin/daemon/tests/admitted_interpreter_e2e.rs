//! A project Tool whose interpreter is its own pinned realization member runs
//! on that admitted member, never on the host interpreter.
//!
//! Everything runs through a real daemon:
//!
//! 1. `service:external-content/import` retains a directory tree from a
//!    declared import root. The tree holds one executable at
//!    `python/bin/python3.14`: a shell script that prints a marker line and
//!    then hands its arguments to the system Python.
//! 2. The caller pushes a head of its project whose signed Python Tool declares
//!    that tree as locator-free pinned external content (mounted under
//!    `execution_runtime`) and selects `env_config.interpreter:
//!    realization_member` for the realization's executable. Then
//!    `service:external-content/bind` binds the tree to the project once
//!    (`consumer_kind: project_product`).
//! 3. Launches pinned to the caller's current head find that binding. The
//!    Tool's output holds the marker only the admitted member prints.
//!
//! The fixture lives under this test's own temporary directory and the node's
//! realization store. It is never placed under a system runtime surface, and no
//! isolation rule is relaxed for it.

use ryeosd::test_support as common;
#[path = "common/project_push.rs"]
mod project_push;

use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use common::DaemonHarness;
use common::fast_fixture::FastFixture;
use lillux::crypto::SigningKey;
use ryeos_app::execution_policy::{
    ChildProjectPolicy, ExecutionEnvironmentPolicy, ExecutionPolicy, ExecutionResponse,
    PinnedRealization, PinnedSource, ProjectExecutionPolicy,
};
use serde_json::{Value, json};

const IMPORT_ROOT: &str = "admitted-interpreter-inputs";
const TREE_NAME: &str = "interpreter-tree";
const MEMBER_PATH: &str = "python/bin/python3.14";
const ABSENT_MEMBER_PATH: &str = "python/bin/python-absent";
const REALIZATION_ID: &str = "python";
const MARKER: &str = "ADMITTED-INTERPRETER-FIXTURE";
const MAXIMUM_BYTES: u64 = 1024 * 1024;
const TOOL_REF: &str = "tool:test/admitted-interpreter";
const PROJECT_NAME: &str = "interpreter-project";
const BINDING_UNAVAILABLE: &str = "external_content_binding_unavailable";

/// The fixture interpreter: it announces itself, then runs the arguments it
/// was given (the runtime's own `-I -B -u -c <loader>` invocation) on the
/// system Python.
const FIXTURE_INTERPRETER: &str =
    "#!/bin/sh\nprintf '%s\\n' 'ADMITTED-INTERPRETER-FIXTURE'\nexec /usr/bin/python3 \"$@\"\n";

/// Declare `input_root` as a signed import root of the node, before the
/// policy generation is sealed by initialization.
fn admit_import_root(state: &Path, fixture: &FastFixture, input_root: &Path) -> Result<()> {
    use ryeos_node_runtime::node_policy::sections::external_content::{
        ExternalContentImportPolicyRecord, ExternalContentImportRoot,
    };
    let root = lillux::PinnedDirectory::open(input_root)?.context("import root is absent")?;
    let path = state.join(".ryeos/node/policies/external_content.yaml");
    let mut policy: ExternalContentImportPolicyRecord = serde_yaml::from_str(
        &lillux::signature::strip_signature_lines(&std::fs::read_to_string(&path)?),
    )?;
    ensure!(
        policy.limits.max_file_bytes >= MAXIMUM_BYTES
            && policy.limits.max_total_bytes >= MAXIMUM_BYTES,
        "fixture import limits cannot admit the payload"
    );
    policy.roots.insert(
        IMPORT_ROOT.into(),
        ExternalContentImportRoot {
            path: input_root.to_path_buf(),
            root_identity: root.identity()?,
            in_place: None,
        },
    );
    policy.validate()?;
    std::fs::write(
        path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&policy)?,
            &fixture.node,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

/// Switch the fixture's local lane to enforced isolation through the signed
/// Core backend, as the other enforced e2e fixtures do. A realization-member
/// command is launched only from a descriptor-mounted, enforced sandbox, so a
/// node that cannot enforce fails these tests rather than skipping them.
fn enforce_isolation(state: &Path, fixture: &FastFixture) -> Result<()> {
    let path = state.join(".ryeos/node/policies/isolation.yaml");
    let mut document: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(
        &std::fs::read_to_string(&path)?,
    ))?;
    let document_policy: ryeos_engine::isolation::IsolationPolicyDocument =
        serde_json::from_value(document["policy"].clone())?;
    let mut isolation = document_policy
        .into_selected_policy()
        .map_err(anyhow::Error::msg)?;
    isolation.mode = ryeos_engine::isolation::IsolationMode::Enforce;
    isolation.backend = Some(ryeos_isolation_protocol::IsolationBackendSelection {
        bundle: "core".into(),
        implementation: "linux-lillux".into(),
    });
    isolation.filesystem.proc_filesystem =
        ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespace;
    ryeos_engine::isolation::IsolationRuntime::validate_policy(&isolation)?;
    document["policy"] = serde_json::to_value(
        ryeos_engine::isolation::IsolationPolicyDocument::from_selected_policy(isolation),
    )?;
    std::fs::write(
        path,
        lillux::signature::sign_content(
            &serde_yaml::to_string(&document)?,
            &fixture.node,
            "#",
            None,
        ),
    )?;
    Ok(())
}

/// Write the fixture interpreter tree under `inputs`.
fn write_interpreter_tree(inputs: &Path) -> Result<()> {
    let member = inputs.join(TREE_NAME).join(MEMBER_PATH);
    std::fs::create_dir_all(member.parent().context("member parent")?)?;
    lillux::cas::materialize_executable(&member, FIXTURE_INTERPRETER.as_bytes(), 0o755)?;
    Ok(())
}

/// One revision of the Tool: it declares the retained tree named by
/// `manifest_hash` and selects `member` of it as its interpreter. `revision`
/// changes the Tool's signed bytes without changing what it declares.
fn write_tool(
    project: &Path,
    signer: &SigningKey,
    manifest_hash: &str,
    member: &str,
    revision: u32,
) -> Result<()> {
    let body = format!(
        r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "test"
#   version: "1.0.{revision}"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "Run on the admitted interpreter, revision {revision}"
#   external_content:
#     - id: {REALIZATION_ID}
#       kind: tree
#       mode: pinned
#       digest: "{manifest_hash}"
#       mount_root: execution_runtime
#       mount: {REALIZATION_ID}
#   env_config:
#     interpreter: {{type: realization_member, realization_id: {REALIZATION_ID}, relative_path: {member}}}

print("tool-revision={revision}")
"#
    );
    let path = project.join(".ryeos/tools/test/admitted-interpreter.py");
    std::fs::create_dir_all(path.parent().context("tool parent")?)?;
    std::fs::write(
        path,
        lillux::signature::sign_content(&body, signer, "#", None),
    )?;
    Ok(())
}

async fn service(h: &DaemonHarness, item_ref: &str, parameters: Value) -> Result<Value> {
    let (status, response) = tokio::time::timeout(
        Duration::from_secs(120),
        h.post_execute(item_ref, ".", parameters),
    )
    .await
    .with_context(|| format!("{item_ref} timed out"))??;
    ensure!(
        status.is_success(),
        "{item_ref} failed: {status}: {response}"
    );
    response
        .get("result")
        .cloned()
        .with_context(|| format!("{item_ref} returned no result: {response}"))
}

/// The policy of a launch pinned to `snapshot_hash`, read-only, with no
/// environment overlay.
fn snapshot_policy(snapshot_hash: &str) -> Result<ExecutionPolicy> {
    let mut policy = ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait);
    policy.environment = ExecutionEnvironmentPolicy::None;
    policy.project = ProjectExecutionPolicy::Pinned {
        source: PinnedSource::Snapshot {
            hash: snapshot_hash.to_owned(),
        },
        realization: PinnedRealization::ReadOnly,
        child_policy: ChildProjectPolicy::Inherit,
    };
    policy.validate()?;
    Ok(policy)
}

/// The first string `code` anywhere in a refusal body.
fn refusal_code(body: &Value) -> Option<String> {
    match body {
        Value::Object(map) => map
            .get("code")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| map.values().find_map(refusal_code)),
        Value::Array(items) => items.iter().find_map(refusal_code),
        _ => None,
    }
}

fn completed(body: &Value) -> bool {
    body.pointer("/thread/status") == Some(&json!("completed"))
}

/// A daemon with the fixture interpreter tree retained and the caller's first
/// head of the project pushed. The tree is bound to the project only when
/// `bind` is set.
struct Scenario {
    h: DaemonHarness,
    fixture: FastFixture,
    _inputs: tempfile::TempDir,
    source: tempfile::TempDir,
    _live: tempfile::TempDir,
    live_path: String,
    manifest_hash: String,
    head1: String,
}

impl Scenario {
    async fn start(bind: bool, member: &str) -> Result<Self> {
        let inputs = tempfile::tempdir()?;
        write_interpreter_tree(inputs.path())?;
        let input_root = inputs.path().to_path_buf();
        let (h, fixture) = DaemonHarness::start_fast_with(
            move |state, _user, fixture| {
                admit_import_root(state, fixture, &input_root)?;
                enforce_isolation(state, fixture)
            },
            |_| {},
        )
        .await?;
        let mode = common::fast_fixture::node_isolation_mode(&h.state_path)?;
        ensure!(
            mode == "enforce",
            "the fixture node must run enforced isolation, not `{mode}`"
        );

        let imported = service(
            &h,
            "service:external-content/import",
            json!({
                "source": "filesystem", "root": IMPORT_ROOT, "path": TREE_NAME,
                "shape": "tree", "storage": "content", "maximum_bytes": MAXIMUM_BYTES,
            }),
        )
        .await?;
        ensure!(
            imported["manifest_kind"] == ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
            "the import did not produce a content manifest: {imported}"
        );
        let manifest_hash = imported["manifest_hash"]
            .as_str()
            .context("import returned no manifest hash")?
            .to_owned();

        let manifest = format!("name: {PROJECT_NAME}\n");
        let source = tempfile::tempdir()?;
        std::fs::create_dir_all(source.path().join(".ryeos"))?;
        std::fs::write(source.path().join(".ryeos/manifest.yaml"), &manifest)?;
        write_tool(source.path(), &fixture.publisher, &manifest_hash, member, 1)?;
        let live = tempfile::tempdir()?;
        std::fs::create_dir_all(live.path().join(".ryeos"))?;
        std::fs::write(live.path().join(".ryeos/manifest.yaml"), &manifest)?;
        let live_path = live
            .path()
            .canonicalize()?
            .to_str()
            .context("utf-8 live checkout")?
            .to_owned();
        let head1 = project_push::capture_ai_only_snapshot(source.path(), None)?;
        let head1 = project_push::push_snapshot(&h, &live_path, &head1)
            .await?
            .snapshot_hash;

        if bind {
            let owner = service(&h, "service:project/owner", json!({})).await?;
            let project_identity = format!(
                "{}/{PROJECT_NAME}",
                owner["owner"]
                    .as_str()
                    .with_context(|| format!("project/owner returned no owner: {owner}"))?
            );
            let bound = service(
                &h,
                "service:external-content/bind",
                json!({
                    "staging_id": imported["staging_id"],
                    "request_digest": imported["request_digest"],
                    "manifest_hash": manifest_hash, "consumer_kind": "project_product",
                    "project_identity": project_identity,
                }),
            )
            .await?;
            ensure!(
                bound["project_identity"] == project_identity.as_str()
                    && bound["manifest_hash"] == manifest_hash.as_str(),
                "bind did not name exactly the project and the tree: {bound}"
            );
        }
        Ok(Self {
            h,
            fixture,
            _inputs: inputs,
            source,
            _live: live,
            live_path,
            manifest_hash,
            head1,
        })
    }

    /// Rewrite the Tool as `revision` (same declaration, new signed bytes) and
    /// push it as the caller's next head after `parent`.
    async fn push_revision(&self, revision: u32, parent: &str) -> Result<String> {
        write_tool(
            self.source.path(),
            &self.fixture.publisher,
            &self.manifest_hash,
            MEMBER_PATH,
            revision,
        )?;
        let captured = project_push::capture_ai_only_snapshot(self.source.path(), Some(parent))?;
        Ok(
            project_push::push_snapshot(&self.h, &self.live_path, &captured)
                .await?
                .snapshot_hash,
        )
    }

    async fn launch(&self, snapshot_hash: &str) -> Result<(reqwest::StatusCode, Value)> {
        tokio::time::timeout(
            Duration::from_secs(120),
            self.h.post_json(
                "/execute",
                json!({
                    "item_ref": TOOL_REF, "project_path": self.live_path, "ref_bindings": {},
                    "parameters": {}, "execution_policy": snapshot_policy(snapshot_hash)?,
                }),
            ),
        )
        .await
        .context("launch timed out")?
    }

    /// Require a completed launch of `revision` whose output holds the
    /// marker only the admitted member prints.
    async fn require_runs_on_admitted_member(
        &self,
        snapshot_hash: &str,
        revision: u32,
        what: &str,
    ) -> Result<()> {
        let (status, body) = self.launch(snapshot_hash).await?;
        ensure!(
            status.is_success() && completed(&body),
            "{what}: the Tool did not complete: {status}: {body}"
        );
        let text = body.to_string();
        ensure!(
            text.contains(MARKER),
            "{what}: the output lacks the admitted interpreter's marker, so it did not run on the admitted member: {body}"
        );
        ensure!(
            text.contains(&format!("tool-revision={revision}")),
            "{what}: the Tool's own revision {revision} is not in the output: {body}"
        );
        Ok(())
    }

    /// Require a launch that neither completes nor carries output from any
    /// interpreter, and return its refusal.
    async fn require_not_run(&self, snapshot_hash: &str, what: &str) -> Result<Value> {
        let (status, body) = self.launch(snapshot_hash).await?;
        ensure!(
            !(status.is_success() && completed(&body)),
            "{what}: the launch must not complete: {status}: {body}"
        );
        let text = body.to_string();
        ensure!(
            !text.contains(MARKER) && !text.contains("tool-revision="),
            "{what}: a refused launch must not carry any interpreter's output: {body}"
        );
        Ok(body)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tool_runs_on_its_own_admitted_realization_member() -> Result<()> {
    let scenario = Scenario::start(true, MEMBER_PATH).await?;
    scenario
        .require_runs_on_admitted_member(&scenario.head1, 1, "first revision")
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn second_revision_runs_on_the_same_binding() -> Result<()> {
    let scenario = Scenario::start(true, MEMBER_PATH).await?;
    scenario
        .require_runs_on_admitted_member(&scenario.head1, 1, "first revision")
        .await?;
    // New signed bytes, the same declaration, and no operator command between
    // the two launches.
    let head2 = scenario.push_revision(2, &scenario.head1).await?;
    ensure!(head2 != scenario.head1, "the second revision is a new head");
    scenario
        .require_runs_on_admitted_member(&head2, 2, "second revision")
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn unbound_tool_is_refused_binding_unavailable() -> Result<()> {
    let scenario = Scenario::start(false, MEMBER_PATH).await?;
    let body = scenario
        .require_not_run(&scenario.head1, "a Tool with no binding")
        .await?;
    ensure!(
        refusal_code(&body).as_deref() == Some(BINDING_UNAVAILABLE),
        "expected refusal code `{BINDING_UNAVAILABLE}`, got: {body}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn member_absent_from_the_manifest_is_refused_at_launch() -> Result<()> {
    let scenario = Scenario::start(true, ABSENT_MEMBER_PATH).await?;
    // The tree is bound, so the refusal comes from the member the Tool names,
    // not from the binding. The host interpreter is never a substitute.
    let body = scenario
        .require_not_run(&scenario.head1, "a member absent from the manifest")
        .await?;
    ensure!(
        refusal_code(&body).as_deref() != Some(BINDING_UNAVAILABLE),
        "the bound tree must be found; only its member is absent: {body}"
    );
    // The node enforces isolation, so the refusal is the member's absence and
    // not the enforcement requirement.
    let text = body.to_string();
    ensure!(
        !text.contains("require enforced descriptor-mounted isolation"),
        "the refusal must not be the enforcement refusal: {body}"
    );
    ensure!(
        text.contains("is absent from"),
        "the refusal must name the absent member: {body}"
    );
    Ok(())
}
