//! A project Tool's binding to retained external content names the project
//! (owner and name), the content and the node, never a snapshot or the
//! Tool's bytes.
//!
//! Everything runs through a real daemon:
//!
//! 1. `service:external-content/import` retains a small file from a declared
//!    import root.
//! 2. The caller pushes a head of its project whose signed Tool declares that
//!    file as locator-free pinned external content, and
//!    `service:external-content/bind` binds the file to the project once
//!    (`consumer_kind: project_product`).
//! 3. Launches pinned to the caller's current head state the project identity
//!    and find the binding; every refusal below is judged before or instead of
//!    the binding, and keeps its own code.

use crate::project_apply;
use crate::project_push;
use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use common::DaemonHarness;
use common::fast_fixture::{FastFixture, write_authorized_key_with_own_scopes};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{
    ChildProjectPolicy, ExecutionEnvironmentPolicy, ExecutionPolicy, ExecutionResponse,
    PinnedRealization, PinnedSource, ProjectExecutionPolicy,
};
use serde_json::{Value, json};

const IMPORT_ROOT: &str = "project-binding-inputs";
const PRODUCT_NAME: &str = "product.bin";
const OTHER_PRODUCT_NAME: &str = "other-product.bin";
const PRODUCT_BYTES: &[u8] = b"interpreter product, revision-independent\n";
const OTHER_PRODUCT_BYTES: &[u8] = b"a different interpreter product\n";
const MAXIMUM_BYTES: u64 = 1024 * 1024;
const TOOL_REF: &str = "tool:test/product-reader";
const PROJECT_NAME: &str = "binding-project";
const BINDING_UNAVAILABLE: &str = "external_content_binding_unavailable";
const IDENTITY_ABSENT: &str = "external_content_project_identity_absent";
const STRANDED_REF: &str = "service:external-content/stranded";
const STRANDED_CAPABILITY: &str = "ryeos.execute.service.external-content/stranded";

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

/// Register a bundle holding one Tool, signed by the publisher, that declares
/// `manifest_hash` as pinned external content.
fn install_declaring_bundle(
    state: &Path,
    user: &Path,
    fixture: &FastFixture,
    manifest_hash: &str,
) -> Result<()> {
    // The directory name is the bundle name the node verifies.
    let root = user.join("stranded-declarer");
    let tools = root.join(".ryeos/tools/stranded-declarer");
    std::fs::create_dir_all(&tools)?;
    let body = format!(
        r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "stranded-declarer"
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "An installed Tool that declares external content"
#   external_content:
#     - id: product
#       kind: file
#       mode: pinned
#       digest: "{manifest_hash}"
#       mount_root: project
#       mount: data/product.bin

print("{{}}")
"#
    );
    std::fs::write(
        tools.join("reads.py"),
        lillux::signature::sign_content(&body, &fixture.publisher, "#", None),
    )?;
    common::fast_fixture::set_fixture_bundle_modes(&root)?;
    common::fast_fixture::register_fixture_bundle(state, "stranded-declarer", &root, fixture)
}

/// One revision of the consumer Tool: it mounts the retained file named by
/// `manifest_hash` and reports the SHA-256 of the bytes it sees. `revision`
/// changes the Tool's signed bytes without changing what it declares.
fn write_consumer_tool(
    project: &Path,
    signer: &Ed25519SigningKey,
    manifest_hash: &str,
    revision: u32,
) -> Result<()> {
    let body = format!(
        r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "test"
#   version: "1.0.{revision}"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "Read the project's interpreter product, revision {revision}"
#   external_content:
#     - id: product
#       kind: file
#       mode: pinned
#       digest: "{manifest_hash}"
#       mount_root: project
#       mount: data/product.bin

import hashlib
import json
import os
import sys

REVISION = {revision}
project = sys.argv[sys.argv.index("--project-path") + 1]
path = os.path.join(project, "data", "product.bin")
digest = None
if os.path.isfile(path):
    with open(path, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
print(json.dumps({{"sha256": digest, "revision": REVISION}}))
"#
    );
    let path = project.join(".ryeos/tools/test/product-reader.py");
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
        "{item_ref} failed: {status}: {response}\nnode log tail:\n{}",
        h.stderr_tail(40)
    );
    response
        .get("result")
        .cloned()
        .with_context(|| format!("{item_ref} returned no result: {response}"))
}

async fn import_file(h: &DaemonHarness, name: &str) -> Result<Value> {
    let imported = service(
        h,
        "service:external-content/import-filesystem",
        json!({
            "root": IMPORT_ROOT, "path": name,
            "shape": "file", "storage": "content", "maximum_bytes": MAXIMUM_BYTES,
        }),
    )
    .await?;
    ensure!(
        imported["manifest_kind"] == ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
        "the import did not produce a content manifest: {imported}"
    );
    Ok(imported)
}

fn manifest_hash(imported: &Value) -> Result<String> {
    Ok(imported["manifest_hash"]
        .as_str()
        .context("import returned no manifest hash")?
        .to_owned())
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

/// POST `body` to `route` signed by `key` instead of the harness's own key.
async fn post_json_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    route: &str,
    body: &Value,
) -> Result<(reqwest::StatusCode, Value)> {
    let bytes = serde_json::to_vec(body)?;
    let node_key = h.node_key.as_ref().context("fast fixture node key")?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{}", h.bind, route))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", route, &bytes)
    {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    Ok((status, response.json().await.unwrap_or_else(|_| json!({}))))
}

const TOOL_CAPABILITY: &str = "ryeos.execute.tool.test/product-reader";

/// An RFC 3339 instant `delay_ms` from now.
fn fire_at(delay_ms: i64) -> Result<String> {
    ryeos_effect_contract::rfc3339::format_unix_millis(lillux::time::timestamp_millis() + delay_ms)
}

/// The policy of a scheduled fire pinned to `snapshot_hash`, read-only.
fn schedule_policy(snapshot_hash: &str) -> ExecutionPolicy {
    ExecutionPolicy::local_pinned_snapshot_read_only(
        ExecutionResponse::Accepted,
        snapshot_hash.to_owned(),
    )
    .exclude_operator_vault()
}

/// A daemon with one retained product bound to the caller's project, and
/// the caller's first head of that project pushed.
struct Scenario {
    h: DaemonHarness,
    fixture: FastFixture,
    _inputs: tempfile::TempDir,
    source: tempfile::TempDir,
    _live: tempfile::TempDir,
    live_path: String,
    project_identity: String,
    manifest_hash: String,
    binding_subject_id: String,
    head1: String,
}

impl Scenario {
    /// `narrow` is a second key the node authorizes with exactly `scopes`, each
    /// at scope own.
    async fn start(narrow: Option<(Ed25519SigningKey, &'static [&'static str])>) -> Result<Self> {
        Self::start_with(narrow, None).await
    }

    /// `bundle_declares` installs a bundle whose Tool declares that content.
    async fn start_with(
        narrow: Option<(Ed25519SigningKey, &'static [&'static str])>,
        bundle_declares: Option<String>,
    ) -> Result<Self> {
        Self::start_bound(narrow, bundle_declares, false).await
    }

    /// [`Self::start_with`], with the content bound to the first head alone
    /// (a pinned-project binding made by `bind-selected`, no products
    /// selected) when `pinned`, and to the project as a whole otherwise.
    async fn start_bound(
        narrow: Option<(Ed25519SigningKey, &'static [&'static str])>,
        bundle_declares: Option<String>,
        pinned: bool,
    ) -> Result<Self> {
        let inputs = tempfile::tempdir()?;
        std::fs::write(inputs.path().join(PRODUCT_NAME), PRODUCT_BYTES)?;
        std::fs::write(inputs.path().join(OTHER_PRODUCT_NAME), OTHER_PRODUCT_BYTES)?;
        let input_root = inputs.path().to_path_buf();
        let (h, fixture) = DaemonHarness::start_fast_with(
            move |state, user, fixture| {
                admit_import_root(state, fixture, &input_root)?;
                if let Some(digest) = &bundle_declares {
                    install_declaring_bundle(state, user, fixture, digest)?;
                }
                if let Some((key, scopes)) = &narrow {
                    // A member's key: each capability at scope own.
                    write_authorized_key_with_own_scopes(state, key, &fixture.node, scopes)?;
                }
                Ok(())
            },
            |_| {},
        )
        .await?;

        let imported = import_file(&h, PRODUCT_NAME).await?;
        let manifest_hash = manifest_hash(&imported)?;

        let manifest = format!("name: {PROJECT_NAME}\n");
        let source = tempfile::tempdir()?;
        std::fs::create_dir_all(source.path().join(".ryeos"))?;
        std::fs::write(source.path().join(".ryeos/manifest.yaml"), &manifest)?;
        write_consumer_tool(source.path(), &fixture.publisher, &manifest_hash, 1)?;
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

        let owner = service(&h, "service:project/owner", json!({})).await?;
        let project_identity = format!(
            "{}/{PROJECT_NAME}",
            owner["owner"]
                .as_str()
                .with_context(|| format!("project/owner returned no owner: {owner}"))?
        );
        let bound = if pinned {
            service(
                &h,
                "service:external-content/bind-selected",
                json!({
                    "staging_id": imported["staging_id"],
                    "request_digest": imported["request_digest"],
                    "manifest_hash": manifest_hash,
                    "consumer_ref": TOOL_REF,
                    "consumer_kind": "pinned_project",
                    "project_snapshot_hash": head1,
                    "project_path": live_path,
                    "product_selections": [],
                    "product_owner_principal": format!(
                        "fp:{}",
                        lillux::crypto::fingerprint(&fixture.user.public_key())
                    ),
                }),
            )
            .await?
        } else {
            service(
                &h,
                "service:external-content/bind-project-product",
                json!({
                    "staging_id": imported["staging_id"], "request_digest": imported["request_digest"],
                    "manifest_hash": manifest_hash,
                    "project_identity": project_identity,
                }),
            )
            .await?
        };
        if !pinned {
            ensure!(
                bound["project_identity"] == project_identity.as_str()
                    && bound["manifest_hash"] == manifest_hash.as_str()
                    && bound["consumer_ref"].is_null()
                    && bound["publisher_fingerprint"].is_null(),
                "bind did not name exactly the project and the product: {bound}"
            );
        }
        let binding_subject_id = bound["binding_subject_id"]
            .as_str()
            .context("bind returned no binding subject")?
            .to_owned();
        Ok(Self {
            h,
            fixture,
            _inputs: inputs,
            source,
            _live: live,
            live_path,
            project_identity,
            manifest_hash,
            binding_subject_id,
            head1,
        })
    }

    /// Rewrite the Tool as `revision` naming `manifest_hash`, signed by
    /// `signer`, and push it as the caller's next head after `parent`.
    async fn push_revision(
        &self,
        signer: &Ed25519SigningKey,
        manifest_hash: &str,
        revision: u32,
        parent: &str,
    ) -> Result<String> {
        write_consumer_tool(self.source.path(), signer, manifest_hash, revision)?;
        let captured = project_push::capture_ai_only_snapshot(self.source.path(), Some(parent))?;
        Ok(
            project_push::push_snapshot(&self.h, &self.live_path, &captured)
                .await?
                .snapshot_hash,
        )
    }

    /// Replace the Tool with one that declares no external content, signed by
    /// the publisher, and push it as the caller's next head after `parent`.
    async fn push_without_declaration(&self, parent: &str) -> Result<String> {
        let body = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "test"
#   version: "2.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "Reads no external content"

print("{}")
"#;
        std::fs::write(
            self.source
                .path()
                .join(".ryeos/tools/test/product-reader.py"),
            lillux::signature::sign_content(body, &self.fixture.publisher, "#", None),
        )?;
        let captured = project_push::capture_ai_only_snapshot(self.source.path(), Some(parent))?;
        Ok(
            project_push::push_snapshot(&self.h, &self.live_path, &captured)
                .await?
                .snapshot_hash,
        )
    }

    async fn stranded(&self) -> Result<Value> {
        service(&self.h, STRANDED_REF, json!({})).await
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
        .context("consumer launch timed out")?
    }

    /// Require a completed launch that ran `revision` and, where the mount is
    /// visible, read exactly the retained product.
    async fn require_runs(&self, snapshot_hash: &str, revision: u32, what: &str) -> Result<()> {
        let (status, body) = self.launch(snapshot_hash).await?;
        ensure!(
            status.is_success() && completed(&body),
            "{what}: consumer did not complete: {status}: {body}"
        );
        let result = body
            .pointer("/result/result/stdout")
            .or_else(|| body.pointer("/result/result"))
            .cloned()
            .unwrap_or(Value::Null);
        if let Some(seen) = result.get("revision") {
            ensure!(
                seen == &json!(revision),
                "{what}: ran revision {seen}, expected {revision}: {body}"
            );
        }
        if let Some(seen) = result.get("sha256").and_then(Value::as_str) {
            ensure!(
                seen == lillux::sha256_hex(PRODUCT_BYTES),
                "{what}: consumer read {seen}, not the retained product: {body}"
            );
        }
        Ok(())
    }

    /// Require a launch refused with exactly `code`.
    async fn require_refused(&self, snapshot_hash: &str, code: &str, what: &str) -> Result<Value> {
        let (status, body) = self.launch(snapshot_hash).await?;
        ensure!(
            !(status.is_success() && completed(&body)),
            "{what}: the launch must not complete: {status}: {body}"
        );
        ensure!(
            refusal_code(&body).as_deref() == Some(code),
            "{what}: expected refusal code `{code}`, got {status}: {body}"
        );
        Ok(body)
    }

    /// Register a one-shot schedule of the consumer pinned to
    /// `snapshot_hash`, due `delay_ms` from now.
    async fn register_fire(
        &self,
        schedule_id: &str,
        snapshot_hash: &str,
        delay_ms: i64,
    ) -> Result<()> {
        let registered = service(
            &self.h,
            "service:scheduler/register",
            json!({
                "schedule_id": schedule_id,
                "item_ref": TOOL_REF,
                "ref_bindings": {},
                "schedule_type": "at",
                "expression": fire_at(delay_ms)?,
                "params": {},
                "timezone": "UTC",
                "misfire_policy": "skip",
                "overlap_policy": "skip",
                "lateness_grace_secs": 60,
                "enabled": true,
                "project_root": self.live_path,
                "capabilities": [TOOL_CAPABILITY],
                "execution_policy": schedule_policy(snapshot_hash),
            }),
        )
        .await?;
        ensure!(
            registered.is_object(),
            "scheduler/register returned no record: {registered}"
        );
        Ok(())
    }

    /// The first fire of `schedule_id` once it is terminal.
    async fn terminal_fire(&self, schedule_id: &str) -> Result<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        loop {
            let fires = service(
                &self.h,
                "service:scheduler/show_fires",
                json!({"schedule_id": schedule_id}),
            )
            .await?;
            if let Some(fire) = fires["fires"]
                .as_array()
                .and_then(|fires| fires.first())
                .filter(|fire| matches!(fire["status"].as_str(), Some("failed" | "completed")))
            {
                return Ok(fire.clone());
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "schedule {schedule_id} never reached a terminal fire: {fires}"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    async fn project_bindings(&self) -> Result<Value> {
        service(
            &self.h,
            "service:external-content/bindings",
            json!({
                "consumer_kind": "project_product",
                "project_identity": self.project_identity,
            }),
        )
        .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_revisions_run_on_one_project_binding() -> Result<()> {
    let scenario = Scenario::start(None).await?;
    scenario
        .require_runs(&scenario.head1, 1, "first revision")
        .await?;
    // A new revision of the Tool (new signed bytes, the same product) runs
    // with no operator command between the two launches.
    let head2 = scenario
        .push_revision(
            &scenario.fixture.publisher,
            &scenario.manifest_hash,
            2,
            &scenario.head1,
        )
        .await?;
    ensure!(head2 != scenario.head1, "the second revision is a new head");
    scenario.require_runs(&head2, 2, "second revision").await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn snapshot_change_keeps_binding() -> Result<()> {
    let scenario = Scenario::start(None).await?;
    let before = scenario.project_bindings().await?;
    let head2 = scenario
        .push_revision(
            &scenario.fixture.publisher,
            &scenario.manifest_hash,
            2,
            &scenario.head1,
        )
        .await?;
    scenario.require_runs(&head2, 2, "second revision").await?;
    let after = scenario.project_bindings().await?;
    for listing in [&before, &after] {
        ensure!(
            listing["project_identity"] == scenario.project_identity.as_str(),
            "the listing names another project: {listing}"
        );
        let bindings = listing["bindings"]
            .as_array()
            .with_context(|| format!("the listing has no bindings: {listing}"))?;
        ensure!(
            bindings.len() == 1,
            "a project and one product hold exactly one binding head: {listing}"
        );
        let binding = &bindings[0];
        ensure!(
            binding["binding_subject_id"] == scenario.binding_subject_id.as_str()
                && binding["manifest_hash"] == scenario.manifest_hash.as_str()
                && binding["status"] == "current"
                && binding["consumer"]["kind"] == "project_product"
                && binding["consumer"]["project_identity"] == scenario.project_identity.as_str(),
            "the one binding is unchanged and current: {listing}"
        );
    }
    ensure!(
        before["bindings"][0]["binding_hash"] == after["bindings"][0]["binding_hash"],
        "a new head writes no binding: before {before}, after {after}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn other_product_revision_refused() -> Result<()> {
    let scenario = Scenario::start(None).await?;
    // The other product is retained but bound to nothing.
    let other = manifest_hash(&import_file(&scenario.h, OTHER_PRODUCT_NAME).await?)?;
    ensure!(other != scenario.manifest_hash, "two distinct products");
    let head2 = scenario
        .push_revision(&scenario.fixture.publisher, &other, 2, &scenario.head1)
        .await?;
    let body = scenario
        .require_refused(
            &head2,
            BINDING_UNAVAILABLE,
            "a revision naming another product",
        )
        .await?;
    ensure!(
        body.to_string().contains(&other),
        "the refusal names the unbound product: {body}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn no_project_identity_refused_typed() -> Result<()> {
    let scenario = Scenario::start(None).await?;
    let head2 = scenario
        .push_revision(
            &scenario.fixture.publisher,
            &scenario.manifest_hash,
            2,
            &scenario.head1,
        )
        .await?;
    scenario.require_runs(&head2, 2, "current head").await?;
    // The first snapshot is no longer the caller's head, so its launch states
    // no project identity; the snapshot is never used in its place.
    scenario
        .require_refused(&scenario.head1, IDENTITY_ABSENT, "a superseded snapshot")
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn product_slot_tool_still_needs_rebind_per_revision() -> Result<()> {
    // The same content bound to one head alone (the binding a tool with
    // product slots has, made by the same `bind-selected` the command line
    // uses) is not carried to the next revision: the project-wide binding of
    // the other tests is a different kind and does not stand in for it.
    let scenario = Scenario::start_bound(None, None, true).await?;
    scenario
        .require_runs(&scenario.head1, 1, "the head it was bound to")
        .await?;
    let head2 = scenario
        .push_revision(
            &scenario.fixture.publisher,
            &scenario.manifest_hash,
            2,
            &scenario.head1,
        )
        .await?;
    let (status, body) = scenario.launch(&head2).await?;
    ensure!(
        status == reqwest::StatusCode::CONFLICT
            && refusal_code(&body).as_deref() == Some("content_binding_missing"),
        "the next revision needs a rebind, got {status}: {body}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn no_live_write_finds_no_binding() -> Result<()> {
    // A launch of the live checkout (a pinned capture of the files on disk,
    // with no pushed snapshot) states no project identity the node
    // established, so the project's binding is never found for it: the
    // identity is the one admission set, never the caller's.
    let scenario = Scenario::start(None).await?;
    // The live checkout carries the Tool the pushed heads carry.
    let tool_dir = std::path::Path::new(&scenario.live_path).join(".ryeos/tools/test");
    std::fs::create_dir_all(&tool_dir)?;
    std::fs::copy(
        scenario
            .source
            .path()
            .join(".ryeos/tools/test/product-reader.py"),
        tool_dir.join("product-reader.py"),
    )?;
    let mut policy = ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait);
    policy.environment = ExecutionEnvironmentPolicy::None;
    policy.validate()?;
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(120),
        scenario.h.post_json(
            "/execute",
            json!({
                "item_ref": TOOL_REF, "project_path": scenario.live_path, "ref_bindings": {},
                "parameters": {}, "execution_policy": policy,
            }),
        ),
    )
    .await
    .context("live launch timed out")??;
    ensure!(
        !(status.is_success() && completed(&body)),
        "a live launch must not run on the project binding: {status}: {body}"
    );
    ensure!(
        refusal_code(&body).as_deref() == Some(IDENTITY_ABSENT),
        "a live launch finds no project identity: {status}: {body}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_signer_revision_refused() -> Result<()> {
    let scenario = Scenario::start(None).await?;
    // A key the node does not trust for the project signs the next revision.
    let untrusted = Ed25519SigningKey::from_seed(&[0x5cu8; 32]);
    let head2 = scenario
        .push_revision(&untrusted, &scenario.manifest_hash, 2, &scenario.head1)
        .await?;
    let (status, body) = scenario.launch(&head2).await?;
    ensure!(
        !(status.is_success() && completed(&body)),
        "an untrusted revision must not run: {status}: {body}"
    );
    let code = refusal_code(&body);
    ensure!(
        code.as_deref() == Some("effective_trust_refused"),
        "an untrusted revision is refused at load by trust, got {status}: {body}"
    );
    ensure!(
        !body.to_string().contains(BINDING_UNAVAILABLE)
            && !body.to_string().contains(IDENTITY_ABSENT),
        "the refusal comes before the binding is looked up: {body}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_with_no_claim_on_the_checkout_never_reaches_the_binding() -> Result<()> {
    // Execute and live-read rights, but no registration of the checkout and
    // no live write: the live launch is refused before any project identity
    // is judged, so the project binding can never authorize it.
    let narrow = Ed25519SigningKey::from_seed(&[0x6du8; 32]);
    let scenario = Scenario::start(Some((
        narrow.clone(),
        &["ryeos.execute.*", "ryeos.read.project.live"],
    )))
    .await?;
    // A checkout of the current head, captured live by the narrow key.
    let checkout = tempfile::tempdir()?;
    std::fs::create_dir_all(checkout.path().join(".ryeos/tools/test"))?;
    std::fs::copy(
        scenario.source.path().join(".ryeos/manifest.yaml"),
        checkout.path().join(".ryeos/manifest.yaml"),
    )?;
    std::fs::copy(
        scenario
            .source
            .path()
            .join(".ryeos/tools/test/product-reader.py"),
        checkout.path().join(".ryeos/tools/test/product-reader.py"),
    )?;
    let mut policy = ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait);
    policy.environment = ExecutionEnvironmentPolicy::None;
    policy.validate()?;
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(120),
        post_json_as(
            &scenario.h,
            &narrow,
            "/execute",
            &json!({
                "item_ref": TOOL_REF, "project_path": checkout.path(), "ref_bindings": {},
                "parameters": {}, "execution_policy": policy,
            }),
        ),
    )
    .await
    .context("narrow live launch timed out")??;
    ensure!(
        !(status.is_success() && completed(&body)),
        "a launch with no live write must not run on the project binding: {status}: {body}"
    );
    ensure!(
        status == reqwest::StatusCode::FORBIDDEN
            && body
                .to_string()
                .contains("live_project_not_registered_to_caller"),
        "a key with no claim on the checkout must be refused before admission: {status}: {body}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_released_binding_stops_a_sealed_schedule_from_reading_the_product() -> Result<()> {
    let scenario = Scenario::start(None).await?;
    // Registered while head1 is the caller's head: sealed with the project.
    scenario
        .register_fire("bound-before-release", &scenario.head1, 6_000)
        .await?;
    let fire = scenario.terminal_fire("bound-before-release").await?;
    ensure!(
        fire["status"] == "completed",
        "a sealed fire must run the bound Tool: {fire}"
    );

    // Release the binding: the next sealed fire finds no binding.
    service(
        &scenario.h,
        "service:external-content/release",
        json!({"binding_subject_id": scenario.binding_subject_id}),
    )
    .await?;
    scenario
        .register_fire("bound-after-release", &scenario.head1, 6_000)
        .await?;
    let fire = scenario.terminal_fire("bound-after-release").await?;
    ensure!(
        fire["status"] == "failed" && fire["outcome"] == BINDING_UNAVAILABLE,
        "a fire after the release must be refused `{BINDING_UNAVAILABLE}`: {fire}"
    );
    Ok(())
}

/// A schedule declared inside a project cannot pin the snapshot that
/// declares it, so a project-synced snapshot schedule pins an earlier one,
/// which is not the deployer's current head: no identity is sealed, and its
/// fire is refused typed instead of reaching any project's binding.
#[tokio::test(flavor = "multi_thread")]
async fn a_project_synced_schedule_pinned_to_an_earlier_snapshot_is_refused_typed() -> Result<()> {
    let scenario = Scenario::start(None).await?;
    let declaration = format!(
        r#"category: schedules
version: 1.0.0
schema_version: 1.0.0
schedules:
  - schedule_id: synced-earlier-snapshot
    item_ref: {TOOL_REF}
    ref_bindings: {{}}
    schedule_type: at
    expression: "{expression}"
    timezone: UTC
    misfire_policy: skip
    overlap_policy: skip
    lateness_grace_secs: 60
    enabled: true
    capabilities:
      - {TOOL_CAPABILITY}
    execution_policy: {policy}
    project_root: {live}
    params: {{}}
"#,
        expression = fire_at(20_000)?,
        policy = serde_json::to_string(&schedule_policy(&scenario.head1))?,
        live = scenario.live_path,
    );
    let path = scenario
        .source
        .path()
        .join(".ryeos/config/schedules/synced.yaml");
    std::fs::create_dir_all(path.parent().context("declaration parent")?)?;
    std::fs::write(&path, declaration)?;
    let captured =
        project_push::capture_ai_only_snapshot(scenario.source.path(), Some(&scenario.head1))?;
    let head2 = project_push::push_snapshot(&scenario.h, &scenario.live_path, &captured)
        .await?
        .snapshot_hash;
    let (status, body) =
        project_apply::apply_snapshot(&scenario.h, &scenario.live_path, &head2, None).await?;
    ensure!(
        status.is_success(),
        "apply-snapshot refused with {status}: {body}"
    );
    ensure!(
        project_apply::deployed_snapshot(&scenario.h, &scenario.live_path)
            .await?
            .as_deref()
            == Some(head2.as_str()),
        "the deploy must publish the snapshot that declares the schedule"
    );

    let fire = scenario.terminal_fire("synced-earlier-snapshot").await?;
    ensure!(
        fire["status"] == "failed" && fire["outcome"] == IDENTITY_ABSENT,
        "a project-synced fire of an earlier snapshot must be refused `{IDENTITY_ABSENT}`: {fire}"
    );
    // Refused at admission, before any thread is born: the fire keeps only
    // the fixed code, never the refusal's detail.
    ensure!(
        fire["dispatched_at"].is_null()
            && !fire.to_string().contains("no established project identity"),
        "the refused fire must keep only its code: {fire}"
    );
    // The binding is untouched by the refused fire.
    let bindings = scenario.project_bindings().await?;
    ensure!(
        bindings.to_string().contains(&scenario.binding_subject_id),
        "the project's binding must remain: {bindings}"
    );
    Ok(())
}

/// The listing offers a release only once the project's published head, read
/// whole, no longer declares the bound content.
#[tokio::test(flavor = "multi_thread")]
async fn a_binding_the_head_no_longer_declares_is_offered_for_release() -> Result<()> {
    let scenario = Scenario::start(None).await?;
    let declared = scenario.stranded().await?;
    ensure!(
        declared["examined"] == 1 && declared["bindings"] == json!([]),
        "a declared binding is examined and not listed: {declared}"
    );
    scenario.push_without_declaration(&scenario.head1).await?;
    let dropped = scenario.stranded().await?;
    let listed = &dropped["bindings"][0];
    ensure!(
        dropped["examined"] == 1
            && listed["class"] == "undeclared_at_head"
            && listed["binding_subject_id"] == scenario.binding_subject_id.as_str()
            && listed["project_identity"] == scenario.project_identity.as_str()
            && listed["release"]
                == format!(
                    "ryeos external-content release {}",
                    scenario.binding_subject_id
                )
                .as_str(),
        "the dropped binding is offered for release: {dropped}"
    );
    // The listing releases nothing.
    let bindings = scenario.project_bindings().await?;
    ensure!(
        bindings["bindings"][0]["status"] == "current",
        "the listing must not change the binding: {bindings}"
    );
    Ok(())
}

/// Holding the service's capability is not enough: only the operator may list,
/// and a refused caller learns neither a binding nor how many there are.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_is_not_the_operator_gets_no_listing_and_no_count() -> Result<()> {
    let narrow = Ed25519SigningKey::from_seed(&[0x6du8; 32]);
    let scenario = Scenario::start(Some((narrow.clone(), &[STRANDED_CAPABILITY]))).await?;
    let (status, body) = post_json_as(
        &scenario.h,
        &narrow,
        "/execute",
        &json!({
            "item_ref": STRANDED_REF, "ref_bindings": {}, "project_path": null,
            "parameters": {},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await?;
    ensure!(
        !status.is_success(),
        "a non-operator key must be refused: {status}: {body}"
    );
    let text = body.to_string();
    ensure!(
        !text.contains(&scenario.binding_subject_id)
            && !text.contains(&scenario.project_identity)
            && !text.contains("examined"),
        "the refusal discloses the listing: {body}"
    );
    Ok(())
}

/// An installed bundle's Tool can use a project's binding, so one that declares
/// the content keeps the binding listed as in use even when the project's own
/// head no longer declares it; a bundle declaring something else does not.
#[tokio::test(flavor = "multi_thread")]
async fn an_installed_bundle_that_declares_the_content_withholds_the_release() -> Result<()> {
    // The retained content's hash follows from its bytes, so one node's
    // import names it for the next.
    let bound_hash = Scenario::start(None).await?.manifest_hash;
    for (declares, listed) in [(bound_hash.clone(), false), ("e".repeat(64), true)] {
        let scenario = Scenario::start_with(None, Some(declares)).await?;
        ensure!(
            scenario.manifest_hash == bound_hash,
            "the same bytes retain as the same content"
        );
        scenario.push_without_declaration(&scenario.head1).await?;
        let report = scenario.stranded().await?;
        ensure!(report["examined"] == 1, "one binding is examined: {report}");
        if listed {
            let binding = &report["bindings"][0];
            ensure!(
                binding["class"] == "undeclared_at_head" && binding["release"].is_string(),
                "content nothing declares is offered for release: {report}"
            );
        } else {
            ensure!(
                report["bindings"] == json!([]),
                "an installed declarer keeps the binding in use: {report}"
            );
        }
    }
    Ok(())
}
