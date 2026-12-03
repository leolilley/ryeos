//! Every service a hosted browser session can reach must say what a caller
//! that is not the node operator may see of its answer, or say plainly that it
//! may see nothing. A service with neither is refused to that caller at run
//! time, so a new service that forgets its block fails here instead of in the
//! browser.
//!
//! The same file holds the three-way guard: every service is operator-only,
//! owner-filtered or node-public in `service_classes.toml`, and the handler's
//! own production text must bear the class out (the table section below).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

use ryeos_node_runtime::disclosure::ServiceDisclosure;
use serde_json::Value;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn yaml(path: &Path) -> Value {
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "yaml") {
            out.push(path);
        }
    }
}

/// Every service item in every bundle: its name and parsed body.
fn services() -> Vec<(String, Value)> {
    let mut found = Vec::new();
    let bundles = repo().join("bundles");
    for bundle in std::fs::read_dir(&bundles).unwrap().flatten() {
        let root = bundle.path().join(".ryeos/services");
        let mut files = Vec::new();
        collect(&root, &mut files);
        for file in files {
            let name = file
                .strip_prefix(&root)
                .unwrap()
                .with_extension("")
                .to_string_lossy()
                .into_owned();
            found.push((name, yaml(&file)));
        }
    }
    found.sort_by(|left, right| left.0.cmp(&right.0));
    found
}

/// The services each route serves, with whether the route needs no
/// authentication. A route's caller is whoever the route admits, so a service
/// behind one is reachable by callers other than the operator.
fn route_targets() -> Vec<(String, bool)> {
    let mut found = Vec::new();
    let bundles = repo().join("bundles");
    for bundle in std::fs::read_dir(&bundles).unwrap().flatten() {
        let mut files = Vec::new();
        collect(&bundle.path().join(".ryeos/node/routes"), &mut files);
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            let open = text.lines().any(|line| line.trim() == "auth: none");
            for line in text.lines() {
                let mut rest = line;
                while let Some(at) = rest.find("service:") {
                    rest = &rest[at + "service:".len()..];
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || "/_-.".contains(*c))
                        .collect();
                    if !name.is_empty() {
                        found.push((name, open));
                    }
                }
            }
        }
    }
    found
}

/// Services deliberately served to no caller but the operator. Adding to this
/// list is a decision to be reviewed, never a way to silence the test.
const OPERATOR_ONLY: &[&str] = &[
    "bundle-release/authority-calibrate",
    "bundle-release/authority-measure",
    "bundle-release/bootstrap",
    "bundle-release/catalog-remote-publish",
    "bundle-release/catalog-request-publication",
    "bundle-release/core-seed-build",
    "bundle-release/core-seed-capture",
    "bundle-release/core-seed-inspect",
    "bundle-release/core-seed-qualify",
    "bundle-release/generation-build",
    "bundle-release/generation-capture",
    "bundle-release/generation-finalize",
    "bundle-release/generation-qualify",
    "bundle-release/genesis-set-compose",
    "bundle-release/input-inspect",
    "bundle-release/request-authorization",
    "bundle-release/request-tree-signing",
    "bundle-release/set-compose",
    "bundle-release/status",
    "bundle-release/submit",
    "bundle-release/substrate-build",
    "bundle-release/substrate-qualify",
    "bundle-release/substrate-release-authorization",
    "bundle-release/substrate-release-finalize",
    "bundle/install",
    "bundle/manifest-sign",
    "bundle/profile-sign",
    "bundle/publish",
    "bundle/pull",
    "bundle/remove",
    "bundle/sign",
    "bundle/smoke",
    "bundle/stage-clear",
    "bundle/verify",
    "credential-profiles/abandon-login",
    "credential-profiles/delete",
    "credential-profiles/get",
    "external-content/activate",
    "external-content/activation",
    "external-content/bind",
    "external-content/bindings",
    "external-content/bootstrap-runtime-source",
    "external-content/bootstrap-runtime-source-operation",
    "external-content/bootstrap-runtime-source-termination",
    "external-content/capture-product",
    "external-content/compose-product",
    "external-content/continue-runtime-snapshot-create",
    "external-content/create-runtime-snapshot-qualification",
    "external-content/derive-consumer-qualification-context",
    "external-content/export-qualification-testimony",
    "external-content/import",
    "external-content/launch-content-qualification",
    "external-content/launch-product-qualification",
    "external-content/observe-bootstrap-runtime-source",
    "external-content/observe-runtime-snapshot-qualification",
    "external-content/observe-runtime-snapshot-readiness",
    "external-content/produce-runtime-snapshot",
    "external-content/product",
    "external-content/push-product",
    "external-content/qualify-content",
    "external-content/qualify-product",
    "external-content/rebind",
    "external-content/receive-product",
    "external-content/release",
    "external-content/run-product-qualification-worker",
    "external-content/runtime-snapshot",
    "external-content/runtime-snapshot-qualification",
    "external-content/runtime-snapshot-qualification-termination",
    "external-content/scrub",
    "external-content/terminate-bootstrap-runtime-source",
    "external-content/terminate-runtime-snapshot-qualification",
    "external-content/unregister",
    "external-content/verify-runtime-snapshot-qualification",
    "external-execution/admit-candidate-program",
    "external-execution/admit-product-program",
    "external-execution/provider-inventory",
    "external-execution/settle-unknown-allocation",
    "external-execution/status",
    "fetch",
    "identity/authorize-client",
    "identity/mint-admission-token",
    "maintenance/gc",
    "node/doctor",
    "node/journal",
    "node/logs",
    "node/machine/declare",
    "node/machine/remove",
    "project/snapshot-status",
    "projection/rebuild",
    "projection/verify",
    "publication/freeze",
    "publication/list",
    "publication/publish",
    "publication/retire",
    "remote-worker-workflows/query",
    "remote-worker-workflows/resume",
    "remote-worker-workflows/start",
    "remote/bind-project",
    "remote/bundle-install",
    "remote/configure",
    "remote/doctor",
    "remote/pin",
    "remote/reconcile-project-head",
    "remote/threads",
    "sync/jobs/inspect",
    "sync/jobs/list",
    "system/routes",
    "threads/accounting/summary",
    "threads/diagnostics",
    "trust/show",
    "ui/sessions/list",
    "verify",
    "worker-executions/candidate-result",
    "worker-executions/command",
    "worker-executions/discard",
    "worker-executions/publish",
    "worker-executions/qualify-candidate",
    "worker-executions/start-candidate-integration",
    "worker-executions/status",
];

#[test]
fn every_service_a_hosted_session_reaches_declares_its_disclosure() {
    let routes = route_targets();
    let unauthenticated: BTreeSet<String> = routes
        .iter()
        .filter(|(_, open)| *open)
        .map(|(name, _)| name.clone())
        .collect();
    let mut no_public_tier = Vec::new();
    let mut missing = Vec::new();
    let mut declared_operator_only = BTreeSet::new();
    for (name, body) in services() {
        let Some(block) = body.get("disclosure") else {
            missing.push(name);
            continue;
        };
        ServiceDisclosure::parse(block)
            .unwrap_or_else(|error| panic!("{name}: invalid disclosure block: {error:#}"));
        let lists = |tier: &str| {
            block
                .get(tier)
                .and_then(Value::as_array)
                .is_some_and(|entries| !entries.is_empty())
        };
        if unauthenticated.contains(&name) && !lists("public") {
            no_public_tier.push(name.clone());
        }
        if !lists("principal") && !lists("public") {
            declared_operator_only.insert(name);
        }
    }
    assert!(
        no_public_tier.is_empty(),
        "services behind an unauthenticated route need a `public` tier: {no_public_tier:#?}"
    );
    assert!(
        missing.is_empty(),
        "services reachable by a hosted session with no `disclosure` block \
         (add tiers, or `disclosure: {{}}` to serve the operator alone): {missing:#?}"
    );
    let expected: BTreeSet<String> = OPERATOR_ONLY
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        declared_operator_only, expected,
        "the operator-only services changed: review each and update OPERATOR_ONLY"
    );
}

#[test]
fn every_declared_block_parses() {
    for (name, body) in services() {
        if let Some(block) = body.get("disclosure") {
            ServiceDisclosure::parse(block)
                .unwrap_or_else(|error| panic!("{name}: invalid disclosure block: {error:#}"));
        }
    }
}

/// Launch-preparation refusal codes a failed thread and its scheduled fire
/// keep, which the thread's owner reads through every thread and fire reader.
/// Each is member-safe because it is a fixed token with no payload and names
/// only a cure the caller already received in the launch response; any detail
/// stays in the operator's diagnostics record and the daemon log. The list is
/// pinned against the executor's closed set: a new refusal fails this test
/// until it is classified here with its reason.
const MEMBER_SAFE_LAUNCH_REFUSAL_CODES: &[(&str, &str)] = &[
    (
        "external_content_binding_unavailable",
        "the content has no operator binding; names no manifest, consumer or binding id",
    ),
    (
        "external_content_project_identity_absent",
        "the launch stated no project identity; names no project, snapshot or consumer",
    ),
    (
        "large_object_quarantined",
        "scrub quarantined a large object the launch needs; names no hash",
    ),
    (
        "live_project_unavailable_to_sourced_runtime",
        "the requested live project cannot reach this runtime; names no tool, runtime or path",
    ),
    (
        "reference_roots_unavailable",
        "no reference-root resolver is installed; names no root",
    ),
    (
        "reference_root_unproven",
        "a reference root is no longer proven; names no root or path",
    ),
    (
        "reference_root_changed",
        "a reference root is no longer the registered directory; names no root or path",
    ),
    (
        "reference_file_changed",
        "a referenced file changed or is absent; names no file, path or hash",
    ),
    (
        "reference_quarantined",
        "scrub quarantined a referenced file; names no file, path or hash",
    ),
];

#[test]
fn every_launch_refusal_code_an_owner_reads_is_classified_member_safe() {
    use ryeos_executor::execution::launch_refusal::LaunchPreparationRefusal;
    let produced: Vec<&str> = LaunchPreparationRefusal::ALL
        .iter()
        .map(|refusal| refusal.code())
        .collect();
    let classified: Vec<&str> = MEMBER_SAFE_LAUNCH_REFUSAL_CODES
        .iter()
        .map(|(code, _)| *code)
        .collect();
    assert_eq!(
        produced, classified,
        "every launch refusal code kept on a thread must be classified member-safe here"
    );
    for (code, reason) in MEMBER_SAFE_LAUNCH_REFUSAL_CODES {
        assert!(
            code.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
            "{code}: a member-safe code is a fixed lowercase token"
        );
        assert!(!reason.is_empty(), "{code}: classified without a reason");
    }
}

/// Free-text leaves a principal still receives, because the seat that owns the
/// answer reads them today: service, pointer, and the milestone that removes
/// it. Each is an exception to the rule that free text never sits in a tier.
/// The list is pinned: it can only change by a reviewed edit here.
const INTERIM_FREE_TEXT: &[(&str, &str, &str)] = &[
    ("objects/closure/get", "/entries/*/value", "m4"),
    ("objects/closure/get", "/entries/*/data", "m4"),
    ("objects/get-any", "/entries/*/value", "m4"),
    ("objects/get-any", "/entries/*/data", "m4"),
    ("objects/get-any", "/blob_chunk/data", "m4"),
    ("objects/get-any", "/large_object_chunk/data", "m4"),
    ("objects/get", "/entries/*/value", "m4"),
    ("objects/get", "/entries/*/data", "m4"),
    ("objects/get", "/blob_chunk/data", "m4"),
    ("objects/get", "/large_object_chunk/data", "m4"),
    ("revisions/get", "/record/body/previous", "m4"),
    ("revisions/get", "/record/body/content", "m4"),
    (
        "worker-executions/approvals",
        "/approvals/*/requested_authority/display",
        "per-chain publication",
    ),
    (
        "worker-placements/prepare",
        "/credential_reservation/profile_id",
        "m4",
    ),
    (
        "worker-placements/prepare",
        "/credential_reservation/owner_principal",
        "m4",
    ),
    (
        "worker-placements/prepare",
        "/credential_reservation/upstream_session_id",
        "m4",
    ),
    (
        "worker-placements/prepare",
        "/placement/credential_reservation/profile_id",
        "m4",
    ),
    (
        "worker-placements/prepare",
        "/placement/credential_reservation/owner_principal",
        "m4",
    ),
    (
        "worker-placements/prepare",
        "/placement/credential_reservation/upstream_session_id",
        "m4",
    ),
    (
        "worker-placements/prepare",
        "/placement/owner_principal",
        "m4",
    ),
    (
        "worker-placements/prepare",
        "/placement/target_operator_authority",
        "m4",
    ),
    (
        "worker-placements/prepare",
        "/placement/project_rebind",
        "m4",
    ),
    ("worker-placements/prepare", "/placement/accounting", "m4"),
    ("projects/list", "/projects/*/root", "m4"),
    ("projects/open", "/ui_transition/surface/title", "m4"),
    (
        "projects/open",
        "/ui_transition/surface/saved_surface",
        "m4",
    ),
    (
        "projects/open",
        "/ui_transition/attachment/project_path",
        "m4",
    ),
    (
        "projects/open",
        "/ui_transition/attachment/presentation",
        "m4",
    ),
    (
        "ui/invocations/dispatch",
        "/result",
        "per-chain publication",
    ),
    ("ui/ryeos-ui/config/get", "/saved_view_sets", "m4"),
    ("ui/ryeos-ui/config/get", "/particular_view_sets", "m4"),
    ("ui/ryeos-ui/config/get", "/reusable_surfaces", "m4"),
    ("ui/ryeos-ui/config/get", "/particular_surfaces", "m4"),
    ("ui/ryeos-ui/config/get", "/view_set_save_context", "m4"),
    (
        "ui/ryeos-ui/config/get",
        "/particular_view_set_save_context",
        "m4",
    ),
    (
        "ui/ryeos-ui/config/get",
        "/reusable_surface_save_context",
        "m4",
    ),
    (
        "ui/ryeos-ui/config/get",
        "/particular_surface_save_context",
        "m4",
    ),
    (
        "ui/ryeos-ui/execution/occurrence",
        "/evidence/*/attributes",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/execution/occurrence",
        "/coverage/*/warnings",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/field/comparison",
        "/entities/*/attributes",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/field/comparison",
        "/relations/*/attributes",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/field/comparison",
        "/previews",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/field/comparison",
        "/metrics",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/field/comparison",
        "/warnings",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/field/execution",
        "/entities/*/attributes",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/field/execution",
        "/relations/*/attributes",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/field/execution",
        "/previews",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/field/execution",
        "/metrics",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/field/execution",
        "/warnings",
        "per-chain publication",
    ),
    ("ui/ryeos-ui/files/read", "/path", "m4"),
    ("ui/ryeos-ui/files/read", "/content", "m4"),
    ("ui/ryeos-ui/files/tree", "/entries/*/path", "m4"),
    ("ui/ryeos-ui/files/tree", "/entries/*/name", "m4"),
    ("ui/ryeos-ui/item/inspect", "/item/title", "m4"),
    ("ui/ryeos-ui/item/inspect", "/item/trust/signer", "m4"),
    ("ui/ryeos-ui/item/inspect", "/item/trust/reason", "m4"),
    ("ui/ryeos-ui/item/inspect", "/item/shadowed", "m4"),
    ("ui/ryeos-ui/item/inspect", "/effective", "m4"),
    ("ui/ryeos-ui/items/list", "/items/*/title", "m4"),
    (
        "ui/ryeos-ui/node/activity",
        "/events/*/event_hash",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/node/activity",
        "/events/*/event_type",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/node/activity",
        "/events/*/thread_id",
        "per-chain publication",
    ),
    ("ui/ryeos-ui/node/machines", "/rows/*/name", "m4"),
    ("ui/ryeos-ui/node/machines", "/rows/*/label", "m4"),
    ("ui/ryeos-ui/node/machines", "/rows/*/relations_text", "m4"),
    (
        "ui/ryeos-ui/node/machines",
        "/rows/*/disagreeing_text",
        "m4",
    ),
    ("ui/ryeos-ui/node/machines", "/rows/*/missing_text", "m4"),
    ("ui/ryeos-ui/node/machines", "/rows/*/facts_text", "m4"),
    ("ui/ryeos-ui/node/machines", "/rows/*/facts/*/text", "m4"),
    ("ui/ryeos-ui/projects/list", "/projects/*/name", "m4"),
    ("ui/ryeos-ui/projects/list", "/projects/*/root", "m4"),
    ("ui/ryeos-ui/surfaces/resume", "/particular_surface", "m4"),
    ("ui/ryeos-ui/surfaces/resume", "/particular_selection", "m4"),
    (
        "ui/ryeos-ui/surfaces/resume",
        "/ui_transition/surface",
        "m4",
    ),
    (
        "ui/ryeos-ui/surfaces/resume",
        "/ui_transition/attachment",
        "m4",
    ),
    (
        "ui/ryeos-ui/surfaces/resume",
        "/ui_transition/tab_attachments",
        "m4",
    ),
    (
        "ui/ryeos-ui/surfaces/resume",
        "/ui_transition/opening",
        "m4",
    ),
    ("ui/ryeos-ui/thread/inspect", "/thread/project_root", "m4"),
    (
        "ui/ryeos-ui/thread/inspect",
        "/result/outcome_code",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/inspect",
        "/result/error",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/inspect",
        "/artifacts/*/artifact_id",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/inspect",
        "/artifacts/*/artifact_type",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/inspect",
        "/artifacts/*/metadata",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/inspect",
        "/launch_facts/*/properties/isolation_enforced",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/inspect",
        "/launch_facts/*/properties/isolation_policy_digest",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/inspect",
        "/launch_facts/*/properties/isolation_backend_inspection_digest",
        "per-chain publication",
    ),
    ("ui/ryeos-ui/thread/tree", "/threads/*/project/name", "m4"),
    ("ui/ryeos-ui/thread/tree", "/threads/*/project/path", "m4"),
    ("ui/ryeos-ui/thread/tree", "/threads/*/requested_by", "m4"),
    (
        "ui/ryeos-ui/thread/tree",
        "/threads/*/follow/role",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/tree",
        "/threads/*/follow/display_state",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/tree",
        "/threads/*/follow/phase",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/tree",
        "/threads/*/follow/follow_node",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/tree",
        "/threads/*/follow/child_thread_id",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/tree",
        "/threads/*/follow/child_chain_root_id",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/tree",
        "/threads/*/follow/child_terminal_status",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/tree",
        "/threads/*/follow/parent_successor_thread_id",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/tree",
        "/threads/*/follow/cohort/done",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/thread/tree",
        "/threads/*/follow/cohort/expected",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/timeline/raw",
        "/events/*/payload",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/timeline/raw",
        "/events/*/prev_chain_event_hash",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/timeline/raw",
        "/events/*/prev_thread_event_hash",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/timeline/thread",
        "/items",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/timeline/thread",
        "/order",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/timeline/thread",
        "/undeclared",
        "per-chain publication",
    ),
    ("ui/ryeos-ui/view-sets/resume", "/particular_view_set", "m4"),
    (
        "ui/ryeos-ui/view-sets/resume",
        "/particular_selection",
        "m4",
    ),
    (
        "ui/ryeos-ui/view-sets/resume",
        "/ui_transition/surface",
        "m4",
    ),
    (
        "ui/ryeos-ui/view-sets/resume",
        "/ui_transition/attachment",
        "m4",
    ),
    (
        "ui/ryeos-ui/view-sets/resume",
        "/ui_transition/tab_attachments",
        "m4",
    ),
    (
        "ui/ryeos-ui/view-sets/resume",
        "/ui_transition/opening",
        "m4",
    ),
    (
        "ui/ryeos-ui/work/approval-history",
        "/history/*/requested_authority",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/work/approval-history",
        "/history/*/decision_principal",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/work/attention",
        "/attention/*/project_root",
        "m4",
    ),
    (
        "ui/ryeos-ui/work/attention",
        "/attention/*/detail/summary",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/work/attention",
        "/attention/*/detail/requested_authority",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/work/attention",
        "/attention/*/detail/publication_result",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/work/attention",
        "/attention/*/detail/project_root",
        "m4",
    ),
    ("ui/ryeos-ui/work/attention", "/counts/by_project", "m4"),
    ("ui/ryeos-ui/work/attention", "/running/by_project", "m4"),
    (
        "ui/ryeos-ui/work/attention",
        "/running/items/*/project_root",
        "m4",
    ),
    (
        "ui/ryeos-ui/work/candidate",
        "/candidates/*/publication_result",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/work/candidate",
        "/candidates/*/terminal_reason",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/work/candidate",
        "/changes/*/path",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/work/candidate",
        "/changes/*/change",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/work/candidate",
        "/changes/*/base_file_hash",
        "per-chain publication",
    ),
    (
        "ui/ryeos-ui/work/candidate",
        "/changes/*/candidate_file_hash",
        "per-chain publication",
    ),
    ("ui/ryeos-ui/work/list", "/work/*/owner_principal_id", "m4"),
    ("ui/ryeos-ui/work/list", "/work/*/project/name", "m4"),
    ("ui/ryeos-ui/work/list", "/work/*/project/path", "m4"),
    ("ui/seat/append", "/events/*/payload", "m4"),
    ("ui/seat/replay", "/receipt/events/*/payload", "m4"),
    ("ui/session/attachments/revise", "/attachment", "m4"),
    (
        "ui/session/attachments/revise",
        "/ui_transition/surface",
        "m4",
    ),
    (
        "ui/session/attachments/revise",
        "/ui_transition/attachment",
        "m4",
    ),
    (
        "ui/session/attachments/revise",
        "/ui_transition/opening",
        "m4",
    ),
    (
        "ui/session/attachments/revise",
        "/ui_transition/tab_attachments",
        "m4",
    ),
    (
        "ui/session/attachments/revise",
        "/ui_transition/prepared",
        "m4",
    ),
    ("ui/session/current", "/presentations", "m4"),
    ("ui/session/current", "/binding_attachments", "m4"),
    ("ui/session/surfaces/open", "/ui_transition/surface", "m4"),
    (
        "ui/session/surfaces/open",
        "/ui_transition/attachment",
        "m4",
    ),
    (
        "ui/session/surfaces/open",
        "/ui_transition/tab_attachments",
        "m4",
    ),
    ("ui/session/surfaces/open", "/ui_transition/opening", "m4"),
];

/// The `interim_free_text` entries of every service item, read from the item's
/// own text so each entry's `# removed by:` milestone is visible.
fn declared_interim() -> Vec<(String, String, String)> {
    let mut found = Vec::new();
    let bundles = repo().join("bundles");
    for bundle in std::fs::read_dir(&bundles).unwrap().flatten() {
        let root = bundle.path().join(".ryeos/services");
        let mut files = Vec::new();
        collect(&root, &mut files);
        for file in files {
            let name = file
                .strip_prefix(&root)
                .unwrap()
                .with_extension("")
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&file).unwrap();
            let mut inside = false;
            for line in text.lines() {
                if line.starts_with("  interim_free_text:") {
                    inside = true;
                    continue;
                }
                let Some(entry) = line.strip_prefix("    - ").filter(|_| inside) else {
                    inside = false;
                    continue;
                };
                let (pointer, tag) = entry
                    .split_once('#')
                    .unwrap_or_else(|| panic!("{name}: interim entry `{entry}` has no milestone"));
                let milestone = tag
                    .trim()
                    .strip_prefix("removed by:")
                    .unwrap_or_else(|| panic!("{name}: interim entry `{entry}` has no milestone"))
                    .trim();
                found.push((
                    name.clone(),
                    pointer.trim().trim_matches('"').to_owned(),
                    milestone.to_owned(),
                ));
            }
        }
    }
    found.sort();
    found
}

#[test]
fn interim_free_text_is_exactly_the_reviewed_list_and_each_names_its_milestone() {
    let mut pinned: Vec<(String, String, String)> = INTERIM_FREE_TEXT
        .iter()
        .map(|(service, pointer, milestone)| {
            (
                (*service).to_owned(),
                (*pointer).to_owned(),
                (*milestone).to_owned(),
            )
        })
        .collect();
    pinned.sort();
    let declared = declared_interim();
    assert_eq!(
        declared, pinned,
        "the interim free-text list changed: each entry is an exception to review"
    );
    for (service, pointer, milestone) in &declared {
        assert!(
            matches!(milestone.as_str(), "m4" | "per-chain publication"),
            "{service} {pointer}: unknown removal milestone `{milestone}`"
        );
    }
}

/// The attachment descriptor carries the seat's stated project. A service that
/// lists an attachment's typed leaves one by one lists it too, so a seat reads
/// which project it is bound to. Services that carry the whole attachment as an
/// interim subtree already include it.
#[test]
fn services_that_list_attachment_leaves_include_the_seat_project() {
    for (name, body) in services() {
        let Some(principal) = body
            .get("disclosure")
            .and_then(|block| block.get("principal"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        let leaves: Vec<&str> = principal.iter().filter_map(Value::as_str).collect();
        let attachment = leaves
            .iter()
            .find(|leaf| leaf.ends_with("attachment/posture"));
        if let Some(posture) = attachment {
            let expected = posture.replace("posture", "seat_project");
            assert!(
                leaves.contains(&expected.as_str()),
                "{name} lists `{posture}` but not `{expected}`"
            );
        }
    }
}

/// The three records reads return the shared read envelope, so a principal's
/// tier names the envelope's own leaves: the answer's schema, instant,
/// revision, coverage and signer standing, plus the page leaves of a listing.
/// The free-text leaves of the side table (a signer's label and role) stay
/// withheld.
#[test]
fn the_records_reads_tier_the_envelope_leaves() {
    let all = services();
    let tier = |service: &str, section: &str| -> Vec<String> {
        all.iter()
            .find(|(name, _)| name == service)
            .unwrap_or_else(|| panic!("{service} is not a service"))
            .1["disclosure"][section]
            .as_array()
            .unwrap_or_else(|| panic!("{service} has no {section} tier"))
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    for service in ["records/get", "records/list", "records/kinds"] {
        let principal = tier(service, "principal");
        let free_text = tier(service, "free_text");
        for leaf in ryeos_api::read_envelope::ENVELOPE_LEAVES {
            let free = matches!(*leaf, "/signers/*/label" | "/signers/*/role");
            let listed = if free { &free_text } else { &principal };
            let paged = leaf.starts_with("/page/");
            if paged && service == "records/get" {
                continue;
            }
            assert!(
                listed.iter().any(|entry| entry == leaf),
                "{service} does not list {leaf} in the right tier"
            );
        }
    }
}

/// The target of a worker handoff is called by the peer node's key, which is
/// not the operator, so its answer is shaped by the service item's tier. The
/// source reads the target's stage timings from `qualification_measurements`
/// (test builds only). A leaf in no tier is cut, and the qualification then
/// reports an executed stage as unobserved, so both tiers name exactly these
/// leaves, the same in every build.
#[test]
fn the_handoff_targets_tiers_carry_exactly_the_stage_timings_the_source_reads_back() {
    let wanted: &[(&str, &[&str])] = &[
        (
            "worker-placements/prepare",
            &["schema", "project_materialization_ms"],
        ),
        (
            "worker-executions/handoff",
            &[
                "schema",
                "checkpoint_load_ms",
                "closure_verification_ms",
                "target_prepare_ms",
                "source_publication_ms",
                "target_adoption_ms",
                "event_replay_ms",
                "project_materialization_ms",
                "worker_attach_recovery_ms",
                "adoption_path",
                "total_handoff_ms",
            ],
        ),
        (
            "worker-placements/adopt",
            &[
                "schema",
                "event_replay_ms",
                "worker_attach_recovery_ms",
                "adoption_path",
            ],
        ),
    ];
    let all = services();
    for (service, leaves) in wanted {
        let body = &all
            .iter()
            .find(|(name, _)| name == service)
            .unwrap_or_else(|| panic!("{service} is not a service"))
            .1;
        let mut named: Vec<String> = body["disclosure"]["principal"]
            .as_array()
            .unwrap_or_else(|| panic!("{service} has no principal tier"))
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|leaf| leaf.strip_prefix("/qualification_measurements/"))
            .map(str::to_owned)
            .collect();
        named.sort();
        let mut expected: Vec<String> = leaves.iter().map(|leaf| (*leaf).to_owned()).collect();
        expected.sort();
        assert_eq!(named, expected, "{service}");
    }
}

/// The 1-based lines of `source` that write the measurements key outside a
/// `handoff-test-support` gate. Code under `#[cfg(test)]` is skipped as the
/// item it attributes: a `;`-terminated item (`mod x;`) ends at its `;`, and a
/// braced item (`mod tests { .. }`) ends where its braces balance.
fn ungated_measurement_writes(source: &str) -> Vec<usize> {
    let lines: Vec<&str> = source.lines().collect();
    let production = rust_source_text::production_text("handler source", source);
    let production_lines: Vec<&str> = production.lines().collect();
    let mut ungated = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let needle = "[\"qualification_measurements\"] =";
        if !line.contains(needle) || !production_lines[index].contains(needle) {
            continue;
        }
        let gated = lines[..index]
            .iter()
            .rev()
            .take(12)
            .any(|above| above.contains("feature = \"handoff-test-support\""));
        if !gated {
            ungated.push(index + 1);
        }
    }
    ungated
}

/// The measurements key reaches a response only in a build with
/// `handoff-test-support` (or a test build): every place in production code
/// that writes it sits under that cfg gate, so a shipped build emits no such
/// key.
#[test]
fn the_measurements_key_is_written_only_under_the_test_support_gate() {
    let handlers = repo().join("crates/daemon/ryeos-api/src/handlers");
    for file in ["worker_placements.rs", "dedicated_sessions.rs"] {
        let text = std::fs::read_to_string(handlers.join(file)).unwrap();
        let ungated = ungated_measurement_writes(&text);
        assert!(
            ungated.is_empty(),
            "{file}:{ungated:?} writes qualification_measurements outside the test-support gate"
        );
    }
}

#[test]
fn the_gate_scan_skips_test_modules_and_flags_ungated_production_writes() {
    let gated = "#[cfg(any(test, feature = \"handoff-test-support\"))]\nfn f(r: &mut V) {\n    r[\"qualification_measurements\"] = x;\n}\n";
    assert!(ungated_measurement_writes(gated).is_empty());

    let ungated = "fn f(r: &mut V) {\n    r[\"qualification_measurements\"] = x;\n}\n";
    assert_eq!(ungated_measurement_writes(ungated), vec![2]);

    let in_test_module = "#[cfg(test)]\nmod tests {\n    fn t() {\n        w[\"qualification_measurements\"] = x;\n    }\n}\n";
    assert!(ungated_measurement_writes(in_test_module).is_empty());

    // Production code after a test module is still scanned.
    let after = format!(
        "{in_test_module}fn g(r: &mut V) {{\n    r[\"qualification_measurements\"] = x;\n}}\n"
    );
    assert_eq!(ungated_measurement_writes(&after), vec![8]);

    // A `;`-terminated test item skips only itself.
    let file_module = "#[cfg(test)]\n#[path = \"x.rs\"]\nmod x;\nfn g(r: &mut V) {\n    r[\"qualification_measurements\"] = x;\n}\n";
    assert_eq!(ungated_measurement_writes(file_module), vec![5]);
}

/// The publication services and the stage clear are operator acts and operator bookkeeping. An
/// empty `disclosure: {}` is not a grant: a principal or an unauthenticated
/// caller is shaped to an empty answer and never sees the result. Their
/// capability requirement is separate and unchanged.
#[test]
fn the_publication_services_disclose_nothing_to_a_non_operator() {
    use ryeos_node_runtime::disclosure::{DisclosureClass, shape_result};
    let all = services();
    for name in [
        "bundle/pull",
        "bundle/stage-clear",
        "publication/freeze",
        "publication/list",
        "publication/publish",
        "publication/retire",
    ] {
        let body = all
            .iter()
            .find(|(candidate, _)| candidate.as_str() == name)
            .unwrap_or_else(|| panic!("{name}: no such service item"))
            .1
            .clone();
        let block = body
            .get("disclosure")
            .unwrap_or_else(|| panic!("{name}: no disclosure block"));
        let declared = ServiceDisclosure::parse(block).unwrap();
        let result = serde_json::json!({
            "record_hash": "a".repeat(64),
            "publications": [{ "id": "b".repeat(32), "bundle_name": "demo" }],
        });
        for class in [DisclosureClass::Principal, DisclosureClass::Public] {
            let shaped = shape_result(class, Some(&declared), result.clone(), declared.bounds())
                .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
            assert_eq!(
                shaped,
                Value::Null,
                "{name} disclosed something to {class:?}"
            );
        }
        let operator = shape_result(
            DisclosureClass::Operator,
            Some(&declared),
            result.clone(),
            declared.bounds(),
        )
        .unwrap();
        assert_eq!(
            operator, result,
            "{name}: the operator must get the full answer"
        );
        assert!(
            body.get("required_caps")
                .and_then(Value::as_array)
                .is_some_and(|caps| caps
                    .iter()
                    .any(|cap| cap == &Value::from(format!("ryeos.execute.service.{name}")))),
            "{name}: the capability requirement must stay"
        );
    }
}

// ---------------------------------------------------------------------------
// The three-way service table.
//
// Every service is operator-only, owner-filtered or node-public, and the class
// is a required field of the service item (`class`), as is `issues_authority`.
// `service_classes.toml` holds only how to find each handler and what it must
// show; a `class` key there is refused. The guard reads the handler's own production text, so a `disclosure: {}` block
// alone (which refuses the answer only after the handler has run) never
// counts as an operator check.
// ---------------------------------------------------------------------------

/// Calls that refuse every key but the admitted operator. A handler whose
/// text names none of them has not judged the caller before it acts.
const OPERATOR_CHECKS: &[&str] = &[
    "require_admitted_operator(",
    "require_admitted_operator_or_this_node(",
    "require_local_configured_operator(",
    "require_local_operator_seat(",
    "operator_caller(",
    "require_operator(",
];

/// The only services allowed a public (keyless) tier. Each answers a caller
/// holding no key, so each carries a written limit on what it may say.
const KEYLESS: &[&str] = &[
    "admission/claim",
    "health/status",
    "identity/public_key",
    "ui/launch",
];

/// Where service handlers live. A service's handler file is the one file
/// here that registers its `endpoint`.
const HANDLER_DIRS: &[&str] = &[
    "crates/daemon/ryeos-api/src/handlers",
    "crates/daemon/ryeos-ui/src/handlers",
];

/// The keys an entry of `service_classes.toml` may carry. The class is not one
/// of them: it is authored on the service item.
const ENTRY_KEYS: &[&str] = &[
    "handler_fns",
    "gate_in",
    "filter",
    "reason",
    "operator_tier_leaves",
];

/// Most gaps the list below may hold. Lower it when a gap is removed; raising
/// it is a reviewed edit.
const GAP_CEILING: usize = 69;

/// Classifications that do not hold on this tree yet: (service, check that
/// fails, what does not hold and what is owed, the fixing branch, date listed).
/// The fixing branch is `work/<name>` for a branch that makes the check hold,
/// or the literal `none` when no branch does yet. The list can only shrink:
/// the guard fails when a listed gap now holds, when a check fails with no
/// entry here, and when a fixing branch is neither `none` nor `work/<name>`.
const EXPECTED_GAPS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "admission/attestations-for-subject",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "admission/attestations-for-subject",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "admission/status",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "admission/status",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "admission/submit",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "admission/submit",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "bundle-catalog/export-recovery",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "bundle-catalog/export-recovery",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "bundle/export",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "bundle/export",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "bundle/smoke",
        "no_operator_check",
        "the handler judges disclosure_class_for only for the graph's own disclosure; no operator check precedes the smoke run; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "commands/dispatch",
        "filter_absent:AuthorizationPolicy::require_all(",
        "the group-token listing path has no capability filter: `AuthorizationPolicy::require_all(` (the filter commands/list applies) is not called by the handler; owed: filter the group-token listing to the caller",
        "none",
        "2026-11-29",
    ),
    (
        "credential-profiles/confirm",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "credential-profiles/create",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "credential-profiles/list",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "credential-profiles/revoke",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "external-content/qualify-content",
        "no_operator_check",
        "the handler text has no operator check; the empty disclosure block refuses only the answer, after the handler has run; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "external-content/run-product-qualification-worker",
        "no_operator_check",
        "its operator gate sits one layer below the handler and the guard cannot name it; the operator check is owed first in the handler; owed: operator check first in the handler (not on work/ih2-act-before-refusal)",
        "none",
        "2026-11-29",
    ),
    (
        "node/journal",
        "no_operator_check",
        "the handler text has no operator check; the empty disclosure block refuses only the answer, after the handler has run; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "node/locality/groups",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "node/locality/groups",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "node/status",
        "principal_tier_lists_operator_leaf:/accounting",
        "the principal tier still lists `/accounting`, which belongs to an operator tier; owed: move the bind address and accounting to an operator tier",
        "none",
        "2026-11-29",
    ),
    (
        "node/status",
        "principal_tier_lists_operator_leaf:/bind",
        "the principal tier still lists `/bind`, which belongs to an operator tier; owed: move the bind address and accounting to an operator tier",
        "none",
        "2026-11-29",
    ),
    (
        "objects/get-any",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "objects/stage-chunk",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "offline-operations/status",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "offline-operations/status",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "records/get",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "records/get",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "records/kinds",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "records/kinds",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "records/list",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "records/list",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "remote/admit",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "remote/admit",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "remote/bundle-install",
        "no_operator_check",
        "the handler text has no operator check; the empty disclosure block refuses only the answer, after the handler has run; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "remote/descriptor",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "remote/import-admitted-head",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "remote/import-admitted-head",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "remote/import-admitted-root-advanced",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "remote/list",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "remote/list",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "remote/project-status",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "remote/status",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "remote/status",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "remote/sync-admitted-heads",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "remote/sync-admitted-heads",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "remote/sync-project-ai",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "remote/threads",
        "no_operator_check",
        "the handler text has no operator check; the empty disclosure block refuses only the answer, after the handler has run; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "system/routes",
        "no_operator_check",
        "the handler text has no operator check; the empty disclosure block refuses only the answer, after the handler has run; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "threads/accounting/summary",
        "no_operator_check",
        "the handler text has no operator check; the empty disclosure block refuses only the answer, after the handler has run; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "trust/list",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "trust/list",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "ui/launch/mint",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "ui/ryeos-ui/remotes/list",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "ui/ryeos-ui/remotes/list",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "ui/ryeos-ui/remotes/probe",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "ui/ryeos-ui/remotes/probe",
        "no_operator_check",
        "the ruled class is operator-only but the handler text has no operator check and the service still serves a principal tier; owed: operator check first in the handler",
        "none",
        "2026-11-29",
    ),
    (
        "ui/sessions/revoke",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "worker-executions/approvals",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "worker-executions/checkpoint",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "worker-executions/command-observation",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "worker-executions/handoff",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "worker-executions/handoff-preflight",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "worker-executions/resolve-approval",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "worker-executions/resume",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "worker-executions/start-candidate-evaluation",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "worker-executions/terminate",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
    (
        "worker-executions/validate-candidate-closure-and-base",
        "disclosure_not_operator_only",
        "the service item still declares principal tier leaves, but the class is operator-only; the tier is to be emptied (`disclosure: {}`) and the item re-signed; owed: empty the declared tier and re-sign the service item",
        "none",
        "2026-11-29",
    ),
];

/// Filter calls that show the service acts as, or for, the caller (an
/// outbound call under the caller's delegation, a push origin or source node
/// authenticated by its key, an execution authorised for the caller) rather
/// than narrowing a result to rows the caller owns.
const WEAK_FILTER_CALLS: &[&str] = &[
    "authenticate_push_origin(",
    "authorize_execution_refs(",
    "caller_fingerprint(",
    "delegator_fingerprint(",
    "named_remote_client(",
    "owner_principal(",
    "require_authenticated_source_node(",
    "resolve_admitted(",
];

/// Owner-filtered services whose only proof is a weak filter call. Each must
/// be read, handler by handler, before members are admitted: the class is
/// recorded, but the filter does not yet show that a member sees only what is
/// its own. Adding to this list is a reviewed edit: the test below derives the
/// set from the table and requires exact agreement.
const WEAKER_OWNER_PROOF: &[&str] = &[
    "endorsements/list",
    "endorsements/record",
    "endorsements/revoke",
    "external-content/accept-qualification-testimony",
    "external-content/product-accept",
    "external-content/product-offer",
    "items/revised",
    "remote/admit-principal",
    "remote/authorize",
    "remote/delegate",
    "remote/delegation-list",
    "remote/delegation-revoke",
    "remote/execute",
    "remote/offline-operations-facts",
    "remote/offline-operations-status",
    "remote/offline-operations-submit",
    "remote/pull",
    "remote/push",
    "remote/revoke",
    "remote/run",
    "remote/thread-status",
    "remote/vault-delete",
    "remote/vault-list",
    "remote/vault-set",
    "worker-placements/abort",
    "worker-placements/adopt",
    "worker-placements/preflight",
    "worker-placements/prepare",
];

/// `source` with comments, string literals and character literals blanked, so
/// a marker named only in prose or in text never counts. Length in characters
/// and every newline are kept, and the result is ASCII.
fn code_only(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let length = chars.len();
    let mut out: Vec<char> = chars
        .iter()
        .map(|c| if c.is_ascii() { *c } else { ' ' })
        .collect();
    fn blank(out: &mut [char], from: usize, to: usize) {
        for slot in out.iter_mut().take(to).skip(from) {
            if *slot != '\n' {
                *slot = ' ';
            }
        }
    }
    let identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut index = 0;
    while index < length {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        let previous = if index == 0 {
            None
        } else {
            Some(chars[index - 1])
        };
        if current == '/' && next == Some('/') {
            let start = index;
            while index < length && chars[index] != '\n' {
                index += 1;
            }
            blank(&mut out, start, index);
        } else if current == '/' && next == Some('*') {
            let start = index;
            let mut depth = 0_usize;
            while index < length {
                if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
                    depth += 1;
                    index += 2;
                } else if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
                    depth = depth.saturating_sub(1);
                    index += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    index += 1;
                }
            }
            blank(&mut out, start, index);
        } else if current == 'r'
            && previous.is_none_or(|p| !identifier(p) || p == 'b')
            && raw_string_hashes(&chars, index).is_some()
        {
            let hashes = raw_string_hashes(&chars, index).unwrap_or(0);
            let open = index + 1 + hashes + 1;
            let mut close = open;
            loop {
                if close >= length {
                    break;
                }
                if chars[close] == '"'
                    && (1..=hashes).all(|offset| chars.get(close + offset) == Some(&'#'))
                {
                    break;
                }
                close += 1;
            }
            blank(&mut out, open, close);
            index = (close + 1 + hashes).min(length);
        } else if current == '"' {
            let start = index + 1;
            index += 1;
            while index < length {
                if chars[index] == '\\' {
                    index += 2;
                } else if chars[index] == '"' {
                    break;
                } else {
                    index += 1;
                }
            }
            blank(&mut out, start, index.min(length));
            index += 1;
        } else if current == '\'' {
            if next == Some('\\') {
                let mut close = index + 3;
                while close < length && close < index + 14 && chars[close] != '\'' {
                    close += 1;
                }
                if close < length && chars[close] == '\'' {
                    blank(&mut out, index + 1, close);
                    index = close + 1;
                } else {
                    index += 1;
                }
            } else if chars.get(index + 2) == Some(&'\'') && next != Some('\'') {
                blank(&mut out, index + 1, index + 2);
                index += 3;
            } else {
                index += 1;
            }
        } else {
            index += 1;
        }
    }
    out.into_iter().collect()
}

/// The number of `#` in a raw string opener (`r"`, `r#"`, ...) at `index`.
fn raw_string_hashes(chars: &[char], index: usize) -> Option<usize> {
    let mut at = index + 1;
    let mut hashes = 0;
    while chars.get(at) == Some(&'#') {
        hashes += 1;
        at += 1;
    }
    (chars.get(at) == Some(&'"')).then_some(hashes)
}

fn identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Where the item that starts at `start` ends: at the `;` that closes it, or
/// at the `}` that returns the nesting to zero.
fn item_end(code: &str, start: usize) -> usize {
    let bytes = code.as_bytes();
    let mut depth = 0_i64;
    let mut index = start;
    while index < bytes.len() {
        match bytes[index] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' => depth -= 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return index + 1;
                }
            }
            b';' if depth == 0 => return index + 1,
            _ => {}
        }
        index += 1;
    }
    bytes.len()
}

/// The text of the first `fn`, `const` or `static` item called `name` in
/// `code` (already reduced by `code_only`).
fn item_body<'a>(code: &'a str, name: &str) -> Option<&'a str> {
    let bytes = code.as_bytes();
    let mut best: Option<usize> = None;
    for keyword in ["fn", "const", "static"] {
        let mut from = 0;
        while let Some(found) = code[from..].find(keyword) {
            let at = from + found;
            from = at + keyword.len();
            if at > 0 && identifier_byte(bytes[at - 1]) {
                continue;
            }
            let mut name_at = at + keyword.len();
            if name_at >= bytes.len() || !bytes[name_at].is_ascii_whitespace() {
                continue;
            }
            while name_at < bytes.len() && bytes[name_at].is_ascii_whitespace() {
                name_at += 1;
            }
            let name_end = name_at + name.len();
            if code[name_at..].starts_with(name)
                && (name_end >= bytes.len() || !identifier_byte(bytes[name_end]))
            {
                best = Some(best.map_or(at, |earlier| earlier.min(at)));
                break;
            }
        }
    }
    best.map(|start| &code[start..item_end(code, start)])
}

/// Whether `body` calls `name`: `name(`, `name::<..>(`, or names it as a
/// handler or an argument. With no `qualifier` the call is bare or
/// `Self::`/`self::`; with one it is `qualifier::name`. A method call
/// (`.name(`) is never a call of the free item.
fn calls_item(body: &str, name: &str, qualifier: Option<&str>) -> bool {
    let bytes = body.as_bytes();
    let mut from = 0;
    while let Some(found) = body[from..].find(name) {
        let at = from + found;
        let end = at + name.len();
        from = at + 1;
        if at > 0 && identifier_byte(bytes[at - 1]) {
            continue;
        }
        if end < bytes.len() && identifier_byte(bytes[end]) {
            continue;
        }
        let before = body[..at].trim_end();
        let after = body[end..].trim_start();
        if before.ends_with('.') {
            continue;
        }
        let called = after.starts_with('(') || after.starts_with("::<");
        let by_reference = before.ends_with("handler:");
        let as_argument = (before.ends_with(',') || before.ends_with('('))
            && (after.starts_with(')') || after.starts_with(','));
        if !(called || by_reference || as_argument) {
            continue;
        }
        if let Some(path) = before.strip_suffix("::") {
            let head = path.trim_end();
            let segment: String = head
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<Vec<char>>()
                .into_iter()
                .rev()
                .collect();
            let wanted = match qualifier {
                None => segment == "Self" || segment == "self",
                Some(module) => segment == module,
            };
            if wanted {
                return true;
            }
            continue;
        }
        if qualifier.is_none() {
            return true;
        }
    }
    false
}

/// The production code of one file, with comments and literals blanked.
fn production_code(relative: &str) -> String {
    let source = std::fs::read_to_string(repo().join(relative))
        .unwrap_or_else(|error| panic!("{relative}: {error}"));
    code_only(&rust_source_text::production_text(relative, &source))
}

/// The module a file is named by in a path: its stem, or its directory for a
/// `mod.rs`.
fn module_name(relative: &str) -> String {
    let path = Path::new(relative);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem == "mod" {
        path.parent()
            .and_then(|parent| parent.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned()
    } else {
        stem.to_owned()
    }
}

/// Every handler source file with its production text (strings kept), so a
/// service's endpoint literal can be found in the file that registers it.
fn handler_sources() -> Vec<(String, String)> {
    let mut found = Vec::new();
    for dir in HANDLER_DIRS {
        let mut names: Vec<String> = std::fs::read_dir(repo().join(dir))
            .unwrap_or_else(|error| panic!("{dir}: {error}"))
            .flatten()
            .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
            .filter(|name| name.ends_with(".rs"))
            .collect();
        names.sort();
        for name in names {
            let relative = format!("{dir}/{name}");
            let source = std::fs::read_to_string(repo().join(&relative)).unwrap();
            let text = rust_source_text::production_text(&relative, &source);
            found.push((relative, text));
        }
    }
    found
}

/// The handler files that register `endpoint`: a line that is the quoted
/// endpoint alone (a descriptor macro), an `endpoint:` field, or an
/// `ENDPOINT` constant.
fn files_registering(endpoint: &str, sources: &[(String, String)]) -> Vec<String> {
    sources
        .iter()
        .filter(|(_, text)| registration_offset(endpoint, text).is_some())
        .map(|(relative, _)| relative.clone())
        .collect()
}

/// The byte offset of the line in `text` that registers `endpoint`.
fn registration_offset(endpoint: &str, text: &str) -> Option<usize> {
    let quoted = format!("\"{endpoint}\"");
    let alone = format!("\"{endpoint}\",");
    let mut from = 0;
    while let Some(found) = text[from..].find(&quoted) {
        let at = from + found;
        from = at + quoted.len();
        let start = text[..at].rfind('\n').map_or(0, |newline| newline + 1);
        let stop = text[at..]
            .find('\n')
            .map_or(text.len(), |newline| at + newline);
        let line = text[start..stop].trim();
        if line == alone || line.contains("endpoint:") || line.contains("ENDPOINT") {
            return Some(at);
        }
    }
    None
}

/// The registration of a service: the braces or parentheses that enclose its
/// endpoint (a descriptor struct, or a descriptor macro call together with the
/// macro's definition). `production` is the file's production text and `code`
/// its `code_only` form. An endpoint declared as a constant is found where the
/// descriptor sets `endpoint:` to that constant.
fn registration_text(production: &str, code: &str, endpoint: &str) -> Option<String> {
    let at = registration_offset(endpoint, production)?;
    let line_start = production[..at]
        .rfind('\n')
        .map_or(0, |newline| newline + 1);
    let line_stop = production[at..]
        .find('\n')
        .map_or(production.len(), |newline| at + newline);
    let line = production[line_start..line_stop].trim();
    let bytes = code.as_bytes();
    // `code` is ASCII with one character per source character.
    let mut position = production[..at].chars().count();
    let declaration = ["pub(crate) ", "pub(super) ", "pub "]
        .iter()
        .find_map(|prefix| line.strip_prefix(prefix))
        .unwrap_or(line);
    if let Some(rest) = declaration.strip_prefix("const ") {
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let mut from = 0;
        let mut found_use = None;
        while let Some(found) = code[from..].find(&name) {
            let start = from + found;
            let end = start + name.len();
            from = end;
            let bounded = (start == 0 || !identifier_byte(bytes[start - 1]))
                && (end >= bytes.len() || !identifier_byte(bytes[end]));
            if bounded && code[..start].trim_end().ends_with("endpoint:") {
                found_use = Some(start);
                break;
            }
        }
        position = found_use?;
    }
    let mut depth = 0_usize;
    let mut open = None;
    let mut index = position as isize;
    while index >= 0 {
        match bytes[index as usize] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' => {
                if depth == 0 {
                    open = Some(index as usize);
                    break;
                }
                depth -= 1;
            }
            _ => {}
        }
        index -= 1;
    }
    let open = open?;
    let mut depth = 0_usize;
    let mut close = open;
    while close < bytes.len() {
        match bytes[close] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        close += 1;
    }
    let mut text = code[open..(close + 1).min(bytes.len())].to_owned();
    let before = code[..open].trim_end();
    if bytes[open] == b'(' && before.ends_with('!') {
        let macro_name: String = before[..before.len() - 1]
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<Vec<char>>()
            .into_iter()
            .rev()
            .collect();
        let mut from = 0;
        while let Some(found) = code[from..].find("macro_rules!") {
            let start = from + found;
            from = start + 1;
            let rest = code[start + "macro_rules!".len()..].trim_start();
            let after = rest.get(macro_name.len()..).and_then(|r| r.bytes().next());
            if !macro_name.is_empty()
                && rest.starts_with(&macro_name)
                && after.is_none_or(|b| !identifier_byte(b))
            {
                text.push('\n');
                text.push_str(&code[start..item_end(code, start)]);
                break;
            }
        }
    }
    Some(text)
}

/// Whether the registration's handler is a closure written in place.
/// Whether the descriptor's handler is a closure that does its own work. A
/// closure whose body only delegates, `Box::pin(name(..))`, names its handler
/// instead and is not inline.
fn inline_closure(registration: &str) -> bool {
    let Some(at) = registration.find("handler:") else {
        return false;
    };
    let rest = registration[at + "handler:".len()..].trim_start();
    let Some(after_open) = rest.strip_prefix('|') else {
        return false;
    };
    let Some(close) = after_open.find('|') else {
        return false;
    };
    let body = after_open[close + 1..].trim_start();
    let Some(inner) = body.strip_prefix("Box::pin(") else {
        return true;
    };
    let name_len = inner
        .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
        .unwrap_or(inner.len());
    let delegates =
        name_len > 0 && inner[name_len..].starts_with('(') && &inner[..name_len] != "async";
    !delegates
}

/// Each service's class as its item declares it.
fn declared_classes() -> BTreeMap<String, String> {
    services()
        .into_iter()
        .filter_map(|(name, body)| {
            body.get("class")
                .and_then(Value::as_str)
                .map(|class| (name, class.to_owned()))
        })
        .collect()
}

fn strings_of(entry: &toml::Value, key: &str) -> Vec<String> {
    entry
        .get(key)
        .and_then(toml::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Functions and methods that write authority. A service whose handler chain
/// reaches any of them must declare `issues_authority: true`. This is the only
/// place the list is named.
///
/// An entry is a bare name, or `qualifier::name` where the name is not unique
/// in the workspace. `a|b::name` accepts either module spelling (a module and
/// the alias a handler imports it as). A qualified entry counts a path call
/// whose last segment is one of the qualifiers; a method call counts only when
/// the qualifier is a type (capitalised) that the text names, directly or
/// through one of `TYPE_WITNESSES`. A path call under any other module does
/// not count.
const AUTHORITY_WRITES: &[&str] = &[
    // Authorized-key grants: issue.
    "create_authorized_key_toml",
    "create_authorized_key_toml_for_subject",
    "write_authorized_key_toml",
    "write_authorized_remote_node_key_toml",
    "run_authorize_client_with_authority",
    // Authorized-key grants: extend.
    "renew_authorized_key_toml",
    // Authorized-key grants: revoke.
    "revoke_authorized_key",
    "revoke_authorized_key_cascade",
    // The same three asked of another node through the remote client.
    "RemoteClient::authorize_key",
    "RemoteClient::revoke_key",
    // Principal-pin and trust-record writes.
    "write_remote_pin",
    "config::pin_remote",
    "write_registry_pin",
    "apply_registry_pin",
    "apply_registry_unpin",
    "remove_registry_pin",
    "write_key_link",
    // Delegations: write and revoke.
    "remote_delegation|delegation_lib::store_delegation",
    "remote_delegation|delegation_lib::write_tombstone",
    "RemoteClient::revoke_delegation",
    // Standing-authority re-arm: re-pins a schedule to the owner's current
    // grant generation.
    "rewrite_schedule_authority",
    // Node-policy apply.
    "publish_policy_update",
    "apply_pending_offline_operations",
    "offline_operation::apply_with_options",
    "offline_operation::apply_local",
    // Enrolment: minting an admission token and claiming one.
    "mint_admission_token_with_policy",
    "RemoteClient::admission_claim",
    // Endorsement.
    "record_endorsement",
    "revoke_endorsement",
    // Acceptance of a remote qualification: an admission source that lets a
    // product run here, so writing or releasing one is a trust record.
    "accept_testimony_for_owner",
];

/// Names that stand for a type in handler text without the type being spelled:
/// the helpers that hand back a `RemoteClient`.
const TYPE_WITNESSES: &[(&str, &[&str])] =
    &[("RemoteClient", &["named_remote_client", "delegated_client"])];

/// The identifier segment that ends `head`, if any.
fn trailing_identifier(head: &str) -> &str {
    let head = head.trim_end();
    let start = head
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |at| at + 1);
    &head[start..]
}

/// Whether `text` names `identifier` as a whole word.
fn names_identifier(text: &str, identifier: &str) -> bool {
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(found) = text[from..].find(identifier) {
        let at = from + found;
        let end = at + identifier.len();
        from = at + 1;
        if (at == 0 || !identifier_byte(bytes[at - 1]))
            && (end >= bytes.len() || !identifier_byte(bytes[end]))
        {
            return true;
        }
    }
    false
}

/// Whether `text` (code with comments and literals blanked) makes the call an
/// `AUTHORITY_WRITES` entry names, by the matching rule documented there.
fn names_call(text: &str, entry: &str) -> bool {
    let (qualifiers, name) = match entry.rsplit_once("::") {
        Some((qualifiers, name)) => (qualifiers.split('|').collect::<Vec<_>>(), name),
        None => (Vec::new(), entry),
    };
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(found) = text[from..].find(name) {
        let at = from + found;
        let end = at + name.len();
        from = at + 1;
        if at > 0 && identifier_byte(bytes[at - 1]) {
            continue;
        }
        if end < bytes.len() && identifier_byte(bytes[end]) {
            continue;
        }
        let after = text[end..].trim_start();
        if !(after.starts_with('(') || after.starts_with("::<")) {
            continue;
        }
        if qualifiers.is_empty() {
            return true;
        }
        let before = text[..at].trim_end();
        if before.ends_with('.') {
            let named = qualifiers.iter().any(|qualifier| {
                qualifier.starts_with(|c: char| c.is_ascii_uppercase())
                    && (names_identifier(text, qualifier)
                        || TYPE_WITNESSES
                            .iter()
                            .filter(|(witnessed, _)| witnessed == qualifier)
                            .flat_map(|(_, witnesses)| witnesses.iter())
                            .any(|witness| names_identifier(text, witness)))
            });
            if named {
                return true;
            }
        } else if let Some(path) = before.strip_suffix("::") {
            if qualifiers.contains(&trailing_identifier(path)) {
                return true;
            }
        } else {
            // A call imported by name: the module is not in the text.
            return true;
        }
    }
    false
}

fn authority_writes_reached(handler_text: &str) -> Vec<&'static str> {
    AUTHORITY_WRITES
        .iter()
        .copied()
        .filter(|entry| names_call(handler_text, entry))
        .collect()
}

/// What a handler chain says about `issues_authority`.
#[derive(Debug, PartialEq, Eq)]
enum AuthorityVerdict {
    Holds,
    /// Declared `false` but the chain reaches these writes.
    DeclaredFalseButReaches(Vec<&'static str>),
    /// Declared `true` and the chain reaches no listed write: allowed, listed.
    DeclaredTrueReachingNone,
}

fn authority_verdict(declared: bool, handler_text: &str) -> AuthorityVerdict {
    let reached = authority_writes_reached(handler_text);
    match (declared, reached.is_empty()) {
        (false, false) => AuthorityVerdict::DeclaredFalseButReaches(reached),
        (true, true) => AuthorityVerdict::DeclaredTrueReachingNone,
        _ => AuthorityVerdict::Holds,
    }
}

/// What is wrong with one `service_classes.toml` entry on its own.
fn entry_problems(name: &str, entry: &toml::Value) -> Vec<String> {
    let mut problems = Vec::new();
    for key in entry.as_table().map(|t| t.keys()).into_iter().flatten() {
        if key == "class" {
            problems.push(format!(
                "{name}: `class` is authored on the service item, not in this table"
            ));
        } else if !ENTRY_KEYS.contains(&key.as_str()) {
            problems.push(format!("{name}: unknown key `{key}`"));
        }
    }
    problems
}

/// What the table says that does not hold: structural errors (a malformed
/// entry or a chain that does not link, never a gap) and failed checks, each
/// as (service, check).
struct TableOutcome {
    structure: Vec<String>,
    failures: BTreeSet<(String, String)>,
    /// Services declared `issues_authority: true` whose handler chain reaches
    /// no listed write. Allowed; reported.
    authority_declared_unreached: Vec<String>,
}

fn evaluate_table() -> TableOutcome {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/service_classes.toml");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path:?}: {error}"));
    let table: toml::Value = text
        .parse()
        .unwrap_or_else(|error| panic!("service_classes.toml: {error}"));
    let entries = table
        .get("services")
        .and_then(toml::Value::as_table)
        .expect("service_classes.toml has a `services` table");
    let mut structure = Vec::new();
    let mut failures = BTreeSet::new();
    let mut authority_declared_unreached = Vec::new();
    let sources = handler_sources();
    let handler_code: BTreeMap<String, String> = sources
        .iter()
        .map(|(relative, text)| (relative.clone(), code_only(text)))
        .collect();
    let mut gate_cache: BTreeMap<String, String> = BTreeMap::new();
    let all = services();
    for (name, body) in &all {
        let name = name.clone();
        let Some(entry) = entries.get(&name) else {
            structure.push(format!("{name}: no entry in service_classes.toml"));
            continue;
        };
        let class = body.get("class").and_then(Value::as_str).unwrap_or("");
        structure.extend(entry_problems(&name, entry));
        if !matches!(class, "operator_only" | "owner_filtered" | "node_public") {
            structure.push(format!(
                "{name}: the service item's class `{class}` is not one of the three"
            ));
            continue;
        }
        let issues_authority = body.get("issues_authority").and_then(Value::as_bool);
        if issues_authority.is_none() {
            structure.push(format!(
                "{name}: the service item declares no boolean `issues_authority`"
            ));
        }
        let mut fail = |check: String| {
            failures.insert((name.clone(), check));
        };

        // The declared disclosure must agree with the class.
        let block = body.get("disclosure");
        let lists = |tier: &str| {
            block
                .and_then(|block| block.get(tier))
                .and_then(Value::as_array)
                .is_some_and(|items| !items.is_empty())
        };
        let declared_operator_only = block.is_some() && !lists("principal") && !lists("public");
        if class == "operator_only" && !declared_operator_only {
            fail("disclosure_not_operator_only".to_owned());
        }
        if class != "operator_only" && declared_operator_only {
            fail("disclosure_operator_only_for_served_class".to_owned());
        }
        let keyless = KEYLESS.contains(&name.as_str());
        if lists("public") && !keyless {
            fail("public_tier_not_ruled_keyless".to_owned());
        }
        if keyless && class != "node_public" {
            structure.push(format!("{name}: a keyless service is node_public"));
        }

        // A service no daemon handler serves is refused before any handler.
        let availability = body
            .get("availability")
            .and_then(Value::as_str)
            .unwrap_or("both");
        if matches!(availability, "local" | "stopped_node") {
            if class != "operator_only" {
                structure.push(format!("{name}: `{availability}` is operator_only"));
            }
            continue;
        }

        // The handler's own text: its named items, then the gates it reaches.
        let endpoint = body.get("endpoint").and_then(Value::as_str).unwrap_or("");
        let files = files_registering(endpoint, &sources);
        let [file] = files.as_slice() else {
            structure.push(format!("{name}: endpoint `{endpoint}` is in {files:?}"));
            continue;
        };
        let Some(code) = handler_code.get(file) else {
            structure.push(format!("{name}: no source text for {file}"));
            continue;
        };
        let Some(production) = sources
            .iter()
            .find(|(relative, _)| relative == file)
            .map(|(_, text)| text.as_str())
        else {
            structure.push(format!("{name}: no source text for {file}"));
            continue;
        };
        let Some(registration) = registration_text(production, code, endpoint) else {
            structure.push(format!("{name}: no registration found in {file}"));
            continue;
        };
        let functions = strings_of(entry, "handler_fns");
        match functions.first() {
            Some(first) => {
                if !calls_item(&registration, first, None) {
                    structure.push(format!(
                        "{name}: the descriptor does not name `{first}` as its handler"
                    ));
                }
            }
            None => {
                // With no handler of its own in the file, the descriptor's
                // closure either does the work itself or delegates straight to
                // the first item it reaches in another file.
                let delegates_to_gate = strings_of(entry, "gate_in").first().is_some_and(|path| {
                    let Some((file, item)) = path.rsplit_once("::") else {
                        return false;
                    };
                    let module = std::path::Path::new(file)
                        .file_stem()
                        .and_then(|stem| stem.to_str())
                        .unwrap_or_default();
                    calls_item(&registration, item, Some(module))
                        || calls_item(&registration, item, None)
                });
                if !inline_closure(&registration) && !delegates_to_gate {
                    structure.push(format!(
                        "{name}: no handler_fns, and the descriptor's handler is neither a closure doing its own work nor a call to its first gate_in item"
                    ));
                    continue;
                }
            }
        }
        let mut bodies: Vec<(String, String)> = vec![(file.clone(), registration)];
        for function in &functions {
            let Some(item) = item_body(code, function) else {
                structure.push(format!("{name}: {function} is not an item of {file}"));
                continue;
            };
            if !bodies
                .iter()
                .any(|(_, earlier)| calls_item(earlier, function, None))
            {
                structure.push(format!(
                    "{name}: {function} is not called by an earlier item"
                ));
            }
            bodies.push((file.clone(), item.to_owned()));
        }
        for gate in strings_of(entry, "gate_in") {
            let Some((relative, function)) = gate.split_once("::") else {
                structure.push(format!("{name}: gate_in `{gate}` is not path::item"));
                continue;
            };
            let gate_code = gate_cache
                .entry(relative.to_owned())
                .or_insert_with(|| production_code(relative));
            let Some(item) = item_body(gate_code, function) else {
                structure.push(format!("{name}: {function} is not an item of {relative}"));
                continue;
            };
            let module = module_name(relative);
            if !bodies.iter().any(|(earlier_file, earlier)| {
                calls_item(earlier, function, None)
                    || (earlier_file != relative
                        && calls_item(earlier, function, Some(module.as_str())))
            }) {
                structure.push(format!(
                    "{name}: {function} is not called by an earlier item"
                ));
            }
            bodies.push((relative.to_owned(), item.to_owned()));
        }
        let handler_text: String = bodies
            .iter()
            .map(|(_, item)| item.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        if let Some(declared) = issues_authority {
            match authority_verdict(declared, &handler_text) {
                AuthorityVerdict::Holds => {}
                AuthorityVerdict::DeclaredFalseButReaches(reached) => {
                    fail(format!(
                        "issues_authority_false_but_reaches:{}",
                        reached.join(",")
                    ));
                }
                AuthorityVerdict::DeclaredTrueReachingNone => {
                    authority_declared_unreached.push(name.clone());
                }
            }
        }

        match class {
            "operator_only" => {
                if !OPERATOR_CHECKS
                    .iter()
                    .any(|marker| handler_text.contains(marker))
                {
                    fail("no_operator_check".to_owned());
                }
            }
            "owner_filtered" => {
                let filters = strings_of(entry, "filter");
                if filters.is_empty() {
                    structure.push(format!("{name}: owner_filtered names no filter"));
                }
                for filter in filters {
                    if !handler_text.contains(&filter) {
                        fail(format!("filter_absent:{filter}"));
                    }
                }
            }
            _ => {
                let reason = entry.get("reason").and_then(toml::Value::as_str);
                if reason.is_none_or(|reason| reason.trim().is_empty()) {
                    structure.push(format!("{name}: node_public carries no reason"));
                }
                let principal: Vec<&str> = block
                    .and_then(|block| block.get("principal"))
                    .and_then(Value::as_array)
                    .map(|items| items.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                for leaf in strings_of(entry, "operator_tier_leaves") {
                    if principal.contains(&leaf.as_str()) {
                        fail(format!("principal_tier_lists_operator_leaf:{leaf}"));
                    }
                }
            }
        }
    }
    let known: BTreeSet<&str> = all.iter().map(|(service, _)| service.as_str()).collect();
    for name in entries.keys() {
        if !known.contains(name.as_str()) {
            structure.push(format!(
                "{name}: the table names a service that does not exist"
            ));
        }
    }
    TableOutcome {
        structure,
        failures,
        authority_declared_unreached,
    }
}

#[test]
fn every_service_is_classified_exactly_once() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/service_classes.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    // A TOML parser refuses a repeated table, so one entry per name is
    // guaranteed by the parse; the sets must then be the same.
    let table: toml::Value = text.parse().expect("service_classes.toml parses");
    let entries = table
        .get("services")
        .and_then(toml::Value::as_table)
        .expect("a `services` table");
    let listed: BTreeSet<String> = entries.keys().cloned().collect();
    let items: BTreeSet<String> = services().into_iter().map(|(name, _)| name).collect();
    assert_eq!(
        items.difference(&listed).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "service items with no entry in service_classes.toml"
    );
    assert_eq!(
        listed.difference(&items).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "entries in service_classes.toml naming no service item"
    );
}

#[test]
fn the_three_way_table_holds_except_the_dated_gaps() {
    let outcome = evaluate_table();
    assert!(
        outcome.structure.is_empty(),
        "service_classes.toml is malformed or does not link to the handlers: {:#?}",
        outcome.structure
    );
    for name in &outcome.authority_declared_unreached {
        println!(
            "{name}: issues_authority is true but its handler chain reaches no listed authority write"
        );
    }
    let mut listed: BTreeSet<(String, String)> = BTreeSet::new();
    for (service, check, why, fixed_by, date) in EXPECTED_GAPS {
        assert!(
            !why.trim().is_empty(),
            "{service} {check}: a gap says what does not hold and what is owed"
        );
        let pinned = *fixed_by == "none"
            || fixed_by.strip_prefix("work/").is_some_and(|branch| {
                !branch.is_empty() && !branch.chars().any(|c| c.is_whitespace())
            });
        assert!(
            pinned,
            "{service} {check}: fixing branch `{fixed_by}` is neither `none` nor `work/<name>`"
        );
        let shaped = date.len() == 10
            && date.char_indices().all(|(at, c)| match at {
                4 | 7 => c == '-',
                _ => c.is_ascii_digit(),
            });
        assert!(
            shaped,
            "{service} {check}: gap date `{date}` is not YYYY-MM-DD"
        );
        assert!(
            listed.insert(((*service).to_owned(), (*check).to_owned())),
            "{service} {check}: listed twice"
        );
    }
    assert!(
        EXPECTED_GAPS.len() <= GAP_CEILING,
        "the gap list grew past {GAP_CEILING}: it can only shrink"
    );
    let unlisted: Vec<_> = outcome.failures.difference(&listed).collect();
    assert!(
        unlisted.is_empty(),
        "classes that do not hold and are not listed as gaps: {unlisted:#?}"
    );
    let holding: Vec<_> = listed.difference(&outcome.failures).collect();
    assert!(
        holding.is_empty(),
        "listed gaps that now hold: remove them from EXPECTED_GAPS and lower GAP_CEILING: \
         {holding:#?}"
    );
}

#[test]
fn only_the_ruled_keyless_services_may_carry_a_public_tier() {
    let all = services();
    for name in KEYLESS {
        assert!(
            all.iter().any(|(service, _)| service == name),
            "{name} is not a service"
        );
    }
    // A public tier on any other service is a failed check of the table
    // (`public_tier_not_ruled_keyless`), which must be a listed gap.
    let outcome = evaluate_table();
    let carrying: BTreeSet<&str> = all
        .iter()
        .filter(|(_, body)| {
            body.get("disclosure")
                .and_then(|block| block.get("public"))
                .and_then(Value::as_array)
                .is_some_and(|items| !items.is_empty())
        })
        .map(|(name, _)| name.as_str())
        .collect();
    for name in &carrying {
        let ruled = KEYLESS.contains(name);
        let flagged = outcome.failures.contains(&(
            (*name).to_owned(),
            "public_tier_not_ruled_keyless".to_owned(),
        ));
        assert_eq!(
            !ruled, flagged,
            "{name}: the public-tier check disagrees with the keyless list"
        );
    }
}

#[test]
fn the_table_scan_helpers_read_code_not_prose() {
    let source = "// require_admitted_operator(&s, &c);\nfn a() { let t = \"require_admitted_operator(\"; b(); }\nfn b() { /* operator_caller( */ }\n";
    let code = code_only(source);
    assert!(!code.contains("require_admitted_operator("));
    assert!(!code.contains("operator_caller("));
    assert_eq!(code.lines().count(), source.lines().count());

    let a = item_body(&code, "a").expect("item a");
    assert!(a.contains("b();"));
    assert!(!a.contains("fn b"));
    assert!(item_body(&code, "missing").is_none());

    assert!(calls_item("x = foo(1);", "foo", None));
    assert!(!calls_item("x.foo(1);", "foo", None));
    assert!(!calls_item("x = other::foo(1);", "foo", None));
    assert!(calls_item("x = other::foo(1);", "foo", Some("other")));
    assert!(calls_item("Self::foo(1)", "foo", None));
    assert!(calls_item("handler: foo,", "foo", None));
    assert!(!calls_item("let foobar = 1;", "foo", None));
    assert!(!calls_item("// foo(", "foo", Some("x")));

    let raw = code_only("let s = r#\"fn x() { require_operator( }\"#; fn y() {}");
    assert!(!raw.contains("require_operator("));
    assert!(item_body(&raw, "y").is_some());
    let lifetime = code_only("fn z<'a>(x: &'a str) { let c = '}'; }");
    assert!(item_body(&lifetime, "z").is_some_and(|body| body.ends_with('}')));
}

#[test]
fn every_service_item_declares_a_known_class_and_a_boolean_issues_authority() {
    for (name, body) in services() {
        let class = body.get("class").and_then(Value::as_str);
        assert!(
            matches!(
                class,
                Some("operator_only" | "owner_filtered" | "node_public")
            ),
            "{name}: class {class:?} is not one of the three"
        );
        assert!(
            body.get("issues_authority")
                .and_then(Value::as_bool)
                .is_some(),
            "{name}: issues_authority must be a boolean"
        );
    }
}

/// Whether a service has no daemon handler.
fn is_handlerless(body: &Value) -> bool {
    matches!(
        body.get("availability").and_then(Value::as_str),
        Some("local" | "stopped_node")
    )
}

/// Handlerless services that are not declared `operator_only`.
fn handlerless_not_operator_only(items: &[(String, Value)]) -> Vec<String> {
    items
        .iter()
        .filter(|(_, body)| {
            is_handlerless(body)
                && body.get("class").and_then(Value::as_str) != Some("operator_only")
        })
        .map(|(name, _)| name.clone())
        .collect()
}

#[test]
fn every_handlerless_service_is_operator_only() {
    let offenders = handlerless_not_operator_only(&services());
    assert!(
        offenders.is_empty(),
        "services with no daemon handler must be operator_only: {offenders:?}"
    );
}

#[test]
fn a_planted_handlerless_service_that_is_not_operator_only_is_caught() {
    let planted = vec![
        (
            "planted/local".to_owned(),
            serde_json::json!({"availability": "local", "class": "owner_filtered"}),
        ),
        (
            "planted/stopped".to_owned(),
            serde_json::json!({"availability": "stopped_node"}),
        ),
        (
            "planted/ok".to_owned(),
            serde_json::json!({"availability": "local", "class": "operator_only"}),
        ),
        (
            "planted/served".to_owned(),
            serde_json::json!({"class": "owner_filtered"}),
        ),
    ];
    assert_eq!(
        handlerless_not_operator_only(&planted),
        vec!["planted/local".to_owned(), "planted/stopped".to_owned()]
    );
}

#[test]
fn a_class_key_left_in_the_fixture_is_refused() {
    let planted: toml::Value = "class = \"operator_only\"\nhandler_fns = [\"handle\"]\n"
        .parse()
        .expect("planted entry parses");
    let problems = entry_problems("planted/service", &planted);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("`class`"), "{problems:?}");
    let clean: toml::Value = "handler_fns = [\"handle\"]\n".parse().expect("parses");
    assert!(entry_problems("planted/service", &clean).is_empty());
}

#[test]
fn a_handler_reaching_an_authority_write_must_declare_issues_authority() {
    let grant = code_only("async fn handle() { let _ = create_authorized_key_toml(&dir, &key); }");
    assert_eq!(
        authority_verdict(false, &grant),
        AuthorityVerdict::DeclaredFalseButReaches(vec!["create_authorized_key_toml"])
    );
    assert_eq!(authority_verdict(true, &grant), AuthorityVerdict::Holds);

    let through_a_method = code_only(
        "async fn handle() { let client = named_remote_client(); client.revoke_key(&fp).await?; }",
    );
    assert_eq!(
        authority_verdict(false, &through_a_method),
        AuthorityVerdict::DeclaredFalseButReaches(vec!["RemoteClient::revoke_key"])
    );

    // The same method name on a client the text never ties to RemoteClient, and
    // a same-named function in an unrelated module, are not the listed writes.
    let unrelated_method = code_only("async fn handle() { other.revoke_key(&fp); }");
    assert_eq!(
        authority_verdict(false, &unrelated_method),
        AuthorityVerdict::Holds
    );
    let unrelated_module =
        code_only("fn handle() { grant_revocation::write_tombstone(&d); config::pin_remote(1); }");
    assert_eq!(
        authority_verdict(false, &unrelated_module),
        AuthorityVerdict::DeclaredFalseButReaches(vec!["config::pin_remote"])
    );
    let wrong_module = code_only("fn handle() { grant_revocation::write_tombstone(&d); }");
    assert_eq!(
        authority_verdict(false, &wrong_module),
        AuthorityVerdict::Holds
    );
    let delegation = code_only("fn handle() { delegation_lib::write_tombstone(&d); }");
    assert!(matches!(
        authority_verdict(false, &delegation),
        AuthorityVerdict::DeclaredFalseButReaches(_)
    ));

    let acceptance =
        code_only("async fn handle() { let accepted = accept_testimony_for_owner(&s, &o)?; }");
    assert_eq!(
        authority_verdict(false, &acceptance),
        AuthorityVerdict::DeclaredFalseButReaches(vec!["accept_testimony_for_owner"])
    );
    assert_eq!(
        authority_verdict(true, &acceptance),
        AuthorityVerdict::Holds
    );

    let endorsement = code_only("fn go() { revoke_endorsement(&a, &b); }");
    assert!(matches!(
        authority_verdict(false, &endorsement),
        AuthorityVerdict::DeclaredFalseButReaches(_)
    ));

    let read_only = code_only("async fn handle() { list_authorized_keys(&dir); }");
    assert_eq!(
        authority_verdict(false, &read_only),
        AuthorityVerdict::Holds
    );
    assert_eq!(
        authority_verdict(true, &read_only),
        AuthorityVerdict::DeclaredTrueReachingNone
    );

    // A name in a comment, a string or a longer identifier is not a call.
    let prose = code_only(
        "// create_authorized_key_toml(x)\nfn a() { let s = \"write_remote_pin(\"; my_apply_local(1); }",
    );
    assert_eq!(authority_verdict(false, &prose), AuthorityVerdict::Holds);
}

#[test]
fn every_listed_authority_write_names_a_function_in_the_source() {
    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    rust_files(&repo().join("crates"), &mut files);
    let text: String = files
        .iter()
        .filter_map(|file| std::fs::read_to_string(file).ok())
        .collect::<Vec<_>>()
        .join("\n");
    for entry in AUTHORITY_WRITES {
        let name = entry.rsplit_once("::").map_or(*entry, |(_, name)| name);
        assert!(
            text.contains(&format!("fn {name}")),
            "AUTHORITY_WRITES names `{entry}`, which no source file defines"
        );
    }
}

#[test]
fn the_weaker_owner_proofs_are_exactly_the_listed_services() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/service_classes.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    let table: toml::Value = text.parse().expect("service_classes.toml parses");
    let entries = table
        .get("services")
        .and_then(toml::Value::as_table)
        .expect("a `services` table");
    let classes = declared_classes();
    let mut weaker = BTreeSet::new();
    for (name, entry) in entries {
        let class = classes.get(name).map(String::as_str);
        let filters = strings_of(entry, "filter");
        if class == Some("owner_filtered")
            && !filters.is_empty()
            && filters
                .iter()
                .all(|filter| WEAK_FILTER_CALLS.contains(&filter.as_str()))
        {
            weaker.insert(name.clone());
        }
    }
    for name in WEAKER_OWNER_PROOF {
        let class = classes.get(*name).map(String::as_str);
        assert_eq!(
            class,
            Some("owner_filtered"),
            "{name} is not owner_filtered"
        );
    }
    let listed: BTreeSet<String> = WEAKER_OWNER_PROOF.iter().map(|n| (*n).to_owned()).collect();
    assert_eq!(
        listed, weaker,
        "the owner-filtered services proved only by a weak filter call changed: review each"
    );
}

#[test]
fn the_registration_scan_finds_the_descriptor_around_an_endpoint() {
    let source = "pub const D: ServiceDescriptor = ServiceDescriptor {\n    endpoint: \"a.b\",\n    handler: |p, c, s| Box::pin(run(p, c, s)),\n};\nfn run() {}\n";
    let code = code_only(source);
    let registration = registration_text(source, &code, "a.b").expect("registration");
    assert!(calls_item(&registration, "run", None));
    assert!(!inline_closure(&registration));
    assert!(!registration.contains("fn run"));

    let inline = "const D: ServiceDescriptor = ServiceDescriptor {\n    endpoint: \"c.d\",\n    handler: |p, c, s| { work(); },\n};\n";
    let inline_code = code_only(inline);
    let registration = registration_text(inline, &inline_code, "c.d").expect("registration");
    assert!(inline_closure(&registration));

    let macro_source = "macro_rules! d { ($n:ident, $e:literal) => { handler::<$n>() }; }\nd!(\n    STATUS,\n    \"e.f\",\n    Req\n);\n";
    let macro_code = code_only(macro_source);
    let registration = registration_text(macro_source, &macro_code, "e.f").expect("registration");
    assert!(calls_item(&registration, "handler", None));

    let constant = "const ENDPOINT: &str = \"g.h\";\nconst D: ServiceDescriptor = ServiceDescriptor {\n    endpoint: ENDPOINT,\n    handler: |p, c, s| Box::pin(go(p)),\n};\n";
    let constant_code = code_only(constant);
    let registration = registration_text(constant, &constant_code, "g.h").expect("registration");
    assert!(calls_item(&registration, "go", None));
}

/// Route authentication modes that admit a caller only by a key the node
/// verifies. Any other `auth` value, including one this list does not know,
/// counts as reachable without a key.
const KEYED_ROUTE_AUTH: &[&str] = &["ryeos_signed", "browser_session"];

/// Every shipped route reachable without a key, with why it may be: bundle,
/// route id, path, methods, response mode, auth mode and the reason. What a
/// visitor with no key may read of an owner's content is decided only by a
/// signed publication, served through the `/published` routes the daemon
/// builds in code (not a bundle route, so not listed here). Adding an entry is
/// a decision to be reviewed, never a way to silence the test.
const KEYLESS_ROUTES: &[(&str, &str, &str, &[&str], &str, &str, &str)] = &[
    (
        "core",
        "identity/self-enrol",
        "/identity/self-enrol",
        &["POST"],
        "json",
        "ryeos_signed_self_certified",
        "a key with no grant asks for one under the operator's signed self-enrolment policy; the request carries a full signature by the named key with the freshness and nonce guard, every eligibility failure answers one code, and attempts are bounded per key",
    ),
    (
        "core",
        "identity/self-enrol/renew",
        "/identity/self-enrol/renew",
        &["POST"],
        "json",
        "ryeos_signed_self_certified",
        "an enrolled key renews its grant under the same policy and the same checks as self-enrol, within the renewal window",
    ),
    (
        "core",
        "admission/claim",
        "/admission/claim",
        &["POST"],
        "json",
        "none",
        "redeems a one-time hashed admission token a signed caller minted; reads no content",
    ),
    (
        "core",
        "external-execution/channel-attach",
        "/external-execution/channel/attach",
        &["POST"],
        "json",
        "external_occurrence",
        "admitted by the external occurrence credential a launch issued; reads no owner content",
    ),
    (
        "core",
        "external-execution/channel-exchange",
        "/external-execution/channel/exchange",
        &["POST"],
        "json",
        "external_channel",
        "admitted by the external channel credential a launch issued; reads no owner content",
    ),
    (
        "core",
        "external-execution/channel-stream",
        "/external-execution/channel/{placement_thread_id}/{occurrence_id}/stream",
        &["GET"],
        "channel_stream",
        "none",
        "each frame is admitted by its own channel admission; serves no owner content to a caller with no key",
    ),
    (
        "core",
        "health/status",
        "/health",
        &["GET"],
        "json",
        "none",
        "node liveness only, through the service's declared public tier",
    ),
    (
        "core",
        "identity/public-key",
        "/public-key",
        &["GET"],
        "json",
        "none",
        "the node's public key only, through the service's declared public tier",
    ),
    (
        "ryeos-public",
        "public/front",
        "/",
        &["GET", "HEAD"],
        "static",
        "none",
        "signed static bytes of the public page",
    ),
    (
        "ryeos-ui",
        "ui/assets",
        "/ui/assets/{asset}",
        &["GET"],
        "static",
        "none",
        "signed static browser assets",
    ),
    (
        "ryeos-ui",
        "ui/index",
        "/ui",
        &["GET"],
        "static",
        "none",
        "signed static browser shell",
    ),
    (
        "ryeos-ui",
        "ui/launch",
        "/ui/launch/{token}",
        &["GET"],
        "browser_launch",
        "none",
        "redeems a one-time launch token a signed caller minted; not a way to read content",
    ),
];

/// The set of shipped routes reachable without a key is exactly the reviewed
/// list above. Every bundle's route directory is scanned, including bundles in
/// no install set, and each route's `auth` is read by parsing the YAML.
#[test]
fn keyless_surface_is_the_reviewed_set() {
    let mut found: BTreeSet<(String, String, String, Vec<String>, String, String)> =
        BTreeSet::new();
    let bundles = repo().join("bundles");
    for bundle in std::fs::read_dir(&bundles).unwrap().flatten() {
        let bundle_name = bundle.file_name().to_string_lossy().into_owned();
        let mut files = Vec::new();
        collect(&bundle.path().join(".ryeos/node/routes"), &mut files);
        for file in files {
            let route = yaml(&file);
            let auth = match route.get("auth") {
                Some(Value::String(auth)) => auth.clone(),
                other => panic!("{}: `auth` must be a string, got {other:?}", file.display()),
            };
            if KEYED_ROUTE_AUTH.contains(&auth.as_str()) {
                continue;
            }
            let text = |key: &str| {
                route
                    .get(key)
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| panic!("{}: `{key}` must be a string", file.display()))
                    .to_owned()
            };
            let methods = route
                .get("methods")
                .and_then(Value::as_array)
                .unwrap_or_else(|| panic!("{}: `methods` must be a list", file.display()))
                .iter()
                .map(|method| method.as_str().expect("method is a string").to_owned())
                .collect::<Vec<_>>();
            let mode = route
                .pointer("/response/mode")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("{}: `response.mode` must be a string", file.display()))
                .to_owned();
            found.insert((
                bundle_name.clone(),
                text("id"),
                text("path"),
                methods,
                mode,
                auth,
            ));
        }
    }
    let expected = KEYLESS_ROUTES
        .iter()
        .map(|(bundle, id, path, methods, mode, auth, reason)| {
            assert!(!reason.is_empty(), "{id}: every keyless route states why");
            (
                (*bundle).to_owned(),
                (*id).to_owned(),
                (*path).to_owned(),
                methods.iter().map(|method| (*method).to_owned()).collect(),
                (*mode).to_owned(),
                (*auth).to_owned(),
            )
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        found, expected,
        "a new keyless entry needs its own Review ruling (the keyless exemption is for \
         publications only)"
    );
}

/// Every place the production code builds an HTTP router, with what answers
/// there and who may call it. A `Router::new(` in production text that is not
/// listed here, or a listed one that is gone, fails the guard.
const CODE_ROUTERS: &[(&str, &str)] = &[
    (
        "crates/bin/daemon/src/startup.rs",
        "the node's outer router: two lifecycle routes with no key, then every other path to the application dispatcher, which serves the `/published` table and the bundle-driven route table",
    ),
    (
        "crates/daemon/ryeos-api/src/lib.rs",
        "the in-process application router: its fallback is the bundle-driven route table, each route keyed or listed in the bundle pin",
    ),
    (
        "crates/daemon/ryeos-api/src/publisher_server.rs",
        "the external publisher's own server, a separate binary on loopback or behind a terminator; every route needs the publisher bearer",
    ),
    (
        "crates/support/ryeos-chat-stub/src/server.rs",
        "the scripted chat stub for tests; it is not part of any node surface",
    ),
];

/// Every route registered with a path literal in production code: (file, path,
/// who may call it, why).
const CODE_ROUTES: &[(&str, &str, &str, &str)] = &[
    (
        "crates/bin/daemon/src/startup.rs",
        "/_ryeos/health",
        "none",
        "node liveness: the lifecycle phase only, no content",
    ),
    (
        "crates/bin/daemon/src/startup.rs",
        "/_ryeos/ready",
        "none",
        "node readiness: the lifecycle phase only, no content",
    ),
    (
        "crates/daemon/ryeos-api/src/publisher_server.rs",
        "/v1/bundle-recipe/authorize-build",
        "publisher_bearer",
        "typed publisher operation",
    ),
    (
        "crates/daemon/ryeos-api/src/publisher_server.rs",
        "/v1/bundle-recipe/authorize-capture",
        "publisher_bearer",
        "typed publisher operation",
    ),
    (
        "crates/daemon/ryeos-api/src/publisher_server.rs",
        "/v1/bundle-tree/sign",
        "publisher_bearer",
        "typed publisher operation",
    ),
    (
        "crates/daemon/ryeos-api/src/publisher_server.rs",
        "/v1/bundle-generation/authorize",
        "publisher_bearer",
        "typed publisher operation",
    ),
    (
        "crates/daemon/ryeos-api/src/publisher_server.rs",
        "/v1/bundle-catalog/authorize-successor",
        "publisher_bearer",
        "typed publisher operation",
    ),
    (
        "crates/daemon/ryeos-api/src/publisher_server.rs",
        "/v1/substrate-release/authorize",
        "publisher_bearer",
        "typed publisher operation",
    ),
    (
        "crates/daemon/ryeos-api/src/publisher_server.rs",
        "/v1/substrate-core/authorize-recipe",
        "publisher_bearer",
        "typed publisher operation",
    ),
    (
        "crates/daemon/ryeos-api/src/publisher_server.rs",
        "/v1/substrate-build/authorize-recipe",
        "publisher_bearer",
        "typed publisher operation",
    ),
    (
        "crates/support/ryeos-chat-stub/src/server.rs",
        "/chat/completions",
        "none",
        "test stub only",
    ),
    (
        "crates/support/ryeos-chat-stub/src/server.rs",
        "/v1/chat/completions",
        "none",
        "test stub only",
    ),
    (
        "crates/support/ryeos-chat-stub/src/server.rs",
        "/_stub/requests",
        "none",
        "test stub only",
    ),
    (
        "crates/support/ryeos-chat-stub/src/server.rs",
        "/_stub/health",
        "none",
        "test stub only",
    ),
];

/// Every other call that shapes a router: a `.route(` whose path is not a
/// string literal, `.route_service(`, `.nest(`, `.nest_service(`, `.merge(` and
/// the fallbacks, as (file, call with its first argument, why).
const CODE_OTHER_SITES: &[(&str, &str, &str)] = &[
    (
        "crates/bin/daemon/src/startup.rs",
        ".fallback(application_dispatch)",
        "every path the two lifecycle routes do not match goes to the application dispatcher, which serves the publication table keyless and every bundle route under its own `auth`",
    ),
    (
        "crates/daemon/ryeos-api/src/lib.rs",
        ".fallback(routes::dispatcher::route_dispatcher)",
        "the in-process application router sends every path to the bundle-driven route dispatcher, each route keyed or listed in the bundle pin",
    ),
];

/// The routes the publication table serves without a key, every one a GET.
const PUBLISHED_TABLE: &[&str] = &[
    "/published",
    "/published/index",
    "/published/{id}",
    "/published/{id}/blob/{hash}",
];

fn production_rust_files() -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "tests" && name != "target" && name != "test_support" {
                    walk(&path, out);
                }
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && !name.ends_with("tests.rs")
                && !name.contains("test_support")
            {
                out.push(path);
            }
        }
    }
    let root = repo().join("crates");
    let mut files = Vec::new();
    walk(&root, &mut files);
    files.sort();
    files
        .into_iter()
        .map(|file| {
            let label = file
                .strip_prefix(repo())
                .unwrap()
                .components()
                .skip(1)
                .collect::<PathBuf>();
            let label = label.to_string_lossy().replace('\\', "/");
            let source = std::fs::read_to_string(&file).unwrap();
            let text = rust_source_text::production_text(&label, &source);
            (label, text)
        })
        .collect()
}

/// The calls that add paths to a router, or take over the paths it does not
/// match. They count only in a file that names `Router` or `axum`, since the
/// words are common elsewhere. A router handed in by a function that names
/// neither is the limit of this scan.
const ROUTER_METHODS: &[&str] = &[
    ".route(",
    ".route_service(",
    ".nest(",
    ".nest_service(",
    ".merge(",
    ".fallback(",
    ".fallback_service(",
];

/// The first argument of the call whose `(` ends at `rest`'s start: up to the
/// first top-level comma or the closing parenthesis, whitespace collapsed.
fn first_argument(rest: &str) -> String {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut out = String::new();
    for ch in rest.chars() {
        if in_string {
            out.push(ch);
            if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
                out.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                out.push(ch);
            }
            ')' | ']' | '}' if depth == 0 => break,
            ')' | ']' | '}' => {
                depth -= 1;
                out.push(ch);
            }
            ',' if depth == 0 => break,
            _ => out.push(ch),
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Every router-shaping call in `text`: (method, first argument as written).
fn router_sites(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    if !text.contains("Router") && !text.contains("axum") {
        return found;
    }
    for method in ROUTER_METHODS {
        let mut rest = text;
        while let Some(at) = rest.find(method) {
            rest = &rest[at + method.len()..];
            let argument = first_argument(rest);
            if !argument.is_empty() {
                found.push(((*method).to_owned(), argument));
            }
        }
    }
    found
}

/// A `.route(` with a string-literal path: the path. Every other site is
/// listed by method and expression.
fn split_sites(sites: Vec<(String, String)>) -> (Vec<String>, Vec<String>) {
    let mut paths = Vec::new();
    let mut others = Vec::new();
    for (method, argument) in sites {
        if method == ".route("
            && let Some(path) = argument
                .strip_prefix('"')
                .and_then(|body| body.strip_suffix('"'))
        {
            paths.push(path.to_owned());
        } else {
            others.push(format!("{method}{argument})"));
        }
    }
    (paths, others)
}

/// Every router build: `Router::new(` and `Router::<S>::new(`.
fn builds_a_router(text: &str) -> bool {
    text.contains("Router::new(")
        || text.match_indices("Router::<").any(|(at, _)| {
            text[at..]
                .split_once(">::")
                .is_some_and(|(_, tail)| tail.starts_with("new("))
        })
}

/// Whether the one bearer layer is added after the last route, so it wraps
/// every route of the router. Layers added to a router apply only to routes
/// registered before them.
fn bearer_layer_wraps_every_route(text: &str) -> bool {
    let Some(last_route) = text.rfind(".route(") else {
        return false;
    };
    text.rfind("require_publisher_bearer,")
        .is_some_and(|layer| layer > last_route)
        && text
            .matches(".layer(middleware::from_fn_with_state(")
            .count()
            == 1
}

/// Whether a module file named like `*tests.rs` is declared only under a test
/// cfg by the file that declares it: `declarer` is that file's text.
fn declares_under_test_cfg(declarer: &str, stem: &str) -> bool {
    let lines: Vec<&str> = declarer
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    for (at, line) in lines.iter().enumerate() {
        let Some(name) = line
            .strip_suffix(';')
            .and_then(|head| head.rsplit_once("mod "))
            .map(|(_, name)| name.trim())
        else {
            continue;
        };
        let mut attrs = Vec::new();
        let mut back = at;
        while back > 0 && lines[back - 1].starts_with("#[") {
            back -= 1;
            attrs.push(lines[back]);
        }
        let names_the_file = name == stem
            || attrs
                .iter()
                .any(|attr| attr.contains(&format!("{stem}.rs\"")));
        if names_the_file
            && attrs
                .iter()
                .any(|attr| attr.contains("cfg(test)") || attr.contains("cfg(all(test"))
        {
            return true;
        }
    }
    false
}

/// Files the production walk leaves out because they are named `*tests.rs`.
fn excluded_test_module_files() -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "tests" && name != "target" && name != "test_support" {
                    walk(&path, out);
                }
            } else if name.ends_with("tests.rs") && !name.contains("test_support") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(&repo().join("crates"), &mut files);
    files.sort();
    files
}

/// A route the daemon builds in code is in a reviewed list with who may call
/// it, as the bundle routes are in `keyless_surface_is_the_reviewed_set`. A
/// new router, a new `.route(` path, or a second place that serves the
/// publication table fails here until a Review ruling admits it.
#[test]
fn code_built_routes_are_the_reviewed_set() {
    let files = production_rust_files();

    let mut routers = BTreeSet::new();
    let mut routes = BTreeSet::new();
    let mut other_sites = BTreeSet::new();
    let mut published_sites = Vec::new();
    for (label, text) in &files {
        let label = format!("crates/{label}");
        if builds_a_router(text) {
            routers.insert(label.clone());
        }
        let (paths, others) = split_sites(router_sites(text));
        for path in paths {
            routes.insert((label.clone(), path));
        }
        for site in others {
            other_sites.insert((label.clone(), site));
        }
        for (at, _) in text.match_indices("is_published_path(") {
            let before = &text[..at];
            if !before.trim_end().ends_with("fn") {
                published_sites.push(label.clone());
            }
        }
    }

    let expected_routers: BTreeSet<String> = CODE_ROUTERS
        .iter()
        .map(|(file, reason)| {
            assert!(!reason.trim().is_empty(), "{file} needs a reason");
            (*file).to_owned()
        })
        .collect();
    assert_eq!(
        routers, expected_routers,
        "a new router built in production code needs its own Review ruling"
    );

    let expected_routes: BTreeSet<(String, String)> = CODE_ROUTES
        .iter()
        .map(|(file, path, caller, reason)| {
            assert!(!reason.trim().is_empty(), "{path} needs a reason");
            assert!(
                ["none", "publisher_bearer"].contains(caller),
                "{path}: `{caller}` is not a known way a code route is keyed"
            );
            ((*file).to_owned(), (*path).to_owned())
        })
        .collect();
    assert_eq!(
        routes, expected_routes,
        "a new route registered in production code needs its own Review ruling"
    );

    let expected_other: BTreeSet<(String, String)> = CODE_OTHER_SITES
        .iter()
        .map(|(file, site, reason)| {
            assert!(!reason.trim().is_empty(), "{site} needs a reason");
            ((*file).to_owned(), (*site).to_owned())
        })
        .collect();
    assert_eq!(
        other_sites, expected_other,
        "a route with a non-literal path, a nested or merged router, a route service or a \
         fallback in production code needs its own Review ruling"
    );

    assert_eq!(
        published_sites,
        ["crates/bin/daemon/src/startup.rs"],
        "the publication table is served from exactly one place: the application dispatcher"
    );
    let table: Vec<&str> = ryeos_api::published::PUBLISHED_ROUTES
        .iter()
        .map(|(_, path)| *path)
        .collect();
    assert_eq!(
        table, PUBLISHED_TABLE,
        "a new publication route needs its own Review ruling (the keyless exemption is for \
         publications only)"
    );
}

/// The guard fails on a route that is not listed: planted sources with an
/// extra literal route, a route by constant, a nested router, a merged one and
/// a second fallback are all found by the same scan.
#[test]
fn the_code_route_scan_finds_a_planted_route() {
    let planted = r#"
        pub fn router() -> Router {
            Router::new()
                .route("/_ryeos/health", get(health))
                .route(
                    "/_ryeos/extra",
                    get(extra),
                )
        }
    "#;
    let (paths, others) = split_sites(router_sites(planted));
    assert_eq!(paths, ["/_ryeos/health", "/_ryeos/extra"]);
    assert!(others.is_empty());

    let hidden = format!(
        "{planted}\n#[cfg(test)]\nmod tests {{ fn t() {{ x.route(\"/only/test\", y); }} }}\n"
    );
    let text = rust_source_text::production_text("planted.rs", &hidden);
    let (paths, _) = split_sites(router_sites(&text));
    assert!(!paths.iter().any(|path| path == "/only/test"));

    let shaped = r#"
        fn router() -> Router {
            Router::<State>::new()
                .route(PROBE_PATH, get(probe))
                .route(&format!("/x/{}", id), get(x))
                .nest("/inner", inner())
                .nest_service("/files", files)
                .route_service("/svc", svc)
                .merge(other_router(a, b))
                .fallback(first)
                .fallback_service(second)
        }
    "#;
    assert!(builds_a_router(shaped));
    let (paths, others) = split_sites(router_sites(shaped));
    assert!(paths.is_empty());
    for expected in [
        ".route(PROBE_PATH)",
        ".route(&format!(\"/x/{}\", id))",
        ".nest(\"/inner\")",
        ".nest_service(\"/files\")",
        ".route_service(\"/svc\")",
        ".merge(other_router(a, b))",
        ".fallback(first)",
        ".fallback_service(second)",
    ] {
        assert!(
            others.iter().any(|site| site == expected),
            "{expected}: {others:?}"
        );
    }
    assert!(!builds_a_router("let r = Other::new();"));
}

/// Every route of the publisher router sits under its bearer layer, and a
/// layer added before the last route would leave that route open.
#[test]
fn the_publisher_bearer_layer_wraps_every_route() {
    let source = include_str!("../src/publisher_server.rs");
    let text = rust_source_text::production_text("publisher_server.rs", source);
    assert!(
        bearer_layer_wraps_every_route(&text),
        "the publisher router must add its one bearer layer after its last route"
    );
    let open_route = r#"
        Router::new()
            .route("/a", post(a))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                require_publisher_bearer,
            ))
            .route("/b", post(b))
    "#;
    assert!(!bearer_layer_wraps_every_route(open_route));
    let no_layer = r#"Router::new().route("/a", post(a)).with_state(state)"#;
    assert!(!bearer_layer_wraps_every_route(no_layer));
}

/// A `*tests.rs` file is left out of the production walk, so each must be a
/// module its declarer includes only under a test cfg.
#[test]
fn excluded_test_module_files_are_declared_under_a_test_cfg() {
    let mut undeclared = Vec::new();
    for file in excluded_test_module_files() {
        let stem = file.file_stem().unwrap().to_string_lossy().into_owned();
        let dir = file.parent().unwrap();
        let mut candidates = vec![dir.to_path_buf()];
        if let Some(parent) = dir.parent() {
            candidates.push(parent.to_path_buf());
        }
        let declared = candidates.iter().any(|candidate| {
            std::fs::read_dir(candidate)
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
                .any(|path| {
                    std::fs::read_to_string(&path)
                        .is_ok_and(|text| declares_under_test_cfg(&text, &stem))
                })
        });
        if !declared {
            undeclared.push(file.display().to_string());
        }
    }
    assert!(
        undeclared.is_empty(),
        "these `*tests.rs` files are skipped by the production scan but not declared under a \
         test cfg: {undeclared:?}"
    );

    assert!(declares_under_test_cfg(
        "#[cfg(test)]\nmod a_tests;\n",
        "a_tests"
    ));
    assert!(declares_under_test_cfg(
        "#[cfg(test)]\n#[path = \"x/a_tests.rs\"]\nmod renamed;\n",
        "a_tests"
    ));
    assert!(declares_under_test_cfg(
        "#[cfg(all(test, target_os = \"linux\"))]\nmod a_tests;\n",
        "a_tests"
    ));
    assert!(!declares_under_test_cfg("mod a_tests;\n", "a_tests"));
    assert!(!declares_under_test_cfg(
        "#[cfg(feature = \"x\")]\nmod a_tests;\n",
        "a_tests"
    ));
}

struct NoAuthority;

macro_rules! never_called {
    ($($name:ident: $request:ty),* $(,)?) => {
        $(
            fn $name<'a>(
                &'a self,
                _request: $request,
            ) -> ryeos_app::bundle_publication::producer::ProducerFuture<'a> {
                unreachable!("the publisher authority must not be reached without the bearer")
            }
        )*
    };
}

impl ryeos_app::bundle_publication::producer::BundlePublisherAuthority for NoAuthority {
    never_called! {
        authorize_core_seed_recipe: ryeos_app::bundle_publication::core_seed::CoreSeedRecipeRequest,
        authorize_build_recipe: ryeos_app::bundle_publication::recipe::AuthorizeBuildRecipeRequest,
        authorize_capture_recipe: ryeos_app::bundle_publication::recipe::AuthorizeCaptureRecipeRequest,
        authorize_substrate_build_recipe: ryeos_app::bundle_publication::recipe::AuthorizeSubstrateBuildRecipeRequest,
        sign_tree: ryeos_app::bundle_publication::producer::RequestTreeSigningRequest,
        authorize_generation: ryeos_app::bundle_publication::producer::RequestAuthorizationRequest,
        authorize_substrate_release: ryeos_app::bundle_publication::producer::SubstrateReleaseAuthorizationRequest,
        authorize_catalog_successor: ryeos_app::bundle_publication::producer::CatalogRequestPublicationRequest,
    }
}

/// The real publisher router, served on loopback: every path the list marks
/// `publisher_bearer` refuses a request with no bearer, a wrong one and a
/// malformed one with the same typed 401, before it reads the body. The same
/// request with the right bearer gets past the check, so the refusals are the
/// bearer's and not a missing route.
#[tokio::test]
async fn every_publisher_bearer_route_refuses_a_missing_or_wrong_bearer() {
    let bearer = "publisher-bearer-for-the-guard".to_owned();
    let state = ryeos_api::publisher_server::PublisherServerState::new(
        std::sync::Arc::new(NoAuthority),
        bearer.clone(),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, ryeos_api::publisher_server::router(state))
            .await
            .unwrap();
    });
    let client = reqwest::Client::new();

    let paths: Vec<&str> = CODE_ROUTES
        .iter()
        .filter(|(_, _, caller, _)| *caller == "publisher_bearer")
        .map(|(_, path, _, _)| *path)
        .collect();
    assert!(!paths.is_empty());
    for path in paths {
        let url = format!("http://{address}{path}");
        for authorization in [
            None,
            Some("Bearer not-the-bearer".to_owned()),
            Some(format!("Basic {bearer}")),
            Some(bearer.clone()),
            Some("Bearer ".to_owned()),
        ] {
            let mut request = client.post(&url).json(&serde_json::json!({}));
            if let Some(value) = &authorization {
                request = request.header("authorization", value);
            }
            let response = request.send().await.unwrap();
            assert_eq!(
                response.status().as_u16(),
                401,
                "{path} with authorization {authorization:?}"
            );
            let body: serde_json::Value = response.json().await.unwrap();
            assert_eq!(body["error"], "publisher authentication failed", "{path}");
        }
        let response = client
            .post(&url)
            .header("authorization", format!("Bearer {bearer}"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_ne!(
            response.status().as_u16(),
            401,
            "{path} refused the right bearer"
        );
    }
}

/// The words that create or serve a listener outside an axum router: a TCP,
/// Unix or UDP bind, the Lillux owner-private helpers that bind for the daemon,
/// the adoption of a bound std listener, `axum::serve`, and the raw socket
/// calls that bind without going through std or tokio.
const LISTENER_TOKENS: &[&str] = &[
    "TcpListener::bind(",
    "UnixListener::bind(",
    "UdpSocket::bind(",
    "VsockListener",
    "OwnerPrivateLocalDuplexListener::bind(",
    "bind_owner_private_unix_listener(",
    "UnixListener::from_std(",
    "TcpListener::from_std(",
    "http1::Builder",
    "serve_connection(",
    "axum::serve",
    "libc::bind(",
    "libc::listen(",
    "socket2::",
    "nix::sys::socket::bind",
];

/// Every place production code binds or serves a listener: (file, call, how
/// many times, who may connect, why it exists). A second site, a new call or
/// a file that is not listed fails the guard until a Review ruling admits it.
const LISTENER_SITES: &[(&str, &str, usize, &str, &str)] = &[
    (
        "crates/bin/daemon/src/main.rs",
        "TcpListener::bind(",
        1,
        "whoever can reach the configured bind address; the outer router answers the two lifecycle routes without a key and hands every other path to the application dispatcher, where each bundle route carries its own `auth`",
        "the node's HTTP listener",
    ),
    (
        "crates/bin/daemon/src/main.rs",
        "axum::serve",
        1,
        "the same TCP listener as above; this is the import that serves it, so a second serve call in the file is a second count",
        "serves the node's HTTP listener",
    ),
    (
        "crates/bin/daemon/src/main.rs",
        "bind_owner_private_unix_listener(",
        1,
        "the node's owner only: the socket inode is created owner-only, then every connection is judged by peer credentials and bearer; the callback-only socket admits `runtime.*` methods alone",
        "the helper that binds both the control and the callback sockets",
    ),
    (
        "crates/bin/daemon/src/main.rs",
        "UnixListener::from_std(",
        1,
        "binds nothing: it adopts a listener the owner-private helper already bound",
        "hands the two Unix listeners to the async runtime",
    ),
    (
        "crates/bin/daemon/src/bin/ryeos-bundle-publisher.rs",
        "TcpListener::bind(",
        1,
        "whoever can reach the configured bind address; every route needs the publisher bearer, by one layer over the whole router, and the base URL is required to be loopback",
        "the external publisher's own server",
    ),
    (
        "crates/bin/daemon/src/bin/ryeos-bundle-publisher.rs",
        "axum::serve",
        1,
        "the publisher listener above, serving only the publisher router",
        "serves the publisher's own listener",
    ),
    (
        "crates/bin/cli/src/lifecycle_commands.rs",
        "TcpListener::bind(",
        1,
        "nobody: the doctor binds the configured address to see whether it is free and drops the listener at once; it never accepts",
        "the doctor's port probe",
    ),
    (
        "crates/bin/cli/src/lifecycle_commands.rs",
        "UnixListener::bind(",
        2,
        "nobody: the doctor binds the control and callback socket paths to see whether they are free and drops the listener at once; it never accepts",
        "the doctor's socket probes",
    ),
    (
        "crates/kernel/lillux/src/local_ipc.rs",
        "UnixListener::bind(",
        2,
        "the process's owner only: one bind is under a narrowed creation mask so the inode is owner-only from creation; the other creates a fresh randomly named socket inside a caller-held owner-only directory and refuses to replace an entry",
        "Lillux's two Unix bind mechanics, the only places the daemon binds a Unix socket",
    ),
    (
        "crates/kernel/lillux/src/local_ipc.rs",
        "bind_owner_private_unix_listener(",
        1,
        "the definition of the owner-private bind used for the daemon's control and callback sockets",
        "the helper itself",
    ),
    (
        "crates/daemon/ryeos-app/src/external_connector.rs",
        "OwnerPrivateLocalDuplexListener::bind(",
        1,
        "one external connector process: a socket with a random name in a fresh owner-only directory, and a connection is admitted only after the peer's kernel-authenticated identity matches the launched process or its group",
        "the broker socket of an external connector launch",
    ),
    (
        "crates/kernel/lillux/src/loopback.rs",
        "TcpListener::bind(",
        1,
        "loopback only, and one exact nonzero address: `bind_exact` refuses a non-loopback address or port zero, and checks the bound address equals the one asked for",
        "the admitted provider endpoint a launched worker is handed",
    ),
    (
        "crates/tools/guest-wire-verifier/src/loopback_tls.rs",
        "TcpListener::bind(",
        1,
        "loopback only, an ephemeral port, and a certificate that exists for this process; a verifier tool, not a node surface",
        "the guest wire verifier's in-process TLS server",
    ),
    (
        "crates/support/ryeos-chat-stub/src/server.rs",
        "TcpListener::bind(",
        1,
        "whoever can reach the address its operator passes (default 127.0.0.1); a test and probe binary, built only on request beside a dev node build, never in Dockerfile.release or a bundle",
        "the scripted chat stub",
    ),
    (
        "crates/support/ryeos-chat-stub/src/server.rs",
        "axum::serve",
        1,
        "the stub's listener above",
        "serves the scripted chat stub",
    ),
];

/// How many times each listener word appears in `text`.
fn listener_words(text: &str) -> BTreeMap<&'static str, usize> {
    let mut found = BTreeMap::new();
    for token in LISTENER_TOKENS {
        let count = text.matches(token).count();
        if count > 0 {
            found.insert(*token, count);
        }
    }
    found
}

/// A listener is bound or served only at a reviewed site. Servers outside
/// axum answer without passing through any route list, so the bind sites are
/// the surface: each lists who may connect. A listener bound through a path
/// built at run time, or through a crate this scan does not walk, is the limit.
#[test]
fn listener_bind_sites_are_the_reviewed_set() {
    let mut found: BTreeSet<(String, String, usize)> = BTreeSet::new();
    for (label, text) in production_rust_files() {
        for (token, count) in listener_words(&text) {
            found.insert((format!("crates/{label}"), token.to_owned(), count));
        }
    }
    let expected: BTreeSet<(String, String, usize)> = LISTENER_SITES
        .iter()
        .map(|(file, token, count, who, why)| {
            assert!(
                !who.trim().is_empty(),
                "{file} {token} needs who may connect"
            );
            assert!(!why.trim().is_empty(), "{file} {token} needs a reason");
            assert!(
                LISTENER_TOKENS.contains(token),
                "{token} is not a scanned word"
            );
            ((*file).to_owned(), (*token).to_owned(), *count)
        })
        .collect();
    assert_eq!(
        found, expected,
        "a new listener bind or serve site in production code needs its own Review ruling"
    );
}

/// The scan finds a planted unlisted listener, and ignores a bind that only a
/// test module makes.
#[test]
fn the_listener_scan_finds_a_planted_listener() {
    let planted = r#"
        async fn serve_extra() {
            let listener = tokio::net::TcpListener::bind("0.0.0.0:9").await.unwrap();
            let sock = tokio::net::UdpSocket::bind("0.0.0.0:9").await.unwrap();
            let unix = UnixListener::bind(path).unwrap();
            axum::serve(listener, app).await.unwrap();
            unsafe { libc::bind(fd, addr, len); libc::listen(fd, 8); }
        }
        #[cfg(test)]
        mod tests {
            fn t() { let _ = std::net::TcpListener::bind("127.0.0.1:0"); }
        }
    "#;
    let text = rust_source_text::production_text("planted.rs", planted);
    let words = listener_words(&text);
    assert_eq!(words.get("TcpListener::bind("), Some(&1));
    assert_eq!(words.get("UdpSocket::bind("), Some(&1));
    assert_eq!(words.get("UnixListener::bind("), Some(&1));
    assert_eq!(words.get("axum::serve"), Some(&1));
    assert_eq!(words.get("libc::bind("), Some(&1));
    assert_eq!(words.get("libc::listen("), Some(&1));
    assert!(listener_words("let x = 1;").is_empty());
}
