//! Every service a hosted browser session can reach must say what a caller
//! that is not the node operator may see of its answer, or say plainly that it
//! may see nothing. A service with neither is refused to that caller at run
//! time, so a new service that forgets its block fails here instead of in the
//! browser.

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
    // `threads/get`'s inspection carries the UI inspect item's entries, same
    // fields and milestones; they leave with the UI item.
    ("threads/get", "/inspect/thread/project_root", "m4"),
    (
        "threads/get",
        "/inspect/result/outcome_code",
        "per-chain publication",
    ),
    (
        "threads/get",
        "/inspect/result/error",
        "per-chain publication",
    ),
    (
        "threads/get",
        "/inspect/artifacts/*/artifact_id",
        "per-chain publication",
    ),
    (
        "threads/get",
        "/inspect/artifacts/*/artifact_type",
        "per-chain publication",
    ),
    (
        "threads/get",
        "/inspect/artifacts/*/metadata",
        "per-chain publication",
    ),
    (
        "threads/get",
        "/inspect/launch_facts/*/properties/isolation_enforced",
        "per-chain publication",
    ),
    (
        "threads/get",
        "/inspect/launch_facts/*/properties/isolation_policy_digest",
        "per-chain publication",
    ),
    (
        "threads/get",
        "/inspect/launch_facts/*/properties/isolation_backend_inspection_digest",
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
    ("worker-executions/command", "/result", "m4"),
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

/// What each service answers a principal who passes its gate. The stage clear
/// is operator bookkeeping: an empty `disclosure: {}` is not a grant, so it
/// gives a principal nothing. Any holder may pull, and the publication
/// services are callable at scope own, so each names the leaves a principal
/// reads, and a principal gets exactly those from the answer its handler returns, never the
/// refresh report (which can carry a path) or any other field. The public class
/// gets nothing from any of them. Every capability requirement is separate and
/// unchanged.
#[test]
fn a_principal_reads_exactly_the_leaves_a_service_names() {
    use ryeos_node_runtime::disclosure::{DisclosureClass, shape_result};
    let hash = "a".repeat(64);
    let id = "b".repeat(32);
    let report = serde_json::json!({ "refreshed": false, "error": "/srv/node/report.json" });
    let retired =
        serde_json::json!({ "retired_at": "2026-12-23T00:00:00Z", "reason": "superseded" });
    // Each handler's whole answer, then the part a principal reads.
    let freeze = serde_json::json!({
        "bundle_name": "demo", "bundle_version": "1.0.0", "manifest_hash": hash,
        "file_count": 3, "total_bytes": 30, "largest_file_bytes": 20,
        "manifest_bytes": 100, "node_fingerprint": "fp:x", "max_lifetime_days": 90,
        "now": "2026-12-23T00:00:00Z",
    });
    let list = serde_json::json!({ "publications": [{
        "id": id, "bundle_name": "demo", "version": "1.0.0", "manifest_hash": hash,
        "not_after": "2027-01-01T00:00:00Z", "record_hash": hash, "status": "retired",
        "retired": retired,
    }] });
    let publish = serde_json::json!({
        "id": id, "record_hash": hash, "node_fingerprint": "fp:x", "bundle_name": "demo",
        "version": "1.0.0", "not_after": "2027-01-01T00:00:00Z", "path": format!("/published/{id}"),
    });
    let retire = serde_json::json!({
        "id": id, "retired_at": "2026-12-23T00:00:00Z", "reason": "superseded",
        "retired_by": "fp:x", "newly_retired": true, "note": "a note",
    });
    let with_report = |answer: &Value| {
        let mut full = answer.clone();
        full["report"] = report.clone();
        full
    };
    let any_answer = serde_json::json!({ "record_hash": hash, "report": report });
    let cases: [(&str, Value, Value); 6] = [
        (
            "bundle/pull",
            any_answer.clone(),
            serde_json::json!({ "record_hash": hash }),
        ),
        ("bundle/stage-clear", any_answer, Value::Null),
        ("publication/freeze", freeze.clone(), freeze),
        ("publication/list", list.clone(), list),
        ("publication/publish", with_report(&publish), publish),
        ("publication/retire", with_report(&retire), retire),
    ];
    let all = services();
    for (name, answer, expected) in cases {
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
        let names_principal_leaves = block.get("principal").is_some();
        assert_eq!(
            names_principal_leaves,
            expected != Value::Null,
            "{name}: the case and the item disagree on whether a principal reads anything"
        );
        let principal = shape_result(
            DisclosureClass::Principal,
            Some(&declared),
            answer.clone(),
            declared.bounds(),
        )
        .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        assert_eq!(principal, expected, "{name}: what a principal reads");
        assert!(
            !principal.to_string().contains("report.json"),
            "{name}: the refresh report reached a principal"
        );
        let public = shape_result(
            DisclosureClass::Public,
            Some(&declared),
            answer.clone(),
            declared.bounds(),
        )
        .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        assert_eq!(
            public,
            Value::Null,
            "{name} disclosed something to the public"
        );
        let operator = shape_result(
            DisclosureClass::Operator,
            Some(&declared),
            answer.clone(),
            declared.bounds(),
        )
        .unwrap();
        assert_eq!(
            operator, answer,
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
    "/published/node",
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
        .map(|(_, path, _)| *path)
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
