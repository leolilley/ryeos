//! Every service a core-signed Surface binds, pinned with its class.
//!
//! A browser seat the configured operator minted for itself carries the
//! operator class at dispatch, so every service on a shipped Surface's lanes
//! is now something that seat may reach with operator authority: an
//! operator-only service at all, and any other service down its operator
//! branch (the unshaped disclosure tier, or a handler that admits the operator
//! more widely). The pin is therefore the whole lane set, each entry with the
//! class its signed item declares, not only the operator-only ones. A Surface
//! that gains, loses or re-classes one fails here until the list and its
//! review change with it, and a lane entry whose service item cannot be found
//! fails rather than being skipped.

use std::collections::BTreeSet;

fn yaml(path: &std::path::Path) -> serde_yaml::Value {
    let text = std::fs::read_to_string(path).unwrap();
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("# ryeos:signed"))
        .collect::<Vec<_>>()
        .join("\n");
    serde_yaml::from_str(&body).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The class a shipped service item declares, read from its top-level
/// `class:` line (some service files hold flow mappings a strict YAML parser
/// refuses). Panics when no bundle ships the item.
fn service_class(root: &std::path::Path, service: &str) -> String {
    for bundle in std::fs::read_dir(root.join("bundles")).unwrap() {
        let path = bundle
            .unwrap()
            .path()
            .join(".ryeos/services")
            .join(format!("{service}.yaml"));
        if path.is_file() {
            let text = std::fs::read_to_string(&path).unwrap();
            return text
                .lines()
                .find_map(|line| line.strip_prefix("class:"))
                .map(|class| class.trim().to_owned())
                .unwrap_or_else(|| panic!("{} declares no class", path.display()));
        }
    }
    panic!("no bundle ships the service item for lane capability `{service}`")
}

const PINNED: &[(&str, &str, &str, &str)] = &[
    // U-94: the Node Surface's Workers and Secrets tabs.
    (
        "node",
        "affordances",
        "worker-executions/resolve-approval",
        "operator_only",
    ),
    (
        "node",
        "sources",
        "credential-profiles/list",
        "operator_only",
    ),
    ("node", "sources", "vault/list", "owner_filtered"),
    (
        "node",
        "sources",
        "worker-executions/approvals",
        "operator_only",
    ),
    ("assistant-observe", "sources", "bundle/list", "node_public"),
    (
        "assistant-observe",
        "sources",
        "commands/list",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "items/list",
        "owner_filtered",
    ),
    ("assistant-observe", "sources", "node/status", "node_public"),
    (
        "assistant-observe",
        "sources",
        "projects/list",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "scheduler/list",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "threads/list",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "threads/tree",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "worker-executions/approvals",
        "operator_only",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/config/get",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/coverage/wording",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/dimension/get",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/execution/occurrence",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/field/execution",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/files/read",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/files/tree",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/gc/status",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/node/activity",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/node/usage",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/remotes/list",
        "operator_only",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/work/approval-history",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/work/attention",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/work/candidate",
        "owner_filtered",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/work/list",
        "owner_filtered",
    ),
    ("base-observe", "sources", "bundle/list", "node_public"),
    ("base-observe", "sources", "commands/list", "owner_filtered"),
    ("base-observe", "sources", "items/list", "owner_filtered"),
    ("base-observe", "sources", "node/status", "node_public"),
    ("base-observe", "sources", "projects/list", "owner_filtered"),
    (
        "base-observe",
        "sources",
        "scheduler/list",
        "owner_filtered",
    ),
    ("base-observe", "sources", "threads/list", "owner_filtered"),
    ("base-observe", "sources", "threads/tree", "owner_filtered"),
    (
        "base-observe",
        "sources",
        "worker-executions/approvals",
        "operator_only",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/config/get",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/coverage/wording",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/dimension/get",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/execution/occurrence",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/field/execution",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/files/read",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/files/tree",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/gc/status",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/node/activity",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/node/usage",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/remotes/list",
        "operator_only",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/work/approval-history",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/work/attention",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/work/candidate",
        "owner_filtered",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/work/list",
        "owner_filtered",
    ),
    ("lens-observe", "sources", "bundle/list", "node_public"),
    ("lens-observe", "sources", "commands/list", "owner_filtered"),
    ("lens-observe", "sources", "items/list", "owner_filtered"),
    ("lens-observe", "sources", "node/status", "node_public"),
    ("lens-observe", "sources", "projects/list", "owner_filtered"),
    (
        "lens-observe",
        "sources",
        "scheduler/list",
        "owner_filtered",
    ),
    ("lens-observe", "sources", "threads/list", "owner_filtered"),
    ("lens-observe", "sources", "threads/tree", "owner_filtered"),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/config/get",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/coverage/wording",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/dimension/get",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/files/read",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/files/tree",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/gc/status",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/node/activity",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/node/usage",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/remotes/list",
        "operator_only",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "owner_filtered",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/work/attention",
        "owner_filtered",
    ),
    ("lens", "sources", "bundle/list", "node_public"),
    ("lens", "sources", "commands/list", "owner_filtered"),
    ("lens", "sources", "items/effective", "owner_filtered"),
    ("lens", "sources", "items/list", "owner_filtered"),
    ("lens", "sources", "node/status", "node_public"),
    ("lens", "sources", "projects/list", "owner_filtered"),
    ("lens", "sources", "scheduler/list", "owner_filtered"),
    ("lens", "sources", "threads/list", "owner_filtered"),
    ("lens", "sources", "threads/tree", "owner_filtered"),
    (
        "lens",
        "sources",
        "worker-executions/approvals",
        "operator_only",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/config/get",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/coverage/wording",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/dimension/get",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/execution/occurrence",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/field/execution",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/files/read",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/files/tree",
        "owner_filtered",
    ),
    ("lens", "sources", "ui/ryeos-ui/gc/status", "owner_filtered"),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/item/inspect",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/node/activity",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/node/usage",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/remotes/list",
        "operator_only",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/work/approval-history",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/work/attention",
        "owner_filtered",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/work/candidate",
        "owner_filtered",
    ),
    ("lens", "sources", "ui/ryeos-ui/work/list", "owner_filtered"),
    ("lens", "affordances", "commands/dispatch", "owner_filtered"),
    ("lens", "affordances", "commands/submit", "owner_filtered"),
    ("lens", "affordances", "projects/add", "owner_filtered"),
    ("lens", "affordances", "projects/open", "owner_filtered"),
    ("lens", "affordances", "threads/input", "owner_filtered"),
    (
        "lens",
        "affordances",
        "worker-executions/resolve-approval",
        "operator_only",
    ),
    (
        "lens",
        "affordances",
        "ui/ryeos-ui/config/update",
        "owner_filtered",
    ),
    (
        "lens",
        "affordances",
        "ui/ryeos-ui/surfaces/resume",
        "owner_filtered",
    ),
    (
        "lens",
        "affordances",
        "ui/ryeos-ui/view-sets/resume",
        "owner_filtered",
    ),
    (
        "lens",
        "affordances",
        "ui/ryeos-ui/work/acknowledge",
        "owner_filtered",
    ),
    (
        "lens",
        "affordances",
        "ui/session/surfaces/open",
        "owner_filtered",
    ),
    ("member-home", "sources", "bundle/list", "node_public"),
    ("member-home", "sources", "commands/list", "owner_filtered"),
    ("member-home", "sources", "items/list", "owner_filtered"),
    ("member-home", "sources", "scheduler/list", "owner_filtered"),
    (
        "member-home",
        "sources",
        "ui/ryeos-ui/config/get",
        "owner_filtered",
    ),
    (
        "member-home",
        "sources",
        "ui/ryeos-ui/coverage/wording",
        "owner_filtered",
    ),
    (
        "member-home",
        "sources",
        "ui/ryeos-ui/files/read",
        "owner_filtered",
    ),
    (
        "member-home",
        "sources",
        "ui/ryeos-ui/files/tree",
        "owner_filtered",
    ),
    ("node", "sources", "node/status", "node_public"),
    ("node", "sources", "node/locality/groups", "operator_only"),
    ("node", "sources", "bundle/list", "node_public"),
    ("node", "sources", "projects/list", "owner_filtered"),
    ("node", "sources", "commands/list", "owner_filtered"),
    ("node", "sources", "threads/list", "owner_filtered"),
    ("node", "sources", "threads/tree", "owner_filtered"),
    (
        "node",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "owner_filtered",
    ),
    (
        "node",
        "sources",
        "ui/ryeos-ui/node/activity",
        "owner_filtered",
    ),
    (
        "node",
        "sources",
        "ui/ryeos-ui/node/usage",
        "owner_filtered",
    ),
    (
        "node",
        "sources",
        "ui/ryeos-ui/node/machines",
        "owner_filtered",
    ),
    (
        "node",
        "sources",
        "ui/ryeos-ui/item/inspect",
        "owner_filtered",
    ),
    (
        "node",
        "sources",
        "ui/ryeos-ui/remotes/list",
        "operator_only",
    ),
    ("node", "sources", "ui/ryeos-ui/gc/status", "owner_filtered"),
    ("node", "affordances", "projects/open", "owner_filtered"),
    ("node", "affordances", "projects/add", "owner_filtered"),
    ("project", "sources", "items/effective", "owner_filtered"),
    ("project", "sources", "items/list", "owner_filtered"),
    ("project", "sources", "node/status", "node_public"),
    ("project", "sources", "scheduler/list", "owner_filtered"),
    ("project", "sources", "threads/list", "owner_filtered"),
    ("project", "sources", "threads/tree", "owner_filtered"),
    (
        "project",
        "sources",
        "ui/ryeos-ui/field/comparison",
        "owner_filtered",
    ),
    (
        "project",
        "sources",
        "ui/ryeos-ui/files/read",
        "owner_filtered",
    ),
    (
        "project",
        "sources",
        "ui/ryeos-ui/files/tree",
        "owner_filtered",
    ),
    (
        "project",
        "sources",
        "ui/ryeos-ui/item/inspect",
        "owner_filtered",
    ),
    (
        "project",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "owner_filtered",
    ),
    (
        "project",
        "affordances",
        "commands/dispatch",
        "owner_filtered",
    ),
    (
        "project",
        "affordances",
        "commands/submit",
        "owner_filtered",
    ),
    ("project", "affordances", "threads/input", "owner_filtered"),
    ("thread-crystal", "sources", "node/status", "node_public"),
    (
        "thread-crystal",
        "sources",
        "threads/list",
        "owner_filtered",
    ),
    (
        "thread-crystal",
        "sources",
        "threads/tree",
        "owner_filtered",
    ),
    (
        "thread-crystal",
        "sources",
        "ui/ryeos-ui/node/activity",
        "owner_filtered",
    ),
    (
        "thread-crystal",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "owner_filtered",
    ),
    (
        "thread-crystal",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "owner_filtered",
    ),
    (
        "thread-crystal",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "owner_filtered",
    ),
    (
        "thread-crystal",
        "affordances",
        "commands/submit",
        "owner_filtered",
    ),
    (
        "thread-crystal",
        "affordances",
        "threads/input",
        "owner_filtered",
    ),
    (
        "thread-crystal",
        "affordances",
        "worker-executions/resolve-approval",
        "operator_only",
    ),
    ("thread", "sources", "items/effective", "owner_filtered"),
    ("thread", "sources", "items/list", "owner_filtered"),
    ("thread", "sources", "projects/list", "owner_filtered"),
    ("thread", "sources", "scheduler/list", "owner_filtered"),
    ("thread", "sources", "threads/list", "owner_filtered"),
    ("thread", "sources", "threads/tree", "owner_filtered"),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/files/read",
        "owner_filtered",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/files/tree",
        "owner_filtered",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/item/inspect",
        "owner_filtered",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/node/activity",
        "owner_filtered",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "owner_filtered",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "owner_filtered",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "owner_filtered",
    ),
    (
        "thread",
        "affordances",
        "commands/dispatch",
        "owner_filtered",
    ),
    ("thread", "affordances", "commands/submit", "owner_filtered"),
    ("thread", "affordances", "projects/add", "owner_filtered"),
    ("thread", "affordances", "projects/open", "owner_filtered"),
    ("thread", "affordances", "threads/input", "owner_filtered"),
    (
        "thread",
        "affordances",
        "worker-executions/resolve-approval",
        "operator_only",
    ),
    ("workbench", "sources", "bundle/list", "node_public"),
    ("workbench", "sources", "commands/list", "owner_filtered"),
    ("workbench", "sources", "items/effective", "owner_filtered"),
    ("workbench", "sources", "items/list", "owner_filtered"),
    ("workbench", "sources", "projects/list", "owner_filtered"),
    ("workbench", "sources", "scheduler/list", "owner_filtered"),
    ("workbench", "sources", "threads/list", "owner_filtered"),
    ("workbench", "sources", "threads/tree", "owner_filtered"),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/files/read",
        "owner_filtered",
    ),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/files/tree",
        "owner_filtered",
    ),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/gc/status",
        "owner_filtered",
    ),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/item/inspect",
        "owner_filtered",
    ),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/node/activity",
        "owner_filtered",
    ),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/remotes/list",
        "operator_only",
    ),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "owner_filtered",
    ),
    (
        "workbench",
        "affordances",
        "commands/dispatch",
        "owner_filtered",
    ),
    (
        "workbench",
        "affordances",
        "commands/submit",
        "owner_filtered",
    ),
    ("workbench", "affordances", "projects/add", "owner_filtered"),
    (
        "workbench",
        "affordances",
        "projects/open",
        "owner_filtered",
    ),
    (
        "workbench",
        "affordances",
        "threads/input",
        "owner_filtered",
    ),
];

#[test]
fn every_service_on_a_core_signed_surface_lane_is_pinned_with_its_class() {
    let root = ryeos_engine::test_support::workspace_root();
    let surfaces = root.join("bundles/ryeos-ui/.ryeos/surfaces/ryeos/ui");
    let mut files: Vec<_> = std::fs::read_dir(&surfaces)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "the core-signed Surfaces are read");
    let mut found = BTreeSet::new();
    for path in files {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let doc = yaml(&path);
        for lane in ["sources", "affordances"] {
            for capability in doc["capabilities"][lane]
                .as_sequence()
                .into_iter()
                .flatten()
            {
                let Some(service) = capability
                    .as_str()
                    .and_then(|cap| cap.strip_prefix("ryeos.execute.service."))
                else {
                    continue;
                };
                let class = service_class(&root, service);
                found.insert((name.clone(), lane.to_owned(), service.to_owned(), class));
            }
        }
    }
    let pinned: BTreeSet<(String, String, String, String)> = PINNED
        .iter()
        .map(|(surface, lane, service, class)| {
            (
                (*surface).to_owned(),
                (*lane).to_owned(),
                (*service).to_owned(),
                (*class).to_owned(),
            )
        })
        .collect();
    let added: Vec<_> = found.difference(&pinned).collect();
    let removed: Vec<_> = pinned.difference(&found).collect();
    assert!(
        added.is_empty() && removed.is_empty(),
        "the services on core-signed Surface lanes changed: the operator's own seat now reaches \
         them with operator authority, so update this list with its review.\n added: {added:#?}\n removed: {removed:#?}"
    );
}
