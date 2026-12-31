//! Every service a core-signed Surface binds, pinned with its owner.
//!
//! A browser seat the configured operator minted for itself carries the
//! operator class at dispatch, so every service on a shipped Surface's lanes
//! is now something that seat may reach with operator authority: an
//! operator-only service at all, and any other service down its operator
//! branch (the unshaped disclosure tier, or a handler that admits the operator
//! more widely). The pin is therefore the whole lane set, each entry with the
//! owner shape its signed item declares, not only the operator-only ones. A Surface
//! that gains, loses or re-shapes one fails here until the list and its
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

/// The owner shape a shipped service item declares: `none`, `record:<kind>`
/// or `collection:<kind>`. Only `of: caller` reads as `collection`; a record
/// whose request field is optional with `when_absent: collection` reads as
/// `record:<kind>`, so the two collection forms are not one label. It is read from its top-level `owner:` block (some
/// service files hold flow mappings a strict YAML parser refuses). Panics
/// when no bundle ships the item.
fn service_class(root: &std::path::Path, service: &str) -> String {
    for bundle in std::fs::read_dir(root.join("bundles")).unwrap() {
        let path = bundle
            .unwrap()
            .path()
            .join(".ryeos/services")
            .join(format!("{service}.yaml"));
        if path.is_file() {
            let text = std::fs::read_to_string(&path).unwrap();
            let block: Vec<&str> = text
                .lines()
                .skip_while(|line| !line.starts_with("owner:"))
                .skip(1)
                .take_while(|line| line.starts_with("  "))
                .map(str::trim)
                .collect();
            assert!(!block.is_empty(), "{} declares no owner", path.display());
            if block.contains(&"none: true") {
                return "none".to_owned();
            }
            let kind = block
                .iter()
                .find_map(|line| line.strip_prefix("record_kind: "))
                .unwrap_or_else(|| panic!("{} declares no record kind", path.display()));
            let form = if block.contains(&"of: caller") {
                "collection"
            } else {
                "record"
            };
            return format!("{form}:{kind}");
        }
    }
    panic!("no bundle ships the service item for lane capability `{service}`")
}

const PINNED: &[(&str, &str, &str, &str)] = &[
    ("assistant-observe", "sources", "bundle/list", "none"),
    (
        "assistant-observe",
        "sources",
        "commands/list",
        "collection:command",
    ),
    ("assistant-observe", "sources", "items/list", "none"),
    ("assistant-observe", "sources", "node/status", "none"),
    ("assistant-observe", "sources", "projects/list", "none"),
    (
        "assistant-observe",
        "sources",
        "scheduler/list",
        "collection:schedule",
    ),
    (
        "assistant-observe",
        "sources",
        "threads/list",
        "collection:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "threads/tree",
        "collection:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/config/get",
        "collection:config",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/coverage/wording",
        "none",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/dimension/get",
        "record:project",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/execution/occurrence",
        "record:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/field/execution",
        "record:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/files/read",
        "record:project",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/files/tree",
        "record:project",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/gc/status",
        "none",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/node/activity",
        "collection:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/node/usage",
        "collection:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/remotes/list",
        "none",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "record:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "record:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "record:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/work/approval-history",
        "collection:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/work/attention",
        "collection:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/work/candidate",
        "record:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "ui/ryeos-ui/work/list",
        "collection:thread",
    ),
    (
        "assistant-observe",
        "sources",
        "worker-executions/approvals",
        "none",
    ),
    ("base-observe", "sources", "bundle/list", "none"),
    (
        "base-observe",
        "sources",
        "commands/list",
        "collection:command",
    ),
    ("base-observe", "sources", "items/list", "none"),
    ("base-observe", "sources", "node/status", "none"),
    ("base-observe", "sources", "projects/list", "none"),
    (
        "base-observe",
        "sources",
        "scheduler/list",
        "collection:schedule",
    ),
    (
        "base-observe",
        "sources",
        "threads/list",
        "collection:thread",
    ),
    (
        "base-observe",
        "sources",
        "threads/tree",
        "collection:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/config/get",
        "collection:config",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/coverage/wording",
        "none",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/dimension/get",
        "record:project",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/execution/occurrence",
        "record:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/field/execution",
        "record:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/files/read",
        "record:project",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/files/tree",
        "record:project",
    ),
    ("base-observe", "sources", "ui/ryeos-ui/gc/status", "none"),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/node/activity",
        "collection:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/node/usage",
        "collection:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/remotes/list",
        "none",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "record:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "record:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "record:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/work/approval-history",
        "collection:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/work/attention",
        "collection:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/work/candidate",
        "record:thread",
    ),
    (
        "base-observe",
        "sources",
        "ui/ryeos-ui/work/list",
        "collection:thread",
    ),
    (
        "base-observe",
        "sources",
        "worker-executions/approvals",
        "none",
    ),
    ("lens", "affordances", "commands/dispatch", "none"),
    ("lens", "affordances", "commands/submit", "record:thread"),
    ("lens", "affordances", "projects/add", "none"),
    ("lens", "affordances", "projects/open", "none"),
    ("lens", "affordances", "threads/input", "record:thread"),
    (
        "lens",
        "affordances",
        "ui/ryeos-ui/config/update",
        "collection:config",
    ),
    (
        "lens",
        "affordances",
        "ui/ryeos-ui/surfaces/resume",
        "collection:thread",
    ),
    (
        "lens",
        "affordances",
        "ui/ryeos-ui/view-sets/resume",
        "collection:thread",
    ),
    (
        "lens",
        "affordances",
        "ui/ryeos-ui/work/acknowledge",
        "collection:thread",
    ),
    ("lens", "affordances", "ui/session/surfaces/open", "none"),
    (
        "lens",
        "affordances",
        "worker-executions/resolve-approval",
        "record:chain",
    ),
    ("lens", "sources", "bundle/list", "none"),
    ("lens", "sources", "commands/list", "collection:command"),
    ("lens", "sources", "items/effective", "none"),
    ("lens", "sources", "items/list", "none"),
    ("lens", "sources", "node/status", "none"),
    ("lens", "sources", "projects/list", "none"),
    ("lens", "sources", "scheduler/list", "collection:schedule"),
    ("lens", "sources", "threads/list", "collection:thread"),
    ("lens", "sources", "threads/tree", "collection:thread"),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/config/get",
        "collection:config",
    ),
    ("lens", "sources", "ui/ryeos-ui/coverage/wording", "none"),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/dimension/get",
        "record:project",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/execution/occurrence",
        "record:thread",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/field/execution",
        "record:thread",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/files/read",
        "record:project",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/files/tree",
        "record:project",
    ),
    ("lens", "sources", "ui/ryeos-ui/gc/status", "none"),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/item/inspect",
        "record:project",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/node/activity",
        "collection:thread",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/node/usage",
        "collection:thread",
    ),
    ("lens", "sources", "ui/ryeos-ui/remotes/list", "none"),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "record:thread",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "record:thread",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "record:thread",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/work/approval-history",
        "collection:thread",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/work/attention",
        "collection:thread",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/work/candidate",
        "record:thread",
    ),
    (
        "lens",
        "sources",
        "ui/ryeos-ui/work/list",
        "collection:thread",
    ),
    ("lens", "sources", "worker-executions/approvals", "none"),
    ("lens-observe", "sources", "bundle/list", "none"),
    (
        "lens-observe",
        "sources",
        "commands/list",
        "collection:command",
    ),
    ("lens-observe", "sources", "items/list", "none"),
    ("lens-observe", "sources", "node/status", "none"),
    ("lens-observe", "sources", "projects/list", "none"),
    (
        "lens-observe",
        "sources",
        "scheduler/list",
        "collection:schedule",
    ),
    (
        "lens-observe",
        "sources",
        "threads/list",
        "collection:thread",
    ),
    (
        "lens-observe",
        "sources",
        "threads/tree",
        "collection:thread",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/config/get",
        "collection:config",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/coverage/wording",
        "none",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/dimension/get",
        "record:project",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/files/read",
        "record:project",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/files/tree",
        "record:project",
    ),
    ("lens-observe", "sources", "ui/ryeos-ui/gc/status", "none"),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/node/activity",
        "collection:thread",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/node/usage",
        "collection:thread",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/remotes/list",
        "none",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "record:thread",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "record:thread",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "record:thread",
    ),
    (
        "lens-observe",
        "sources",
        "ui/ryeos-ui/work/attention",
        "collection:thread",
    ),
    ("member-home", "sources", "bundle/list", "none"),
    (
        "member-home",
        "sources",
        "commands/list",
        "collection:command",
    ),
    ("member-home", "sources", "items/list", "none"),
    (
        "member-home",
        "sources",
        "scheduler/list",
        "collection:schedule",
    ),
    (
        "member-home",
        "sources",
        "ui/ryeos-ui/config/get",
        "collection:config",
    ),
    (
        "member-home",
        "sources",
        "ui/ryeos-ui/coverage/wording",
        "none",
    ),
    (
        "member-home",
        "sources",
        "ui/ryeos-ui/files/read",
        "record:project",
    ),
    (
        "member-home",
        "sources",
        "ui/ryeos-ui/files/tree",
        "record:project",
    ),
    ("node", "affordances", "projects/add", "none"),
    ("node", "affordances", "projects/open", "none"),
    ("node", "sources", "bundle/list", "none"),
    ("node", "sources", "commands/list", "collection:command"),
    ("node", "sources", "node/locality/groups", "none"),
    ("node", "sources", "node/status", "none"),
    ("node", "sources", "projects/list", "none"),
    ("node", "sources", "threads/list", "collection:thread"),
    ("node", "sources", "threads/tree", "collection:thread"),
    ("node", "sources", "ui/ryeos-ui/gc/status", "none"),
    (
        "node",
        "sources",
        "ui/ryeos-ui/item/inspect",
        "record:project",
    ),
    (
        "node",
        "sources",
        "ui/ryeos-ui/node/activity",
        "collection:thread",
    ),
    ("node", "sources", "ui/ryeos-ui/node/machines", "none"),
    (
        "node",
        "sources",
        "ui/ryeos-ui/node/usage",
        "collection:thread",
    ),
    ("node", "sources", "ui/ryeos-ui/remotes/list", "none"),
    (
        "node",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "record:thread",
    ),
    ("project", "affordances", "commands/dispatch", "none"),
    ("project", "affordances", "commands/submit", "record:thread"),
    ("project", "affordances", "threads/input", "record:thread"),
    ("project", "sources", "items/effective", "none"),
    ("project", "sources", "items/list", "none"),
    ("project", "sources", "node/status", "none"),
    (
        "project",
        "sources",
        "scheduler/list",
        "collection:schedule",
    ),
    ("project", "sources", "threads/list", "collection:thread"),
    ("project", "sources", "threads/tree", "collection:thread"),
    (
        "project",
        "sources",
        "ui/ryeos-ui/field/comparison",
        "record:thread",
    ),
    (
        "project",
        "sources",
        "ui/ryeos-ui/files/read",
        "record:project",
    ),
    (
        "project",
        "sources",
        "ui/ryeos-ui/files/tree",
        "record:project",
    ),
    (
        "project",
        "sources",
        "ui/ryeos-ui/item/inspect",
        "record:project",
    ),
    (
        "project",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "record:thread",
    ),
    ("thread", "affordances", "commands/dispatch", "none"),
    ("thread", "affordances", "commands/submit", "record:thread"),
    ("thread", "affordances", "projects/add", "none"),
    ("thread", "affordances", "projects/open", "none"),
    ("thread", "affordances", "threads/input", "record:thread"),
    (
        "thread",
        "affordances",
        "worker-executions/resolve-approval",
        "record:chain",
    ),
    ("thread", "sources", "items/effective", "none"),
    ("thread", "sources", "items/list", "none"),
    ("thread", "sources", "projects/list", "none"),
    ("thread", "sources", "scheduler/list", "collection:schedule"),
    ("thread", "sources", "threads/list", "collection:thread"),
    ("thread", "sources", "threads/tree", "collection:thread"),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/files/read",
        "record:project",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/files/tree",
        "record:project",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/item/inspect",
        "record:project",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/node/activity",
        "collection:thread",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "record:thread",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "record:thread",
    ),
    (
        "thread",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "record:thread",
    ),
    (
        "thread-crystal",
        "affordances",
        "commands/submit",
        "record:thread",
    ),
    (
        "thread-crystal",
        "affordances",
        "threads/input",
        "record:thread",
    ),
    (
        "thread-crystal",
        "affordances",
        "worker-executions/resolve-approval",
        "record:chain",
    ),
    ("thread-crystal", "sources", "node/status", "none"),
    (
        "thread-crystal",
        "sources",
        "threads/list",
        "collection:thread",
    ),
    (
        "thread-crystal",
        "sources",
        "threads/tree",
        "collection:thread",
    ),
    (
        "thread-crystal",
        "sources",
        "ui/ryeos-ui/node/activity",
        "collection:thread",
    ),
    (
        "thread-crystal",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "record:thread",
    ),
    (
        "thread-crystal",
        "sources",
        "ui/ryeos-ui/timeline/raw",
        "record:thread",
    ),
    (
        "thread-crystal",
        "sources",
        "ui/ryeos-ui/timeline/thread",
        "record:thread",
    ),
    ("workbench", "affordances", "commands/dispatch", "none"),
    (
        "workbench",
        "affordances",
        "commands/submit",
        "record:thread",
    ),
    ("workbench", "affordances", "projects/add", "none"),
    ("workbench", "affordances", "projects/open", "none"),
    ("workbench", "affordances", "threads/input", "record:thread"),
    ("workbench", "sources", "bundle/list", "none"),
    (
        "workbench",
        "sources",
        "commands/list",
        "collection:command",
    ),
    ("workbench", "sources", "items/effective", "none"),
    ("workbench", "sources", "items/list", "none"),
    ("workbench", "sources", "projects/list", "none"),
    (
        "workbench",
        "sources",
        "scheduler/list",
        "collection:schedule",
    ),
    ("workbench", "sources", "threads/list", "collection:thread"),
    ("workbench", "sources", "threads/tree", "collection:thread"),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/files/read",
        "record:project",
    ),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/files/tree",
        "record:project",
    ),
    ("workbench", "sources", "ui/ryeos-ui/gc/status", "none"),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/item/inspect",
        "record:project",
    ),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/node/activity",
        "collection:thread",
    ),
    ("workbench", "sources", "ui/ryeos-ui/remotes/list", "none"),
    (
        "workbench",
        "sources",
        "ui/ryeos-ui/thread/inspect",
        "record:thread",
    ),
];

#[test]
fn every_service_on_a_core_signed_surface_lane_is_pinned_with_its_owner() {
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
