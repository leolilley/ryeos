//! Every operator-only service a core-signed Surface binds, pinned.
//!
//! A browser seat the configured operator minted for itself carries the
//! operator class at dispatch, so each operator-only service on a shipped
//! Surface's lanes is something that seat can now read or do. This list is
//! that set: a Surface that gains or loses one fails here until the list and
//! its review change with it.

use std::collections::BTreeSet;

fn yaml(path: &std::path::Path) -> serde_yaml::Value {
    let text = std::fs::read_to_string(path).unwrap();
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("# ryeos:signed"))
        .collect::<Vec<_>>()
        .join("\n");
    serde_yaml::from_str(&body).unwrap_or(serde_yaml::Value::Null)
}

/// The class a shipped service item declares, read from its file.
fn service_class(root: &std::path::Path, service: &str) -> Option<String> {
    for bundle in std::fs::read_dir(root.join("bundles")).unwrap() {
        let path = bundle
            .unwrap()
            .path()
            .join(".ryeos/services")
            .join(format!("{service}.yaml"));
        if path.is_file() {
            // Read the one top-level line: some service files hold flow
            // mappings a strict YAML parser refuses.
            let text = std::fs::read_to_string(&path).unwrap();
            return text
                .lines()
                .find_map(|line| line.strip_prefix("class:"))
                .map(|class| class.trim().to_owned());
        }
    }
    None
}

const PINNED: &[(&str, &str, &str)] = &[
    ("assistant-observe", "sources", "ui/ryeos-ui/remotes/list"),
    (
        "assistant-observe",
        "sources",
        "worker-executions/approvals",
    ),
    ("base-observe", "sources", "ui/ryeos-ui/remotes/list"),
    ("base-observe", "sources", "worker-executions/approvals"),
    ("lens", "affordances", "worker-executions/resolve-approval"),
    ("lens", "sources", "ui/ryeos-ui/remotes/list"),
    ("lens", "sources", "worker-executions/approvals"),
    ("lens-observe", "sources", "ui/ryeos-ui/remotes/list"),
    ("node", "sources", "node/locality/groups"),
    ("node", "sources", "ui/ryeos-ui/remotes/list"),
    (
        "thread",
        "affordances",
        "worker-executions/resolve-approval",
    ),
    (
        "thread-crystal",
        "affordances",
        "worker-executions/resolve-approval",
    ),
    ("workbench", "sources", "ui/ryeos-ui/remotes/list"),
];

#[test]
fn the_operator_only_services_on_core_signed_surfaces_are_exactly_the_pinned_set() {
    let root = ryeos_engine::test_support::workspace_root();
    let surfaces = root.join("bundles/ryeos-ui/.ryeos/surfaces/ryeos/ui");
    let mut found = BTreeSet::new();
    let mut files: Vec<_> = std::fs::read_dir(&surfaces)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "the core-signed Surfaces are read");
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
                if service_class(&root, service).as_deref() == Some("operator_only") {
                    found.insert((name.clone(), lane.to_owned(), service.to_owned()));
                }
            }
        }
    }
    let pinned: BTreeSet<(String, String, String)> = PINNED
        .iter()
        .map(|(surface, lane, service)| {
            (
                (*surface).to_owned(),
                (*lane).to_owned(),
                (*service).to_owned(),
            )
        })
        .collect();
    assert_eq!(
        found, pinned,
        "an operator-only service was added to or removed from a core-signed Surface lane: \
         the operator's own seat now reaches it, so update this list with its review"
    );
}
