//! Every service a browser seat can reach, classified by whether its effect
//! writes a project (ruling 1.254 item 7).
//!
//! A seat reaches a service when a shipped profile's browser-session ceiling
//! (`ui_browser_sessions.session_scopes`) admits its execute capability, a
//! wildcard expanded against the shipped signed service items, or when a
//! shipped UI item binds it as a target. A recorded act from a projectless seat
//! runs under explicit projectless authority (1.254), so the dispatch never
//! manufactures a live-project requirement: a service whose effect writes a
//! project DECLARES `ryeos.write.project.live` in its signed `required_caps`.
//!
//! Writes-project means a registry write that adds or widens a registration,
//! or any act on a path the caller names. Every reachable service is listed
//! below with its class; a read must be signed `read_only_existing`; a
//! writes-project service must declare live write, read from the signed item,
//! unless it is a node-wide service behind its own capability: registering a project is the
//! configured operator's own seat alone (ruling 1.254 item 8), judged per call
//! through the typed operator seat, so projects/add declares no live write.
//! A reachable service missing from the list fails the test, so a new one
//! cannot slip past unclassified.
//!
//! Who holds live write afterwards: a browser session whose node's
//! `session_scopes` admits `ryeos.write.project.live`. No shipped profile does.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const LIVE_WRITE: &str = "ryeos.write.project.live";

#[derive(Debug, Clone, Copy)]
enum Class {
    /// Writes a project: the signed item declares live write, or its signed
    /// class is `operator_only` (never both). The text names any other gate
    /// the handler applies.
    WritesProject(&'static str),
    /// Writes no project; the text is the check the classification relies on.
    Not(&'static str),
}

/// Every reachable service that is not a read, with its class.
const ACTS: &[(&str, Class)] = &[
    (
        "projects/add",
        Class::WritesProject(
            "adds a registration at a caller-named root; operator_only, and the 1.250 (k) operator-seat predicate, seat_auth::require_local_operator_seat (ui_projects.rs handle_projects_add)",
        ),
    ),
    (
        "ui/ryeos-ui/projects/add",
        Class::WritesProject("an alias of projects/add (same handler and gates)"),
    ),
    (
        "projects/open",
        Class::Not(
            "opens a project-bound Surface for a registered project key resolved through the owner's own registry (registered_project), re-checked against the registration; names no path",
        ),
    ),
    (
        "ui/session/surfaces/open",
        Class::Not(
            "opens a Surface inside the session's retained root project (root.project_authority); names no path",
        ),
    ),
    (
        "ui/ryeos-ui/surfaces/resume",
        Class::Not(
            "re-opens saved Surface contexts resolved through the owner's own registry (compile_saved_surface_context)",
        ),
    ),
    (
        "ui/ryeos-ui/view-sets/resume",
        Class::Not("re-opens saved view-set contexts resolved through the owner's own registry"),
    ),
    (
        "ui/session/attachments/revise",
        Class::Not(
            "re-compiles an attachment inside its own project (old.compiled_binding.binding.project_root)",
        ),
    ),
    (
        "ui/session/attachments/detach",
        Class::Not("removes a session attachment"),
    ),
    (
        "ui/ryeos-ui/projects/forget",
        Class::Not("removes a registration by its registered id; never adds or widens one"),
    ),
    (
        "ui/ryeos-ui/recent/touch",
        Class::Not("per-principal recent state for an already-registered id"),
    ),
    (
        "ui/ryeos-ui/config/update",
        Class::Not("per-principal UI configuration"),
    ),
    (
        "ui/ryeos-ui/work/acknowledge",
        Class::Not("a triage record keyed by the caller on the item's chain"),
    ),
    (
        "ui/ryeos-ui/remotes/probe",
        Class::Not("an outbound health probe of a configured remote; writes nothing"),
    ),
    (
        "commands/submit",
        Class::Not("records a command on a thread the caller owns (require_owner)"),
    ),
    (
        "commands/dispatch",
        Class::Not(
            "reaches execution admission (admit_execution), which decides live-project authority for the execution it admits",
        ),
    ),
    (
        "threads/input",
        Class::Not(
            "continues a thread; a fresh launch passes admit_handler_live_path (require_admitted_operator) and authorize_standard_local_live_execution",
        ),
    ),
    (
        "worker-executions/resolve-approval",
        Class::Not(
            "resolves an approval of the caller's own session (owned_session requires the admitted operator)",
        ),
    ),
    (
        "ui/invocations/dispatch",
        Class::Not("the dispatch itself; each target it reaches is judged by its own row"),
    ),
    (
        "ui/launch",
        Class::Not("redeems a launch; no UI-binding act"),
    ),
    (
        "ui/launch/mint",
        Class::Not("mints a session (operator_only); no UI-binding act"),
    ),
    ("ui/sessions/list", Class::Not("operator session listing")),
    (
        "ui/sessions/revoke",
        Class::Not("operator session revocation"),
    ),
    (
        "ui/session/current",
        Class::Not("reads the caller's own session"),
    ),
    (
        "ui/session/end",
        Class::Not("ends the caller's own session"),
    ),
    (
        "ui/seat/append",
        Class::Not("seat event plumbing for the caller's own seat"),
    ),
    (
        "ui/seat/close",
        Class::Not("seat event plumbing for the caller's own seat"),
    ),
    (
        "ui/seat/open",
        Class::Not("seat event plumbing for the caller's own seat"),
    ),
    (
        "ui/seat/replay",
        Class::Not("seat event plumbing for the caller's own seat"),
    ),
    (
        "ui/seat/touch",
        Class::Not("seat event plumbing for the caller's own seat"),
    ),
    (
        "ui/seat/transfer",
        Class::Not("seat event plumbing for the caller's own seat"),
    ),
];

/// The three aliases of projects/add: each is operator-only and declares only
/// its execute capability, reachable or not (ruling 1.254 item 8).
const PROJECTS_ADD_ALIASES: &[&str] = &[
    "projects/add",
    "ui/projects/add",
    "ui/ryeos-ui/projects/add",
];

fn bundles() -> PathBuf {
    ryeos_engine::test_support::workspace_root().join("bundles")
}

/// One signed service item's top-level fields, read line by line (some
/// service files hold flow mappings a strict YAML parser refuses).
#[derive(Debug, Default)]
struct Item {
    state_access: Option<String>,
    required_caps: Vec<String>,
    /// The item's `owner` block names no owner (`none: true`).
    owner_none: bool,
}

fn read_item(path: &Path) -> Item {
    let mut item = Item::default();
    for line in std::fs::read_to_string(path).unwrap().lines() {
        if let Some(value) = line.strip_prefix("state_access:") {
            item.state_access = Some(value.trim().to_owned());
        }
        if line.trim() == "none: true" && line.starts_with("  ") {
            item.owner_none = true;
        }
        if let Some(value) = line.strip_prefix("required_caps:") {
            let value = value.trim().trim_start_matches('[').trim_end_matches(']');
            item.required_caps = value
                .split(',')
                .map(|cap| cap.trim().trim_matches('"').to_owned())
                .filter(|cap| !cap.is_empty())
                .collect();
        }
    }
    item
}

/// Every shipped signed service item, by its ref name.
fn shipped_items() -> BTreeMap<String, Item> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Item>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                let name = path
                    .strip_prefix(root)
                    .unwrap()
                    .with_extension("")
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/");
                out.insert(name, read_item(&path));
            }
        }
    }
    let mut items = BTreeMap::new();
    for bundle in std::fs::read_dir(bundles()).unwrap() {
        let services = bundle.unwrap().path().join(".ryeos/services");
        if services.is_dir() {
            walk(&services, &services, &mut items);
        }
    }
    items
}

/// The service names every shipped profile's browser-session ceiling admits,
/// wildcards expanded against the shipped items.
fn ceiling_services(items: &BTreeMap<String, Item>) -> BTreeSet<String> {
    let dir = bundles().join(".ryeos/node/init/profiles");
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "yaml") {
            continue;
        }
        let doc: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        for scope in doc["policies"]["ui_browser_sessions"]["session_scopes"]
            .as_sequence()
            .into_iter()
            .flatten()
            .filter_map(|scope| scope.as_str())
        {
            let Some(name) = scope.strip_prefix("ryeos.execute.service.") else {
                continue;
            };
            match name.strip_suffix('*') {
                Some(prefix) => found.extend(
                    items
                        .keys()
                        .filter(|item| item.starts_with(prefix))
                        .cloned(),
                ),
                None => {
                    found.insert(name.to_owned());
                }
            }
        }
    }
    found
}

/// The services a shipped UI item (view, surface, view set, config) names.
fn ui_target_services() -> BTreeSet<String> {
    fn walk(dir: &Path, out: &mut BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name == "services") {
                    continue;
                }
                walk(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                let text = std::fs::read_to_string(&path).unwrap();
                for (index, _) in text.match_indices("service:") {
                    let name: String = text[index + "service:".len()..]
                        .chars()
                        .take_while(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.')
                        })
                        .collect();
                    let name = name.trim_end_matches('.');
                    if !name.is_empty() {
                        out.insert(name.to_owned());
                    }
                }
            }
        }
    }
    let mut found = BTreeSet::new();
    walk(&bundles().join("ryeos-ui/.ryeos"), &mut found);
    found
}

fn reachable(items: &BTreeMap<String, Item>) -> BTreeSet<String> {
    let mut all = ceiling_services(items);
    all.extend(ui_target_services());
    all
}

/// Reachable services with no row: not a signed read and not in `ACTS`.
fn unclassified(reachable: &BTreeSet<String>, items: &BTreeMap<String, Item>) -> Vec<String> {
    reachable
        .iter()
        .filter(|name| {
            let read = items
                .get(*name)
                .is_some_and(|item| item.state_access.as_deref() == Some("read_only_existing"));
            !read && !ACTS.iter().any(|(act, _)| act == name)
        })
        .cloned()
        .collect()
}

#[test]
fn every_reachable_service_is_classified_and_writers_declare_live_write() {
    let items = shipped_items();
    let reachable = reachable(&items);
    assert!(reachable.len() > 40, "the reachable set: {reachable:?}");
    for name in &reachable {
        assert!(
            items.contains_key(name),
            "{name} is reachable but no bundle ships it"
        );
    }
    let missing = unclassified(&reachable, &items);
    assert!(
        missing.is_empty(),
        "reachable services with no class: {missing:?}"
    );
    for (name, class) in ACTS {
        assert!(
            reachable.contains(*name),
            "{name} is listed but no seat reaches it: drop its row"
        );
        let item = &items[*name];
        let reason = match class {
            Class::WritesProject(gate) | Class::Not(gate) => gate,
        };
        assert!(
            !reason.trim().is_empty(),
            "{name}'s row states the check it relies on"
        );
        match class {
            Class::WritesProject(_) => {
                let declares = item.required_caps.iter().any(|cap| cap == LIVE_WRITE);
                let operator_only = item.owner_none && !item.required_caps.is_empty();
                assert!(
                    declares != operator_only,
                    "{name} writes a project: it must declare {LIVE_WRITE} or be a node-wide service behind its own capability, not both nor neither: {:?}, owner none {:?}",
                    item.required_caps,
                    item.owner_none
                );
            }
            Class::Not(_) => assert!(
                !item.required_caps.iter().any(|cap| cap == LIVE_WRITE),
                "{name} is classified as writing no project but declares {LIVE_WRITE}: reclassify it"
            ),
        }
    }
}

#[test]
fn every_alias_of_projects_add_is_operator_only() {
    let items = shipped_items();
    for alias in PROJECTS_ADD_ALIASES {
        let item = items
            .get(*alias)
            .unwrap_or_else(|| panic!("{alias} is shipped"));
        assert_eq!(
            item.required_caps,
            ["ryeos.execute.service.projects/add"],
            "{alias}"
        );
        assert!(item.owner_none, "{alias}");
    }
    // The host-folder registration keeps its operator-seat gate (1.250 (k)).
    let handler = std::fs::read_to_string(
        ryeos_engine::test_support::workspace_root()
            .join("crates/daemon/ryeos-ui/src/handlers/ui_projects.rs"),
    )
    .unwrap();
    let start = handler
        .find("async fn handle_projects_add(")
        .expect("the add handler");
    let body = &handler[start..start + handler[start..].find("\n}\n").unwrap()];
    assert!(
        body.contains("require_local_operator_seat"),
        "projects/add keeps the operator-seat predicate"
    );
}

/// The check has teeth: a new reachable ui/ryeos-ui service with no row is
/// refused.
#[test]
fn a_new_unclassified_ui_service_is_refused() {
    let mut items = shipped_items();
    items.insert("ui/ryeos-ui/planted/act".to_owned(), Item::default());
    let mut reachable = reachable(&items);
    reachable.insert("ui/ryeos-ui/planted/act".to_owned());
    assert_eq!(
        unclassified(&reachable, &items),
        ["ui/ryeos-ui/planted/act"]
    );
}
