// member-home is the Surface a member's session opens. Its ceiling may name a
// service only when the node's own classes clear it for a member: node-public,
// or owner-filtered with no condition outstanding (ruling 1.83). Each class is
// read from the service item's own signed `class` field; the outstanding
// conditions are Hosting's, kept verbatim and dated in a fixture.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde_json::Value as Json;

const SERVICE_PREFIX: &str = "ryeos.execute.service.";

fn bundle() -> PathBuf {
    ryeos_engine::test_support::workspace_root().join("bundles/ryeos-ui/.ryeos")
}

fn yaml(relative: &str) -> serde_yaml::Value {
    let path = bundle().join(relative);
    serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Record `name` → (`class`, `file`). Two items serving one name are refused,
/// naming both files: a later read must never silently win.
fn insert_class(
    out: &mut BTreeMap<String, (String, PathBuf)>,
    name: String,
    class: String,
    file: PathBuf,
) {
    if let Some((_, first)) = out.get(&name) {
        panic!(
            "service `{name}` is served twice: {} and {}",
            first.display(),
            file.display()
        );
    }
    out.insert(name, (class, file));
}

/// Service name → its signed `class`, from every bundle's service items. A
/// service's name is its item path under `.ryeos/services/`, without `.yaml`.
fn signed_classes() -> BTreeMap<String, String> {
    fn walk(
        root: &std::path::Path,
        dir: &std::path::Path,
        out: &mut BTreeMap<String, (String, PathBuf)>,
    ) {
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
                    .into_owned();
                let body: serde_yaml::Value =
                    serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap())
                        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                let class = body["class"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{} declares no class", path.display()))
                    .to_owned();
                insert_class(out, name, class, path);
            }
        }
    }
    let bundles = ryeos_engine::test_support::workspace_root().join("bundles");
    let mut classes = BTreeMap::new();
    for bundle in std::fs::read_dir(&bundles).unwrap() {
        let services = bundle.unwrap().path().join(".ryeos/services");
        if services.is_dir() {
            walk(&services, &services, &mut classes);
        }
    }
    classes
        .into_iter()
        .map(|(name, (class, _))| (name, class))
        .collect()
}

/// Service name → (signed class, outstanding conditions from Hosting's
/// fixture). A fixture row naming no service item fails here.
fn conditions() -> BTreeMap<String, (String, Vec<String>)> {
    let classes = signed_classes();
    let text = include_str!("fixtures/ih2-member-home-conditions.json");
    let doc: Json = serde_json::from_str(text).unwrap();
    assert!(
        doc["statement_of"]
            .as_str()
            .is_some_and(|s| s.contains("29 Nov 2026")),
        "the fixture carries the date and author of the statement"
    );
    doc["services"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, row)| {
            let outstanding = row["outstanding"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect();
            let class = classes
                .get(name)
                .unwrap_or_else(|| panic!("the fixture names `{name}`, which no bundle serves"))
                .clone();
            (name.clone(), (class, outstanding))
        })
        .collect()
}

fn ceiling(surface: &str) -> BTreeSet<String> {
    yaml(&format!("surfaces/ryeos/ui/{surface}.yaml"))["capabilities"]["sources"]
        .as_sequence()
        .unwrap_or_else(|| panic!("{surface} declares capabilities.sources"))
        .iter()
        .map(|entry| {
            let entry = entry.as_str().unwrap();
            assert!(!entry.contains('*'), "{surface} names a wildcard: {entry}");
            entry
                .strip_prefix(SERVICE_PREFIX)
                .unwrap_or_else(|| panic!("{surface}: `{entry}` is not a service name"))
                .to_owned()
        })
        .collect()
}

/// `view:` references and `service:` source references found anywhere in a
/// signed item's body.
fn refs(value: &serde_yaml::Value, found: &mut BTreeSet<String>) {
    match value {
        serde_yaml::Value::String(text)
            if text.starts_with("view:") || text.starts_with("service:") =>
        {
            found.insert(text.clone());
        }
        serde_yaml::Value::Sequence(items) => items.iter().for_each(|item| refs(item, found)),
        serde_yaml::Value::Mapping(map) => map.values().for_each(|item| refs(item, found)),
        _ => {}
    }
}

/// The views member-home arranges (its view set) or lists (its library), and
/// every view any of them selects into, to a fixed point.
fn reachable_views() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let surface = yaml("surfaces/ryeos/ui/member-home.yaml");
    refs(&surface["library"], &mut found);
    let set = yaml("view_sets/ryeos/ui/member-overview.yaml");
    refs(&set["root"], &mut found);
    let mut views: BTreeSet<String> = found
        .into_iter()
        .filter(|entry| entry.starts_with("view:"))
        .collect();
    loop {
        let mut next = views.clone();
        for view in &views {
            let relative = view.strip_prefix("view:").unwrap();
            let mut inside = BTreeSet::new();
            refs(&yaml(&format!("views/{relative}.yaml")), &mut inside);
            next.extend(
                inside
                    .into_iter()
                    .filter(|entry| entry.starts_with("view:")),
            );
        }
        if next == views {
            return views;
        }
        views = next;
    }
}

/// Services the Surface's own sources and every reachable view's sources bind.
fn bound_services() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let surface = yaml("surfaces/ryeos/ui/member-home.yaml");
    refs(&surface["sources"], &mut found);
    for view in reachable_views() {
        let relative = view.strip_prefix("view:").unwrap();
        refs(
            &yaml(&format!("views/{relative}.yaml"))["sources"],
            &mut found,
        );
    }
    found
        .into_iter()
        .filter_map(|entry| entry.strip_prefix("service:").map(str::to_owned))
        .collect()
}

#[test]
fn member_home_names_no_service_the_node_has_not_cleared_for_a_member() {
    let classes = conditions();
    for name in ceiling("member-home") {
        let (class, outstanding) = classes
            .get(&name)
            .unwrap_or_else(|| panic!("`{name}` is on member-home but not in the dated fixture"));
        assert!(
            class == "node_public" || class == "owner_filtered",
            "`{name}` is {class}; member-home may name only node-public or owner-filtered services"
        );
        assert!(
            outstanding.is_empty(),
            "`{name}` has outstanding conditions {outstanding:?}"
        );
    }
}

#[test]
fn member_home_ceiling_is_exactly_what_its_views_and_own_sources_bind() {
    assert_eq!(
        ceiling("member-home"),
        bound_services(),
        "the ceiling names the services the reachable views and the Surface's own sources bind, no more and no fewer"
    );
}

#[test]
fn member_home_is_observation_only() {
    let surface = yaml("surfaces/ryeos/ui/member-home.yaml");
    let affordances = surface["capabilities"]["affordances"]
        .as_sequence()
        .unwrap();
    assert!(affordances.is_empty(), "member-home carries no act lane");
}

#[test]
fn member_home_selects_only_into_views_it_arranges_or_lists() {
    // A view that selects into a view outside the set would open a source the
    // ceiling refuses; the closure walk adds the selected views, so every one
    // must already be one the Surface arranges or lists.
    let surface = yaml("surfaces/ryeos/ui/member-home.yaml");
    let mut listed = BTreeSet::new();
    refs(&surface["library"], &mut listed);
    let set = yaml("view_sets/ryeos/ui/member-overview.yaml");
    refs(&set["root"], &mut listed);
    let listed: BTreeSet<String> = listed
        .into_iter()
        .filter(|entry| entry.starts_with("view:"))
        .collect();
    assert_eq!(
        reachable_views(),
        listed,
        "a reachable view is selected into but neither arranged nor listed"
    );
}

#[test]
fn every_base_observe_service_has_a_row_in_the_dated_fixture() {
    let classes = conditions();
    for name in ceiling("base-observe") {
        assert!(
            classes.contains_key(&name),
            "`{name}` is on base-observe but has no row in the member-home fixture"
        );
    }
}

#[test]
fn no_two_bundles_serve_one_service_name() {
    // The sweep itself refuses a duplicate; reaching here means the shipped
    // tree has none.
    assert!(!signed_classes().is_empty());
}

#[test]
#[should_panic(expected = "service `threads/list` is served twice")]
fn a_service_name_served_by_two_bundles_is_refused() {
    let mut classes = BTreeMap::new();
    insert_class(
        &mut classes,
        "threads/list".to_owned(),
        "owner_filtered".to_owned(),
        PathBuf::from("bundles/core/.ryeos/services/threads/list.yaml"),
    );
    insert_class(
        &mut classes,
        "threads/list".to_owned(),
        "node_public".to_owned(),
        PathBuf::from("bundles/planted/.ryeos/services/threads/list.yaml"),
    );
}
