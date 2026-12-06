// A shipped Surface's capability ceiling names the services its views bind,
// exactly, and never a wildcard (rulings 1.6 and 1.71).
//
// The narrowing lands one Surface per merge. `STILL_WILDCARD` is the exact set
// of Surfaces that still declare a wildcard lane; the guard fails when a
// Surface outside it declares one and when a Surface inside it no longer does,
// so each merge removes its Surface from the list and the list ends empty.

use std::collections::BTreeSet;
use std::path::PathBuf;

const STILL_WILDCARD: &[&str] = &[];

const SERVICE_PREFIX: &str = "ryeos.execute.service.";

/// The only lane entries that are not a service's execute capability: an
/// authority capability an act's signed item declares beside its execute
/// capability (ruling 1.254 item 7). A lane lists one exactly when its Surface
/// binds an act that declares it.
const NON_SERVICE_LANE_ENTRIES: &[&str] = &["ryeos.write.project.live"];

/// Services a ceiling names because a service a view binds fans out through
/// them, so the lane must carry the capability although no view names the
/// service itself: the machines view reads `ui/ryeos-ui/node/machines`, which
/// reads the node's locality groups.
const FAN_OUT: &[&str] = &["node/locality/groups"];

fn root() -> PathBuf {
    ryeos_engine::test_support::workspace_root()
}

/// (surface name, lane name, pattern) for every pattern every Surface declares.
fn lane_patterns() -> Vec<(String, &'static str, String)> {
    let dir = root().join("bundles/ryeos-ui/.ryeos/surfaces/ryeos/ui");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "yaml") {
            continue;
        }
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let doc: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        for lane in ["sources", "affordances"] {
            let Some(list) = doc
                .get("capabilities")
                .and_then(|c| c.get(lane))
                .and_then(serde_yaml::Value::as_sequence)
            else {
                continue;
            };
            for pattern in list {
                out.push((
                    name.clone(),
                    lane,
                    pattern.as_str().expect("pattern is a string").to_string(),
                ));
            }
        }
    }
    out
}

fn is_wildcard(pattern: &str) -> bool {
    pattern.contains('*')
}

fn service_items() -> std::collections::BTreeMap<String, serde_yaml::Value> {
    let mut out = std::collections::BTreeMap::new();
    for bundle in std::fs::read_dir(root().join("bundles")).unwrap() {
        let services = bundle.unwrap().path().join(".ryeos/services");
        collect(&services, &services, &mut out);
    }
    out
}

fn collect(
    base: &std::path::Path,
    dir: &std::path::Path,
    out: &mut std::collections::BTreeMap<String, serde_yaml::Value>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(base, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "yaml") {
            let rel = path.strip_prefix(base).unwrap().with_extension("");
            let doc: serde_yaml::Value =
                serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            out.insert(rel.to_string_lossy().to_string(), doc);
        }
    }
}

#[test]
fn only_the_listed_surfaces_still_declare_a_wildcard_lane() {
    let found: BTreeSet<String> = lane_patterns()
        .into_iter()
        .filter(|(_, _, pattern)| is_wildcard(pattern))
        .map(|(surface, _, _)| surface)
        .collect();
    let expected: BTreeSet<String> = STILL_WILDCARD.iter().map(|s| s.to_string()).collect();
    assert_eq!(found, expected);
}

#[test]
fn no_surface_lane_names_the_capability_facts_service() {
    for (surface, lane, pattern) in lane_patterns() {
        assert!(
            !pattern.contains("node/capabilities"),
            "{surface} {lane} names {pattern}"
        );
    }
}

#[test]
fn every_exact_ceiling_names_an_installed_service_item() {
    let services = service_items();
    for (surface, lane, pattern) in lane_patterns() {
        if is_wildcard(&pattern) || NON_SERVICE_LANE_ENTRIES.contains(&pattern.as_str()) {
            continue;
        }
        let name = pattern
            .strip_prefix(SERVICE_PREFIX)
            .unwrap_or_else(|| panic!("{surface} {lane}: `{pattern}` is not a service capability"));
        assert!(
            services.contains_key(name),
            "{surface} {lane} names `{name}`, which no bundle ships as a service item"
        );
    }
}

#[test]
fn every_service_a_surface_lists_as_an_act_has_required_caps() {
    let services = service_items();
    for (surface, lane, pattern) in lane_patterns() {
        if lane != "affordances"
            || is_wildcard(&pattern)
            || NON_SERVICE_LANE_ENTRIES.contains(&pattern.as_str())
        {
            continue;
        }
        let name = pattern.strip_prefix(SERVICE_PREFIX).unwrap();
        let caps = services[name]
            .get("required_caps")
            .and_then(serde_yaml::Value::as_sequence)
            .map(Vec::len)
            .unwrap_or(0);
        assert!(
            caps > 0,
            "{surface} lists `{name}` as an act, but it has no required_caps"
        );
    }
}

/// Every service a ceiling names is bound or acted on by some shipped view,
/// or is a source or act a Surface declares itself. A name nothing uses would
/// be authority nobody asked for, and `lens`, the root every descendant
/// narrows from, is the one place such a name would hide.
#[test]
fn no_ceiling_names_a_service_nothing_in_the_bundle_uses() {
    fn collect_refs(value: &serde_yaml::Value, found: &mut BTreeSet<String>) {
        match value {
            serde_yaml::Value::String(text) => {
                if let Some(name) = text.strip_prefix("service:") {
                    found.insert(name.to_owned());
                }
            }
            serde_yaml::Value::Sequence(items) => {
                items.iter().for_each(|item| collect_refs(item, found));
            }
            serde_yaml::Value::Mapping(map) => {
                map.values().for_each(|item| collect_refs(item, found));
            }
            _ => {}
        }
    }
    fn walk(dir: &std::path::Path, found: &mut BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                let doc: serde_yaml::Value =
                    serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
                collect_refs(&doc, found);
            }
        }
    }
    let ui = root().join("bundles/ryeos-ui/.ryeos");
    let mut used = BTreeSet::new();
    walk(&ui.join("views"), &mut used);
    walk(&ui.join("surfaces"), &mut used);
    for (surface, lane, pattern) in lane_patterns() {
        if NON_SERVICE_LANE_ENTRIES.contains(&pattern.as_str()) {
            continue;
        }
        let name = pattern
            .strip_prefix(SERVICE_PREFIX)
            .unwrap_or_else(|| panic!("{surface} {lane}: `{pattern}` is not a service capability"));
        assert!(
            used.contains(name) || FAN_OUT.contains(&name),
            "{surface} {lane} names `{name}`, which no view or Surface binds or acts on"
        );
    }
}

/// A root Surface's ceiling is exactly the union of what it and every Surface
/// below it reach (ruling 1.71 item 3): its own body and the body of each
/// descendant that declares no ceiling of its own, every view and view set
/// those name, followed through `open_view` to the views they open, and the
/// declared ceiling of each descendant that declares one. A root that admits
/// no acts (an observation Surface, `affordances: []`) compiles its views'
/// affordances out, so nothing under an `affordances` key counts for it. A name the root
/// lists that nothing below it reaches, or a name reached that the root does
/// not list, fails.
#[test]
fn every_root_ceiling_is_exactly_its_subtree_union() {
    let ai = root().join("bundles/ryeos-ui/.ryeos");
    let load = |kind_dir: &str, reference: &str, prefix: &str| -> Option<serde_yaml::Value> {
        let rel = reference.strip_prefix(prefix)?;
        let path = ai.join(kind_dir).join(format!("{rel}.yaml"));
        let text = std::fs::read_to_string(&path).ok()?;
        Some(serde_yaml::from_str(&text).unwrap())
    };
    // Every `service:`, `view:` and `view_set:` reference in `value`; with
    // `acts` false, none under an `affordances` key.
    fn refs(value: &serde_yaml::Value, acts: bool, out: &mut Vec<String>) {
        match value {
            serde_yaml::Value::String(text)
                if text.starts_with("service:")
                    || text.starts_with("view:")
                    || text.starts_with("view_set:") =>
            {
                out.push(text.clone());
            }
            serde_yaml::Value::Sequence(items) => {
                items.iter().for_each(|item| refs(item, acts, out))
            }
            serde_yaml::Value::Mapping(map) => {
                for (key, item) in map {
                    if !acts && key.as_str() == Some("affordances") {
                        continue;
                    }
                    refs(item, acts, out);
                }
            }
            _ => {}
        }
    }
    fn declared(doc: &serde_yaml::Value) -> Option<BTreeSet<String>> {
        let lanes = doc.get("capabilities")?;
        let mut names = BTreeSet::new();
        for lane in ["sources", "affordances"] {
            for pattern in lanes
                .get(lane)
                .and_then(serde_yaml::Value::as_sequence)
                .into_iter()
                .flatten()
            {
                let pattern = pattern.as_str().unwrap();
                names.insert(
                    pattern
                        .strip_prefix(SERVICE_PREFIX)
                        .unwrap_or(pattern)
                        .to_owned(),
                );
            }
        }
        Some(names)
    }
    let body = |doc: &serde_yaml::Value| -> serde_yaml::Value {
        let mut doc = doc.clone();
        if let Some(map) = doc.as_mapping_mut() {
            map.remove("capabilities");
            map.remove("extends");
        }
        doc
    };
    // Services reached from a body: its own `service:` refs, and those of
    // every view and view set it names, followed to the views they open.
    let reach = |start: &serde_yaml::Value, acts: bool, used: &mut BTreeSet<String>| {
        let mut pending = Vec::new();
        refs(start, acts, &mut pending);
        let mut seen = BTreeSet::new();
        while let Some(reference) = pending.pop() {
            if !seen.insert(reference.clone()) {
                continue;
            }
            if let Some(name) = reference.strip_prefix("service:") {
                used.insert(name.to_owned());
            } else if let Some(doc) = load("views", &reference, "view:")
                .or_else(|| load("view_sets", &reference, "view_set:"))
            {
                refs(&doc, acts, &mut pending);
            }
        }
    };

    let dir = ai.join("surfaces/ryeos/ui");
    let mut surfaces = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "yaml") {
            let name = format!(
                "surface:ryeos/ui/{}",
                path.file_stem().unwrap().to_string_lossy()
            );
            let doc: serde_yaml::Value =
                serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            surfaces.insert(name, doc);
        }
    }
    let parent = |doc: &serde_yaml::Value| {
        doc.get("extends")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
    };
    let root_of = |name: &str| {
        let mut current = name.to_owned();
        while let Some(up) = parent(&surfaces[&current]) {
            current = up;
        }
        current
    };
    // A non-service lane entry is reached when a reached act declares it in
    // its signed required_caps.
    let services = service_items();
    let declared_by_reached = |used: &BTreeSet<String>| -> BTreeSet<String> {
        NON_SERVICE_LANE_ENTRIES
            .iter()
            .filter(|entry| {
                used.iter().any(|name| {
                    services
                        .get(name)
                        .and_then(|item| item.get("required_caps"))
                        .and_then(serde_yaml::Value::as_sequence)
                        .is_some_and(|caps| caps.iter().any(|cap| cap.as_str() == Some(**entry)))
                })
            })
            .map(|entry| (*entry).to_owned())
            .collect()
    };
    let mut checked = 0;
    for (name, doc) in &surfaces {
        if parent(doc).is_some() {
            continue;
        }
        let ceiling = declared(doc).unwrap_or_else(|| panic!("root {name} declares a ceiling"));
        let acts = doc
            .get("capabilities")
            .and_then(|lanes| lanes.get("affordances"))
            .and_then(serde_yaml::Value::as_sequence)
            .is_some_and(|lane| !lane.is_empty());
        let mut used = BTreeSet::new();
        for (member, member_doc) in &surfaces {
            if root_of(member) != *name {
                continue;
            }
            if member != name
                && let Some(own) = declared(member_doc)
            {
                // A child with its own ceiling lists a non-service entry
                // exactly when an act its own body reaches declares it.
                // The child's own affordance lane decides whether its acts
                // count: an observation child compiles them out.
                let own_acts = member_doc
                    .get("capabilities")
                    .and_then(|lanes| lanes.get("affordances"))
                    .and_then(serde_yaml::Value::as_sequence)
                    .is_some_and(|lane| !lane.is_empty());
                let mut own_used = BTreeSet::new();
                reach(&body(member_doc), own_acts, &mut own_used);
                let own_non_service: BTreeSet<String> = own
                    .iter()
                    .filter(|entry| NON_SERVICE_LANE_ENTRIES.contains(&entry.as_str()))
                    .cloned()
                    .collect();
                assert_eq!(
                    own_non_service,
                    declared_by_reached(&own_used),
                    "{member}: a lane lists a non-service entry exactly when an act it binds declares it"
                );
                used.extend(own);
                continue;
            }
            reach(&body(member_doc), acts, &mut used);
        }
        // A service a reached service fans out through is on the lane too.
        if used.contains("ui/ryeos-ui/node/machines") {
            used.extend(FAN_OUT.iter().map(|name| (*name).to_owned()));
        }
        // An authority capability a reached act declares is on the lane too,
        // and only then (ruling 1.254 item 7).
        let reached_entries = declared_by_reached(&used);
        used.extend(reached_entries);
        let unreached: Vec<_> = ceiling.difference(&used).collect();
        let unlisted: Vec<_> = used.difference(&ceiling).collect();
        assert!(
            unreached.is_empty() && unlisted.is_empty(),
            "{name}: listed but reached by nothing below it {unreached:?}; reached but not listed {unlisted:?}"
        );
        checked += 1;
    }
    assert!(checked >= 5, "the guard saw the root Surfaces ({checked})");
}
