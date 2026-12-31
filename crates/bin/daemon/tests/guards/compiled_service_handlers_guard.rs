//! A guard: every operational service a bundle ships has a compiled handler.
//!
//! Daemon test binaries are built with the features a shipped daemon carries
//! (the scheduler and model-provider handlers are compiled in only with them),
//! so this runs against the handler list a real node has. A node whose
//! installed bundle ships an operational service with no compiled handler
//! refuses to start.

/// Every service item a bundle ships that a node treats as operational
/// (`requires_compiled_service_handler`, the start-up catalog check's own
/// rule) has a compiled handler, or a node installing that bundle refuses
/// to start ("installed operational service has no compiled handler").
#[test]
fn every_operational_service_a_bundle_ships_has_a_compiled_handler() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                out.push(path);
            }
        }
    }
    let bundles = ryeos_engine::test_support::workspace_root().join("bundles");
    let mut checked = 0;
    let mut missing = Vec::new();
    for bundle in std::fs::read_dir(&bundles).unwrap() {
        let services = bundle.unwrap().path().join(".ryeos/services");
        if !services.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        walk(&services, &mut files);
        for path in files {
            let text = std::fs::read_to_string(&path).unwrap();
            let value: serde_json::Value =
                serde_yaml::from_str(&lillux::signature::strip_signature_lines(&text))
                    .unwrap_or_else(|error| panic!("parse {}: {error}", path.display()));
            let operational =
                ryeos_app::service_registry::requires_compiled_service_handler(&value)
                    .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
            if !operational {
                continue;
            }
            let relative = path
                .strip_prefix(&services)
                .unwrap()
                .with_extension("")
                .to_string_lossy()
                .into_owned();
            let service_ref = format!("service:{relative}");
            checked += 1;
            if !ryeosd::route_composition::service_descriptors()
                .iter()
                .any(|descriptor| descriptor.service_ref == service_ref)
            {
                missing.push(format!("{service_ref} ({})", path.display()));
            }
        }
    }
    assert!(
        checked > 0,
        "no operational service items were found under {}",
        bundles.display()
    );
    assert!(
        missing.is_empty(),
        "operational services with no compiled handler: {missing:#?}"
    );
}

/// Whether an id (a service ref, an endpoint, an offline-operation id or a
/// route file's path) names the node upgrade: its last segment is `upgrade`,
/// or `node` is directly followed by `upgrade`.
fn names_node_upgrade(id: &str) -> bool {
    let segments: Vec<&str> = id
        .split(['/', '.', ':', ' '])
        .filter(|segment| !segment.is_empty())
        .collect();
    segments.last() == Some(&"upgrade")
        || segments
            .windows(2)
            .any(|pair| pair[0] == "node" && pair[1] == "upgrade")
}

/// `ryeos node upgrade` runs on the machine that holds the node and is never
/// offered by a daemon: no compiled service descriptor, no service item a
/// bundle ships, no offline-operation id and no route a bundle ships names it.
#[test]
fn node_upgrade_is_not_offered_by_any_service_offline_operation_or_route() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(read) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = read.map(|entry| entry.unwrap().path()).collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                out.push(path);
            }
        }
    }

    // The checker catches the shapes it must.
    for named in [
        "node.upgrade",
        "node/upgrade",
        // service-name-not-an-item: the guard shows a name that is no compiled handler
        "service:node/upgrade",
        "upgrade",
        // service-name-not-an-item: the guard shows a name that is no compiled handler
        "service:upgrade",
        "node upgrade",
    ] {
        assert!(names_node_upgrade(named), "{named}");
    }
    for other in ["node.allow-restart", "bundle/install", "ui/upgrade-banner"] {
        assert!(!names_node_upgrade(other), "{other}");
    }

    let mut offenders = Vec::new();
    for descriptor in ryeosd::route_composition::service_descriptors() {
        for id in [descriptor.service_ref, descriptor.endpoint] {
            if names_node_upgrade(id) {
                offenders.push(format!("service descriptor {id}"));
            }
        }
    }
    let operations = ryeos_node::offline_operation::table::operations();
    assert!(!operations.is_empty());
    for spec in operations {
        if names_node_upgrade(spec.id) {
            offenders.push(format!("offline operation {}", spec.id));
        }
    }

    let bundles = ryeos_engine::test_support::workspace_root().join("bundles");
    let mut files_seen = 0;
    for bundle in std::fs::read_dir(&bundles).unwrap() {
        let bundle = bundle.unwrap().path();
        for (subdir, what) in [
            (".ryeos/services", "service item"),
            (".ryeos/node/routes", "route"),
        ] {
            let root = bundle.join(subdir);
            let mut files = Vec::new();
            walk(&root, &mut files);
            for path in files {
                files_seen += 1;
                let relative = path
                    .strip_prefix(&root)
                    .unwrap()
                    .with_extension("")
                    .to_string_lossy()
                    .into_owned();
                if names_node_upgrade(&relative) {
                    offenders.push(format!("{what} {}", path.display()));
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                for literal in ["node.upgrade", "node/upgrade", "node upgrade"] {
                    if text.contains(literal) {
                        offenders.push(format!("{what} {} names `{literal}`", path.display()));
                    }
                }
            }
        }
    }
    assert!(
        files_seen > 0,
        "no service or route files under {}",
        bundles.display()
    );
    assert!(
        offenders.is_empty(),
        "the node upgrade is local only, yet these name it: {offenders:#?}"
    );
}
