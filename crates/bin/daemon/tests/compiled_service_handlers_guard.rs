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

// proof only: selects the routed test
