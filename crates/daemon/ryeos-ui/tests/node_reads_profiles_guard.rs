//! The Node Surface's Workers and Secrets tabs read the vault's names and the
//! credential profiles. Those reads bind only where the node's seat-read policy
//! names them, so every shipped init profile names both, bare: the entry is a
//! disclosure gate, and each service's own class still judges the seat. Project
//! space never binds either.

fn yaml(path: &std::path::Path) -> serde_yaml::Value {
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

const READS: [&str; 2] = ["service:vault/list", "service:credential-profiles/list"];

#[test]
fn every_shipped_profile_names_both_node_reads_bare() {
    let dir =
        ryeos_engine::test_support::workspace_root().join("bundles/.ryeos/node/init/profiles");
    let mut profiles: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .collect();
    profiles.sort();
    assert_eq!(profiles.len(), 16, "the shipped profiles: {profiles:?}");
    for path in profiles {
        let doc = yaml(&path);
        let reads = doc["policies"]["read_disclosure"]["reads"]
            .as_sequence()
            .unwrap_or_else(|| panic!("{} has seat reads", path.display()));
        for target in READS {
            let entries: Vec<_> = reads
                .iter()
                .filter(|entry| entry["target"].as_str() == Some(target))
                .collect();
            assert_eq!(entries.len(), 1, "{} names {target} once", path.display());
            let entry = entries[0].as_mapping().unwrap();
            assert_eq!(
                entry.len(),
                1,
                "{}: {target} is bare (no keep, pin or deny): {entry:?}",
                path.display()
            );
        }
        // A browser seat holds only what the session ceiling lists: each read's
        // exact capability is there, or the binding compile leaves the source
        // out of every real seat.
        let session_scopes: Vec<&str> = doc["policies"]["ui_browser_sessions"]["session_scopes"]
            .as_sequence()
            .unwrap_or_else(|| panic!("{} has session_scopes", path.display()))
            .iter()
            .map(|scope| scope.as_str().unwrap())
            .collect();
        for target in READS {
            let capability = format!("ryeos.execute.{}", target.replace(':', "."));
            assert_eq!(
                session_scopes
                    .iter()
                    .filter(|scope| **scope == capability)
                    .count(),
                1,
                "{} lists {capability} once in its browser-session ceiling",
                path.display()
            );
        }
    }
}

#[test]
fn project_space_never_binds_the_node_reads() {
    let path = ryeos_engine::test_support::workspace_root()
        .join("bundles/ryeos-ui/.ryeos/config/ryeos/ui/project-authoring.yaml");
    let doc = yaml(&path);
    let sources: Vec<&str> = doc["sources"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|source| source.as_str().unwrap())
        .collect();
    for read in READS {
        let capability = format!("ryeos.execute.{}", read.replace(':', "."));
        assert!(
            !sources.contains(&capability.as_str()),
            "project-authored items may not bind {capability}"
        );
    }
}
