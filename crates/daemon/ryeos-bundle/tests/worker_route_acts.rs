//! Every shipped worker execution item signs one word for each route of its
//! route set, and the shipped profiles it can run under select exactly those
//! routes. A profile edit that adds a route to a set, or an item edit that
//! drops one, fails here naming the item and the route, before any node
//! sees it. The session start runs the same check against the admitted
//! profile.

use std::path::{Path, PathBuf};

use serde_json::Value;

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn yaml(path: &Path) -> Value {
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn yaml_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(namespaces) = std::fs::read_dir(dir) else {
        return files;
    };
    for namespace in namespaces {
        let namespace = namespace.unwrap().path();
        if !namespace.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&namespace).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "yaml") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// A bundle's workers: each one's ref and the profile its source names.
fn workers(bundle: &Path) -> Vec<(String, PathBuf, Value)> {
    let mut workers = Vec::new();
    for path in yaml_files(&bundle.join(".ryeos/workers")) {
        let item = yaml(&path);
        let (Some(root), Some(entry)) = (
            item["source"]["root"].as_str(),
            item["source"]["entry"].as_str(),
        ) else {
            continue;
        };
        // Only a structured-session worker has a protocol profile.
        if !entry.ends_with(".profile.json") {
            continue;
        }
        let namespace = path.parent().unwrap();
        let profile = namespace.join(root).join(entry);
        let worker_ref = format!(
            "worker:{}/{}",
            namespace.file_name().unwrap().to_string_lossy(),
            path.file_stem().unwrap().to_string_lossy()
        );
        let value: Value = serde_json::from_str(&std::fs::read_to_string(&profile).unwrap())
            .unwrap_or_else(|error| panic!("{}: {error}", profile.display()));
        workers.push((worker_ref, profile, value));
    }
    workers
}

#[test]
fn every_shipped_item_names_the_act_of_each_route_its_profiles_select() {
    let mut checked = 0;
    for bundle in std::fs::read_dir(workspace().join("bundles")).unwrap() {
        let bundle = bundle.unwrap().path();
        let workers = workers(&bundle);
        for path in yaml_files(&bundle.join(".ryeos/worker-executions")) {
            let item = yaml(&path);
            let config = &item["config"];
            let route_set = config["route_set"].as_str().unwrap();
            let acts = ryeos_engine::route_acts::parse_route_acts(&config["route_acts"])
                .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
            // An item that names no worker runs under any worker of its
            // bundle that selects its route set.
            let candidates: Vec<_> = match config["worker_ref"].as_str() {
                Some(named) => workers.iter().filter(|w| w.0 == named).collect(),
                None => workers
                    .iter()
                    .filter(|w| w.2["route_sets"].get(route_set).is_some())
                    .collect(),
            };
            assert!(
                !candidates.is_empty(),
                "{} runs under no shipped profile",
                path.display()
            );
            for (_, profile, contract) in candidates {
                ryeos_engine::route_acts::check_route_acts_against_profile(
                    contract, route_set, &acts,
                )
                .unwrap_or_else(|error| {
                    panic!(
                        "{} against {}: {error:#}",
                        path.display(),
                        profile.display()
                    )
                });
                checked += 1;
            }
        }
    }
    assert!(
        checked >= 12,
        "only {checked} item and profile pairs checked"
    );
}
