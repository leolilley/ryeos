//! Every shipped service item's `disclosure` block parses.
//!
//! The executor parses the block on each call by a caller that is not an
//! operator and refuses the call when it is malformed, so a block that does
//! not parse makes the service unusable for every such caller. A service
//! answered only to an operator would not show it.

use std::path::{Path, PathBuf};

use ryeos_node_runtime::disclosure::ServiceDisclosure;

fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            yaml_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "yaml") {
            out.push(path);
        }
    }
}

#[test]
fn every_shipped_service_disclosure_block_parses() {
    let bundles = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
    let mut services = Vec::new();
    for bundle in std::fs::read_dir(&bundles).expect("bundles dir").flatten() {
        yaml_files(&bundle.path().join(".ryeos/services"), &mut services);
    }
    assert!(!services.is_empty(), "no shipped service items were found");
    let mut refused = Vec::new();
    for path in &services {
        let text = std::fs::read_to_string(path).expect("read service item");
        let item: serde_json::Value = serde_yaml::from_str(&text).expect("service item is yaml");
        let Some(block) = item.get("disclosure") else {
            continue;
        };
        if let Err(error) = ServiceDisclosure::parse(block) {
            refused.push(format!("{}: {error:#}", path.display()));
        }
    }
    assert!(
        refused.is_empty(),
        "service items whose disclosure block does not parse:\n{}",
        refused.join("\n")
    );
}
