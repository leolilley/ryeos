// No shipped Surface or view binding passes a path-like parameter to a
// service or tool except as the session's own project marker, and none lets
// the renderer vary one. A session reaches an item only through a signed
// binding, so this keeps the host-path arguments of tools that take a path
// out of every session's reach. The sweep reads the bindings that ship; it
// carries no list of tools.

use std::path::{Path, PathBuf};

const PATH_LIKE_KEYS: &[&str] = &["project_path", "source", "registry_roots", "registry_root"];

fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            yaml_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "yaml") {
            out.push(path);
        }
    }
}

/// Walk `value`; inside any `params` or `args` mapping, a path-like key must
/// carry the session's own project marker. `problems` collects what is not.
fn scan_path_params(
    value: &serde_yaml::Value,
    in_params: bool,
    file: &Path,
    problems: &mut Vec<String>,
) {
    match value {
        serde_yaml::Value::Mapping(map) => {
            for (key, child) in map {
                let key = key.as_str().unwrap_or_default();
                if in_params && PATH_LIKE_KEYS.contains(&key) {
                    let marker = child
                        .as_str()
                        .is_some_and(|text| text.starts_with("@session:project_root"));
                    if !marker {
                        problems.push(format!(
                            "{}: `{key}` is passed as {child:?}, not the session's project marker",
                            file.display()
                        ));
                    }
                }
                if key == "dynamic_parameters"
                    && let Some(list) = child.as_sequence()
                {
                    for name in list.iter().filter_map(|name| name.as_str()) {
                        if PATH_LIKE_KEYS.contains(&name) {
                            problems.push(format!(
                                "{}: `{name}` is a dynamic parameter the renderer may vary",
                                file.display()
                            ));
                        }
                    }
                }
                scan_path_params(
                    child,
                    in_params || key == "params" || key == "args",
                    file,
                    problems,
                );
            }
        }
        serde_yaml::Value::Sequence(items) => {
            for item in items {
                scan_path_params(item, in_params, file, problems);
            }
        }
        _ => {}
    }
}

#[test]
fn a_scanned_binding_with_a_free_path_parameter_is_caught() {
    let bad: serde_yaml::Value = serde_yaml::from_str(
        "sources:\n  default:\n    ref: tool:ryeos/core/fetch\n    params:\n      project_path: /etc\n      item_ref: x\n    dynamic_parameters: [project_path]\n",
    )
    .unwrap();
    let mut problems = Vec::new();
    scan_path_params(&bad, false, Path::new("bad.yaml"), &mut problems);
    assert_eq!(problems.len(), 2, "{problems:?}");

    let good: serde_yaml::Value = serde_yaml::from_str(
        "sources:\n  default:\n    ref: service:ui/ryeos-ui/files/read\n    params:\n      root: project\n      project_path: \"@session:project_root\"\n    dynamic_parameters: [root, path]\n",
    )
    .unwrap();
    let mut problems = Vec::new();
    scan_path_params(&good, false, Path::new("good.yaml"), &mut problems);
    assert!(problems.is_empty(), "{problems:?}");
}

#[test]
fn no_shipped_binding_passes_a_free_path_parameter() {
    let bundles = ryeos_engine::test_support::workspace_root().join("bundles");
    let mut files = Vec::new();
    for bundle in std::fs::read_dir(&bundles).unwrap() {
        let ai = bundle.unwrap().path().join(".ryeos");
        yaml_files(&ai.join("surfaces"), &mut files);
        yaml_files(&ai.join("views"), &mut files);
    }
    assert!(
        files.len() > 10,
        "the sweep found too few bindings: {} files",
        files.len()
    );
    let mut seen_marker = false;
    let mut problems = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        seen_marker |= text.contains("@session:project_root");
        let parsed: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
        scan_path_params(&parsed, false, file, &mut problems);
    }
    assert!(
        seen_marker,
        "the sweep did not see the shipped project marker"
    );
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
