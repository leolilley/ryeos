//! Every shipped directive's authored hook actions parse through the same
//! parser a launch uses, so no shipped directive can fail at launch on its own
//! data.

use std::fs;
use std::path::{Path, PathBuf};

fn bundles_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles")
}

fn directive_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.map(|entry| entry.expect("read directory entry")) {
        let path = entry.path();
        if path.is_dir() {
            directive_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "md") {
            out.push(path);
        }
    }
}

/// The YAML front matter between the first two `---` lines, after the signed
/// envelope line.
fn front_matter(content: &str) -> Option<&str> {
    let rest = content
        .strip_prefix("<!-- ryeos:signed:")
        .and_then(|rest| rest.split_once('\n').map(|(_, rest)| rest))
        .unwrap_or(content);
    let rest = rest.trim_start().strip_prefix("---")?;
    rest.split_once("\n---").map(|(yaml, _)| yaml)
}

fn authored_hook_actions(yaml: &str) -> Vec<(String, serde_json::Value)> {
    let document: serde_yaml::Value = serde_yaml::from_str(yaml).expect("front matter is YAML");
    let hooks = match document.get("hooks").and_then(|hooks| hooks.as_sequence()) {
        Some(hooks) => hooks.clone(),
        None => return Vec::new(),
    };
    hooks
        .iter()
        .map(|hook| {
            let id = hook
                .get("id")
                .and_then(|id| id.as_str())
                .unwrap_or("<no id>")
                .to_string();
            let action = hook.get("action").expect("a hook declares an action");
            (id, serde_json::to_value(action).expect("action is JSON"))
        })
        .collect()
}

#[test]
fn every_shipped_directive_hook_action_parses_the_way_launch_parses_it() {
    let mut files = Vec::new();
    for bundle in fs::read_dir(bundles_root()).expect("bundles directory") {
        let bundle = bundle.expect("bundle entry").path();
        directive_files(&bundle.join(".ryeos/directives"), &mut files);
    }
    assert!(!files.is_empty(), "no shipped directive was found");
    let mut checked = 0;
    let mut failures = Vec::new();
    for file in &files {
        let content = fs::read_to_string(file).expect("read directive");
        let Some(yaml) = front_matter(&content) else {
            continue;
        };
        for (id, action) in authored_hook_actions(yaml) {
            checked += 1;
            if let Err(error) = ryeos_runtime::callback::parse_hook_action(action) {
                failures.push(format!("{} hook `{id}`: {error}", file.display()));
            }
        }
    }
    assert!(
        checked > 0,
        "the shipped continuing_research hook was not found: the walk is broken"
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_check_fails_on_an_action_without_ref_bindings() {
    let action = serde_json::json!({
        "item_id": "directive:ryeos/examples/summarize_continuation",
        "thread": "inline",
        "params": {},
    });
    let error = ryeos_runtime::callback::parse_hook_action(action).unwrap_err();
    assert!(error.contains("ref_bindings"), "{error}");
}
