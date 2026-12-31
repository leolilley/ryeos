//! A person's launch resolves through that person's engine.
//!
//! A person's own bundles join that person's launches only, so every place
//! that builds a `DispatchRequest` for a launch has to take its engine from
//! the project context (`resolve_project_context` hands back the person's
//! engine), never from the node's own. This guard reads the non-test source of
//! every crate that launches, lists each file that builds a `DispatchRequest`,
//! and requires it to be classified here: a launch entry that uses the
//! context's `request_engine` and nowhere names the node engine as the
//! request's, a node-wide act that is not any person's launch, a nested run
//! that keeps its parent's engine, or the definition itself. A new site fails
//! until it is classified.

use std::path::{Path, PathBuf};

const ROOTS: &[&str] = &[
    "crates/engine/ryeos-executor/src",
    "crates/daemon/ryeos-app/src",
    "crates/daemon/ryeos-api/src",
    "crates/daemon/ryeos-ui/src",
    "crates/bin/daemon/src",
];

/// Launch entries: the person's engine through the project context.
const PERSON_LAUNCH: &[&str] = &[
    "crates/bin/daemon/src/scheduler_impl.rs",
    "crates/daemon/ryeos-api/src/routes/launch.rs",
    "crates/daemon/ryeos-api/src/routes/invokers/dispatch_invocation.rs",
    "crates/daemon/ryeos-api/src/routes/response_modes/execute_mode.rs",
    "crates/daemon/ryeos-ui/src/handlers/ui_invocations_dispatch.rs",
];

/// Node-wide acts: bundle smoke and release run on the node's bundles, as no
/// person's launch.
const NODE_WIDE: &[&str] = &[
    "crates/daemon/ryeos-api/src/handlers/bundle_smoke.rs",
    "crates/daemon/ryeos-api/src/handlers/bundle_release.rs",
    "crates/daemon/ryeos-api/src/handlers/bundle_release_execution.rs",
];

/// Nested runs keep the engine of the run that started them, and the
/// definition itself (the subprocess path builds none in production code).
const NESTED_OR_DEFINITION: &[&str] = &[
    "crates/engine/ryeos-executor/src/dispatch.rs",
    "crates/engine/ryeos-executor/src/execution/runtime_dispatch.rs",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("the repository root above crates/engine/ryeos-executor")
        .to_path_buf()
}

fn production_source(text: &str) -> &str {
    // The test module, not a single `#[cfg(test)]` item earlier in the file.
    let module = ["\n#[cfg(test)]\nmod ", "\n#[cfg(test)]\n#[allow"]
        .iter()
        .filter_map(|marker| text.find(marker))
        .min();
    match module {
        Some(at) => &text[..at],
        None => text,
    }
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn builders(root: &Path) -> Vec<(String, String)> {
    let mut files = Vec::new();
    for dir in ROOTS {
        rust_files(&root.join(dir), &mut files);
    }
    let mut found = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if relative.ends_with("/tests.rs") || relative.contains("/tests/") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let production = production_source(&text);
        if production.contains("DispatchRequest {") {
            found.push((relative, production.to_owned()));
        }
    }
    found.sort();
    found
}

fn problems(found: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (file, source) in found {
        let name = file.as_str();
        if NODE_WIDE.contains(&name) || NESTED_OR_DEFINITION.contains(&name) {
            continue;
        }
        if !PERSON_LAUNCH.contains(&name) {
            out.push(format!(
                "{file}: builds a DispatchRequest and is not classified"
            ));
            continue;
        }
        if !source.contains("request_engine") {
            out.push(format!(
                "{file}: a launch entry that never uses the context's request_engine"
            ));
        }
        for node_engine in [
            "Arc::clone(&state.engine)",
            "state.engine.clone()",
            "Arc::clone(&ctx.state.engine)",
        ] {
            if source.contains(node_engine) {
                out.push(format!(
                    "{file}: hands the node's engine to a launch ({node_engine})"
                ));
            }
        }
    }
    out
}

#[test]
fn every_launch_resolves_through_the_persons_engine() {
    let root = repo_root();
    let found = builders(&root);
    for listed in PERSON_LAUNCH
        .iter()
        .chain(NODE_WIDE)
        .chain(NESTED_OR_DEFINITION)
    {
        assert!(
            found.iter().any(|(file, _)| file == listed),
            "{listed} no longer builds a DispatchRequest: remove it from the classification"
        );
    }
    let problems = problems(&found);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn an_unclassified_launch_site_fails() {
    let found = vec![(
        "crates/daemon/ryeos-api/src/routes/new_launch.rs".to_owned(),
        "let r = DispatchRequest { x };".to_owned(),
    )];
    assert_eq!(problems(&found).len(), 1);
}

#[test]
fn a_launch_that_hands_over_the_node_engine_fails() {
    let found = vec![(
        PERSON_LAUNCH[1].to_owned(),
        "let e = request_engine; let n = Arc::clone(&state.engine); DispatchRequest {".to_owned(),
    )];
    assert_eq!(problems(&found).len(), 1);
}
