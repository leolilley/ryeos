//! A person's own signed request is the only thing that carries a fresh act,
//! and it carries it into one place: the in-process service step of the item
//! the request names. These pins keep the fact where it is set and where it is
//! taken back, and keep it out of the subprocess and method paths.

use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("workspace root")
}

fn product_sources(directory: &Path, out: &mut Vec<(String, String)>, root: &Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "target" || name == "tests" || name.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            product_sources(&path, out, root);
        } else if path.extension().is_some_and(|ext| ext == "rs") && !name.ends_with("_tests.rs") {
            let text = std::fs::read_to_string(&path).expect("source");
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            out.push((relative, text));
        }
    }
}

fn sources() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut out = Vec::new();
    product_sources(&root.join("crates"), &mut out, &root);
    out
}

/// The source files (not test files) that hold `needle`.
fn files_with(sources: &[(String, String)], needle: &str) -> Vec<String> {
    let mut files: Vec<String> = sources
        .iter()
        .filter(|(_, text)| text.contains(needle))
        .map(|(path, _)| path.clone())
        .collect();
    files.sort();
    files
}

#[test]
fn only_an_entry_that_authenticated_the_request_sets_a_fresh_act() {
    let found = files_with(&sources(), ".with_fresh_act(");
    assert_eq!(
        found,
        [
            "crates/bin/daemon/src/main.rs",
            "crates/daemon/ryeos-api/src/routes/invocation.rs",
            // The test fixture that leaves a context as the service gate does.
            "crates/daemon/ryeos-api/src/test_support/gated.rs",
            "crates/daemon/ryeos-ui/src/handlers/ui_invocations_dispatch.rs",
        ],
        "a new caller of `with_fresh_act` makes a call the person's own act"
    );
}

#[test]
fn the_requests_act_is_held_and_taken_back_in_one_place_each() {
    let sources = sources();
    assert_eq!(
        files_with(&sources, ".holding_root_fresh_act("),
        ["crates/daemon/ryeos-api/src/routes/response_modes/execute_mode.rs"]
    );
    assert_eq!(
        files_with(&sources, ".take_request_act("),
        ["crates/engine/ryeos-executor/src/dispatch.rs"]
    );
    assert_eq!(
        files_with(&sources, ".with_root_service_act("),
        ["crates/engine/ryeos-executor/src/dispatch.rs"]
    );
}

#[test]
fn the_root_service_step_is_the_only_one_given_the_act() {
    let root = workspace_root();
    let text = std::fs::read_to_string(root.join("crates/engine/ryeos-executor/src/dispatch.rs"))
        .expect("dispatch.rs");
    assert_eq!(text.matches(".with_root_service_act(").count(), 1);
    // The act is given only for the first hop, to a service terminator, and
    // never to a callback child.
    let given = text.find(".with_root_service_act(").unwrap();
    let guard = &text[given.saturating_sub(700)..given];
    for needle in [
        "hops == 1",
        "parent_execution_context.is_none()",
        "pre_minted_thread_id.is_none()",
        "InProcessRegistryKind::Services",
    ] {
        assert!(
            guard.contains(needle),
            "the grant no longer checks {needle}"
        );
    }
    // The paths that carry a run's or a method's authority never see the act:
    // outside `dispatch.rs`, no executor source names it, and the method
    // dispatch in `dispatch.rs` does not either.
    let sources = sources();
    let executor: Vec<String> = files_with(&sources, "root_fresh_act")
        .into_iter()
        .chain(files_with(&sources, "root_service_act"))
        .filter(|path| path.starts_with("crates/engine/"))
        .collect();
    assert!(
        executor
            .iter()
            .all(|path| path == "crates/engine/ryeos-executor/src/dispatch.rs"),
        "an executor source other than the dispatch loop reads the act: {executor:?}"
    );
    let start = text.find("fn dispatch_method(").expect("dispatch_method");
    let rest = &text[start..];
    let end = rest[1..]
        .find("\nasync fn ")
        .or_else(|| rest[1..].find("\nfn "))
        .unwrap_or(rest.len() - 1);
    assert!(
        !rest[..end].contains("root_fresh_act") && !rest[..end].contains("root_service_act"),
        "dispatch_method reads the request's act"
    );
}

/// The argument text of each `service_gate::judge(` call in `text`.
fn judge_calls(text: &str) -> Vec<String> {
    let mut calls = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("service_gate::judge(") {
        let after = &rest[at + "service_gate::judge(".len()..];
        let mut depth = 1usize;
        let mut end = after.len();
        for (index, ch) in after.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = index;
                        break;
                    }
                }
                _ => {}
            }
        }
        calls.push(after[..end].to_owned());
        rest = &after[end..];
    }
    calls
}

#[test]
fn every_executor_judge_call_passes_the_one_fresh_act_read_from_the_context() {
    let sources = sources();
    let mut seen = 0usize;
    for (path, text) in sources
        .iter()
        .filter(|(path, _)| path.starts_with("crates/engine/ryeos-executor/src/"))
    {
        for call in judge_calls(text) {
            seen += 1;
            let arguments: Vec<&str> = call.split(',').map(str::trim).collect();
            assert!(
                arguments.contains(&"fresh_act"),
                "{path}: a `judge` call does not pass `fresh_act`: {call}"
            );
            assert!(
                !arguments
                    .iter()
                    .any(|argument| matches!(*argument, "true" | "false")),
                "{path}: a `judge` call passes a literal: {call}"
            );
            // The value is bound once, from the call's own context, in the same
            // file: a later `let fresh_act = true;` cannot shadow it.
            assert_eq!(
                text.matches("let fresh_act").count(),
                1,
                "{path}: `fresh_act` is bound more than once"
            );
            // The value is bound from the call's own context, in the same file.
            assert!(
                text.contains("let fresh_act = local_handler_context")
                    && text.contains("context.is_fresh_act()"),
                "{path}: `fresh_act` is not read from the context's own fact"
            );
        }
    }
    assert!(
        seen >= 1,
        "no executor `judge` call found: the pin is stale"
    );
}

#[test]
fn a_judge_call_that_passes_a_literal_is_found() {
    let calls = judge_calls("crate::service_gate::judge(&a, ctx, r, &terms, true, &acts)?;");
    assert_eq!(calls.len(), 1);
    let arguments: Vec<&str> = calls[0].split(',').map(str::trim).collect();
    assert!(arguments.contains(&"true") && !arguments.contains(&"fresh_act"));
}
