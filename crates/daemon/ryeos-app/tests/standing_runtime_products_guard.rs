//! A launch's standing runtime realization is computed beside the root's
//! product selections and recorded before either is committed into the
//! effective definition digest. A caller that admits root selections without
//! also admitting the standing realization would launch a bundle runtime whose
//! slots were never judged. This guard pins, by function name, that every
//! function in production text that calls `admit_root_product_selections(`
//! also calls `admit_standing_runtime_products(` and does so first.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const SELECTIONS: &str = "admit_root_product_selections(";
const STANDING: &str = "admit_standing_runtime_products(";

/// The functions that admit root selections today. The guard fails if one
/// disappears, so it cannot pass by finding no caller.
const KNOWN_CALLERS: &[&str] = &[
    "capture_and_finalize_fresh_effective_program_once",
    "finalize_direct_effective_program",
    "prepare_managed_launch_authority_in_mode",
    "run_existing_recovered_thread",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root above crates/daemon/ryeos-app")
        .to_path_buf()
}

fn production_sources(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if kind.is_dir() {
            if matches!(
                name.as_str(),
                "tests" | "target" | "benches" | "examples" | "test_support"
            ) {
                continue;
            }
            production_sources(&path, out);
        } else if kind.is_file()
            && path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path);
        }
    }
}

/// `(function name, body text)` for every `fn` item with a body. The body runs
/// from the first `{` after the name to its matching `}`.
fn function_bodies(text: &str) -> Vec<(String, String)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut search = 0;
    while let Some(found) = text[search..].find("fn ") {
        let start = search + found;
        search = start + 3;
        let boundary =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        if !boundary {
            continue;
        }
        let name: String = text[start + 3..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            continue;
        }
        let after_name = start + 3 + name.len();
        let Some(open) = text[after_name..].find(['{', ';']) else {
            continue;
        };
        let open = after_name + open;
        if bytes[open] == b';' {
            continue;
        }
        let mut depth = 0usize;
        let mut end = None;
        for (index, byte) in bytes[open..].iter().enumerate() {
            match byte {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + index + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(end) = end {
            out.push((name, text[open..end].to_owned()));
        }
    }
    out
}

#[test]
fn every_function_admitting_root_selections_also_admits_the_standing_runtime_products_first() {
    let root = workspace_root();
    let mut files = Vec::new();
    production_sources(&root.join("crates"), &mut files);
    assert!(files.len() > 300, "the sweep found {} files", files.len());

    let mut callers = Vec::new();
    for file in &files {
        let relative = file
            .strip_prefix(&root)
            .expect("source under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let production = rust_source_text::production_text(&relative, &text);
        if !production.contains(SELECTIONS) {
            continue;
        }
        for (name, body) in function_bodies(&production) {
            let Some(selections_at) = body.find(SELECTIONS) else {
                continue;
            };
            match body.find(STANDING) {
                None => panic!(
                    "{relative}: `{name}` calls admit_root_product_selections without admit_standing_runtime_products"
                ),
                Some(standing_at) => assert!(
                    standing_at < selections_at,
                    "{relative}: `{name}` admits the standing runtime products after the root selections"
                ),
            }
            callers.push(name);
        }
    }
    callers.sort();
    callers.dedup();
    for known in KNOWN_CALLERS {
        assert!(
            callers.iter().any(|name| name == known),
            "the guard no longer finds `{known}`; found {callers:?}"
        );
    }
}

/// The standing record is realized inside the one admission every fresh
/// launch reaches next, because the realized set cannot exist before the
/// product selections are committed. This guard pins, by function name, that
/// each fresh caller reaches that admission and that the admission seals the
/// standing slots through the same seal functions, and that a recovering
/// caller re-proves them.
const FRESH_REALIZERS: &[(&str, &str, &[&str])] = &[
    (
        "crates/engine/ryeos-executor/src/execution/runner.rs",
        "finalize_direct_effective_program",
        &["admit_external_realizations_in_publication("],
    ),
    (
        "crates/engine/ryeos-executor/src/execution/effective_program_projection.rs",
        "capture_and_finalize_fresh_effective_program_once",
        &["admit_external_realizations("],
    ),
    (
        "crates/engine/ryeos-executor/src/execution/launch.rs",
        "prepare_managed_launch_authority_in_mode",
        &["recover_external_realizations("],
    ),
];

fn body_of(root: &Path, relative: &str, function: &str) -> String {
    let text = std::fs::read_to_string(root.join(relative)).expect("source readable");
    let production = rust_source_text::production_text(relative, &text);
    function_bodies(&production)
        .into_iter()
        .find(|(name, _)| name == function)
        .unwrap_or_else(|| panic!("{relative}: `{function}` not found"))
        .1
}

#[test]
fn standing_slots_are_sealed_by_the_admission_every_fresh_launch_reaches() {
    let root = workspace_root();
    for (relative, function, required) in FRESH_REALIZERS {
        let body = body_of(&root, relative, function);
        for call in *required {
            assert!(
                body.contains(call),
                "{relative}: `{function}` no longer calls {call}"
            );
        }
        let standing_at = body
            .find(STANDING)
            .unwrap_or_else(|| panic!("{relative}: `{function}` lacks {STANDING}"));
        let realized_at = body.find(required[0]).expect("checked above");
        assert!(
            standing_at < realized_at,
            "{relative}: `{function}` realizes before the standing products are admitted"
        );
    }

    let admission = "crates/daemon/ryeos-app/src/external_content_admission.rs";
    let entry = body_of(
        &root,
        admission,
        "admit_external_realizations_in_publication",
    );
    assert!(
        entry.contains("standing_slots(") && entry.contains("&standing"),
        "the realization admission no longer reads the standing slots"
    );
    let sealing = body_of(&root, admission, "admit_declarations_in_publication");
    for needle in [
        "SealAuthority::StandingProfile(",
        "seal_pinned_content_realization(",
        "seal_pinned_large_realization(",
    ] {
        assert!(sealing.contains(needle), "the standing loop lost {needle}");
    }
    let recovery = body_of(&root, admission, "recover_external_realizations");
    assert!(
        recovery.contains("standing_slots("),
        "recovery no longer checks the standing slots"
    );
}
