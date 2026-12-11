// Every production write of the process dumpable flag (`PR_SET_DUMPABLE`) is
// listed here by file, enclosing function and the value written. The daemon
// clears its flag at start and must stay non-dumpable; a write of 1 anywhere
// else would reopen its memory to same-account processes. The only writes of
// 1 are in the private source owner, a separately exec'd binary that restores
// the flag for its identity-mapping writes and clears it again before it
// imports any source. A new, vanished or changed write fails here, and so
// does any write of 1 outside that function. The scan covers the production
// text of every Rust file under `crates/` (test directories and
// `#[cfg(test)]` items excluded).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const FLAG: &str = "PR_SET_DUMPABLE";

/// The one function allowed to write 1, in the separately exec'd owner.
const OWNER_FILE: &str = "crates/kernel/lillux/src/sandbox.rs";
const OWNER_FUNCTION: &str = "enter_private_source_filesystem";

/// The public entry that reaches the owner function, and the only production
/// function allowed to call it: the `main` of the occurrence-owner binary.
const ENTRY: &str = "enter_linux_private_source_filesystem";
const ENTRY_DEFINITION_FILE: &str = "crates/kernel/lillux/src/sandbox.rs";
const ENTRY_CALLER: (&str, &str) = (
    "crates/tools/external-guest-occurrence-owner/src/main.rs",
    "run",
);

/// (repository-relative file, enclosing function, value written) of every
/// allowed write.
const ALLOWED: &[(&str, &str, &str)] = &[
    (OWNER_FILE, OWNER_FUNCTION, "1"),
    (OWNER_FILE, OWNER_FUNCTION, "0"),
    (
        "crates/kernel/lillux/src/process_control/dumpable.rs",
        "make_current_process_non_dumpable",
        "0",
    ),
];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read crate directory") {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name == "target" || name == "tests" || name == "benches" {
                continue;
            }
            rust_files(&path, out);
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// The name of the last `fn` declared before `offset`.
fn enclosing_function(text: &str, offset: usize) -> String {
    let before = &text[..offset];
    let Some(at) = before.rfind("fn ") else {
        return String::from("<no function>");
    };
    before[at + 3..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// (file, function, value) of every `PR_SET_DUMPABLE` use in `production`.
/// The value is the argument after the flag name, as written.
fn writes_in(relative: &str, production: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (offset, _) in production.match_indices(FLAG) {
        let after = &production[offset + FLAG.len()..];
        let value = after
            .trim_start()
            .strip_prefix(',')
            .map(|rest| rest.split(',').next().unwrap_or("").trim().to_owned())
            .unwrap_or_else(|| "<unreadable>".to_owned());
        out.push((
            relative.to_owned(),
            enclosing_function(production, offset),
            value,
        ));
    }
    out
}

fn found_writes(root: &Path) -> Vec<(String, String, String)> {
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("read source");
        if !source.contains(FLAG) {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let production = rust_source_text::production_text(&relative, &source);
        found.extend(writes_in(&relative, &production));
    }
    found
}

/// What differs between `found` and the allowed list, and any write of 1
/// outside the private source owner.
fn problems(found: &[(String, String, String)]) -> Vec<String> {
    let allowed: BTreeSet<(String, String, String)> = ALLOWED
        .iter()
        .map(|(file, function, value)| (file.to_string(), function.to_string(), value.to_string()))
        .collect();
    let found_set: BTreeSet<(String, String, String)> = found.iter().cloned().collect();
    let mut out = Vec::new();
    for (file, function, value) in found {
        if value != "0" && !(file == OWNER_FILE && function == OWNER_FUNCTION) {
            out.push(format!(
                "{file}: {function} writes {value} to the dumpable flag outside {OWNER_FUNCTION}"
            ));
        }
    }
    for item in found_set.difference(&allowed) {
        out.push(format!("new write not listed: {item:?}"));
    }
    for item in allowed.difference(&found_set) {
        out.push(format!("listed write no longer present: {item:?}"));
    }
    if found.len() != found_set.len() {
        out.push("a listed write occurs more than once".to_owned());
    }
    out
}

#[test]
fn every_production_write_of_the_dumpable_flag_is_listed() {
    let reported = problems(&found_writes(&repository_root()));
    assert!(
        reported.is_empty(),
        "dumpable flag writes changed: {reported:#?}"
    );
}

#[test]
fn a_planted_write_of_one_is_caught() {
    let planted =
        "fn reopen() {\n    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };\n}\n";
    let mut found = writes_in("crates/daemon/ryeos-node/src/planted.rs", planted);
    assert_eq!(
        found,
        vec![(
            "crates/daemon/ryeos-node/src/planted.rs".to_owned(),
            "reopen".to_owned(),
            "1".to_owned()
        )]
    );
    let reported = problems(&found);
    assert!(
        reported
            .iter()
            .any(|p| p.contains("reopen writes 1 to the dumpable flag outside")),
        "{reported:?}"
    );

    // A planted write of 0 is not a write of 1, but is still an unlisted
    // write, and a vanished listed write is reported too.
    found = writes_in(
        "crates/daemon/ryeos-node/src/planted.rs",
        "fn quiet() { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0); }\n",
    );
    let reported = problems(&found);
    assert!(
        reported
            .iter()
            .any(|p| p.starts_with("new write not listed"))
    );
    assert!(
        reported
            .iter()
            .any(|p| p.starts_with("listed write no longer present"))
    );
}

/// (file, function) of every production call of the entry outside the file
/// that defines it.
fn entry_calls_in(relative: &str, production: &str) -> Vec<(String, String)> {
    if relative == ENTRY_DEFINITION_FILE {
        return Vec::new();
    }
    production
        .match_indices(&format!("{ENTRY}("))
        .map(|(offset, _)| (relative.to_owned(), enclosing_function(production, offset)))
        .collect()
}

fn entry_call_problems(found: &[(String, String)]) -> Vec<String> {
    let allowed = (ENTRY_CALLER.0.to_owned(), ENTRY_CALLER.1.to_owned());
    let mut out = Vec::new();
    for call in found {
        if *call != allowed {
            out.push(format!("unlisted caller of {ENTRY}: {call:?}"));
        }
    }
    if found.iter().filter(|call| **call == allowed).count() != 1 {
        out.push(format!(
            "{ENTRY} must have exactly one production caller: {allowed:?}"
        ));
    }
    out
}

#[test]
fn the_dumpable_window_has_exactly_one_production_caller() {
    let root = repository_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("read source");
        if !source.contains(ENTRY) {
            continue;
        }
        let relative = path
            .strip_prefix(&root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let production = rust_source_text::production_text(&relative, &source);
        found.extend(entry_calls_in(&relative, &production));
    }
    let reported = entry_call_problems(&found);
    assert!(reported.is_empty(), "{reported:#?}");
}

#[test]
fn a_planted_second_caller_or_a_vanished_caller_is_caught() {
    let planted = "fn sneak() { lillux::sandbox::enter_linux_private_source_filesystem(l); }\n";
    let mut found = entry_calls_in("crates/daemon/ryeos-node/src/planted.rs", planted);
    assert_eq!(found.len(), 1);
    found.push((ENTRY_CALLER.0.to_owned(), ENTRY_CALLER.1.to_owned()));
    let reported = entry_call_problems(&found);
    assert!(
        reported.iter().any(|p| p.contains("unlisted caller")),
        "{reported:?}"
    );

    let same_file_other_function = entry_calls_in(
        ENTRY_CALLER.0,
        "fn other() { lillux::sandbox::enter_linux_private_source_filesystem(l); }\n",
    );
    assert!(!entry_call_problems(&same_file_other_function).is_empty());
    assert!(!entry_call_problems(&[]).is_empty());
}
