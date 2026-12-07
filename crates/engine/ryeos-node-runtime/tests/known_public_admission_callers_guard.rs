//! Every production write of a key grant or a principal pin is judged by the
//! known-public admission rule, or is listed here with the reason it admits no
//! principal other than the node's own.
//!
//! A node that trusts an Active publicly known key admits no principal other
//! than its configured operator unless its operator declares it a rehearsal
//! node. Each admission site calls the judgement before it writes. This guard
//! finds every call of the grant writers and of the principal-pin writer in the
//! production text of the workspace's crates, and requires that the function
//! making it called the judgement earlier in its body, or that the function is
//! exempt below. An exemption that no longer writes fails too, so the list
//! cannot go stale.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// What writes a grant or a pin. The names are split so this file is not
/// itself a writer to the guard.
const WRITERS: &[&str] = &[
    concat!("write_authorized_", "key_toml("),
    concat!("create_authorized_", "key_toml("),
    concat!("create_authorized_", "key_toml_for_subject("),
    concat!("reconcile_authorized_", "key_toml_scopes("),
    concat!("reconcile_authorized_", "key_toml_scopes_for_subject("),
    concat!("renew_authorized_", "key_toml("),
    concat!("write_principal_", "pin("),
];

/// The crates that can write a grant or a pin: everything that holds a node
/// identity or runs beside one.
const SWEPT: &[&str] = &[
    "crates/bin",
    "crates/daemon",
    "crates/engine",
    "crates/kernel",
    "crates/state",
    "crates/tools",
];

/// Where the writers are defined.
const DEFINITIONS: &[&str] = &[
    "crates/engine/ryeos-node-runtime/src/identity.rs",
    "crates/engine/ryeos-engine/src/authority/trust/principal_pin.rs",
];

/// (file, function, why it admits no one but the node's own).
const EXEMPT: &[(&str, &str, &str)] = &[
    (
        "crates/bin/daemon/src/bootstrap.rs",
        "write_operator_authorized",
        "writes the configured operator's own grant at daemon bootstrap",
    ),
    (
        "crates/daemon/ryeos-node/src/key_rotation.rs",
        "reissue_operator_grant",
        "re-issues the configured operator's grant to the operator's new key",
    ),
    (
        "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
        "authorization_reset_effect",
        "re-issues the configured operator's grant in the authorization reset",
    ),
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root above crates/engine/ryeos-node-runtime")
        .to_path_buf()
}

fn production_sources(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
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

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The name of the last `fn` declared before `at`, and where it starts.
fn enclosing_fn(text: &str, at: usize) -> Option<(&str, usize)> {
    let before = &text[..at];
    let mut search = before.len();
    while let Some(found) = before[..search].rfind("fn ") {
        search = found;
        if found > 0 && is_name_byte(before.as_bytes()[found - 1]) {
            continue;
        }
        let rest = &before[found + 3..];
        let end = rest
            .bytes()
            .position(|byte| !is_name_byte(byte))
            .unwrap_or(rest.len());
        if end > 0 {
            return Some((&rest[..end], found));
        }
    }
    None
}

/// Whether `text` calls the judgement: a path through
/// `known_public_admission`, or a local function of that name, followed by a
/// call.
fn calls_the_judgement(text: &str) -> bool {
    let marker = "known_public_admission";
    text.match_indices(marker).any(|(at, _)| {
        let mut rest = &text[at + marker.len()..];
        if let Some(path) = rest.strip_prefix("::") {
            let end = path
                .bytes()
                .position(|byte| !is_name_byte(byte))
                .unwrap_or(path.len());
            if end == 0 {
                return false;
            }
            rest = &path[end..];
        }
        rest.trim_start().starts_with('(')
    })
}

/// Each (file, function, judged) write the production `text` of `relative`
/// makes.
fn writes_in(relative: &str, text: &str) -> Vec<(String, String, bool)> {
    let production = rust_source_text::production_text(relative, text);
    let mut found = Vec::new();
    for writer in WRITERS {
        for (at, _) in production.match_indices(writer) {
            if at > 0 && is_name_byte(production.as_bytes()[at - 1]) {
                continue;
            }
            // A definition, not a call.
            if production[..at].trim_end().ends_with("fn") {
                continue;
            }
            let Some((function, start)) = enclosing_fn(&production, at) else {
                found.push((relative.to_owned(), String::new(), false));
                continue;
            };
            let judged = calls_the_judgement(&production[start..at]);
            found.push((relative.to_owned(), function.to_owned(), judged));
        }
    }
    found
}

#[test]
fn every_grant_or_pin_write_is_judged_by_the_known_public_rule_or_exempt() {
    let root = workspace_root();
    let mut files = Vec::new();
    for directory in SWEPT {
        production_sources(&root.join(directory), &mut files);
    }
    assert!(files.len() > 500, "the sweep found {} files", files.len());
    let mut unjudged = Vec::new();
    let mut exempt_seen = Vec::new();
    for file in &files {
        let relative = file
            .strip_prefix(&root)
            .expect("source under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        if DEFINITIONS.contains(&relative.as_str()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        for (file, function, judged) in writes_in(&relative, &text) {
            if judged {
                continue;
            }
            if EXEMPT
                .iter()
                .any(|(f, name, _)| *f == file && *name == function)
            {
                exempt_seen.push((file, function));
                continue;
            }
            unjudged.push(format!("{file}: fn {function}"));
        }
    }
    assert!(
        unjudged.is_empty(),
        "a grant or principal pin is written without the known-public admission judgement; \
         call `known_public_admission::judge_stopped_node` (or, in the daemon, \
         `known_public_admission::refuse_unless_admissible`) before the write, or, if the write \
         admits no principal other than the configured operator or this node, list the \
         function in EXEMPT with the reason:\n{}",
        unjudged.join("\n")
    );
    exempt_seen.sort();
    exempt_seen.dedup();
    let mut listed: Vec<(String, String)> = EXEMPT
        .iter()
        .map(|(file, function, _)| ((*file).to_owned(), (*function).to_owned()))
        .collect();
    listed.sort();
    assert_eq!(
        exempt_seen, listed,
        "an exempt function no longer writes a grant or pin; remove it from EXEMPT"
    );
}

#[test]
fn the_known_public_callers_guard_turns_red_on_an_unjudged_write() {
    let planted = concat!(
        "pub fn admit(dir: &Path) -> Result<()> {\n",
        "    ryeos_node_runtime::identity::create_authorized_",
        "key_toml(dir, fp, key, scopes, label, by, now, terms, node)?;\n",
        "    Ok(())\n}\n",
    );
    assert_eq!(
        writes_in("planted.rs", planted),
        [("planted.rs".to_owned(), "admit".to_owned(), false)]
    );
    let judged = concat!(
        "pub fn admit(state: &AppState, dir: &Path) -> Result<()> {\n",
        "    // the known_public_admission rule\n",
        "    ryeos_app::known_public_admission::refuse_unless_admissible(state, subject)?;\n",
        "    ryeos_node_runtime::identity::create_authorized_",
        "key_toml(dir, fp, key, scopes, label, by, now, terms, node)?;\n",
        "    Ok(())\n}\n",
        "fn local(state: &AppState) -> Result<()> {\n",
        "    refuse_known_public_admission(state, &eligible)?;\n",
        "    ryeos_engine::trust::write_principal_",
        "pin(root, node, &record, digest)?;\n",
        "    Ok(())\n}\n",
    );
    assert_eq!(
        writes_in("judged.rs", judged),
        [
            ("judged.rs".to_owned(), "admit".to_owned(), true),
            ("judged.rs".to_owned(), "local".to_owned(), true),
        ]
    );
    // A comment that names the rule is not a call, and a judgement after the
    // write does not count.
    let late = concat!(
        "fn late(state: &AppState) -> Result<()> {\n",
        "    // known_public_admission is checked below\n",
        "    ryeos_node_runtime::identity::renew_authorized_",
        "key_toml(dir, fp, by, op, terms, node)?;\n",
        "    ryeos_app::known_public_admission::refuse_unless_admissible(state, subject)?;\n",
        "    Ok(())\n}\n",
    );
    assert_eq!(
        writes_in("late.rs", late),
        [("late.rs".to_owned(), "late".to_owned(), false)]
    );
    // An in-crate test write is not production.
    let test_only = concat!(
        "#[cfg(test)]\nmod tests {\n    fn grant() {\n",
        "        ryeos_node_runtime::identity::write_authorized_",
        "key_toml(dir, fp, key, scopes, label, by, now, terms, node, policy).unwrap();\n",
        "    }\n}\n",
    );
    assert!(writes_in("test_only.rs", test_only).is_empty());
}
