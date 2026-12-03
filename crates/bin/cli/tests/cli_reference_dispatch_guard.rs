//! The CLI reference's list of verbs that run without daemon dispatch must
//! name only verbs that really are local: a built-in local command, or a
//! bundle command whose handler runs in the CLI (`local_handler`) or whose
//! availability is `local` or `stopped_node`. The list means "handled by the
//! CLI, not dispatched to the daemon"; some of those verbs still need a
//! running node. The test reads files only.

use std::path::{Path, PathBuf};

const OPEN: &str = "<!-- local-verbs -->";
const CLOSE: &str = "<!-- /local-verbs -->";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("repository root above crates/bin/cli")
        .to_path_buf()
}

/// Token sequences of every verb that runs without a daemon.
fn local_verbs() -> Vec<Vec<String>> {
    let mut verbs: Vec<Vec<String>> = ryeos_cli::lifecycle_commands::local_command_descriptors()
        .iter()
        .map(|d| d.tokens.iter().map(|t| t.to_string()).collect())
        .collect();
    let bundles = repo_root().join("bundles");
    for bundle in std::fs::read_dir(&bundles).expect("read bundles dir") {
        let dir = bundle
            .expect("bundle entry")
            .path()
            .join(".ryeos/node/commands");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let path = entry.expect("command entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read command yaml");
            let doc: serde_yaml::Value = serde_yaml::from_str(&text)
                .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
            let dispatch = &doc["dispatch"];
            let cli_handled = dispatch["kind"].as_str() == Some("local_handler")
                || matches!(
                    dispatch["availability"].as_str(),
                    Some("local" | "stopped_node")
                );
            if !cli_handled {
                continue;
            }
            let tokens: Vec<String> = doc["tokens"]
                .as_sequence()
                .unwrap_or_else(|| panic!("no tokens in {}", path.display()))
                .iter()
                .map(|t| t.as_str().expect("string token").to_string())
                .collect();
            verbs.push(tokens);
        }
    }
    verbs
}

/// Verbs named between the markers, each as its token list. A trailing `...`
/// token marks a family: any local verb starting with the other tokens.
fn named_verbs(doc: &str) -> Vec<Vec<String>> {
    let start = doc.find(OPEN).expect("local-verbs open marker") + OPEN.len();
    let end = doc.find(CLOSE).expect("local-verbs close marker");
    assert!(start <= end, "markers out of order");
    doc[start..end]
        .split('`')
        .skip(1)
        .step_by(2)
        .map(|v| v.split_whitespace().map(str::to_string).collect())
        .collect()
}

/// Every problem found in the doc's local-verb list.
fn check(doc: &str, local: &[Vec<String>]) -> Vec<String> {
    let mut problems = Vec::new();
    let named = named_verbs(doc);
    if named.is_empty() {
        problems.push("the local-verb list names no verbs".to_string());
    }
    for verb in named {
        let (family, tokens) = match verb.split_last() {
            Some((last, rest)) if last == "..." => (true, rest),
            _ => (false, verb.as_slice()),
        };
        let found = local.iter().any(|l| {
            if family {
                l.starts_with(tokens)
            } else {
                l.as_slice() == tokens
            }
        });
        if !found {
            problems.push(format!("`{}` is not a local verb", verb.join(" ")));
        }
    }
    problems
}

fn reference() -> String {
    let path =
        repo_root().join("bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/cli-reference.md");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn cli_reference_local_verbs_are_local() {
    let problems = check(&reference(), &local_verbs());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn checker_rejects_daemon_backed_and_unknown_verbs() {
    let doc = reference();
    let local = local_verbs();
    // Daemon-backed verbs planted into an in-memory copy are rejected by the
    // general rule.
    for daemon_backed in ["authorize-key", "commit", "no-such-verb"] {
        let planted = doc.replace(CLOSE, &format!(", `{daemon_backed}`{CLOSE}"));
        assert_ne!(planted, doc, "marker present");
        let problems = check(&planted, &local);
        assert!(
            problems.iter().any(|p| p.contains(daemon_backed)),
            "{daemon_backed}: {problems:?}"
        );
    }
}
