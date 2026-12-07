// Operator standing is one narrow judgement: the configured operator key or an
// active Operator-role signer (`is_operator_key`). Another key of the
// operator's principal carries ownership, not authority. The two broad
// relations that once judged "speaks for the operator's owner" as operator
// standing are gone; this guard fails if either name comes back into
// production source.
//
// Ownership itself (`owner_for`, `owner_for_in`, `speaks_for`) answers whose
// project a key acts in. Every production call of it is listed below by file
// and enclosing function, so a new one is read before it lands, and no
// production statement may compare a key's owner against the operator's
// owner, which would rebuild the broad relation under another name.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// Function names of the removed broad relations.
const BROAD_RELATIONS: &[&str] = &[
    "is_admitted_operator_key",
    "require_speaks_for_operator_owner",
];

/// The ownership resolver's calls, as written at a call site.
// The speaks-for name is split so this file is not itself a caller to the
// workspace guards that search for it.
const OWNERSHIP_CALLS: &[&str] = &["owner_for(", "owner_for_in(", concat!("speaks_", "for(")];

/// Every production call of the ownership resolver: (file, enclosing
/// function). Kept exact: a new site fails until it is listed here, and a
/// listed site that is gone fails too.
const OWNERSHIP_SITES: &[(&str, &str)] = &[
    ("crates/bin/cli/src/client_handlers.rs", "endorse_items"),
    ("crates/bin/daemon/src/main.rs", "may_read"),
    (
        "crates/bin/daemon/src/test_support/mod.rs",
        "register_checkout_for_key",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/admission_claim.rs",
        "handle",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/dedicated_sessions.rs",
        "publish",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/grants_list.rs",
        "handle",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/grants_list.rs",
        "visible",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/project_owner.rs",
        "handle",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/remote_pull_worker_result.rs",
        "delegator_local_head",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/remote_reconcile_project_head.rs",
        "operator_local_head",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/self_enrol.rs",
        "eligibility",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/self_enrol.rs",
        "member_classes_of",
    ),
    (
        "crates/daemon/ryeos-api/src/routes/response_modes/execute_mode.rs",
        "authorize_terminal_publication",
    ),
    (
        "crates/daemon/ryeos-api/src/test_support.rs",
        "admit_key_into_class",
    ),
    (
        "crates/daemon/ryeos-app/src/live_project_path.rs",
        "registered_to_key",
    ),
    ("crates/daemon/ryeos-app/src/principal.rs", "resolve"),
    (
        "crates/daemon/ryeos-app/src/project_owner.rs",
        "admitting_owner_in",
    ),
    (
        "crates/daemon/ryeos-app/src/project_owner.rs",
        "head_advancer_in",
    ),
    (
        "crates/daemon/ryeos-app/src/project_owner.rs",
        "key_owns_project",
    ),
    ("crates/daemon/ryeos-app/src/project_owner.rs", "owner_for"),
    (
        "crates/daemon/ryeos-app/src/project_owner.rs",
        "owner_for_in",
    ),
    (
        "crates/daemon/ryeos-app/src/project_owner.rs",
        "owner_principal",
    ),
    (
        "crates/daemon/ryeos-app/src/project_owner.rs",
        "require_expected_owner_in",
    ),
    (
        "crates/daemon/ryeos-app/src/project_owner.rs",
        "require_speaks_for_in",
    ),
    (
        "crates/daemon/ryeos-app/src/project_owner.rs",
        "speaks_for_in",
    ),
    (
        "crates/daemon/ryeos-app/src/project_registry.rs",
        concat!("registered_project_", "outcome"),
    ),
    ("crates/daemon/ryeos-app/src/seat_authority.rs", "admits"),
    (
        "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
        "registration_owner",
    ),
    (
        "crates/daemon/ryeos-node/src/signer_grants.rs",
        "end_moved_enrolments",
    ),
    (
        "crates/daemon/ryeos-ui/src/handlers/ui_invocations_dispatch.rs",
        "principal",
    ),
    (
        "crates/daemon/ryeos-ui/src/test_support.rs",
        "register_operator_checkout",
    ),
    (
        "crates/engine/ryeos-engine/src/authority/trust.rs",
        "speaks_for",
    ),
    (
        "crates/engine/ryeos-engine/src/authority/trust/endorsement.rs",
        "record_endorsement",
    ),
    (
        "crates/engine/ryeos-executor/src/execution/runner.rs",
        "post_execution_foldback",
    ),
    // Whose principal a subject is, for the node's own keys only: while the
    // node trusts a publicly known key it admits no principal but the one its
    // configured operator key and its node key own. It decides whom the node
    // may admit, never operator standing, which stays `is_operator_key`'s.
    (
        "crates/engine/ryeos-node-runtime/src/known_public_admission.rs",
        "is_exempt",
    ),
];

/// Production source files: every `.rs` file outside test, bench and example
/// directories, and not a `tests.rs` module, which its parent declares only
/// under `#[cfg(test)]`.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") && name != "tests.rs" {
            out.push(path);
        }
    }
}

/// The production text of `source` with its comment lines removed.
fn code_text(label: &str, source: &str) -> String {
    rust_source_text::production_text(label, source)
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether `call` occurs at `offset` of `line` as a call of its own, not as
/// the tail of a longer name and not as a definition.
fn is_call_at(line: &str, offset: usize) -> bool {
    let before = &line[..offset];
    !before
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
        && !before.trim_end().ends_with("fn")
}

/// The name of a function declared on `line`, if it opens one.
fn declared_function(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    for prefix in [
        "pub(crate) ",
        "pub(super) ",
        "pub ",
        "const ",
        "async ",
        "unsafe ",
    ] {
        if let Some(stripped) = rest.strip_prefix(prefix) {
            rest = stripped;
        }
    }
    let rest = rest.strip_prefix("fn ")?;
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// `(label, enclosing function)` of every ownership call in `source`'s
/// production code.
fn ownership_sites(label: &str, source: &str) -> std::collections::BTreeSet<(String, String)> {
    let mut sites = std::collections::BTreeSet::new();
    let mut current = "<no function>".to_owned();
    for line in code_text(label, source).lines() {
        if let Some(name) = declared_function(line) {
            current = name.to_owned();
        }
        for call in OWNERSHIP_CALLS {
            if line
                .match_indices(call)
                .any(|(offset, _)| is_call_at(line, offset))
            {
                sites.insert((label.to_owned(), current.clone()));
            }
        }
    }
    sites
}

/// The last argument of each speaks-for call in `statement`: the owner
/// the key is asked about.
fn speaks_for_owner_arguments(statement: &str) -> Vec<&str> {
    let mut owners = Vec::new();
    for (offset, call) in statement.match_indices(concat!("speaks_", "for(")) {
        if !is_call_at(statement, offset) {
            continue;
        }
        let start = offset + call.len();
        let mut depth = 1_i32;
        let mut last_comma = None;
        for (index, c) in statement[start..].char_indices() {
            match c {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                ',' if depth == 1 => last_comma = Some(start + index),
                _ => {}
            }
            if depth == 0 {
                if let Some(comma) = last_comma {
                    owners.push(&statement[comma + 1..start + index]);
                }
                break;
            }
        }
    }
    owners
}

/// `label: statement` of every production statement in `source` that compares
/// a key's owner against the operator's owner: a `speaks_for` whose owner
/// names the operator, or an `owner_for` result compared (`==`, `!=`) with
/// something that names the operator.
fn operator_owner_comparisons(label: &str, source: &str) -> Vec<String> {
    code_text(label, source)
        .split([';', '{', '}'])
        .filter(|statement| {
            let by_speaks_for = speaks_for_owner_arguments(statement)
                .iter()
                .any(|owner| owner.contains("operator"));
            let resolves = ["owner_for(", "owner_for_in("].iter().any(|call| {
                statement
                    .match_indices(call)
                    .any(|(offset, _)| is_call_at(statement, offset))
            });
            let by_comparison = resolves
                && (statement.contains("==") || statement.contains("!="))
                && statement.contains("operator");
            by_speaks_for || by_comparison
        })
        .map(|statement| {
            format!(
                "{label}: {}",
                statement.split_whitespace().collect::<Vec<_>>().join(" ")
            )
        })
        .collect()
}

/// `label:line` of every code line of `source`'s production text that names a
/// broad relation. Comment lines are not code and are skipped.
fn broad_relation_uses(label: &str, source: &str) -> Vec<String> {
    let production = rust_source_text::production_text(label, source);
    production
        .lines()
        .enumerate()
        .filter(|(_, line)| {
            let trimmed = line.trim_start();
            !trimmed.starts_with("//") && BROAD_RELATIONS.iter().any(|name| line.contains(name))
        })
        .map(|(index, line)| format!("{label}:{}: {}", index + 1, line.trim()))
        .collect()
}

#[test]
fn no_production_source_uses_a_broad_operator_relation() {
    let mut found = Vec::new();
    for (label, text) in production_files() {
        found.extend(broad_relation_uses(&label, &text));
    }
    assert!(
        found.is_empty(),
        "a broad operator relation is back in production source; judge operator standing \
         with is_operator_key and ownership with owner_for / speaks_for:\n{}",
        found.join("\n")
    );
}

fn production_files() -> Vec<(String, String)> {
    let root = ryeos_engine::test_support::workspace_root();
    let mut files = Vec::new();
    sources(&root.join("crates"), &mut files);
    assert!(files.len() > 500, "the sweep found {} files", files.len());
    files
        .iter()
        .map(|path| {
            (
                path.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                std::fs::read_to_string(path).unwrap(),
            )
        })
        .collect()
}

#[test]
fn the_ownership_sites_are_exactly_the_listed_ones() {
    let mut found = std::collections::BTreeSet::new();
    for (label, text) in production_files() {
        found.extend(ownership_sites(&label, &text));
    }
    let listed: std::collections::BTreeSet<(String, String)> = OWNERSHIP_SITES
        .iter()
        .map(|(file, function)| ((*file).to_owned(), (*function).to_owned()))
        .collect();
    let unlisted: Vec<_> = found.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "ownership call sites changed. A new site answers whose project a key acts in and \
         never whether it is the operator (that is is_operator_key); list it. \
         New: {unlisted:#?}\nListed but gone: {stale:#?}"
    );
}

#[test]
fn no_production_statement_compares_a_key_against_the_operators_owner() {
    let mut found = Vec::new();
    for (label, text) in production_files() {
        found.extend(operator_owner_comparisons(&label, &text));
    }
    assert!(
        found.is_empty(),
        "a key's owner is compared against the operator's owner, which makes ownership into \
         operator standing; judge the operator with is_operator_key:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_ownership_guards_turn_red_on_planted_sites_and_comparisons() {
    let planted = concat!(
        "pub fn judge(trust: &TrustStore, key: &str, operator_owner: &PrincipalId) -> bool {\n    \
                   trust.speaks_",
        "for(key, operator_owner)\n}\n\
                   fn gate(state: &AppState, key: &str) -> bool {\n    \
                   owner_for(state, key).unwrap().principal\n        == owner_for(state, &operator_key).unwrap().principal\n}\n"
    );
    let sites = ownership_sites("planted.rs", planted);
    assert_eq!(
        sites
            .iter()
            .map(|(_, function)| function.as_str())
            .collect::<Vec<_>>(),
        ["gate", "judge"]
    );
    let compared = operator_owner_comparisons("planted.rs", planted);
    assert_eq!(compared.len(), 2, "{compared:#?}");

    // The operator key asked whether it owns a head is an ownership use, not
    // a comparison against the operator's owner.
    let ownership = concat!(
        "fn head(state: &AppState) {\n    \
                     if !speaks_",
        "for(state, &self.operator_fingerprint, head.owner()) {}\n}\n"
    );
    assert!(operator_owner_comparisons("ownership.rs", ownership).is_empty());
    // A longer name, a definition and a comment are not calls.
    let not_calls = concat!(
        "pub fn speaks_",
        "for(key: &str) {}\nfn x() { require_speaks_",
        "for(a, b); }\n\
                     // trust.owner_for(key) == operator_owner\n"
    );
    assert_eq!(
        ownership_sites("not_calls.rs", not_calls).len(),
        0,
        "{:?}",
        ownership_sites("not_calls.rs", not_calls)
    );
}

#[test]
fn the_guard_turns_red_on_a_planted_broad_relation() {
    let planted = "pub fn judge(state: &AppState, key: &str) -> bool {\n    \
                   ryeos_app::operator_authority::is_admitted_operator_key(root, store, key, 0)\n}\n\
                   fn gate(state: &AppState, key: &str) {\n    \
                   require_speaks_for_operator_owner(state, key).unwrap();\n}\n";
    let hits = broad_relation_uses("planted.rs", planted);
    assert_eq!(hits.len(), 2, "{hits:#?}");

    let in_test_module =
        "#[cfg(test)]\nmod tests {\n    fn t() { is_admitted_operator_key(); }\n}\n";
    assert!(
        broad_relation_uses("test_only.rs", in_test_module).is_empty(),
        "test code is not production source"
    );
    let in_comment = "// once judged by is_admitted_operator_key\nfn narrow() {}\n";
    assert!(broad_relation_uses("comment.rs", in_comment).is_empty());
}
