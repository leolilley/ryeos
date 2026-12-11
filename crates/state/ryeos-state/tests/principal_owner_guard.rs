//! A project owner is a principal, and the only way to get one from a key
//! is the node's ownership resolver. This guard fails when source anywhere
//! in the workspace:
//! - computes a solo principal outside the resolver, which would bring back
//!   "the owner is the authenticating key" as a convention;
//! - compares a project owner with a key fingerprint string;
//! - asks whether a key speaks for a principal outside the files allowed to
//!   decide project ownership (a link carries ownership, never authority). A
//!   stated project's thread reads are an ownership site; grant, scope,
//!   session and unstated thread-read code still never ask it.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// The principal type itself and the resolver: the only producers of a solo
/// principal.
const SOLO_PRINCIPAL_PRODUCERS: &[&str] = &[
    "crates/state/ryeos-state/src/principal_id.rs",
    "crates/engine/ryeos-engine/src/authority/trust/ownership.rs",
    // A principal record checks that its principal is the solo principal of
    // its own root key; it never decides who owns a project.
    "crates/engine/ryeos-engine/src/authority/trust/principal_record.rs",
    // A record's signed inception names the solo principal of the root key
    // that signs it; it never decides who owns a project.
    "crates/engine/ryeos-engine/src/authority/trust/principal_inception.rs",
];

/// Files that may ask whether a key speaks for a principal: the resolver,
/// the trust store and its endorsement ledger, and the project-ownership
/// sites (head advances, checkout registration, resume re-checks, and the
/// thread read rule, where a stated project's threads are read by the keys
/// of its owner).
const SPEAKS_FOR_CALLERS: &[&str] = &[
    "crates/engine/ryeos-engine/src/authority/trust.rs",
    "crates/engine/ryeos-engine/src/authority/trust/ownership.rs",
    "crates/engine/ryeos-engine/src/authority/trust/endorsement.rs",
    "crates/engine/ryeos-engine/src/authority/trust/endorsement/tests.rs",
    "crates/daemon/ryeos-app/src/project_owner.rs",
    "crates/daemon/ryeos-api/src/handlers/dedicated_sessions.rs",
    "crates/daemon/ryeos-api/src/handlers/remote_pull_worker_result.rs",
    "crates/daemon/ryeos-api/src/handlers/remote_reconcile_project_head.rs",
    "crates/daemon/ryeos-api/src/routes/response_modes/execute_mode.rs",
    "crates/engine/ryeos-executor/src/execution/runner.rs",
    "crates/daemon/ryeos-app/src/worker_handoff.rs",
    "crates/daemon/ryeos-app/src/seat_authority.rs",
    // A `remote_principal` is an admitted operator only if its key speaks for
    // the node operator's owner (Review's ruling 2026-11-26): the one place
    // ownership decides an operator-class answer.
    "crates/daemon/ryeos-app/src/operator_authority.rs",
    // The authority gate table finds every call of the check (the walker's
    // search term) and probes its answer per grant shape; it decides nothing.
    "crates/daemon/ryeos-ui/tests/authority_gate_table.rs",
    "crates/daemon/ryeos-ui/tests/authority_tables/walker.rs",
];

/// The thread read rule asks speaks_for in exactly these arms of
/// `ThreadReader::admits`, all behind its active-key gate: the
/// project-authored source, the stated seat and the projectless seat reading
/// a stated project's thread. A new call is a new authority question and
/// must be reviewed, not added silently.
const SEAT_AUTHORITY_SPEAKS_FOR_CALLS: usize = 3;

#[test]
fn the_thread_read_rule_asks_speaks_for_only_in_its_stated_project_arms() {
    let path = workspace_root().join("crates/daemon/ryeos-app/src/seat_authority.rs");
    let text = std::fs::read_to_string(&path).expect("read seat_authority.rs");
    let production = rust_source_text::production_text("seat_authority.rs", &text);
    assert_eq!(
        production.matches(concat!("speaks_", "for(")).count(),
        SEAT_AUTHORITY_SPEAKS_FOR_CALLS,
        "seat_authority.rs changed how often it asks speaks_for"
    );
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root above crates/state/ryeos-state")
        .to_path_buf()
}

fn rust_sources(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            if path.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            rust_sources(&path, out);
        } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn owners_come_only_from_the_resolver_and_are_never_compared_with_keys() {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_sources(&root.join("crates"), &mut files);
    rust_sources(&root.join("tests"), &mut files);
    assert!(!files.is_empty(), "no sources under {}", root.display());
    let this_file = Path::new(file!())
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned();
    let mut violations = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("source under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        if relative.ends_with(&this_file) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let allowed_checks: [(&str, &[&str], &str); 2] = [
            (
                concat!("PrincipalId::", "solo("),
                SOLO_PRINCIPAL_PRODUCERS,
                "computes a solo principal outside the ownership resolver; ask the resolver (owner_for)",
            ),
            (
                concat!("speaks_", "for("),
                SPEAKS_FOR_CALLERS,
                "asks whether a key speaks for a principal outside the project-ownership sites",
            ),
        ];
        for (needle, allowed, reason) in allowed_checks {
            if text.contains(needle) && !allowed.contains(&relative.as_str()) {
                violations.push(format!("{relative}: {reason}"));
            }
        }
        let needle = concat!("owner().", "strip_prefix(");
        if text.contains(needle) {
            violations.push(format!(
                "{relative}: compares a project owner with a key fingerprint"
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "project owners must come from the ownership resolver:\n{}",
        violations.join("\n")
    );
}

/// Files whose production code may build a `HeadAdvancer` directly: the
/// record type, the resolver (which checks the key acts for the head's owner
/// first), and the node's own compaction rewrite.
const HEAD_ADVANCER_BUILDERS: &[&str] = &[
    "crates/state/ryeos-state/src/head_advance.rs",
    "crates/daemon/ryeos-app/src/project_owner.rs",
    "crates/state/ryeos-state/src/gc/compact.rs",
];

#[test]
fn every_head_advance_gets_its_advancer_from_the_resolver() {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_sources(&root.join("crates"), &mut files);
    let mut violations = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("source under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        if relative.contains("/tests/")
            || relative.ends_with("tests.rs")
            || relative.ends_with("/tests.rs")
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let needle = concat!("HeadAdvancer", " {");
        if rust_source_text::production_text(&relative, &text).contains(needle)
            && !HEAD_ADVANCER_BUILDERS.contains(&relative.as_str())
        {
            violations.push(format!(
                "{relative}: builds a head advancer by hand; use project_owner::head_advancer"
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "head advances must take their advancer from the ownership resolver:\n{}",
        violations.join("\n")
    );
}

/// Production files that may call `ThreadWorkloadCeiling::node_root()`, the
/// ceiling of a thread nothing bounds. Only a launch with no parent execution
/// context is unbounded, so each entry is a root-launch site; every spawn from
/// a running thread derives its ceiling from its parent's instead.
const NODE_ROOT_CEILING_CALLERS: &[(&str, &str)] = &[
    (
        "crates/daemon/ryeos-app/src/callback_token.rs",
        "`generate` mints the bearer of a root launch",
    ),
    (
        "crates/daemon/ryeos-app/src/handler_context.rs",
        "a service handler's root audit launch has no parent execution context",
    ),
    (
        "crates/engine/ryeos-executor/src/dispatch.rs",
        "`launch_ceiling` gives a launch with no parent context the root ceiling",
    ),
    (
        "crates/engine/ryeos-executor/src/execution/launch.rs",
        "`combine_launch_ceilings` gives a launch with neither a sealed nor an inherited ceiling the root ceiling",
    ),
];

#[test]
fn only_root_launch_sites_call_the_node_root_ceiling() {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_sources(&root.join("crates"), &mut files);
    let needle = concat!("ThreadWorkloadCeiling::", "node_root(");
    let mut callers = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("source under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        if relative.contains("/tests/")
            || relative.ends_with("tests.rs")
            || relative.ends_with("_fixtures.rs")
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if rust_source_text::production_text(&relative, &text).contains(needle) {
            callers.push(relative);
        }
    }
    callers.sort();
    let mut allowed: Vec<String> = NODE_ROOT_CEILING_CALLERS
        .iter()
        .map(|(file, _)| (*file).to_owned())
        .collect();
    allowed.sort();
    assert_eq!(
        callers, allowed,
        "a production file calls ThreadWorkloadCeiling::node_root() outside the reviewed \
         root-launch sites; a spawn from a running thread must narrow its parent's ceiling"
    );
}

/// Every production line that calls `principal_storage_key`, by file and the
/// exact trimmed line. That function turns a key fingerprint into the key's
/// own storage name, so it is the wrong source for any per-person store path:
/// a person's state is keyed by the owner principal's storage component,
/// resolved from the node registry at each use. The allowed lines derive a
/// solo principal, validate a key's spelling, or record which key acted.
const KEY_STORAGE_NAME_CALLERS: &[(&str, &str)] = &[
    (
        // The solo principal's own derivation.
        "crates/state/ryeos-state/src/principal_id.rs",
        "let hex = crate::refs::principal_storage_key(fingerprint)",
    ),
    (
        // The spelling check the hosted launch mint applies to a named key.
        "crates/daemon/ryeos-ui/src/handlers/ui_launch_mint.rs",
        "ryeos_app::principal::principal_storage_key(&principal)",
    ),
    (
        // The app-level wrapper over the spelling check.
        "crates/daemon/ryeos-app/src/principal.rs",
        "Ok(ryeos_state::refs::principal_storage_key(principal_id)?.to_owned())",
    ),
    (
        // Acting-key evidence on a project apply operation.
        "crates/daemon/ryeos-api/src/handlers/project_apply_snapshot.rs",
        "ryeos_state::refs::principal_storage_key(&operation.caller_fingerprint)",
    ),
    (
        // Recognises a pre-cut directory named for a key, so the registry
        // refuses to read it as an owner.
        "crates/daemon/ryeos-app/src/project_registry.rs",
        "if ryeos_state::refs::principal_storage_key(&format!(\"fp:{owner_name}\")).is_ok() {",
    ),
    (
        // The snapshot's acting-key evidence field.
        "crates/daemon/ryeos-app/src/runtime_project_snapshot_service.rs",
        "let acting = ryeos_state::refs::principal_storage_key(key)?;",
    ),
];

#[test]
fn no_per_person_store_path_is_built_from_a_keys_own_storage_name() {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_sources(&root.join("crates"), &mut files);
    assert!(!files.is_empty(), "no sources under {}", root.display());
    let needle = concat!("principal_storage_", "key(");
    let mut found: Vec<(String, String)> = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("source under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        if relative.contains("/tests/") || relative.ends_with("tests.rs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in rust_source_text::production_text(&relative, &text).lines() {
            let line = line.trim();
            if line.contains(needle) && !line.starts_with("pub fn ") && !line.starts_with("//") {
                found.push((relative.clone(), line.to_owned()));
            }
        }
    }
    found.sort();
    let mut allowed: Vec<(String, String)> = KEY_STORAGE_NAME_CALLERS
        .iter()
        .map(|(file, line)| ((*file).to_owned(), (*line).to_owned()))
        .collect();
    allowed.sort();
    assert_eq!(
        found, allowed,
        "a production line calls principal_storage_key outside the pinned set; a per-person \
         store path comes from the owner principal's storage component resolved by the \
         ownership resolver, never from a key's own storage name"
    );
}
