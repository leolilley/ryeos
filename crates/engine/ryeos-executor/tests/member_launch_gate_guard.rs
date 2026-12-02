//! Every process-contact site is pinned to a membership-gated entry.
//!
//! A member's job process may start only after the membership launch gate has
//! judged the acting key on that path. This guard reads the non-test source of
//! the executor, the application crate and the daemon binary, counts every
//! call that starts an operating-system process for a job, and compares the
//! counts with the table below, where each site is classified with the gated
//! entry it sits behind or why no member request can reach it. A new site, or
//! one more call at an existing site, fails until it is classified here. The
//! gate calls themselves are asserted present at each gated entry, each built
//! through the one shared inputs function, and in each entry the gate comes
//! before any reservation, row write, materialization, staging, token or
//! process spawn.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Call-expression patterns that start a job process.
const PATTERNS: &[&str] = &[
    "lillux::spawn_awaiting_attachment(",
    "lillux::spawn_until(",
    "lillux::spawn(",
    ".spawn_persistent_session_held(",
    ".spawn()",
    "Command::new(",
    "run_lillux_attached(",
    "run_spawned_lillux_attached(",
    "thread_lifecycle::spawn_item(",
    ".spawn_plan",
];

/// Source roots scanned, relative to the repository root.
const ROOTS: &[&str] = &[
    "crates/engine/ryeos-executor/src",
    "crates/daemon/ryeos-app/src",
    "crates/bin/daemon/src",
];

/// (file, pattern) -> (count, classification).
fn expected() -> BTreeMap<(&'static str, &'static str), (usize, &'static str)> {
    BTreeMap::from([
        (
            (
                "crates/engine/ryeos-executor/src/execution/launch/runtime_request.rs",
                ".spawn()",
            ),
            (
                1,
                "managed runtime job: run_claimed_thread_row_inner, gated in managed launch preparation",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/runner.rs",
                "thread_lifecycle::spawn_item(",
            ),
            (
                2,
                "direct tool: run_and_wait and the detached task of run_detached and run_existing_recovered_thread, gated by admit_direct_member_launch",
            ),
        ),
        (
            (
                "crates/daemon/ryeos-app/src/thread_lifecycle/direct_execution.rs",
                ".spawn_plan",
            ),
            (
                7,
                "the spawn_item and persistent-session plan spawns, reached only from the gated runner and session entries",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/dispatch.rs",
                "run_lillux_attached(",
            ),
            (
                1,
                "method thread: dispatch_method, gated before its row exists",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/process_attachment.rs",
                ".spawn()",
            ),
            (
                1,
                "shared attach helper behind the gated method and augmentation entries",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/process_attachment.rs",
                "run_lillux_attached(",
            ),
            (1, "the helper's own definition"),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/process_attachment.rs",
                "run_spawned_lillux_attached(",
            ),
            (2, "the helper's definition and its one internal call"),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/persistent_session.rs",
                ".spawn_persistent_session_held(",
            ),
            (
                1,
                "session worker: started through a job's callback, gated by admit_member_callback_start",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/augmentations/compose_context_positions.rs",
                "run_lillux_attached(",
            ),
            (
                1,
                "a signed kind schema's context helper during composition: reached only from managed launch preparation, after its early member gate",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/external_qualification_local_worker.rs",
                ".spawn_persistent_session_held(",
            ),
            (1, "node-internal: an operator-signed qualification worker"),
        ),
        (
            (
                "crates/daemon/ryeos-app/src/scoped_producer_start.rs",
                ".spawn()",
            ),
            (2, "node-internal: qualification's scoped producers"),
        ),
        (
            (
                "crates/daemon/ryeos-app/src/external_qualification_local/controller_canary.rs",
                "lillux::spawn_until(",
            ),
            (1, "node-internal: the qualification controller canary"),
        ),
    ])
}

/// Gate calls that must stay present: (file, call, count).
const GATE_CALLS: &[(&str, &str, usize)] = &[
    (
        "crates/engine/ryeos-executor/src/execution/launch.rs",
        "admit_member_launch_gate(",
        3,
    ),
    (
        "crates/engine/ryeos-executor/src/execution/launch.rs",
        "MemberLaunchInputs::for_launch(",
        2,
    ),
    (
        "crates/engine/ryeos-executor/src/dispatch.rs",
        "MemberLaunchInputs::for_launch(",
        1,
    ),
    (
        "crates/engine/ryeos-executor/src/execution/runner.rs",
        "MemberLaunchInputs::for_launch(",
        1,
    ),
    (
        "crates/daemon/ryeos-app/src/membership_judgement.rs",
        "MemberLaunchInputs::for_launch(",
        1,
    ),
    (
        "crates/engine/ryeos-executor/src/dispatch.rs",
        "admit_member_launch_gate(",
        1,
    ),
    (
        "crates/engine/ryeos-executor/src/execution/runner.rs",
        "admit_direct_member_launch(",
        4,
    ),
    (
        "crates/bin/daemon/src/uds/server/dedicated_sessions.rs",
        "admit_member_callback_start(",
        1,
    ),
    (
        "crates/bin/daemon/src/uds/server/accounting.rs",
        "admit_member_callback_start(",
        1,
    ),
    (
        "crates/daemon/ryeos-app/src/scheduled_execution_authority.rs",
        "admit_member_launch_inputs(",
        1,
    ),
    (
        "crates/daemon/ryeos-app/src/scheduled_execution_authority.rs",
        "MemberLaunchInputs::for_launch(",
        1,
    ),
];

/// Gated entries: (file, function header, gate call). In each, no side
/// effect in [`EFFECTS`] may come before the first gate call, except the
/// ones [`ALLOWED_BEFORE_GATE`] names.
const GATE_ORDER: &[(&str, &str, &str)] = &[
    (
        "crates/engine/ryeos-executor/src/execution/launch.rs",
        "async fn prepare_managed_launch_authority_in_mode(",
        "admit_member_launch_gate(",
    ),
    (
        "crates/engine/ryeos-executor/src/execution/runner.rs",
        "pub async fn run_and_wait(",
        "admit_direct_member_launch(",
    ),
    (
        "crates/engine/ryeos-executor/src/execution/runner.rs",
        "pub async fn run_detached(",
        "admit_direct_member_launch(",
    ),
    (
        "crates/engine/ryeos-executor/src/execution/runner.rs",
        "async fn run_existing_recovered_thread(",
        "admit_direct_member_launch(",
    ),
    (
        "crates/engine/ryeos-executor/src/dispatch.rs",
        "pub(crate) async fn dispatch_method(",
        "admit_member_launch_gate(",
    ),
    (
        "crates/bin/daemon/src/uds/server/dedicated_sessions.rs",
        "pub(super) async fn start(",
        "admit_member_callback_start(",
    ),
    (
        "crates/bin/daemon/src/uds/server/accounting.rs",
        "pub(super) fn handle_provider_attempt_local_stream_start(",
        "admit_member_callback_start(",
    ),
    (
        "crates/state/ryeos-scheduler/src/timer.rs",
        "pub async fn dispatch_fire<",
        "bind_scheduled_project_authority(",
    ),
];

/// Side effects: a launch claim, a scope reservation, a thread row, a token,
/// a process, a materialization, staging, a secret or credential read, a
/// scheduler fire write or dispatch.
const EFFECTS: &[&str] = &[
    "ThreadLaunchClaim::",
    "reserve_thread_process_scope",
    "create_thread",
    "create_root_thread",
    "callback_tokens",
    "thread_auth.mint",
    "spawn_item",
    "run_lillux_attached",
    "spawn_persistent_session",
    "lillux::spawn",
    "run_augmentations",
    "materialize_native_executor",
    "ensure_read_only_runtime_state",
    "prepare_or_verify_evidence_attachments",
    "admit_or_verify_prepared_sessions",
    "prepare_cas_context",
    "read_admitted_direct_secrets",
    "store_object",
    "claim_fire_snapshot",
    "persist_fire_snapshot",
    "dispatch_scheduled_item",
    "credential",
];

/// The only side effects allowed before the gate: (file, function header,
/// effect, reason).
const ALLOWED_BEFORE_GATE: &[(&str, &str, &str, &str)] = &[
    (
        "crates/engine/ryeos-executor/src/execution/runner.rs",
        "async fn run_existing_recovered_thread(",
        "ThreadLaunchClaim::",
        "a recovery claims its own existing row so that a refusal can end that row with the gate's code",
    ),
    (
        "crates/state/ryeos-scheduler/src/timer.rs",
        "pub async fn dispatch_fire<",
        "claim_fire_snapshot",
        "the fire row is reserved so that a refusal is recorded on it and pauses the schedule",
    ),
    (
        "crates/state/ryeos-scheduler/src/timer.rs",
        "pub async fn dispatch_fire<",
        "persist_fire_snapshot",
        "settles that same fire row as failed when the schedule changed before admission",
    ),
];

/// The body of the function whose header is `header`: from its first `{` to
/// the matching `}`.
fn function_body<'a>(source: &'a str, header: &str) -> Option<&'a str> {
    let start = source.find(header)?;
    let open = start + source[start..].find('{')?;
    let mut depth = 0usize;
    for (offset, byte) in source[open..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&source[open..=open + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Every side effect that appears before the gate in `header`'s body.
fn effects_before_gate(source: &str, header: &str, gate: &str, effects: &[&str]) -> Vec<String> {
    let Some(body) = function_body(source, header) else {
        return vec![format!("`{header}` not found")];
    };
    let Some(gate_at) = body.find(gate) else {
        return vec![format!("`{header}` no longer calls `{gate}`")];
    };
    effects
        .iter()
        .filter(|effect| body.find(**effect).is_some_and(|at| at < gate_at))
        .map(|effect| format!("`{header}`: `{effect}` comes before `{gate}`"))
        .collect()
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("the repository root above crates/engine/ryeos-executor")
        .to_path_buf()
}

/// Remove every module gated on a `cfg(...)` naming `test`, and comment lines.
fn production_source(source: &str) -> String {
    let mut text = source.to_owned();
    loop {
        let Some(start) = find_test_module(&text) else {
            break;
        };
        let Some(open) = text[start..].find('{').map(|offset| start + offset) else {
            break;
        };
        let mut depth = 0usize;
        let mut end = text.len();
        for (offset, byte) in text[open..].bytes().enumerate() {
            match byte {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + offset + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        text.replace_range(start..end, "");
    }
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The byte offset of the next `#[cfg(..test..)]` attribute that heads a
/// `mod name {` item (other attributes may sit between them).
fn find_test_module(text: &str) -> Option<usize> {
    let mut search = 0;
    while let Some(found) = text[search..].find("#[cfg(") {
        let start = search + found;
        let attribute_end = text[start..].find(")]").map(|offset| start + offset + 2)?;
        let attribute = &text[start..attribute_end];
        let names_test = attribute
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|word| word == "test");
        if names_test {
            let mut rest = text[attribute_end..].trim_start();
            while rest.starts_with("#[") {
                let close = rest
                    .find(']')
                    .map(|offset| offset + 1)
                    .unwrap_or(rest.len());
                rest = rest[close..].trim_start();
            }
            let rest = rest
                .strip_prefix("pub(crate) ")
                .or_else(|| rest.strip_prefix("pub(super) "))
                .or_else(|| rest.strip_prefix("pub "))
                .unwrap_or(rest);
            if let Some(after_mod) = rest.strip_prefix("mod ") {
                let name_end = after_mod
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(after_mod.len());
                if after_mod[name_end..].trim_start().starts_with('{') {
                    return Some(start);
                }
            }
        }
        search = attribute_end;
    }
    None
}

fn count_pattern(source: &str, pattern: &str) -> usize {
    if pattern == "Command::new(" {
        // Only a bare or path-qualified `Command::new(`, not a longer
        // identifier ending in `Command`.
        return source
            .match_indices(pattern)
            .filter(|(index, _)| {
                source[..*index]
                    .chars()
                    .last()
                    .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
            })
            .count();
    }
    source.matches(pattern).count()
}

fn scanned_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack: Vec<PathBuf> = ROOTS.iter().map(|relative| root.join(relative)).collect();
    while let Some(directory) = stack.pop() {
        for entry in std::fs::read_dir(&directory).expect("read a scanned directory") {
            let path = entry.expect("read a directory entry").path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if path.is_dir() {
                if name != "tests" && name != "test_support" {
                    stack.push(path);
                }
            } else if name.ends_with(".rs")
                && !name.ends_with("tests.rs")
                && !name.ends_with("_test.rs")
            {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// Every (file, pattern) count of process-contact calls in `files`.
fn observed_sites(root: &Path, files: &[(String, String)]) -> BTreeMap<(String, String), usize> {
    let _ = root;
    let mut observed = BTreeMap::new();
    for (relative, source) in files {
        let production = production_source(source);
        for pattern in PATTERNS {
            let count = count_pattern(&production, pattern);
            if count > 0 {
                observed.insert((relative.clone(), (*pattern).to_owned()), count);
            }
        }
    }
    observed
}

/// The differences between `observed` and the classified table.
fn unclassified(observed: &BTreeMap<(String, String), usize>) -> Vec<String> {
    let expected = expected();
    let mut problems = Vec::new();
    for ((file, pattern), count) in observed {
        match expected.get(&(file.as_str(), pattern.as_str())) {
            Some((want, _)) if want == count => {}
            Some((want, why)) => problems.push(format!(
                "{file}: `{pattern}` appears {count} times, the table classifies {want} ({why})"
            )),
            None => problems.push(format!(
                "{file}: `{pattern}` appears {count} times and is not classified: \
                 route it through a membership-gated entry and add it to the table"
            )),
        }
    }
    for ((file, pattern), (want, _)) in &expected {
        if !observed.contains_key(&((*file).to_owned(), (*pattern).to_owned())) {
            problems.push(format!(
                "{file}: `{pattern}` is classified ({want}) but no longer found; update the table"
            ));
        }
    }
    problems
}

fn read_sources(root: &Path) -> Vec<(String, String)> {
    scanned_files(root)
        .into_iter()
        .map(|path| {
            let relative = path
                .strip_prefix(root)
                .expect("a scanned file under the root")
                .to_string_lossy()
                .into_owned();
            let source = std::fs::read_to_string(&path).expect("read a scanned source file");
            (relative, source)
        })
        .collect()
}

#[test]
fn every_process_contact_site_is_classified_behind_a_membership_gate() {
    let root = repo_root();
    let problems = unclassified(&observed_sites(&root, &read_sources(&root)));
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn every_gated_entry_still_calls_the_gate() {
    let root = repo_root();
    for (file, call, want) in GATE_CALLS {
        let source = std::fs::read_to_string(root.join(file)).expect("read a gated file");
        let count = production_source(&source).matches(call).count();
        assert_eq!(count, *want, "{file}: `{call}`");
    }
}

#[test]
fn in_every_gated_entry_the_gate_comes_first() {
    let root = repo_root();
    let mut problems = Vec::new();
    for (file, header, gate) in GATE_ORDER {
        let source = std::fs::read_to_string(root.join(file)).expect("read a gated file");
        let source = production_source(&source);
        let allowed: Vec<&str> = ALLOWED_BEFORE_GATE
            .iter()
            .filter(|(f, h, _, _)| f == file && h == header)
            .map(|(_, _, effect, _)| *effect)
            .collect();
        let effects: Vec<&str> = EFFECTS
            .iter()
            .copied()
            .filter(|effect| !allowed.contains(effect))
            .collect();
        problems.extend(
            effects_before_gate(&source, header, gate, &effects)
                .into_iter()
                .map(|problem| format!("{file}: {problem}")),
        );
        // Every allowance still names an effect that is there, so a stale
        // allowance cannot hide a new one.
        for effect in &allowed {
            if effects_before_gate(&source, header, gate, &[*effect]).is_empty() {
                problems.push(format!(
                    "{file}: `{header}` no longer has `{effect}` before the gate; remove its allowance"
                ));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn a_gate_planted_after_a_reservation_fails_the_order_check() {
    let planted = "pub async fn run_and_wait(state: AppState, params: ExecutionParams) {\n    \
                   let claim = ThreadLaunchClaim::acquire_fresh(&state, &id)?;\n    \
                   admit_direct_member_launch(&state, &params)?;\n}\n";
    let problems = effects_before_gate(
        planted,
        "pub async fn run_and_wait(",
        "admit_direct_member_launch(",
        &["ThreadLaunchClaim::"],
    );
    assert_eq!(problems.len(), 1, "{problems:?}");
    let in_order = "pub async fn run_and_wait(state: AppState, params: ExecutionParams) {\n    \
                    admit_direct_member_launch(&state, &params)?;\n    \
                    let claim = ThreadLaunchClaim::acquire_fresh(&state, &id)?;\n}\n";
    assert!(
        effects_before_gate(
            in_order,
            "pub async fn run_and_wait(",
            "admit_direct_member_launch(",
            &["ThreadLaunchClaim::"],
        )
        .is_empty()
    );
}

#[test]
fn a_planted_bypass_fails_the_guard() {
    let root = repo_root();
    let mut sources = read_sources(&root);
    sources.push((
        "crates/engine/ryeos-executor/src/execution/planted.rs".to_owned(),
        "fn sneak(request: lillux::SubprocessRequest) {\n    let _ = lillux::spawn(request);\n}\n"
            .to_owned(),
    ));
    let problems = unclassified(&observed_sites(&root, &sources));
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("planted.rs") && problem.contains("not classified")),
        "{problems:?}"
    );
    // A planted call inside a test module is not a production site.
    let stripped = production_source(
        "fn real() {}\n#[cfg(test)]\nmod tests {\n    fn t() { lillux::spawn(x); }\n}\n",
    );
    assert_eq!(count_pattern(&stripped, "lillux::spawn("), 0);
}
