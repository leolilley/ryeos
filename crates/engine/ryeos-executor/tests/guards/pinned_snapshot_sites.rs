//! Every caller of the pinned-snapshot chokepoint states how the snapshot it
//! resolves stands to the reach check, and the set of callers is closed: a new
//! file that resolves a pinned snapshot fails here until it is listed with its
//! variant. `Pending` sites keep today's behaviour until their piece moves
//! them; the count of them only goes down and must be zero when the row closes.

use std::path::{Path, PathBuf};

fn crates_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn squeezed(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The non-test source files under `dir`, as paths relative to `crates/`.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if !matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                sources(&path, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") && name != "tests.rs" {
            out.push(path);
        }
    }
}

/// Production text: everything before a file's first `#[cfg(test)]` module
/// (on whitespace-squeezed text).
fn production(text: &str) -> &str {
    text.split("#[cfg(test)]mod").next().unwrap_or(text)
}

const CALLS: [&str; 4] = [
    "resolve_pinned_snapshot_context(",
    "resolve_read_only_snapshot_context(",
    "resolve_project_context(",
    "ResolveProjectContextRequest{",
];

/// Files that call the chokepoint's wrappers, with how many of the calls in
/// each are still `Pending` (a piece has not moved them).
const SITES: &[(&str, usize)] = &[
    ("bin/daemon/src/scheduler_impl.rs", 0),
    ("daemon/ryeos-api/src/handlers/bundle_release.rs", 0),
    (
        "daemon/ryeos-api/src/handlers/bundle_release_execution.rs",
        0,
    ),
    ("daemon/ryeos-api/src/handlers/dedicated_sessions.rs", 2),
    (
        "daemon/ryeos-api/src/handlers/external_content_stranded.rs",
        0,
    ),
    (
        "daemon/ryeos-api/src/handlers/product_qualification_launch.rs",
        0,
    ),
    (
        "daemon/ryeos-api/src/handlers/remote_worker_workflows.rs",
        0,
    ),
    ("daemon/ryeos-api/src/handlers/threads_input.rs", 0),
    (
        "daemon/ryeos-api/src/routes/invokers/dispatch_invocation.rs",
        0,
    ),
    (
        "daemon/ryeos-api/src/routes/invokers/gateway_stream_invocation.rs",
        0,
    ),
    (
        "daemon/ryeos-api/src/routes/invokers/launch_invocation.rs",
        0,
    ),
    (
        "daemon/ryeos-api/src/routes/response_modes/execute_mode.rs",
        0,
    ),
    ("daemon/ryeos-ui/src/handlers/ui_invocations_dispatch.rs", 0),
    ("engine/ryeos-executor/src/execution/project_source.rs", 0),
    ("engine/ryeos-executor/src/execution/runner.rs", 0),
    ("engine/ryeos-executor/src/execution/runtime_dispatch.rs", 0),
    (
        "engine/ryeos-executor/src/execution/spawn_detached_child.rs",
        0,
    ),
    (
        "engine/ryeos-executor/src/execution/spawn_follow_child.rs",
        0,
    ),
];

fn pending_literals(text: &str) -> usize {
    text.matches("PinnedSnapshotNaming::Pending{piece:").count()
        + text.matches("ReachInput::Pending{piece:").count()
}

#[test]
fn every_caller_of_the_pinned_snapshot_wrappers_is_listed() {
    let root = crates_root();
    let mut files = Vec::new();
    sources(&root, &mut files);
    let listed: Vec<&str> = SITES.iter().map(|(file, _)| *file).collect();
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if relative.contains("snapshot_reach") {
            continue;
        }
        let text = squeezed(&file);
        let text = production(&text);
        let calls = CALLS.iter().any(|call| {
            text.match_indices(call).any(|(at, _)| {
                // a definition is `fn name(` or `structName{`
                !text[..at].ends_with("fn") && !text[..at].ends_with("struct")
            })
        });
        if calls {
            assert!(
                listed.contains(&relative.as_str()),
                "{relative} resolves a pinned snapshot but is not listed in SITES; state how it \
                 stands to the reach check (RequestNamed, CurrentHeadOfCaller, CapturedByNode, \
                 NotNamed or Pending) and list it"
            );
        }
    }
}

#[test]
fn each_listed_site_keeps_exactly_its_pending_literals() {
    let root = crates_root();
    for (file, expected) in SITES {
        let text = squeezed(&root.join(file));
        let text = production(&text);
        assert_eq!(
            pending_literals(text),
            *expected,
            "{file}: Pending literals (a site moved to the check lowers this number)"
        );
    }
}

#[test]
fn the_execute_route_and_the_gateway_judge_the_caller() {
    let root = crates_root();
    for file in [
        "daemon/ryeos-api/src/routes/response_modes/execute_mode.rs",
        "daemon/ryeos-api/src/routes/invokers/gateway_stream_invocation.rs",
    ] {
        let text = squeezed(&root.join(file));
        assert!(
            text.contains("snapshot_reach_for_item("),
            "{file} must judge the caller's reach"
        );
    }
}

/// The two variants that name a node-derived snapshot are constructed only in
/// their own arm of `resolve_project_context`, so no other site can take one.
#[test]
fn node_derived_namings_are_built_only_in_their_own_source_arms() {
    let root = crates_root();
    let mut files = Vec::new();
    sources(&root, &mut files);
    for (variant, arm) in [(
        "PinnedSnapshotNaming::CurrentHeadOfCaller",
        "ProjectSource::PushedHead",
    )] {
        let mut found = Vec::new();
        for file in &files {
            let relative = file
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if relative.contains("snapshot_reach") {
                continue;
            }
            let text = squeezed(file);
            let text = production(&text);
            for (at, _) in text.match_indices(variant) {
                found.push((relative.clone(), text[..at].to_string()));
            }
        }
        // The arm above, then the two consumer preparations in project_source.rs
        // (each proves the caller's own head itself) and the release
        // execution's call into them.
        let mut by_file: std::collections::BTreeMap<&str, usize> = Default::default();
        for (file, _) in &found {
            *by_file.entry(file.as_str()).or_default() += 1;
        }
        assert_eq!(
            by_file,
            std::collections::BTreeMap::from([
                (
                    "daemon/ryeos-api/src/handlers/bundle_release_execution.rs",
                    1
                ),
                ("engine/ryeos-executor/src/execution/project_source.rs", 3),
            ]),
            "{variant} built at unlisted sites"
        );
        let project_source =
            squeezed(&root.join("engine/ryeos-executor/src/execution/project_source.rs"));
        let project_source = production(&project_source);
        let preparation = project_source
            .find("fnprepare_external_product_consumer(")
            .expect("prepare_external_product_consumer");
        let naming_test = project_source[preparation..]
            .find("PinnedSnapshotNaming::CurrentHeadOfCaller")
            .expect("the preparation branches on the own-head naming");
        assert!(
            project_source[preparation..preparation + naming_test]
                .contains("current_head_logical_project(")
                || project_source[preparation + naming_test..]
                    .contains("current_head_logical_project("),
            "the preparation proves the caller's own head itself"
        );
        let (file, before) = found
            .iter()
            .find(|(file, _)| file == "engine/ryeos-executor/src/execution/project_source.rs")
            .expect("the arm");
        assert_eq!(
            file, "engine/ryeos-executor/src/execution/project_source.rs",
            "{variant} built outside project_source.rs"
        );
        // The arm it belongs to is the last source arm opened before it.
        let last_arm = [
            "ProjectSource::PushedHead{",
            "ProjectSource::Snapshot{hash}=>",
            "ProjectSource::CaptureLiveFullProject=>",
        ]
        .iter()
        .filter_map(|arm| before.rfind(arm).map(|at| (at, *arm)))
        .max()
        .map(|(_, arm)| arm)
        .unwrap();
        assert!(
            last_arm.starts_with(arm),
            "{variant} is built in the arm `{last_arm}`, not `{arm}`"
        );
    }
}

/// Sites that name a snapshot the node derived from a run it recorded. Each
/// takes its source run from the node's own context, and is counted here so a
/// new one is a visible change.
const DERIVED_FROM_THREAD_SITES: &[(&str, usize)] = &[
    ("engine/ryeos-executor/src/execution/runner.rs", 3),
    ("engine/ryeos-executor/src/execution/project_source.rs", 1),
    ("engine/ryeos-executor/src/execution/runtime_dispatch.rs", 1),
];

#[test]
fn derived_from_thread_is_built_only_at_the_listed_sites() {
    let root = crates_root();
    let mut files = Vec::new();
    sources(&root, &mut files);
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if relative.contains("snapshot_reach") {
            continue;
        }
        let text = squeezed(&file);
        let built = text
            .matches("PinnedSnapshotNaming::DerivedFromThread{source_thread_id:")
            .count();
        let expected = DERIVED_FROM_THREAD_SITES
            .iter()
            .find(|(listed, _)| *listed == relative)
            .map_or(0, |(_, count)| *count);
        assert_eq!(built, expected, "{relative}: DerivedFromThread literals");
    }
}

/// `CapturedByNode` marks a hash the node's own capture or seal returned in the
/// same call, handed straight to the chokepoint. It is built only where the
/// capture happens: the capture arm of `resolve_project_context`, the
/// workspace-input capture, and `spawn_naming`, which the two spawn files call
/// with the hashes their own capture or seal calls returned.
#[test]
fn captured_by_node_is_built_only_where_the_node_captures() {
    let root = crates_root();
    let mut files = Vec::new();
    sources(&root, &mut files);
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = squeezed(&file);
        let text = production(&text);
        let built = text.matches("PinnedSnapshotNaming::CapturedByNode").count();
        let expected = match relative.as_str() {
            "engine/ryeos-executor/src/execution/project_source.rs" => 1,
            "engine/ryeos-executor/src/execution/runtime_dispatch.rs" => 1,
            // its own match arm and `spawn_naming`
            "engine/ryeos-executor/src/execution/snapshot_reach/mod.rs" => 2,
            _ => 0,
        };
        if relative.contains("snapshot_reach/tests") || relative.contains("/tests/") {
            continue;
        }
        assert_eq!(built, expected, "{relative}: CapturedByNode literals");
    }
    let dispatch = squeezed(&root.join("engine/ryeos-executor/src/execution/runtime_dispatch.rs"));
    let capture = dispatch
        .find("capture_runtime_workspace_input_generation(")
        .expect("workspace-input capture call");
    let named = dispatch
        .find("PinnedSnapshotNaming::CapturedByNode")
        .expect("workspace-input naming");
    assert!(capture < named, "the naming sits after the capture call");
    for (file, calls) in [
        (
            "engine/ryeos-executor/src/execution/spawn_follow_child.rs",
            2,
        ),
        (
            "engine/ryeos-executor/src/execution/spawn_detached_child.rs",
            1,
        ),
    ] {
        let text = squeezed(&root.join(file));
        assert_eq!(
            text.matches("snapshot_reach::spawn_naming(").count(),
            calls,
            "{file}: spawn_naming calls"
        );
    }
}

/// `spawn_naming` builds no `Pending`: a hash that was not captured for this
/// parent is named through the parent's own record. A hash bound by an earlier
/// call of the same spawn joins the captured list only where the bound
/// authority is read back by the parent's own follow key or operation id.
#[test]
fn spawn_naming_builds_no_pending_and_read_back_is_pinned_to_its_keys() {
    let root = crates_root();
    let text = squeezed(&root.join("engine/ryeos-executor/src/execution/snapshot_reach/mod.rs"));
    let text = production(&text);
    assert_eq!(
        text.matches("PinnedSnapshotNaming::Pending{piece:").count(),
        0,
        "snapshot_reach builds no Pending"
    );
    let follow = squeezed(&root.join("engine/ryeos-executor/src/execution/spawn_follow_child.rs"));
    let follow = production(&follow);
    let read_back = follow
        .find("ifletSome(authority)=waiter.child_project_authority.clone(){")
        .expect("the follow re-drive reads the waiter's bound authority");
    assert!(
        follow[read_back..]
            .starts_with("ifletSome(authority)=waiter.child_project_authority.clone(){")
            && follow[read_back..read_back + 400].contains("node_captured.extend("),
        "follow adds the read-back hash right where it reads the waiter's record"
    );
    let detach =
        squeezed(&root.join("engine/ryeos-executor/src/execution/spawn_detached_child.rs"));
    let detach = production(&detach);
    let extend = detach
        .find("node_captured.extend(reserved_intent.child_project_authority")
        .expect("detach adds the read-back hash from the operation's own intent");
    let check = detach
        .find("reserved_intent.first_caller_thread_id!=parent_thread_id")
        .expect("detach checks the intent belongs to this parent");
    assert!(
        check < extend,
        "the parent check comes before the read-back"
    );
}

/// The one `Pending` left is the resume of a successor prepared before its own
/// record exists (a handoff target's preflight, a continuation). Only the
/// successor preparation reaches it, and it sits in `resume_naming` alone.
#[test]
fn the_last_pending_is_the_unrecorded_successor_resume_and_nothing_else() {
    let root = crates_root();
    let runner = squeezed(&root.join("engine/ryeos-executor/src/execution/runner.rs"));
    assert_eq!(
        runner
            .matches("PinnedSnapshotNaming::Pending{piece:")
            .count(),
        1,
        "runner.rs builds Pending once"
    );
    let at = runner.find("PinnedSnapshotNaming::Pending{piece:").unwrap();
    let start = runner[..at]
        .rfind("fnresume_naming(")
        .expect("in resume_naming");
    assert!(
        !runner[start..at].contains("\nfn") && at - start < 900,
        "the Pending is inside resume_naming"
    );
    let mut callers = Vec::new();
    let mut files = Vec::new();
    sources(&root, &mut files);
    for file in files {
        let text = squeezed(&file);
        if text.contains("execution_params_from_sealed_successor_request(")
            && !text.contains("pubfnexecution_params_from_sealed_successor_request(")
        {
            callers.push(file.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    assert_eq!(callers, ["launch.rs"], "only successor preparation");
}

/// A handoff target's snapshot is vouched for only by the placement that
/// verified it: the naming is built in one place and the only callers of the
/// remote successor preparation are the two placement steps.
#[test]
fn a_verified_placement_naming_comes_only_from_the_placement_steps() {
    let root = crates_root();
    let mut files = Vec::new();
    sources(&root, &mut files);
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = squeezed(&file);
        let text = text.as_str();
        let callers = text
            .matches("prepare_remote_machine_successor_launch(")
            .count()
            - text
                .matches("pubasyncfnprepare_remote_machine_successor_launch(")
                .count();
        let expected =
            usize::from(relative == "daemon/ryeos-api/src/handlers/worker_placements.rs") * 2;
        assert_eq!(
            callers, expected,
            "{relative}: remote successor preparation callers"
        );
        let built = text
            .matches("ResumeSnapshotProof::VerifiedPlacement(")
            .count();
        let expected = match relative.as_str() {
            // the enum variant's own definition is `VerifiedPlacement(&'astr)`
            "engine/ryeos-executor/src/execution/launch.rs" => 1,
            "engine/ryeos-executor/src/execution/runner.rs" => 1,
            _ if relative.ends_with("detached_input_checkout_tests.rs") => 3,
            _ => 0,
        };
        assert_eq!(built, expected, "{relative}: VerifiedPlacement proofs");
    }
}

/// A schedule's pinned snapshot is judged when it is written (register and
/// reauthorize), at bind and at every fire, through the registrant's live grant
/// (or the node's own, for a node-owned schedule).
#[test]
fn the_scheduler_judges_reach_at_write_bind_and_every_fire() {
    let root = crates_root();
    let text = squeezed(&root.join("bin/daemon/src/scheduler_impl.rs"));
    assert!(
        text.matches("schedule_admission::schedule_reach_scope(")
            .count()
            >= 2,
        "bind (node-owned) and fire both judge through schedule_reach_scope"
    );
    assert!(
        text.contains("PinnedSnapshotNaming::RequestNamed{"),
        "the fire judges the named snapshot"
    );
    assert!(
        text.contains("snapshot_reach_for_item("),
        "the bind judges the registering caller"
    );
    for file in [
        "daemon/ryeos-api/src/handlers/scheduler_register.rs",
        "daemon/ryeos-api/src/handlers/scheduler_reauthorize.rs",
    ] {
        assert!(
            squeezed(&root.join(file)).contains("refuse_unreachable_pinned_snapshot("),
            "{file} refuses an unreachable snapshot before a schedule is written"
        );
    }
}

/// No path that writes a schedule skips the snapshot check: each handler that
/// runs the write-time authority check also runs the snapshot check, and the
/// project deploy path asks for both wherever it asks for the first.
#[test]
fn every_schedule_writing_path_checks_the_pinned_snapshot() {
    let root = crates_root();
    let handlers = root.join("daemon/ryeos-api/src/handlers");
    let mut checked = 0;
    for entry in std::fs::read_dir(&handlers).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = squeezed(&path);
        if !text.contains("refuse_authority_that_cannot_hold_at_fire(") {
            continue;
        }
        // A manual fire judges the snapshot at the fire, not at a write.
        if name == "scheduler_run_now.rs" {
            continue;
        }
        checked += 1;
        assert!(
            text.contains("refuse_unreachable_pinned_snapshot("),
            "{name} writes a schedule without the snapshot check"
        );
    }
    assert!(
        checked >= 2,
        "the register and reauthorize handlers are checked"
    );
    // A bundle install writes schedules too.
    let install = squeezed(&handlers.join("bundle_install/schedules.rs"));
    assert!(
        install.contains("refuse_unreachable_pinned_snapshot_blocking("),
        "a bundle install writes a schedule without the snapshot check"
    );
    let deploy_file = squeezed(&root.join("daemon/ryeos-scheduler-service/src/project.rs"));
    let deploy = production(&deploy_file);
    assert_eq!(
        deploy.matches(".require_execution_admissible(").count(),
        deploy.matches(".require_snapshot_reachable(").count(),
        "project deploy checks the snapshot wherever it checks the authority"
    );
}

/// The write-time snapshot check runs on a node-state copy with no extension
/// table (a retained deploy session keeps it). Nothing the check reads may
/// reach into that table, so it stays true if one of them ever does.
#[test]
fn the_snapshot_check_never_reads_the_extension_table() {
    let root = crates_root();
    for file in [
        "engine/ryeos-executor/src/execution/snapshot_reach/mod.rs",
        "engine/ryeos-executor/src/execution/mod.rs",
        "daemon/ryeos-app/src/project_owner.rs",
        "daemon/ryeos-app/src/scheduled_execution_authority.rs",
        "daemon/ryeos-app/src/launch_authority.rs",
        "daemon/ryeos-api/src/schedule_admission.rs",
    ] {
        let text = squeezed(&root.join(file));
        let text = production(&text);
        // The one place the copy is made names the field to leave it empty.
        let text = text.replace("extensions:std::sync::Arc::new(", "");
        assert!(
            !text.contains("extensions"),
            "{file} reads the extension table, which the deploy check's node-state copy leaves empty"
        );
    }
    let project_source =
        squeezed(&root.join("engine/ryeos-executor/src/execution/project_source.rs"));
    let start = project_source
        .find("pubfnsnapshot_in_own_head_history(")
        .or_else(|| project_source.find("fnsnapshot_in_own_head_history("))
        .expect("the own-head history check is in project_source.rs");
    let body = &project_source[start..];
    let end = body[10..]
        .find("pubfn")
        .map_or(body.len().min(6000), |at| at + 10);
    assert!(
        !body[..end].contains("extensions"),
        "snapshot_in_own_head_history reads the extension table"
    );
}
