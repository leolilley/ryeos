// Every non-test caller of the functions that decide whether a key is the
// node's operator. Operator class unlocks data, acts and durable operations
// at each of them, and a key, local or a forwarded `remote_principal`, is the
// operator only if it is the configured operator key or an active
// Operator-role signer, so a new caller is a new place where that rule
// matters. This guard counts the callers and holds, in `CALLERS` below,
// the reason for every file that calls one: what operator class unlocks there
// and the test that shows a non-operator key is refused or narrowed. A new
// caller fails it until the count changes here together with its row.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// (function, expected count of `name(` occurrences in non-test source outside
/// operator_authority.rs: the file without its `#[cfg(test)]` items, so code
/// after a test module counts). The seventh is a substring of the third, as the
/// scan counts text.
const EXPECTED: &[(&str, usize)] = &[
    ("require_admitted_operator(", 112),
    ("require_admitted_operator_or_this_node(", 1),
    ("disclosure_class_for(", 16),
    ("admitted_operator_authority_digest(", 11),
    ("admitted_operator_authority_for_principal(", 10),
    ("admitted_binding_owner_authority_for_principal(", 1),
    ("retained_admitted_operator_authority(", 5),
    ("retained_admitted_operator_authority_digest(", 1),
    ("is_operator_key(", 6),
    ("disclosure_class_for_key(", 1),
];

/// What operator class unlocks at a caller, and the test that shows a key
/// that is not the operator is refused or narrowed there. Class is DATA (an
/// unshaped answer), ACT (a mutation or side effect) or DURABLE-OP (creates or
/// owns a durable operator record).
struct Caller {
    files: &'static [&'static str],
    class: &'static str,
    unlocks: &'static str,
    test: &'static str,
}

/// One row per group of caller files; every file that calls a function in
/// `EXPECTED` is in exactly one row, and every file in a row calls one.
const CALLERS: &[Caller] = &[
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/models_options.rs"],
        class: "DATA",
        unlocks: "whether the model choices of models/options are enabled or shown as rebind_operator_only: a member reads its own thread's current values and every choice disabled, the operator reads the real enabled and disabled reasons",
        test: "crates/daemon/ryeos-api/tests/models_options_scope.rs::a_member_sees_every_choice_disabled_as_rebind_operator_only; an_operator_sees_the_real_reasons",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/threads_input.rs"],
        class: "ACT",
        unlocks: "whether a continuation may rebind a ref binding of the thread (the model binding, and any other name the runtime contract allows): a caller that is not the operator is refused rebind_operator_only before any successor is prepared, the operator is held to the model choices models/options lists",
        test: "crates/daemon/ryeos-api/tests/models_options_scope.rs::a_member_rebind_is_refused_rebind_operator_only; an_operator_rebind_to_an_offered_choice_is_allowed; crates/bin/daemon/tests e2e_directive_non_operator_rebind_is_refused_uniformly (the uniform refusal end to end)",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/usage_window.rs"],
        class: "DATA",
        unlocks: "node-wide usage totals across every subject (scope node); a member reads only its own",
        test: "crates/daemon/ryeos-api/tests/usage_window_scope.rs::a_member_asking_for_node_is_refused_with_a_typed_code",
    },
    Caller {
        files: &[
            "crates/bin/daemon/src/uds/server/dedicated_sessions.rs",
            "crates/bin/daemon/src/uds/server/workload_client.rs",
        ],
        class: "DURABLE-OP / ACT",
        unlocks: "the start of a dedicated session pins the retained operator digest; the boot-time operator check",
        test: "none",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/dedicated_sessions.rs"],
        class: "DATA / DURABLE-OP",
        unlocks: "reads of an owned session and placement; resume of a handoff",
        test: "none",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/handlers/external_content_activate.rs",
            "crates/daemon/ryeos-app/src/managed_external_content_operation.rs",
        ],
        class: "DURABLE-OP",
        unlocks: "managed activation and its receipt",
        test: "managed_activation_rejects_a_remote_node_principal; managed_activation_admits_an_origin_bound_remote_principal (weakened: it no longer proves the operator path)",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/external_content_activation.rs"],
        class: "DATA",
        unlocks: "the read-back of a managed activation's durable job, current receipt and component bindings by job id or activation id; the check runs before any lookup",
        test: "a_non_operator_gets_the_same_refusal_for_an_existing_and_an_unknown_id",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/handlers/external_content_bind.rs",
            "crates/daemon/ryeos-api/src/handlers/external_content_products.rs",
            "crates/daemon/ryeos-app/src/operator_external_content.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/retained_binding.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/retained_product.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/retained_result.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/products.rs",
        ],
        class: "DURABLE-OP / DATA",
        unlocks: "binding, producing, composing and importing owner content; pins authority digests",
        test: "several in external_content_products and external_content_retained_binding",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-app/src/operator_external_content/candidate_program.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/consumer_qualification_context.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/content_qualification.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/product_build.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/product_composition.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/product_program.rs",
        ],
        class: "DURABLE-OP / ACT / DATA",
        unlocks: "qualification and composition records",
        test: "none found",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
            "crates/daemon/ryeos-app/src/state_store/external_allocation.rs",
            "crates/daemon/ryeos-app/src/state_store/external_qualification.rs",
            "crates/daemon/ryeos-app/src/external_placement.rs",
            "crates/daemon/ryeos-app/src/guest_runtime_upload.rs",
            "crates/daemon/ryeos-app/src/operator_guest_runtime_materialization.rs",
            "crates/daemon/ryeos-app/src/operator_guest_runtime_materialization/publication.rs",
        ],
        class: "DURABLE-OP / ACT / DATA",
        unlocks: "allocations, scratch reservations, snapshot production and termination",
        test: "none",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/handlers/objects_get.rs",
            "crates/daemon/ryeos-api/src/handlers/objects_stage_chunk.rs",
            "crates/daemon/ryeos-api/src/handlers/external_content_product_offer.rs",
        ],
        class: "DATA / ACT",
        unlocks: "object bytes read (any-root get) and written; the push-origin check",
        test: "none",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/handlers/credential_profiles.rs",
            "crates/daemon/ryeos-app/src/provider_inventory.rs",
            "crates/daemon/ryeos-api/src/handlers/federation_heads_list.rs",
        ],
        class: "DATA",
        unlocks: "credential profiles, provider inventory, federation heads",
        test: "credential_profiles_list.rs",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/handlers/product_qualification_launch.rs",
            "crates/daemon/ryeos-api/src/handlers/worker_placements.rs",
            "crates/daemon/ryeos-app/src/thread_lifecycle/sealed_request.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/qualification_testimony.rs",
        ],
        class: "DURABLE-OP / ACT",
        unlocks: "launch authority pinned into placements and sealed requests",
        test: "none",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-ui/src/handlers/ui_projects.rs",
            "crates/daemon/ryeos-ui/src/seat_auth.rs",
        ],
        class: "ACT",
        unlocks: "picks the operator's project store; the seat caller",
        test: "projects_add_refuses_a_non_operator_seat_and_registers_nothing and the operator-seat tests (local operator only)",
    },
    Caller {
        files: &[
            "crates/engine/ryeos-executor/src/execution/external_guest_runtime_product.rs",
            "crates/engine/ryeos-executor/src/execution/project_source.rs",
        ],
        class: "DURABLE-OP / ACT",
        unlocks: "guest runtime product staging; the external product consumer",
        test: "none",
    },
    Caller {
        files: &[
            "crates/bin/daemon/src/scheduler_impl.rs",
            "crates/daemon/ryeos-api/src/handlers/bundle_release_execution.rs",
            "crates/daemon/ryeos-api/src/handlers/bundle_smoke.rs",
            "crates/daemon/ryeos-api/src/routes/invokers/dispatch_invocation.rs",
            "crates/daemon/ryeos-api/src/routes/invokers/service_invocation.rs",
            "crates/daemon/ryeos-api/src/routes/launch.rs",
            "crates/daemon/ryeos-ui/src/handlers/ui_invocations_dispatch.rs",
            "crates/engine/ryeos-executor/src/execution/runtime_dispatch.rs",
            "crates/daemon/ryeos-api/src/handlers/bundle_list.rs",
        ],
        class: "DATA",
        unlocks: "disclosure_class_for shapes every service answer and what an execution may disclose; the staged bundle list is operator-only (bundle_release.rs and execute_mode.rs also call it and are in their own rows)",
        test: "the service_invocation path only (disclosure_class.rs, disclosure_session_class.rs)",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/grants_list.rs"],
        class: "DATA",
        unlocks: "the grants list: the operator sees every grant on the node with its granting authority; any other key sees only the grants of keys with its own owner, without the granting authority",
        test: "grants_list.rs (another_members_grant_never_appears_and_never_moves_the_count; a_key_the_operators_record_adds_and_its_forwarded_remote_get_the_principal_tier; the_principal_answer_leaves_out_the_granting_authority_and_the_key)",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-app/src/operator_external_content/product_qualification.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/product_qualification/content_proof.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/product_qualification/execution_evidence.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/product_qualification/launch.rs",
            "crates/daemon/ryeos-app/src/operator_external_content/product_qualification/runtime_identity.rs",
        ],
        class: "ACT / DURABLE-OP",
        unlocks: "the prove and qualify entry points and the qualification run's own operator checks",
        test: "the shared narrowing test; a non-operator remote principal is refused at require_admitted_operator",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/threads_set_facet.rs"],
        class: "ACT",
        unlocks: "renaming a thread's title when the caller can read the thread without owning it: the operator may, any other reader is refused with thread_title_rename_refused; a caller who cannot read the thread gets not-found whatever its class",
        test: "a_reader_who_is_neither_owner_nor_operator_is_refused_with_a_typed_code (threads_set_facet.rs)",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/endorsements.rs"],
        class: "DATA",
        unlocks: "endorsements list and get: the operator reads every endorsement; any other key reads only those whose project it speaks for",
        test: "a_forwarded_operator_is_admitted_only_as_a_registered_operator_signer (the gate); endorsement_e2e's non-operator cases (the filtered read)",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/handlers/sync_jobs_list.rs",
            "crates/daemon/ryeos-api/src/handlers/sync_jobs_inspect.rs",
        ],
        class: "DATA",
        unlocks: "sync job listing and inspection are operator-only",
        test: "the shared narrowing test; a non-operator remote principal is refused by require_admitted_operator",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/threads_attestation.rs"],
        class: "DATA",
        unlocks: "threads/attestation: the operator, judged by key, reads any thread's job attestation on its node; any other key reads only the attestation of a thread it owns, and an unknown thread is not found",
        test: "e2e_a_member_reads_and_verifies_only_its_own_threads_attestation (ryeosd/tests/directive_runs/directive_runtime_e2e.rs): a member reads and verifies its own thread's attestation; another member is refused it with the same answer as an unknown thread; the operator reads it and it verifies",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/threads_diagnostics.rs"],
        class: "DATA",
        unlocks: "threads/diagnostics: the operator-side reason a launch ended in engine_error at spawn (redacted, bounded, kept in thread_runtime.failure_diagnostics); the thread itself carries only code and step, so the member-readable thread views never hold the reason; the operator check is the handler's first statement and an unknown thread is not found",
        test: "only_the_operator_reads_a_launch_failure_reason (ryeos-api/tests/threads_diagnostics.rs): a non-operator local key and a remote node key are refused, the operator reads the reason",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/objects_read_scope.rs",
            "crates/daemon/ryeos-api/src/routes/secret_floor_gate.rs",
        ],
        class: "DATA",
        unlocks: "IH-76 stage 2, whether the caller is spared the secret floor: the operator reads thread and event objects and streams unmasked; any other key gets owner-only thread records and secret-masked streams and answers (ThreadRecordGate::for_caller asks require_admitted_operator, caller_floor asks disclosure_class_for); operator-ness only removes the floor, never adds a read",
        test: "secret_floor_gate.rs unit tests (operator, non-operator, fail-closed), the objects_read_scope.rs gate tests, placement_read_floor.rs",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/bundle_stage_clear.rs"],
        class: "ACT",
        unlocks: "bundle/stage-clear removes staged bundles from the node's staging area: by digest, every apply-refused stage, or all; no ledger receipt, a tracing line names the operator",
        test: "the_operator_clears_stages_by_digest_by_refusal_or_all_and_nobody_else_can (bundle_staging_apply_e2e.rs): a principal holding the clear capability is refused",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-app/src/live_project_path.rs",
            "crates/daemon/ryeos-api/src/routes/response_modes/execute_mode.rs",
        ],
        class: "ACT",
        unlocks: "live-path admission: the operator gets today's answers at any live path; any other key is admitted only at an exact canonical root registered to an owner it speaks for, else live_project_not_registered_to_caller (execute_mode.rs also calls disclosure_class_for)",
        test: "ryeos-ui/tests/live_project_path.rs (another_key_a_subdirectory_and_an_ancestor_are_refused, every_non_operator_failure_is_byte_equal, the_operator_keeps_its_own_answers); live_path_sites_guard pins every site that must admit",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/handlers/events_chain_replay.rs",
            "crates/daemon/ryeos-api/src/handlers/threads_timeline.rs",
        ],
        class: "DATA",
        unlocks: "whether the caller reads a chain whole: the operator reads every thread's events and the whole timeline; any other key, after the root-owner check, receives only the events, timeline entries and usage of threads it owns",
        test: "chain_replay_event_owner.rs (the operator sees its whole chain; the root owner sees only its own threads; usage totals scoped; a non-root-owner refused)",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/handlers/remote_descriptor.rs",
            "crates/daemon/ryeos-api/src/handlers/remote_sync_project_ai.rs",
            "crates/daemon/ryeos-api/src/handlers/remote_project_status.rs",
            "crates/daemon/ryeos-api/src/handlers/remote_doctor.rs",
            "crates/daemon/ryeos-api/src/handlers/remote_push.rs",
        ],
        class: "ACT",
        unlocks: "services where the node key signs or acts are the operator's alone; outbound_principal: node is refused outbound_principal_node_operator_only to any caller but the admitted operator or the node itself",
        test: "remote_node_signing_operator_only.rs; no_shipped_profile_grants_a_node_signing_capability",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/bundle_release.rs"],
        class: "ACT / DURABLE-OP",
        unlocks: "the operator alone drives a bundle release (the first release of a catalog and later submissions, tree signing, release authorization, publication requests, finalize, set composition, remote catalog publish, status), checked before the request is parsed; a release graph's callback passes only when the operator launched it (also calls disclosure_class_for)",
        test: "operator_only_release_services_refuse_a_non_operator_key_before_acting; release_graph_callback_acts_for_the_launching_principal",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/handlers/bundle_pull.rs",
            "crates/daemon/ryeos-api/src/handlers/remote_import_admitted_root.rs",
            "crates/daemon/ryeos-api/src/handlers/trust_list.rs",
        ],
        class: "ACT / DATA",
        unlocks: "pulling a bundle and importing an admitted root act on this node's paths and trust; trust/show discloses a signer's record and event chain; each is judged before anything is fetched, read or imported",
        test: "bundle_pull_trust_show_and_root_import_refuse_every_key_but_the_operator (path_services_admission.rs)",
    },
    Caller {
        files: &[
            "crates/daemon/ryeos-api/src/handlers/external_execution_settle_unknown_allocation.rs",
            "crates/daemon/ryeos-api/src/handlers/maintenance_gc.rs",
        ],
        class: "ACT",
        unlocks: "settling an unknown external allocation and running maintenance GC change the node's ledger and stores; the operator's alone, judged before the request is parsed; maintenance/gc also admits this node itself, which runs its own maintenance schedule (require_admitted_operator_or_this_node), and refuses a remote node's key",
        test: "act_before_refusal.rs (non_operators_are_refused_before_the_request_is_parsed_or_acted_on, the_operator_is_not_refused_by_the_operator_check, maintenance_gc_admits_the_node_key_as_a_schedule_fire_presents_it, the_node_key_with_a_forwarding_origin_is_not_a_node_fire)",
    },
    Caller {
        files: &["crates/daemon/ryeos-api/src/handlers/remote_pull.rs"],
        class: "ACT",
        unlocks: "remote/pull creates and writes a host output directory, so it is the operator's alone, judged before the request is read",
        test: "remote_pull_is_the_operators_alone_and_touches_no_path_for_anyone_else (path_services_admission.rs)",
    },
    Caller {
        files: &["crates/daemon/ryeos-app/src/membership_judgement.rs"],
        class: "ACT",
        unlocks: "whether a grant is judged by membership: the operator key and an active Operator-role signer are not, so they hold their grant's whole scopes with no class ceiling and no launch-capability refusal; every other key, a device key the operator's record adds included, is cut by its class",
        test: "a_key_the_operators_record_adds_is_judged_by_membership (ryeos-api/src/auth.rs)",
    },
    Caller {
        files: &["crates/daemon/ryeos-app/src/runtime_capability_admission.rs"],
        class: "ACT",
        unlocks: "project-space minting of runtime callback capabilities from a project's own signed manifest is the operator key's or an active Operator-role signer's alone",
        test: "only_the_operator_key_and_an_active_operator_signer_mint (ryeos-api/tests/project_mint_judgement.rs)",
    },
    Caller {
        files: &["crates/daemon/ryeos-ui/src/session_surface_policy.rs"],
        class: "ACT",
        unlocks: "which Surfaces a seat opens, and the presentation-root ceiling at mint and on every root dispatch (session_root_policy.rs, through admitted_class_surfaces): the operator key and an active Operator-role signer open any Surface and any root; every other key opens only the Surfaces its membership class names, and its root is held to those Surfaces' ceilings",
        test: "a_device_key_the_record_adds_opens_only_what_its_own_class_names (ryeos-ui/tests/session_surface_policy.rs); a_key_of_the_operators_owner_is_held_to_its_class_and_an_operator_signer_is_not (ryeos-ui/tests/session_root_policy.rs)",
    },
    Caller {
        files: &["crates/engine/ryeos-executor/src/execution/runner.rs"],
        class: "ACT",
        unlocks: "which live directory a resumed run may name: the operator key and an active Operator-role signer name any directory the node allows; every other key needs a checkout registered to an owner it speaks for",
        test: "a_key_the_record_adds_naming_an_unregistered_directory_is_refused_but_an_operator_key_is_not (ryeos-ui/tests/resume_readmission.rs)",
    },
    Caller {
        files: &["crates/bin/daemon/src/main.rs"],
        class: "DATA",
        unlocks: "the disclosure class of a live session that holds only a key: the operator key and an active Operator-role signer see the operator tier, every other key the principal tier; this agrees with disclosure_class_for for every key",
        test: "the_two_disclosure_judges_agree_on_record_signer_and_retired_keys (ryeos-api/tests/disclosure_class.rs)",
    },
    Caller {
        files: &["crates/daemon/ryeos-app/src/retained_operator_owners.rs"],
        class: "DATA",
        unlocks: "the read-only list of retained items pinned by a key that is not the operator, for the daemon's start record and the doctor status; it grants nothing and exempts nothing, and each listed item is still refused where it is re-validated",
        test: "a_session_pinned_by_a_key_the_record_adds_is_listed_with_both_cures_then_refused; a_binding_owner_pinned_by_a_key_the_record_adds_is_listed_and_refused; an_item_pinned_by_an_active_operator_signer_is_not_listed (ryeos-api/tests/retained_operator_owners.rs)",
    },
    Caller {
        files: &["crates/bin/cli/src/doctor_record_keys.rs"],
        class: "DATA",
        unlocks: "the operator-local doctor row of record keys with no live grant: a key that is the operator is left out, since its standing comes from no grant; the row grants, refuses and changes nothing",
        test: "a_key_that_is_the_operator_is_never_listed (crates/bin/cli/src/doctor_record_keys.rs)",
    },
];

fn sources(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            sources(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path.strip_prefix(root).unwrap().to_owned());
        }
    }
}

#[test]
fn the_operator_decision_functions_have_exactly_the_callers_the_impact_table_lists() {
    let root = ryeos_engine::test_support::workspace_root();
    let mut files = Vec::new();
    sources(&root, &root.join("crates"), &mut files);
    assert!(files.len() > 500, "the sweep found {} files", files.len());
    let mut counts = vec![0_usize; EXPECTED.len()];
    let mut calling_files = std::collections::BTreeSet::new();
    // Production text is the file without its `#[cfg(test)]` items (the shared
    // helper blanks each item and keeps the code around it); the floor fails
    // the guard if the marker's spelling stops matching and the cut silently
    // stops applying.
    let mut with_test_module = 0_usize;
    for file in &files {
        if file.to_string_lossy() == "crates/daemon/ryeos-app/src/operator_authority.rs" {
            continue;
        }
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let body = rust_source_text::production_text(&file.to_string_lossy(), &text);
        with_test_module += usize::from(body.lines().ne(text.lines()));
        for (index, (name, _)) in EXPECTED.iter().enumerate() {
            let found = body.matches(name).count();
            counts[index] += found;
            if found > 0 {
                calling_files.insert(file.to_string_lossy().into_owned());
            }
        }
    }
    assert!(
        with_test_module > 800,
        "only {with_test_module} files have a top-level test module: the cut marker no longer matches"
    );
    let mismatches: Vec<String> = EXPECTED
        .iter()
        .zip(&counts)
        .filter(|((_, expected), found)| expected != *found)
        .map(|((name, expected), found)| {
            format!("{name}: expected {expected} callers, found {found}")
        })
        .collect();
    assert!(
        mismatches.is_empty(),
        "the set of operator-decision callers changed; add the new caller to CALLERS \
         (class, what it unlocks, test) and update EXPECTED:\n{}",
        mismatches.join("\n")
    );
    let mut rows_by_file = std::collections::BTreeMap::new();
    for (index, row) in CALLERS.iter().enumerate() {
        assert!(
            !row.class.trim().is_empty()
                && !row.unlocks.trim().is_empty()
                && !row.test.trim().is_empty(),
            "CALLERS row {index} ({:?}) leaves its class, what it unlocks or its test empty",
            row.files
        );
        for file in row.files {
            if let Some(earlier) = rows_by_file.insert(*file, index) {
                panic!("{file} is in CALLERS rows {earlier} and {index}; a file has one row");
            }
        }
    }
    let unlisted: Vec<&String> = calling_files
        .iter()
        .filter(|file| !rows_by_file.contains_key(file.as_str()))
        .collect();
    assert!(
        unlisted.is_empty(),
        "these files call an operator-decision function and have no row in CALLERS (class, \
         what operator class unlocks there, and the test with a non-operator key): {unlisted:#?}"
    );
    let stale: Vec<&&str> = rows_by_file
        .keys()
        .filter(|file| !calling_files.contains(**file))
        .collect();
    assert!(
        stale.is_empty(),
        "these CALLERS rows name files that no longer call an operator-decision function; \
         remove them: {stale:#?}"
    );
}
