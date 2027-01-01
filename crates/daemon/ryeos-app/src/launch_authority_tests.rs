//! The launch check: the acting key's live grant, judged by the one check.

use super::*;
use ryeos_node_runtime::condition::Condition;
use ryeos_node_runtime::identity::{GrantContent, GrantExpiry, GrantTerms};

const CAPABILITY: &str = "ryeos.execute.tool.test/job";

/// A node's state, with the store and the folder it lives in kept alive
/// for the test (bind them in this order, so the state drops first).
fn state() -> (
    tempfile::TempDir,
    crate::state_store::test_native::TestStateStore,
    AppState,
) {
    let root = tempfile::tempdir().unwrap();
    let (store, state) = crate::state::test_support::build(root.path()).unwrap();
    (root, store, state)
}

/// Write a node-signed grant for the key made from `seed`; returns its
/// fingerprint.
fn grant(state: &AppState, seed: u8, content: &GrantContent, terms: &GrantTerms) -> String {
    use base64::Engine as _;
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
    let verifying_key = key.public_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
    std::fs::create_dir_all(&state.config.authorized_keys_dir).unwrap();
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(verifying_key.raw_bytes()),
        content,
        "2026-01-01T00:00:00Z",
        terms,
        state.identity.signing_key(),
    )
    .unwrap();
    fingerprint
}

fn direct(capabilities: &[&str]) -> GrantContent {
    GrantContent::for_tests(
        "launcher",
        &capabilities
            .iter()
            .map(|capability| (*capability).to_owned())
            .collect::<Vec<_>>(),
    )
}

fn inputs(acting: &str, capabilities: &[&str], facts: Option<RequestFacts>) -> LaunchInputs {
    LaunchInputs {
        acting_principal: format!("fp:{acting}"),
        capabilities: capabilities
            .iter()
            .map(|capability| (*capability).to_owned())
            .collect(),
        owner: Ok(Owner::Known(ryeos_node_runtime::grant_body::test_identity())),
        request_facts: facts,
    }
}

fn code(result: Result<(), LaunchRefusal>) -> &'static str {
    match result {
        Err(refusal @ LaunchRefusal::Refused { .. }) => refusal.code(),
        Err(LaunchRefusal::Unavailable(cause)) => panic!("unavailable, not refused: {cause}"),
        Ok(()) => panic!("the launch was admitted"),
    }
}

#[test]
fn a_key_holding_the_capability_is_admitted_and_one_without_it_is_refused() {
    let (_root, _store, state) = state();
    let holder = grant(&state, 11, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    admit_launch(&state, &inputs(&holder, &[CAPABILITY], None)).unwrap();
    let other = grant(
        &state,
        12,
        &direct(&["ryeos.execute.tool.test/other"]),
        &GrantTerms::for_tests(),
    );
    assert_eq!(
        code(admit_launch(&state, &inputs(&other, &[CAPABILITY], None))),
        "capability_missing"
    );
}

#[test]
fn a_key_with_no_grant_is_refused() {
    let (_root, _store, state) = state();
    let fingerprint = lillux::signature::compute_fingerprint(
        &lillux::crypto::Ed25519SigningKey::from_seed(&[13; 32]).public_key(),
    );
    assert_eq!(
        code(admit_launch(
            &state,
            &inputs(&fingerprint, &[CAPABILITY], None)
        )),
        "launch_grant_missing"
    );
}

#[test]
fn a_tombstoned_grant_is_refused() {
    let (_root, _store, state) = state();
    let holder = grant(&state, 14, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let stored = ryeos_node_runtime::identity::load_verified_authorized_key(
        &holder,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    ryeos_node_runtime::grant_revocation::write_tombstone(
        &ryeos_node_runtime::grant_revocation::revocations_dir(&state.config.authorized_keys_dir),
        &holder,
        &stored.source_file_hash,
        "fp:operator",
        "test",
        None,
        &state.identity,
    )
    .unwrap();
    assert_eq!(
        code(admit_launch(&state, &inputs(&holder, &[CAPABILITY], None))),
        "grant_revoked"
    );
}

#[test]
fn an_expired_grant_is_refused() {
    let (_root, _store, state) = state();
    let holder = grant(
        &state,
        15,
        &direct(&[CAPABILITY]),
        &GrantTerms {
            expires_at: GrantExpiry::At(1_000),
            ..GrantTerms::for_tests()
        },
    );
    assert_eq!(
        code(admit_launch(&state, &inputs(&holder, &[CAPABILITY], None))),
        "grant_expired"
    );
}

#[test]
fn a_removed_grant_is_refused_as_missing() {
    let (_root, _store, state) = state();
    let holder = grant(&state, 16, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    std::fs::remove_file(
        state
            .config
            .authorized_keys_dir
            .join(format!("{holder}.toml")),
    )
    .unwrap();
    assert_eq!(
        code(admit_launch(&state, &inputs(&holder, &[CAPABILITY], None))),
        "launch_grant_missing"
    );
}

#[test]
fn a_route_invoker_is_judged_at_its_route_and_an_unknown_principal_is_refused() {
    let (_root, _store, state) = state();
    let mut route = inputs("x", &[CAPABILITY], None);
    route.acting_principal = "route:test-route".to_owned();
    admit_launch(&state, &route).unwrap();
    let mut unknown = inputs("x", &[CAPABILITY], None);
    unknown.acting_principal = "someone".to_owned();
    assert_eq!(
        code(admit_launch(&state, &unknown)),
        "launch_principal_unrecognised"
    );
}

#[test]
fn an_unattended_launch_lacks_a_request_fact_and_says_so() {
    let (_root, _store, state) = state();
    let mut content = direct(&[CAPABILITY]);
    content.conditions = vec![Condition::LocalSocket {}];
    let holder = grant(&state, 17, &content, &GrantTerms::for_tests());
    match admit_launch(&state, &inputs(&holder, &[CAPABILITY], None)) {
        Err(LaunchRefusal::Refused { code, message }) => {
            assert_eq!(code, "condition_unmet");
            assert!(
                message.contains("no live request reaches this launch"),
                "{message}"
            );
        }
        other => panic!("not refused for the absent fact: {other:?}"),
    }
    // The same grant, reached by a live request that arrived on the socket.
    let facts = RequestFacts {
        local_socket: true,
        ..RequestFacts::default()
    };
    admit_launch(&state, &inputs(&holder, &[CAPABILITY], Some(facts))).unwrap();
}

#[test]
fn a_launch_with_no_owner_it_may_run_as_is_refused_with_that_reason() {
    let (_root, _store, state) = state();
    let holder = grant(&state, 18, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let mut ownerless = inputs(&holder, &[CAPABILITY], None);
    ownerless.owner = Err(LaunchRefusal::Refused {
        code: "thread_owner_missing",
        message: "no stamp".to_owned(),
    });
    assert_eq!(
        code(admit_launch(&state, &ownerless)),
        "thread_owner_missing"
    );
}

#[test]
fn a_grant_of_scope_own_does_not_reach_another_identitys_work() {
    let (_root, _store, state) = state();
    let mut content = direct(&[]);
    content
        .capabilities
        .push(ryeos_node_runtime::grant_body::GrantCapability {
            scope: ryeos_node_runtime::grant_body::GrantScope::Own,
            ..ryeos_node_runtime::grant_body::GrantCapability::any(CAPABILITY)
        });
    let holder = grant(&state, 19, &content, &GrantTerms::for_tests());
    // The key acts for no identity this node resolves, so it owns nothing.
    assert_ne!(
        code(admit_launch(&state, &inputs(&holder, &[CAPABILITY], None))),
        "launch_authority_unavailable"
    );
}

/// A schedule fire judges the registrant's live grant by the one check: a
/// capability the grant does not hold pauses it as narrowed.
#[test]
fn a_schedule_capability_outside_the_live_grant_is_typed_narrowed() {
    use ryeos_scheduler_contract::{ScheduleExecution, ScheduleExecutionAuthority};
    let (_root, _store, state) = state();
    let holder = grant(&state, 20, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let execution = |capability: &str| ScheduleExecution {
        owner: ryeos_node_runtime::grant_body::test_identity(),
        authority: ScheduleExecutionAuthority::Authenticated {
            principal_id: format!("fp:{holder}"),
            principal_class:
                ryeos_engine::principal_contract::AuthorizedKeyPrincipalClass::LocalClient,
            effective_origin_site_id: "site:test".to_owned(),
            grant_authority: ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
                principal_grant_hash: "00".repeat(32),
                forwarding: None,
            },
            registration_request_hash: "88".repeat(32),
        },
        capabilities: vec![capability.to_owned()],
        policy: ryeos_engine::execution_contract::ExecutionPolicy::projectless(
            ryeos_engine::execution_contract::ExecutionResponse::Accepted,
        ),
        limits: None,
        max_fires: None,
        expires_at: None,
        sealed_project: None,
    };
    let parts = crate::scheduled_execution_authority::ScheduleAuthorityParts::from_state(&state);
    crate::scheduled_execution_authority::check_live_grant(&parts, &execution(CAPABILITY)).unwrap();
    let error = crate::scheduled_execution_authority::check_live_grant(
        &parts,
        &execution("ryeos.execute.tool.other/job"),
    )
    .expect_err("a capability the grant does not hold is refused");
    let refusal = ryeos_scheduler_contract::ScheduledAuthorityRefusal::find(&error)
        .unwrap_or_else(|| panic!("untyped refusal: {error:#}"));
    assert_eq!(
        refusal.kind,
        ryeos_scheduler_contract::ScheduledAuthorityRefusalKind::CapabilityNoLongerCovered
    );
    assert_eq!(refusal.kind.fire_outcome(), "authority_narrowed");
}

/// A schedule fire reaches every owner's checkouts only while the
/// registrant's live grant holds the schedule's capabilities at scope any:
/// narrowing the grant to scope own withdraws that reach at the next fire.
#[test]
fn a_schedule_reaches_every_owner_only_while_its_live_grant_is_scope_any() {
    use ryeos_scheduler_contract::{ScheduleExecution, ScheduleExecutionAuthority};
    let (_root, _store, state) = state();
    let holder = grant(&state, 21, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let execution = ScheduleExecution {
        owner: ryeos_node_runtime::grant_body::test_identity(),
        authority: ScheduleExecutionAuthority::Authenticated {
            principal_id: format!("fp:{holder}"),
            principal_class:
                ryeos_engine::principal_contract::AuthorizedKeyPrincipalClass::LocalClient,
            effective_origin_site_id: "site:test".to_owned(),
            grant_authority: ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
                principal_grant_hash: "00".repeat(32),
                forwarding: None,
            },
            registration_request_hash: "88".repeat(32),
        },
        capabilities: vec![CAPABILITY.to_owned()],
        policy: ryeos_engine::execution_contract::ExecutionPolicy::projectless(
            ryeos_engine::execution_contract::ExecutionResponse::Accepted,
        ),
        limits: None,
        max_fires: None,
        expires_at: None,
        sealed_project: None,
    };
    let parts = crate::scheduled_execution_authority::ScheduleAuthorityParts::from_state(&state);
    assert!(
        crate::scheduled_execution_authority::live_grant_reaches_every_owner(&parts, &execution)
    );

    // The grant is narrowed to scope own: the next fire is judged on it.
    std::fs::remove_file(
        state
            .config
            .authorized_keys_dir
            .join(format!("{holder}.toml")),
    )
    .unwrap();
    let mut narrowed = direct(&[]);
    narrowed
        .capabilities
        .push(ryeos_node_runtime::grant_body::GrantCapability {
            scope: ryeos_node_runtime::grant_body::GrantScope::Own,
            ..ryeos_node_runtime::grant_body::GrantCapability::any(CAPABILITY)
        });
    assert_eq!(
        grant(&state, 21, &narrowed, &GrantTerms::for_tests()),
        holder
    );
    assert!(
        !crate::scheduled_execution_authority::live_grant_reaches_every_owner(&parts, &execution)
    );
}

/// The grant a schedule fire judges a pinned snapshot's reach under is read
/// live: a registrant holding the capability at scope any reaches every owner's
/// snapshots, narrowing it to scope own withdraws that at the next fire, and
/// removing it leaves nothing.
#[test]
fn a_schedules_snapshot_reach_follows_its_live_grant_at_every_fire() {
    use ryeos_runtime::grant_check::Owner;
    use ryeos_scheduler_contract::{ScheduleExecution, ScheduleExecutionAuthority};
    let (_root, _store, state) = state();
    let holder = grant(&state, 22, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let execution = ScheduleExecution {
        owner: ryeos_node_runtime::grant_body::test_identity(),
        authority: ScheduleExecutionAuthority::Authenticated {
            principal_id: format!("fp:{holder}"),
            principal_class:
                ryeos_engine::principal_contract::AuthorizedKeyPrincipalClass::LocalClient,
            effective_origin_site_id: "site:test".to_owned(),
            grant_authority: ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
                principal_grant_hash: "00".repeat(32),
                forwarding: None,
            },
            registration_request_hash: "88".repeat(32),
        },
        capabilities: vec![CAPABILITY.to_owned()],
        policy: ryeos_engine::execution_contract::ExecutionPolicy::projectless(
            ryeos_engine::execution_contract::ExecutionResponse::Accepted,
        ),
        limits: None,
        max_fires: None,
        expires_at: None,
        sealed_project: None,
    };
    let parts = crate::scheduled_execution_authority::ScheduleAuthorityParts::from_state(&state);
    let holds = |owner: Owner| {
        crate::scheduled_execution_authority::live_grant_holds(
            &parts, &execution, CAPABILITY, owner,
        )
    };
    assert!(holds(Owner::NoneDeclared), "scope any reaches every owner");

    let grant_file = state
        .config
        .authorized_keys_dir
        .join(format!("{holder}.toml"));
    std::fs::remove_file(&grant_file).unwrap();
    let mut narrowed = direct(&[]);
    narrowed
        .capabilities
        .push(ryeos_node_runtime::grant_body::GrantCapability {
            scope: ryeos_node_runtime::grant_body::GrantScope::Own,
            ..ryeos_node_runtime::grant_body::GrantCapability::any(CAPABILITY)
        });
    assert_eq!(
        grant(&state, 22, &narrowed, &GrantTerms::for_tests()),
        holder
    );
    assert!(
        !holds(Owner::NoneDeclared),
        "narrowed to scope own, the next fire no longer reaches every owner"
    );

    std::fs::remove_file(&grant_file).unwrap();
    assert!(
        !holds(Owner::NoneDeclared),
        "a removed grant reaches nothing"
    );
}

/// A schedule's registrant holding the capability at scope own reaches what
/// its own identity owns and not what another owner's identity does; a
/// node-owned schedule whose node key holds no permission reaches nothing.
#[test]
fn a_schedules_scope_own_reach_is_its_own_and_a_node_owned_one_needs_a_node_grant() {
    use ryeos_runtime::grant_check::Owner;
    use ryeos_scheduler_contract::{ScheduleExecution, ScheduleExecutionAuthority};
    let (_root, _store, state) = state();
    let execution_for =
        |principal: String, owner: ryeos_state::principal_id::PrincipalId| ScheduleExecution {
            owner,
            authority: ScheduleExecutionAuthority::Authenticated {
                principal_id: principal,
                principal_class:
                    ryeos_engine::principal_contract::AuthorizedKeyPrincipalClass::LocalClient,
                effective_origin_site_id: "site:test".to_owned(),
                grant_authority: ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
                    principal_grant_hash: "00".repeat(32),
                    forwarding: None,
                },
                registration_request_hash: "88".repeat(32),
            },
            capabilities: vec![CAPABILITY.to_owned()],
            policy: ryeos_engine::execution_contract::ExecutionPolicy::projectless(
                ryeos_engine::execution_contract::ExecutionResponse::Accepted,
            ),
            limits: None,
            max_fires: None,
            expires_at: None,
            sealed_project: None,
        };
    let mut own = direct(&[]);
    own.capabilities
        .push(ryeos_node_runtime::grant_body::GrantCapability {
            scope: ryeos_node_runtime::grant_body::GrantScope::Own,
            ..ryeos_node_runtime::grant_body::GrantCapability::any(CAPABILITY)
        });
    let holder = grant(&state, 31, &own, &GrantTerms::for_tests());
    let stranger = grant(&state, 32, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let owner_of = |key: &str| {
        state
            .engine
            .trust_store
            .owner_for(&format!("fp:{key}"))
            .expect("the key has an owner")
            .principal
    };
    let parts = crate::scheduled_execution_authority::ScheduleAuthorityParts::from_state(&state);
    let execution = execution_for(format!("fp:{holder}"), owner_of(&holder));
    let holds = |owner: Owner| {
        crate::scheduled_execution_authority::live_grant_holds(
            &parts, &execution, CAPABILITY, owner,
        )
    };
    assert!(
        holds(Owner::Known(owner_of(&holder))),
        "a scope-own registrant reaches its own snapshots"
    );
    assert!(
        !holds(Owner::Known(owner_of(&stranger))),
        "a scope-own registrant does not reach another owner's snapshots"
    );
    assert!(
        !holds(Owner::NoneDeclared),
        "a scope-own registrant does not reach what no identity owns"
    );

    let node = state.identity.fingerprint().to_owned();
    let node_execution = execution_for(format!("fp:{node}"), owner_of(&node));
    assert!(
        !crate::scheduled_execution_authority::live_grant_holds(
            &parts,
            &node_execution,
            CAPABILITY,
            Owner::NoneDeclared
        ),
        "a node-owned schedule with no node permission reaches nothing"
    );
}

fn job_record(thread_id: &str, acting: &str) -> crate::state_store::NewThreadRecord {
    crate::state_store::NewThreadRecord {
        thread_id: thread_id.to_owned(),
        chain_root_id: thread_id.to_owned(),
        kind: "runtime".to_owned(),
        item_ref: "runtime:test/callback-job".to_owned(),
        executor_ref: "executor:test/callback-job".to_owned(),
        launch_mode: "wait".to_owned(),
        current_site_id: "site:test".to_owned(),
        origin_site_id: "site:test".to_owned(),
        upstream_thread_id: None,
        requested_by: Some(format!("fp:{acting}")),
        backend_kind: None,
        project_root: None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        base_project_snapshot_hash: None,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
            retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
            canonical_item_ref: "runtime:test/callback-job".to_owned(),
            item_content_hash: "a".repeat(64),
            item_signer_fingerprint: Some("b".repeat(64)),
            item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
            kind_schema_content_hash: "c".repeat(64),
            resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                node_policy: ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(
                ),
            },
        }),
        owner: Some(ryeos_node_runtime::grant_body::test_identity()),
    }
}

/// A process a running job starts through its callback is judged as the
/// job's own acting key, read from the job's thread row: admitted while
/// that key's grant holds the capabilities, refused typed once it does not.
#[test]
fn a_callback_start_is_judged_as_the_jobs_own_key() {
    let (_root, _store, state) = state();
    let holder = grant(&state, 21, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    state
        .state_store
        .create_thread_for_test(&job_record("T-callback-holder", &holder))
        .unwrap();
    admit_callback_start(&state, "T-callback-holder", &[CAPABILITY.to_owned()]).unwrap();

    let narrow = grant(
        &state,
        22,
        &direct(&["ryeos.execute.tool.test/other"]),
        &GrantTerms::for_tests(),
    );
    state
        .state_store
        .create_thread_for_test(&job_record("T-callback-narrow", &narrow))
        .unwrap();
    assert_eq!(
        code(admit_callback_start(
            &state,
            "T-callback-narrow",
            &[CAPABILITY.to_owned()]
        )),
        "capability_missing"
    );

    let lapsed = lillux::signature::compute_fingerprint(
        &lillux::crypto::Ed25519SigningKey::from_seed(&[23; 32]).public_key(),
    );
    state
        .state_store
        .create_thread_for_test(&job_record("T-callback-lapsed", &lapsed))
        .unwrap();
    assert_eq!(
        code(admit_callback_start(
            &state,
            "T-callback-lapsed",
            &[CAPABILITY.to_owned()]
        )),
        "launch_grant_missing"
    );
}

#[test]
fn every_route_invoker_form_is_still_made_by_its_producer() {
    // A form whose producer no longer makes it must leave the list, so the
    // gate never passes a principal nothing produces.
    let daemon = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for (prefix, producers) in ROUTE_INVOKER_PRINCIPAL_FORMS {
        for producer in *producers {
            let source = std::fs::read_to_string(daemon.join(producer)).unwrap();
            assert!(
                source.contains(&format!("\"{prefix}")),
                "{producer} no longer makes a `{prefix}` principal"
            );
        }
    }
}

#[test]
fn an_identity_holds_what_one_of_its_own_live_grants_admits() {
    let (_root, _store, state) = state();
    let holder = grant(&state, 21, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let identity = state
        .engine
        .trust_store
        .owner_for(&holder)
        .unwrap()
        .principal;
    let wanted = [CAPABILITY.to_owned()];
    assert!(identity_holds(&state, &identity, &wanted, None).unwrap());
    // Not a capability no grant of the identity holds.
    let other = ["ryeos.execute.tool.test/other".to_owned()];
    assert!(!identity_holds(&state, &identity, &other, None).unwrap());
    // Not through the grant it is told to leave out.
    assert!(!identity_holds(&state, &identity, &wanted, Some(&holder)).unwrap());
    // Not another identity's grant.
    let stranger = lillux::signature::compute_fingerprint(
        &lillux::crypto::Ed25519SigningKey::from_seed(&[22; 32]).public_key(),
    );
    let stranger = state
        .engine
        .trust_store
        .owner_for(&stranger)
        .unwrap()
        .principal;
    assert!(!identity_holds(&state, &stranger, &wanted, None).unwrap());
}

#[test]
fn a_launch_asking_for_a_host_that_enforces_tool_limits_is_refused_where_none_does() {
    let (_root, _store, state) = state();
    // The test node runs without an enforcing backend.
    assert!(!host_enforces_tool_limits(&state));
    let mut content = direct(&[CAPABILITY]);
    content.conditions = vec![Condition::HostEnforcesToolLimits {}];
    let holder = grant(&state, 18, &content, &GrantTerms::for_tests());
    for facts in [
        None,
        Some(RequestFacts {
            local_socket: true,
            ..RequestFacts::default()
        }),
    ] {
        match admit_launch(&state, &inputs(&holder, &[CAPABILITY], facts.clone())) {
            Err(LaunchRefusal::Refused { code, message }) => {
                assert_eq!(code, "condition_unmet");
                assert!(
                    message.contains("host_enforces_tool_limits") && message.contains("absent"),
                    "{message}"
                );
            }
            other => panic!("{facts:?}: not refused for the absent fact: {other:?}"),
        }
    }
    // The same grant on a host that enforces them.
    let facts = RequestFacts {
        host_enforces_tool_limits: true,
        ..RequestFacts::default()
    };
    admit_launch(&state, &inputs(&holder, &[CAPABILITY], Some(facts))).unwrap();
}

/// What a launch needs beyond its item (a ref binding's execute capability,
/// a runtime's declared ones, an evidence attachment's scan) is judged by the
/// one check of the acting key's live grant: held admits, missing refuses,
/// and an entry that is withdrawn or whose condition is unmet refuses too. A
/// name the launch's own list would set aside as runtime-minted is judged
/// all the same.
#[test]
fn every_capability_a_launch_needs_is_judged_by_the_live_grant() {
    let (_root, _store, state) = state();
    let scan = ryeos_bundle::runtime_authority::bundle_event_cap(
        &ryeos_bundle::manifest::BundleEventOperation::Scan,
        "test-bundle",
        "test-event",
    );
    assert!(
        delegated_capabilities(std::slice::from_ref(&scan)).is_empty(),
        "the scan capability is one the launch's own list sets aside"
    );
    let needs = |capability: &str| vec![capability.to_owned()];

    let holder = grant(
        &state,
        31,
        &direct(&[CAPABILITY, scan.as_str()]),
        &GrantTerms::for_tests(),
    );
    let acting = format!("fp:{holder}");
    admit_launch_capabilities(&state, &acting, None, &[], &needs(CAPABILITY), &[]).unwrap();
    admit_launch_capabilities(&state, &acting, None, &[], &needs(&scan), &[]).unwrap();

    let lacking = grant(&state, 32, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    assert_eq!(
        code(admit_launch_capabilities(
            &state,
            &format!("fp:{lacking}"),
            None,
            &[],
            &needs(&scan),
            &[]
        )),
        "capability_missing"
    );

    let stored = ryeos_node_runtime::identity::load_verified_authorized_key(
        &holder,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    ryeos_node_runtime::grant_revocation::write_tombstone(
        &ryeos_node_runtime::grant_revocation::revocations_dir(&state.config.authorized_keys_dir),
        &holder,
        &stored.source_file_hash,
        "fp:operator",
        "test",
        None,
        &state.identity,
    )
    .unwrap();
    assert_eq!(
        code(admit_launch_capabilities(
            &state,
            &acting,
            None,
            &[],
            &needs(CAPABILITY),
            &[]
        )),
        "grant_revoked"
    );

    let mut conditioned = direct(&[CAPABILITY]);
    conditioned.conditions = vec![Condition::LocalSocket {}];
    let conditioned = grant(&state, 33, &conditioned, &GrantTerms::for_tests());
    assert_eq!(
        code(admit_launch_capabilities(
            &state,
            &format!("fp:{conditioned}"),
            None,
            &[],
            &needs(CAPABILITY),
            &[]
        )),
        "condition_unmet"
    );
}

/// A forwarded schedule's forwarding node is judged at each fire by the one
/// check on its own live grant: admitted while it holds the forwarded-operator
/// attestation capability, refused typed once its grant lacks it or is
/// withdrawn.
#[test]
fn a_forwarding_nodes_attestation_is_judged_by_its_live_grant() {
    use ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE;
    use ryeos_scheduler_contract::{
        ScheduleExecution, ScheduleExecutionAuthority, ScheduledAuthorityRefusal,
        ScheduledAuthorityRefusalKind,
    };
    let (_root, _store, state) = state();
    let attesting = grant(
        &state,
        34,
        &direct(&[FORWARDED_OPERATOR_ATTESTATION_SCOPE]),
        &GrantTerms::for_tests(),
    );
    let lacking = grant(&state, 35, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let execution = |forwarder: &str| ScheduleExecution {
        owner: ryeos_node_runtime::grant_body::test_identity(),
        authority: ScheduleExecutionAuthority::Authenticated {
            principal_id: format!("fp:{}", "9".repeat(64)),
            principal_class:
                ryeos_engine::principal_contract::AuthorizedKeyPrincipalClass::RemotePrincipal,
            effective_origin_site_id: "site:test".to_owned(),
            grant_authority: ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
                principal_grant_hash: "00".repeat(32),
                forwarding: Some(
                    ryeos_engine::principal_contract::ForwardingAuthorityEvidence {
                        source_node_fingerprint: forwarder.to_owned(),
                        source_node_grant_hash: "11".repeat(32),
                        delegation_digest: None,
                        delegation_not_after: None,
                    },
                ),
            },
            registration_request_hash: "88".repeat(32),
        },
        capabilities: vec![CAPABILITY.to_owned()],
        policy: ryeos_engine::execution_contract::ExecutionPolicy::projectless(
            ryeos_engine::execution_contract::ExecutionResponse::Accepted,
        ),
        limits: None,
        max_fires: None,
        expires_at: None,
        sealed_project: None,
    };
    let parts = crate::scheduled_execution_authority::ScheduleAuthorityParts::from_state(&state);
    crate::scheduled_execution_authority::check_forwarding_attestation(
        &parts,
        &execution(&attesting),
    )
    .unwrap();
    for forwarder in [lacking.as_str(), &"7".repeat(64)] {
        let error = crate::scheduled_execution_authority::check_forwarding_attestation(
            &parts,
            &execution(forwarder),
        )
        .expect_err("a forwarding node without the capability is refused");
        let refusal = ScheduledAuthorityRefusal::find(&error)
            .unwrap_or_else(|| panic!("untyped refusal: {error:#}"));
        assert_eq!(
            refusal.kind,
            ScheduledAuthorityRefusalKind::ForwardingAttestationNotCovered
        );
    }
}

/// A route invoker holds no grant: what a launch needs beyond its routed item
/// is judged against the capability list its signed route sealed, never
/// admitted for being a route.
#[test]
fn a_route_invokers_extra_capabilities_are_judged_against_its_sealed_list() {
    let (_root, _store, state) = state();
    let route = "route:test/route";
    let sealed = vec!["ryeos.execute.tool.test/*".to_owned()];
    admit_launch_capabilities(&state, route, None, &[], &[CAPABILITY.to_owned()], &sealed).unwrap();
    assert_eq!(
        code(admit_launch_capabilities(
            &state,
            route,
            None,
            &[],
            &["ryeos.execute.tool.other/job".to_owned()],
            &sealed,
        )),
        "capability_missing"
    );
    assert_eq!(
        code(admit_launch_capabilities(
            &state,
            route,
            None,
            &[],
            &[CAPABILITY.to_owned()],
            &[],
        )),
        "capability_missing"
    );
}

/// `run_owner_identity` acceptance 3: the node's own key is a key like any
/// other at a launch. Its signature on a record is a receipt, not authority:
/// with no grant of its own it launches nothing, and a grant it signed for
/// another key does not make it a holder.
#[test]
fn run_owner_identity_the_node_key_acts_with_no_authority_of_its_own() {
    let (_root, _store, state) = state();
    let node = state.identity.fingerprint().to_owned();
    assert_eq!(
        code(admit_launch(&state, &inputs(&node, &[CAPABILITY], None))),
        "launch_grant_missing",
        "the node key holds no grant, so a run acting as it is refused"
    );
    // The node signs every grant it writes; holding the signature of a grant
    // is not holding the grant.
    let holder = grant(&state, 41, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    assert!(admit_launch(&state, &inputs(&holder, &[CAPABILITY], None)).is_ok());
    assert_eq!(
        code(admit_launch(&state, &inputs(&node, &[CAPABILITY], None))),
        "launch_grant_missing",
        "signing a grant does not make the node key a holder"
    );
}

/// `run_owner_identity` acceptance 3 (a) (a node-owned maintenance fire): the
/// node's own key is judged by the one check on its live grant. A grant of
/// the node-own role's one capability admits the maintenance fire, a
/// capability outside it is refused, and the run's stamp is the node's own
/// principal.
#[test]
fn run_owner_identity_a_node_owned_maintenance_fire_goes_through_the_one_check() {
    const GC: &str = "ryeos.execute.service.maintenance/gc";
    let (_root, _store, state) = state();
    let node = state.identity.fingerprint().to_owned();
    // The node-own role's grant, written for the node's own key.
    use base64::Engine as _;
    std::fs::create_dir_all(&state.config.authorized_keys_dir).unwrap();
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &node,
        &base64::engine::general_purpose::STANDARD
            .encode(state.identity.verifying_key().raw_bytes()),
        &direct(&[GC]),
        "2026-01-01T00:00:00Z",
        &GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .unwrap();
    assert!(
        admit_launch(&state, &inputs(&node, &[GC], None)).is_ok(),
        "the node-own grant admits its own maintenance fire"
    );
    assert_eq!(
        code(admit_launch(&state, &inputs(&node, &[CAPABILITY], None))),
        "capability_missing",
        "a capability outside the node-own grant is refused"
    );
    let owner = state
        .engine
        .trust_store
        .owner_for(&format!("fp:{node}"))
        .expect("the node key has an owner");
    // The resolver answers the node's own principal for the node key, the
    // same on either spelling of it, and not another identity's.
    let by_principal = state
        .engine
        .trust_store
        .owner_for(&state.identity.principal_id())
        .expect("the node principal has an owner");
    assert_eq!(
        owner.principal, by_principal.principal,
        "the stamp of a node-owned run reads back as the node's own principal"
    );
    let holder = grant(&state, 43, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let other = state
        .engine
        .trust_store
        .owner_for(&format!("fp:{holder}"))
        .expect("another key has an owner");
    assert_ne!(owner.principal, other.principal);
}

/// Write the node-signed admission record of `bundle` naming `installer`, as
/// an install's act would.
fn record_installer(state: &AppState, bundle: &str, installer: &PrincipalId) {
    let bundle_root = tempfile::tempdir().unwrap();
    let act = ryeos_node_runtime::bundle_admission::admission_act(
        &state.config.app_root,
        state.identity.signing_key(),
        bundle,
        bundle_root.path(),
        installer.clone(),
        &[],
    )
    .unwrap();
    let write = &act.writes[0];
    let ryeos_node_runtime::act_applier::Change::Put(bytes) = &write.change else {
        panic!("a record is put");
    };
    let target = state.config.app_root.join(&write.target);
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(target, bytes).unwrap();
}

#[test]
fn a_handlers_directive_runs_as_the_installer_only_while_its_live_grant_holds_it() {
    use crate::route_handler_owner::own_declared_directive;
    let (_root, _store, state) = state();
    let directive = "ryeos.execute.directive.mail/triage";
    let holder = grant(&state, 31, &direct(&[directive]), &GrantTerms::for_tests());
    let installer = state
        .engine
        .trust_store
        .owner_for(&holder)
        .unwrap()
        .principal;

    // No record of who installed the bundle: no owner.
    let refused = own_declared_directive(&state, "mail", "directive:mail/triage").unwrap_err();
    assert_eq!(refused.code, "handler_directive_owner_unrecorded");

    record_installer(&state, "mail", &installer);
    let owned = own_declared_directive(&state, "mail", "directive:mail/triage").unwrap();
    assert_eq!(owned.acting_key, format!("fp:{holder}"));
    assert_eq!(owned.capabilities, vec![directive.to_owned()]);

    // A directive the installer's grant does not hold is refused.
    let refused = own_declared_directive(&state, "mail", "directive:mail/other").unwrap_err();
    assert_eq!(refused.code, "handler_directive_owner_not_granted");

    // The grant is read at the call: narrowed after the install, it refuses.
    for entry in std::fs::read_dir(&state.config.authorized_keys_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() && path.to_string_lossy().contains(&holder) {
            std::fs::remove_file(path).unwrap();
        }
    }
    grant(
        &state,
        31,
        &direct(&["ryeos.execute.directive.mail/other"]),
        &GrantTerms::for_tests(),
    );
    let refused = own_declared_directive(&state, "mail", "directive:mail/triage").unwrap_err();
    assert_eq!(refused.code, "handler_directive_owner_not_granted");
}

#[test]
fn a_declared_directive_is_admitted_for_the_installer_and_an_undeclared_one_is_left_alone() {
    use crate::route_handler_owner::admit_declared_directive;
    let (_root, _store, state) = state();
    let directive = "ryeos.execute.directive.mail/triage";
    let holder = grant(&state, 41, &direct(&[directive]), &GrantTerms::for_tests());
    let installer = state
        .engine
        .trust_store
        .owner_for(&holder)
        .unwrap()
        .principal;
    let route_caps = vec![
        crate::route_handler_principal::declared_dispatch_cap("directive:mail/triage"),
        "ryeos.execute.tool.mail/hook".to_owned(),
    ];
    let tool = Some("tool:mail/hook");

    // No installer record yet: refused with its own code.
    let refused =
        admit_declared_directive(&state, "directive:mail/triage", tool, &route_caps).unwrap_err();
    assert_eq!(refused.code, "handler_directive_owner_unrecorded");

    record_installer(&state, "mail", &installer);
    let owned = admit_declared_directive(&state, "directive:mail/triage", tool, &route_caps)
        .unwrap()
        .expect("a declared directive is admitted for the installer");
    assert_eq!(owned.acting_key, format!("fp:{holder}"));
    assert!(
        !owned.acting_key.starts_with("route-handler:"),
        "never the handler route's principal"
    );
    assert_eq!(
        owned.capabilities,
        vec![directive.to_owned()],
        "exactly the one directive's execute capability, not the tool's"
    );

    // A directive the route did not declare is left to the ordinary check.
    assert_eq!(
        admit_declared_directive(&state, "directive:mail/other", tool, &route_caps).unwrap(),
        None
    );
    // A route's caps without the declaration never reach the installer.
    assert_eq!(
        admit_declared_directive(&state, "directive:mail/triage", tool, &[]).unwrap(),
        None
    );

    // Narrowed after the install: refused with its own code.
    for entry in std::fs::read_dir(&state.config.authorized_keys_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() && path.to_string_lossy().contains(&holder) {
            std::fs::remove_file(path).unwrap();
        }
    }
    grant(
        &state,
        41,
        &direct(&["ryeos.execute.directive.mail/other"]),
        &GrantTerms::for_tests(),
    );
    let refused =
        admit_declared_directive(&state, "directive:mail/triage", tool, &route_caps).unwrap_err();
    assert_eq!(refused.code, "handler_directive_owner_not_granted");
}
