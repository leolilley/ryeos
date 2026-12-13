//! The membership launch gate on every launch path, as one table.
//!
//! Each row derives the gate's inputs the way its path does: from the path's
//! own record (the request's handler context, a sealed resume principal, a
//! callback's thread-auth state, a thread row, a schedule record) through the
//! one shared [`MemberLaunchInputs::for_launch`]; the schedule fire and both
//! callback starts run their real entries. Each row is judged under three
//! grant states: a grant the class still covers, a class narrowed below a
//! sealed capability while it keeps another, and a revoked grant.
//!
//! No membership class can hold a launch capability while the compile rule
//! refuses one on every host class, so a member's launch of an item is
//! refused even with a covered grant: the item's own execute capability is
//! never covered. The rows that launch no item (a schedule's registered
//! capabilities, a callback start) show the admitted case.

use crate::membership_judgement::{
    MemberLaunch, MemberLaunchInputs, MembershipJudgementError, MembershipRefusal,
    admit_member_callback_start, admit_member_launch_inputs,
};
use crate::membership_test_support::{
    register_member_key, revoke_member_grant, set_membership_classes,
};
use crate::state::AppState;

const READ_ITEM: &str = "ryeos.fetch.item.read";
const READ_THREAD: &str = "ryeos.read.thread.get";
const LAUNCHED: &str = "tool:test/job";
const LAUNCHED_EXECUTE: &str = "ryeos.execute.tool.test/job";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Grant {
    Covered,
    Narrowed,
    Revoked,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Admitted { class: String },
    NotCovered { capability: String },
    NotLive,
    Other(String),
}

fn outcome(result: Result<Option<MemberLaunch>, MembershipJudgementError>) -> Outcome {
    match result {
        Ok(Some(launch)) => Outcome::Admitted {
            class: launch.class,
        },
        Ok(None) => Outcome::Other("not judged as a member".into()),
        Err(MembershipJudgementError::Refused(MembershipRefusal::SealedCapabilityNotCovered {
            capability,
            ..
        })) => Outcome::NotCovered { capability },
        Err(MembershipJudgementError::Refused(MembershipRefusal::GrantNotLive { .. })) => {
            Outcome::NotLive
        }
        Err(other) => Outcome::Other(format!("{other:?}")),
    }
}

/// A node with class `guest`, one member key in it holding both read scopes,
/// another key of the same class, and the grant state applied.
// Field order is drop order: the state's Store aliases go before the test
// Store closes, and the Store closes before its directory is removed.
struct Node {
    state: AppState,
    member: String,
    other_member: String,
    _store: crate::test_support::TestStateStore,
    _root: tempfile::TempDir,
}

fn node(grant: Grant) -> Node {
    let root = tempfile::tempdir().unwrap();
    let (store, mut state) = crate::state::test_support::build(root.path()).unwrap();
    set_membership_classes(
        &mut state,
        &[
            ("guest", &["ryeos.fetch.item.*", "ryeos.read.thread.*"]),
            ("wide", &["ryeos.fetch.item.*", "ryeos.read.*"]),
        ],
    );
    let scopes = vec![
        "ryeos.fetch.item.*".to_owned(),
        "ryeos.read.thread.*".to_owned(),
    ];
    let member = register_member_key(&state, 61, "guest", &scopes);
    let other_member = register_member_key(&state, 62, "guest", &scopes);
    match grant {
        Grant::Covered => {}
        // The class keeps a capability and loses the one the launch was
        // sealed with.
        Grant::Narrowed => set_membership_classes(
            &mut state,
            &[
                ("guest", &["ryeos.fetch.item.*"]),
                ("wide", &["ryeos.fetch.item.*", "ryeos.read.*"]),
            ],
        ),
        Grant::Revoked => revoke_member_grant(&state, &member),
    }
    Node {
        _root: root,
        _store: store,
        state,
        member,
        other_member,
    }
}

fn sealed_caps() -> Vec<String> {
    vec![READ_ITEM.to_owned(), READ_THREAD.to_owned()]
}

fn launched() -> ryeos_engine::canonical_ref::CanonicalRef {
    ryeos_engine::canonical_ref::CanonicalRef::parse(LAUNCHED).unwrap()
}

/// The handler authority a member's request was admitted with, its class
/// sealed as `class`.
fn member_context(fingerprint: &str, class: &str) -> crate::handler_context::HandlerContext {
    let mut context = crate::handler_context::HandlerContext::new_with_authority(
        fingerprint.to_owned(),
        sealed_caps(),
        true,
        None,
        None,
    );
    context.member_class = Some(class.to_owned());
    context
}

/// The principal a resume, continuation or follow child carries sealed.
fn sealed_principal(fingerprint: &str) -> ryeos_engine::contracts::EffectivePrincipal {
    ryeos_engine::contracts::EffectivePrincipal::Local(ryeos_engine::contracts::Principal {
        fingerprint: fingerprint.to_owned(),
        scopes: sealed_caps(),
    })
}

/// A running job of the member's: its thread row records the member as the
/// key it acts for.
fn member_thread(node: &Node, thread_id: &str) {
    let mut record = crate::state_store::NewThreadRecord {
        thread_id: thread_id.to_string(),
        chain_root_id: thread_id.to_string(),
        kind: "runtime".to_string(),
        item_ref: "runtime:test/member-job".to_string(),
        executor_ref: "executor:test/member-job".to_string(),
        launch_mode: "wait".to_string(),
        current_site_id: "site:test".to_string(),
        origin_site_id: "site:test".to_string(),
        upstream_thread_id: None,
        requested_by: None,
        backend_kind: None,
        project_root: None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        base_project_snapshot_hash: None,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
            retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
            canonical_item_ref: "runtime:test/member-job".to_string(),
            item_content_hash: "a".repeat(64),
            item_signer_fingerprint: Some("b".repeat(64)),
            item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
            kind_schema_content_hash: "c".repeat(64),
            resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                node_policy: ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(
                ),
            },
        }),
        owner: None,
    };
    record.requested_by = Some(node.member.clone());
    node.state
        .state_store
        .create_thread_for_test(&record)
        .unwrap();
}

/// A schedule the member registered with the two read capabilities, pinned
/// to the grant generation present before the grant state was applied.
fn member_schedule(
    node: &Node,
    grant_hash: String,
    principal_class: ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass,
) -> ryeos_scheduler_contract::ScheduleExecution {
    ryeos_scheduler_contract::ScheduleExecution {
        owner: "pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
            .parse()
            .unwrap(),
        authority: ryeos_scheduler_contract::ScheduleExecutionAuthority::Authenticated {
            principal_id: format!("fp:{}", node.member),
            principal_class,
            effective_origin_site_id: node.state.threads.site_id().to_owned(),
            grant_authority: ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
                principal_grant_hash: grant_hash,
                forwarding: None,
            },
            registration_request_hash: "88".repeat(32),
        },
        capabilities: sealed_caps(),
        policy: ryeos_engine::execution_contract::ExecutionPolicy::projectless(
            ryeos_engine::execution_contract::ExecutionResponse::Accepted,
        ),
        limits: None,
        max_fires: None,
        expires_at: None,
        sealed_project: None,
    }
}

type Row = (&'static str, fn(&Node) -> Outcome);

fn rows() -> Vec<Row> {
    vec![
        ("request (managed and direct launch)", |node| {
            let context = member_context(&node.member, "guest");
            outcome(admit_member_launch_inputs(
                &node.state,
                &MemberLaunchInputs::for_launch(
                    &context.fingerprint,
                    Some(&context),
                    Some(&launched()),
                    &sealed_caps(),
                ),
            ))
        }),
        ("request (method thread)", |node| {
            let context = member_context(&node.member, "guest");
            outcome(admit_member_launch_inputs(
                &node.state,
                &MemberLaunchInputs::for_launch(
                    &context.fingerprint,
                    Some(&context),
                    Some(&launched()),
                    &[],
                ),
            ))
        }),
        ("resume after restart", |node| {
            let resumed = sealed_principal(&node.member);
            outcome(admit_member_launch_inputs(
                &node.state,
                &MemberLaunchInputs::for_launch(
                    resumed.acting_fingerprint(),
                    None,
                    Some(&launched()),
                    &sealed_caps(),
                ),
            ))
        }),
        ("machine continuation", |node| {
            let source = sealed_principal(&node.member);
            let context = member_context(&node.member, "guest");
            outcome(admit_member_launch_inputs(
                &node.state,
                &MemberLaunchInputs::for_launch(
                    source.acting_fingerprint(),
                    Some(&context),
                    Some(&launched()),
                    &sealed_caps(),
                ),
            ))
        }),
        ("callback child: spawn_follow_child", |node| {
            let parent = sealed_principal(&node.member);
            outcome(admit_member_launch_inputs(
                &node.state,
                &MemberLaunchInputs::for_launch(
                    parent.acting_fingerprint(),
                    None,
                    Some(&launched()),
                    &sealed_caps(),
                ),
            ))
        }),
        ("callback child: dispatch_action", |node| {
            // The child acts for the key the parent job's thread-auth state
            // names, never another key of the same class.
            member_thread(node, "T-parent");
            let minted = node
                .state
                .thread_auth
                .mint(
                    "T-parent",
                    node.member.clone(),
                    sealed_caps(),
                    None,
                    node.state.threads.site_id(),
                    node.state.threads.site_id(),
                    std::time::Duration::from_secs(300),
                )
                .unwrap();
            let thread_auth = node
                .state
                .thread_auth
                .validate(&minted.token, "T-parent")
                .unwrap();
            let inputs = MemberLaunchInputs::for_launch(
                &thread_auth.acting_principal,
                None,
                Some(&launched()),
                &sealed_caps(),
            );
            assert_eq!(inputs.acting_fingerprint, node.member);
            assert_ne!(inputs.acting_fingerprint, node.other_member);
            outcome(admit_member_launch_inputs(&node.state, &inputs))
        }),
        ("callback start: dedicated session", |node| {
            member_thread(node, "T-session");
            outcome(admit_member_callback_start(
                &node.state,
                "T-session",
                &sealed_caps(),
            ))
        }),
        ("callback start: local model stream", |node| {
            member_thread(node, "T-stream");
            outcome(admit_member_callback_start(
                &node.state,
                "T-stream",
                &sealed_caps(),
            ))
        }),
    ]
}

fn expected(row: &str, grant: Grant) -> Outcome {
    let launches_an_item = !row.starts_with("callback start");
    let method = row == "request (method thread)";
    match grant {
        Grant::Revoked => Outcome::NotLive,
        Grant::Covered if launches_an_item => Outcome::NotCovered {
            capability: LAUNCHED_EXECUTE.to_owned(),
        },
        Grant::Covered => Outcome::Admitted {
            class: "guest".to_owned(),
        },
        // A method thread holds no capability but its target's execute
        // capability, which no class covers.
        Grant::Narrowed if method => Outcome::NotCovered {
            capability: LAUNCHED_EXECUTE.to_owned(),
        },
        Grant::Narrowed => Outcome::NotCovered {
            capability: READ_THREAD.to_owned(),
        },
    }
}

#[test]
fn every_launch_path_is_judged_by_the_live_grant_and_class() {
    for grant in [Grant::Covered, Grant::Narrowed, Grant::Revoked] {
        for (row, judge) in rows() {
            let node = node(grant);
            assert_eq!(judge(&node), expected(row, grant), "{row} under {grant:?}");
            // Nothing was reserved for a refused or admitted judgement.
            assert!(
                node.state
                    .state_store
                    .thread_process_scope_reservations()
                    .unwrap()
                    .is_empty(),
                "{row} under {grant:?}"
            );
        }
    }
}

#[test]
fn a_schedule_fire_is_judged_by_the_live_grant_and_class() {
    for grant in [Grant::Covered, Grant::Narrowed, Grant::Revoked] {
        let root = tempfile::tempdir().unwrap();
        let (_store, mut state) = crate::state::test_support::build(root.path()).unwrap();
        set_membership_classes(
            &mut state,
            &[("guest", &["ryeos.fetch.item.*", "ryeos.read.thread.*"])],
        );
        let scopes = vec![
            "ryeos.fetch.item.*".to_owned(),
            "ryeos.read.thread.*".to_owned(),
        ];
        let member = register_member_key(&state, 63, "guest", &scopes);
        let pinned = ryeos_node_runtime::identity::load_verified_authorized_key(
            &member,
            &state.config.authorized_keys_dir,
            &state.identity,
        )
        .unwrap()
        .unwrap();
        match grant {
            Grant::Covered => {}
            Grant::Narrowed => {
                set_membership_classes(&mut state, &[("guest", &["ryeos.fetch.item.*"])])
            }
            Grant::Revoked => revoke_member_grant(&state, &member),
        }
        let node = Node {
            _root: root,
            _store,
            state,
            member: member.clone(),
            other_member: String::new(),
        };
        let execution = member_schedule(&node, pinned.source_file_hash, pinned.principal_class);
        let result = crate::scheduled_execution_authority::revalidate_scheduled_execution(
            &node.state,
            &execution,
        );
        match grant {
            Grant::Covered => {
                result.unwrap();
            }
            Grant::Narrowed => {
                let error = result.unwrap_err();
                let refusal = ryeos_scheduler_contract::ScheduledAuthorityRefusal::find(&error)
                    .expect("a typed schedule refusal");
                assert_eq!(
                    refusal.kind,
                    ryeos_scheduler_contract::ScheduledAuthorityRefusalKind::CapabilityNoLongerCovered
                );
                assert!(
                    refusal
                        .detail
                        .contains("member_sealed_capability_not_covered"),
                    "{}",
                    refusal.detail
                );
            }
            Grant::Revoked => {
                let error = result.unwrap_err();
                let refusal = ryeos_scheduler_contract::ScheduledAuthorityRefusal::find(&error)
                    .expect("a typed schedule refusal");
                assert_eq!(
                    refusal.kind,
                    ryeos_scheduler_contract::ScheduledAuthorityRefusalKind::GrantRevoked,
                    "{}",
                    refusal.detail
                );
            }
        }
    }
}

#[test]
fn a_sealed_class_never_admits_what_the_live_grant_refuses() {
    // The launch was sealed as class `wide`, whose ceiling covers both read
    // capabilities; the key's live grant is a narrowed `guest`'s. The class
    // judged is the live one, and the launch is refused. Each node is closed
    // before the next opens: one test Store is live at a time.
    {
        let narrowed = node(Grant::Narrowed);
        let context = member_context(&narrowed.member, "wide");
        let inputs =
            MemberLaunchInputs::for_launch(&narrowed.member, Some(&context), None, &sealed_caps());
        assert_eq!(inputs.sealed_member_class.as_deref(), Some("wide"));
        assert_eq!(
            outcome(admit_member_launch_inputs(&narrowed.state, &inputs)),
            Outcome::NotCovered {
                capability: READ_THREAD.to_owned()
            }
        );
    }
    // With a covered grant the same sealed class still yields the live
    // class, never the sealed one.
    {
        let covered = node(Grant::Covered);
        let context = member_context(&covered.member, "wide");
        assert_eq!(
            outcome(admit_member_launch_inputs(
                &covered.state,
                &MemberLaunchInputs::for_launch(
                    &covered.member,
                    Some(&context),
                    None,
                    &sealed_caps()
                ),
            )),
            Outcome::Admitted {
                class: "guest".to_owned()
            }
        );
    }
    // A revoked grant is refused whatever class the launch was sealed with.
    {
        let revoked = node(Grant::Revoked);
        let context = member_context(&revoked.member, "wide");
        assert_eq!(
            outcome(admit_member_launch_inputs(
                &revoked.state,
                &MemberLaunchInputs::for_launch(
                    &revoked.member,
                    Some(&context),
                    None,
                    &sealed_caps()
                ),
            )),
            Outcome::NotLive
        );
    }
}

#[test]
fn a_principal_that_names_no_key_is_never_judged_as_a_member() {
    // A route invoker's principal (a route's, a webhook's, a handler
    // route's) holds no grant: the gate admits it unjudged (its authority is
    // the route's own), and a launch sealed for a member must act for a key.
    let node = node(Grant::Covered);
    for principal in [
        "route:test-bundle/anonymous-covered",
        "webhook:hmac:test-bundle/hmac-covered",
        "route:anonymous",
        "route-handler:handler-fixture:probe/signed",
    ] {
        assert_eq!(
            outcome(admit_member_launch_inputs(
                &node.state,
                &MemberLaunchInputs::for_launch(principal, None, Some(&launched()), &sealed_caps()),
            )),
            Outcome::Other("not judged as a member".into()),
            "{principal}"
        );
        let context = member_context(&node.member, "guest");
        assert_eq!(
            outcome(admit_member_launch_inputs(
                &node.state,
                &MemberLaunchInputs::for_launch(principal, Some(&context), None, &sealed_caps()),
            )),
            Outcome::NotLive,
            "{principal}"
        );
    }
}

#[test]
fn a_principal_neither_a_key_nor_a_route_form_is_refused_unrecognised() {
    // The route invokers' forms are a closed list. A principal id, an owner,
    // a bare route prefix or any other form is refused with its own code,
    // whether or not the launch was sealed for a member.
    let node = node(Grant::Covered);
    let context = member_context(&node.member, "guest");
    let unrecognised = |result: Result<Option<MemberLaunch>, MembershipJudgementError>| {
        matches!(
            result,
            Err(MembershipJudgementError::Refused(
                MembershipRefusal::PrincipalUnrecognised { .. }
            ))
        )
    };
    for principal in [
        format!("pid:v1:{}", "a".repeat(64)),
        "owner:someone".to_owned(),
        "fp:alice".to_owned(),
        "alice".to_owned(),
        "route:".to_owned(),
        "webhook:hmac:".to_owned(),
        "route-handler:".to_owned(),
        "webhook:other:r1".to_owned(),
        "external-occurrence:occurrence-one".to_owned(),
        String::new(),
    ] {
        let unsealed = admit_member_launch_inputs(
            &node.state,
            &MemberLaunchInputs::for_launch(&principal, None, Some(&launched()), &sealed_caps()),
        );
        assert!(unrecognised(unsealed), "{principal}");
        let sealed = admit_member_launch_inputs(
            &node.state,
            &MemberLaunchInputs::for_launch(&principal, Some(&context), None, &sealed_caps()),
        );
        let Err(error) = sealed else {
            panic!("{principal}: admitted");
        };
        assert!(
            error
                .to_string()
                .starts_with("membership_principal_unrecognised"),
            "{principal}: {error}"
        );
    }
}
