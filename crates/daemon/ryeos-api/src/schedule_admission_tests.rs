//! The write-time snapshot check, as project deploy asks it: on the node-state
//! copy a retained deploy session carries, against snapshots another owner's
//! retained run holds, its own run holds, and none holds.

use super::*;
use base64::Engine as _;
use ryeos_node_runtime::grant_body::{GrantCapability, GrantScope};
use ryeos_node_runtime::identity::{GrantContent, GrantTerms};
use ryeos_state::objects::{
    EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
    PinnedTerminalPublication,
};

const ITEM: &str = "tool:test/job";
const CAPABILITY: &str = "ryeos.execute.tool.test/job";

/// Write a node-signed grant for the key made from `seed`; returns its
/// fingerprint.
pub(crate) fn grant(
    state: &ryeos_app::state::AppState,
    seed: u8,
    content: &GrantContent,
) -> String {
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
        &GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .unwrap();
    fingerprint
}

pub(crate) fn own_scope_grant() -> GrantContent {
    let mut content = GrantContent::for_tests("member", &[]);
    content.capabilities.push(GrantCapability {
        scope: GrantScope::Own,
        ..GrantCapability::any(CAPABILITY)
    });
    content
}

pub(crate) fn owner_of(
    state: &ryeos_app::state::AppState,
    key: &str,
) -> ryeos_state::principal_id::PrincipalId {
    state
        .engine
        .trust_store
        .owner_for(&format!("fp:{key}"))
        .expect("the key has an owner")
        .principal
}

/// A retained, result-keeping run of `key`'s identity that based itself on
/// `hash`.
pub(crate) fn retained_run(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
    key: &str,
    hash: &str,
) {
    let captured = "a".repeat(64);
    state
        .state_store
        .create_thread_for_test(&ryeos_app::state_store::NewThreadRecord {
            thread_id: thread_id.to_owned(),
            chain_root_id: thread_id.to_owned(),
            kind: "tool".to_owned(),
            item_ref: ITEM.to_owned(),
            executor_ref: "native:test".to_owned(),
            launch_mode: "wait".to_owned(),
            current_site_id: "site:test".to_owned(),
            origin_site_id: "site:test".to_owned(),
            upstream_thread_id: None,
            requested_by: Some(format!("fp:{key}")),
            owner: Some(owner_of(state, key)),
            backend_kind: None,
            project_root: Some(std::path::PathBuf::from("/work/project")),
            project_authority: ExecutionProjectAuthority::pinned(
                "site:test:/work/project".to_owned(),
                Some(std::path::PathBuf::from("/work/project")),
                hash.to_owned(),
                PinnedProjectRealization::Cow {
                    terminal_publication: PinnedTerminalPublication::RetainResult,
                },
                EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap(),
            base_project_snapshot_hash: Some(hash.to_owned()),
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: ITEM.to_owned(),
                item_content_hash: captured.clone(),
                item_signer_fingerprint: Some(captured.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: captured,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }),
        })
        .unwrap();
}

fn execution_pinned_to(
    key: &str,
    owner: ryeos_state::principal_id::PrincipalId,
    hash: &str,
) -> ryeos_scheduler_contract::ScheduleExecution {
    use ryeos_engine::execution_contract::{
        ChildProjectPolicy, ExecutionPolicy, ExecutionResponse, PinnedRealization, PinnedSource,
        ProjectExecutionPolicy,
    };
    let mut policy = ExecutionPolicy::projectless(ExecutionResponse::Accepted);
    policy.project = ProjectExecutionPolicy::Pinned {
        source: PinnedSource::Snapshot {
            hash: hash.to_owned(),
        },
        realization: PinnedRealization::ReadOnly,
        child_policy: ChildProjectPolicy::Inherit,
    };
    ryeos_scheduler_contract::ScheduleExecution {
        owner,
        authority: ryeos_scheduler_contract::ScheduleExecutionAuthority::Authenticated {
            principal_id: format!("fp:{key}"),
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
        policy,
        limits: None,
        max_fires: None,
        expires_at: None,
        sealed_project: None,
    }
}

fn refused_code(result: Result<()>) -> Option<String> {
    let error = result.err()?;
    match error.downcast_ref::<ryeos_app::handler_error::HandlerError>() {
        Some(ryeos_app::handler_error::HandlerError::Structured { code, .. }) => Some(code.clone()),
        _ => Some(format!("{error:#}")),
    }
}

#[test]
fn a_deploy_refuses_a_snapshot_another_owner_holds_and_one_nobody_holds() {
    let (_tmp, _owner, state) = crate::test_support::build_test_state();
    let deployer = grant(&state, 61, &own_scope_grant());
    let other = grant(
        &state,
        62,
        &GrantContent::for_tests("other", &[CAPABILITY.to_owned()]),
    );
    let theirs = "b".repeat(64);
    let mine = "c".repeat(64);
    retained_run(&state, "T-other", &other, &theirs);
    retained_run(&state, "T-mine", &deployer, &mine);
    // The node-state copy a retained deploy session carries.
    let detached = detached_for_retention(&state);
    let check = |hash: &str| {
        refuse_unreachable_pinned_snapshot_blocking(
            &detached,
            &execution_pinned_to(&deployer, owner_of(&state, &deployer), hash),
            ITEM,
        )
    };
    assert_eq!(
        refused_code(check(&theirs)).as_deref(),
        Some("pinned_snapshot_not_reachable"),
        "another owner's retained snapshot"
    );
    assert_eq!(
        refused_code(check(&"d".repeat(64))).as_deref(),
        Some("pinned_snapshot_not_reachable"),
        "a snapshot nobody holds"
    );
    assert!(check(&mine).is_ok(), "the deployer's own retained snapshot");
}
