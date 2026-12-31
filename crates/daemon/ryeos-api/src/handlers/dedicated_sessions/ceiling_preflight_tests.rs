//! A thread under a bounded workload ceiling cannot launch a signed tool
//! whose declared effect class is above it. The refusal comes from the exact
//! child preflight of `handle`, after the tool resolved from a signed bundle
//! under the live core bundles' registries, not from a route or spawn-mode
//! gate before resolution.

use std::sync::Arc;

use super::evaluator_contract_tests::Fixture;
use ryeos_app::state::AppState;
use ryeos_app::thread_lifecycle::ThreadCreateParams;
use serde_json::{Value, json};

/// The fixture's signed tool: it declares `effects: live`, the widest class,
/// and a read-only workspace.
const TOOL: &str = "tool:evaluator-fixture/declared";
const THREAD: &str = "T-ceilinged-preflight";

pub(super) fn create_params(thread_id: &str, site: &str) -> ThreadCreateParams {
    let hash = "a".repeat(64);
    ThreadCreateParams {
        run_owner: Some(ryeos_app::state_store::fixture_owner()),
        thread_id: thread_id.to_string(),
        chain_root_id: thread_id.to_string(),
        kind: "system_task".to_string(),
        item_ref: "directive:test/directive".to_string(),
        executor_ref: "test/executor".to_string(),
        launch_mode: "wait".to_string(),
        current_site_id: site.to_string(),
        origin_site_id: site.to_string(),
        upstream_thread_id: None,
        requested_by: Some("user:test".to_string()),
        project_root: None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        base_project_snapshot_hash: None,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
            retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
            canonical_item_ref: "directive:test/directive".to_string(),
            item_content_hash: hash.clone(),
            item_signer_fingerprint: Some(hash.clone()),
            item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
            kind_schema_content_hash: hash,
            resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                node_policy: ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(
                ),
            },
        }),
    }
}

/// A key the node holds a live grant for, holding the thread's own item and
/// `item_id`, so a running thread acting for it passes the owner's live
/// judgement every dispatch makes before the child preflight.
fn granted_caller(state: &AppState, item_id: &str) -> String {
    use base64::Engine as _;
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[0x6c; 32]);
    let verifying_key = key.public_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
    let (kind, name) = item_id.split_once(':').unwrap();
    std::fs::create_dir_all(&state.config.authorized_keys_dir).unwrap();
    let grant = state
        .config
        .authorized_keys_dir
        .join(format!("{fingerprint}.toml"));
    if grant.exists() {
        std::fs::remove_file(&grant).unwrap();
    }
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(verifying_key.raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "runner",
            &[
                "ryeos.execute.directive.test/directive".to_owned(),
                format!("ryeos.execute.{kind}.{name}"),
            ],
        ),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .unwrap();
    format!("fp:{fingerprint}")
}

pub(super) fn resume_context(site: &str) -> ryeos_app::launch_metadata::ResumeContext {
    resume_context_under(
        site,
        ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
    )
}

fn resume_context_under(
    site: &str,
    thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
) -> ryeos_app::launch_metadata::ResumeContext {
    use ryeos_engine::contracts::{EffectivePrincipal, ExecutionHints, Principal, ProjectContext};
    ryeos_app::launch_metadata::ResumeContext {
        kind: "graph".into(),
        item_ref: "graph:test/item".into(),
        ref_bindings: std::collections::BTreeMap::new(),
        product_selections: Vec::new(),
        launch_mode: "wait".into(),
        parameters: json!({}),
        project_context: ProjectContext::None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
        stable_project_identity: None,
        local_overlay_root: None,
        original_snapshot_hash: None,
        original_pushed_head_ref: None,
        state_root: None,
        current_site_id: site.into(),
        origin_site_id: site.into(),
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: "fp:test".into(),
            scopes: vec!["execute".into()],
        }),
        execution_hints: ExecutionHints::default(),
        scheduled_fire: None,
        effective_caps: Vec::new(),
        parent_delegation_caps: None,
        thread_ceiling,
        workspace_input: None,
        evaluator_origin_chain: None,
        executor_ref: None,
        runtime_ref: None,
        live_root_identity: None,
        confined_workspace: None,
    }
}

pub(super) fn provenance(
    state: &AppState,
    path: &std::path::Path,
) -> ryeos_app::execution_provenance::ExecutionProvenance {
    let authored_project_identity = format!("test:{}", path.display());
    let authority_id = lillux::sha256_hex(
        format!(
            "live-project\0{authored_project_identity}\0{}",
            path.display()
        )
        .as_bytes(),
    );
    let authority = ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
        authority_id: authority_id.clone(),
        authored_project_identity,
        canonical_root: path.to_path_buf(),
        live_access: ryeos_state::objects::LiveAccessAuthority {
            access: ryeos_state::objects::LiveProjectAccess::ReadWrite,
            intent: ryeos_state::objects::LiveProjectIntent::Default,
            authorized_write_namespaces: vec!["project".to_string()],
            confinement: ryeos_state::objects::LiveFilesystemConfinement::standard_fixed_parents(),
        },
        environment: ryeos_state::objects::EnvironmentAuthority::None,
        capability_ceiling: Vec::new(),
        child_policy: ryeos_state::objects::ChildProjectAuthorityPolicy::Inherit,
        signer_project: ryeos_state::project_identity::LogicalProject::Absent(
            ryeos_state::project_identity::LogicalProjectAbsence::NotRegistered,
        ),
    };
    ryeos_app::execution_provenance::ExecutionProvenance::root_live_fs(
        ryeos_app::live_project_path::AdmittedLiveProject::for_test(path).unwrap(),
        Arc::clone(&state.engine),
        authority,
    )
    .expect("synthetic live authority is valid")
}

/// Call `handle` as the thread under `ceiling` for an inline launch of `TOOL`.
async fn call_under(
    ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
    thread_id: &str,
) -> (Fixture, anyhow::Result<Value>, tempfile::TempDir) {
    call_item_under(ceiling, thread_id, TOOL, &[]).await
}

/// As [`call_under`], for any item and with files the worker wrote into its
/// project before the call.
async fn call_item_under(
    ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
    thread_id: &str,
    item_id: &str,
    project_files: &[(&str, &str)],
) -> (Fixture, anyhow::Result<Value>, tempfile::TempDir) {
    let mut fixture = Fixture::new().unwrap();
    // The handler judges the callee under the node's thread-history policy.
    fixture.state.node_policy = Arc::new((*fixture.state.node_policy).clone().with_test_record(
        Arc::new(ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy()),
    ));
    let state = &fixture.state;
    let project = tempfile::tempdir().unwrap();
    for (path, text) in project_files {
        let file = project.path().join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }
    let mut params = create_params(thread_id, state.threads.site_id());
    params.requested_by = Some(granted_caller(state, item_id));
    state.threads.create_thread_for_test(&params).unwrap();
    state.threads.mark_running(thread_id).unwrap();
    // The callback's parent carries the sealed lifecycle authority a real
    // launch records; the handler reads it before it judges the callee.
    state
        .state_store
        .seed_launch_metadata(
            thread_id,
            &ryeos_app::launch_metadata::RuntimeLaunchMetadata {
                launch_driver: Some(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime),
                resume_context: Some(resume_context(state.threads.site_id())),
                ..ryeos_app::launch_metadata::RuntimeLaunchMetadata::admitted("policy:test")
            },
        )
        .unwrap();
    let capability = state.callback_tokens.generate_with_context(
        thread_id,
        project.path().to_path_buf(),
        std::time::Duration::from_secs(300),
        vec!["*".to_string()],
        provenance(state, project.path()),
        None,
        None,
        "0".repeat(64),
        Some("0".repeat(64)),
        Value::Null,
        0,
        ceiling,
    );
    let claim = match state.state_store.get_launch_claim(thread_id).unwrap() {
        Some(claim) => claim,
        None => {
            assert!(matches!(
                state
                    .state_store
                    .claim_thread_launch(thread_id, "test-claim", "test-daemon-generation")
                    .unwrap(),
                ryeos_app::runtime_db::LaunchClaimOutcome::Claimed
            ));
            state
                .state_store
                .get_launch_claim(thread_id)
                .unwrap()
                .unwrap()
        }
    };
    assert!(
        state
            .callback_tokens
            .set_launch_owner(&capability.token, claim.claimed_by)
    );
    let thread_auth = state
        .thread_auth
        .mint(
            thread_id,
            "fp:server-authoritative-principal".to_string(),
            vec!["execute".to_string()],
            None,
            state.threads.site_id(),
            state.threads.site_id(),
            std::time::Duration::from_secs(300),
        )
        .unwrap();
    let outcome = ryeos_executor::execution::runtime_dispatch::handle(
        &json!({
            "callback_token": capability.token,
            "thread_id": thread_id,
            "thread_auth_token": thread_auth.token,
            "action": {
                "operation_id": "1".repeat(64),
                "item_id": item_id,
                "ref_bindings": {},
                "product_selections": [],
                "thread": "inline",
            },
        }),
        state,
    )
    .await;
    (fixture, outcome, project)
}

fn ceiling_code(error: &anyhow::Error) -> Option<&str> {
    match error.downcast_ref::<ryeos_executor::dispatch_error::DispatchError>() {
        Some(ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
            code, ..
        }) => Some(code.as_str()),
        _ => None,
    }
}

/// The dispatch future is large: run it on the stack size the daemon gives
/// its worker threads.
const WORKER_STACK_BYTES: usize = 64 * 1024 * 1024;

#[test]
fn a_bounded_thread_cannot_launch_a_signed_tool_above_its_effect_ceiling() {
    ryeos_engine::skip_without_live_bundles!();
    std::thread::Builder::new()
        .name("ceiling-preflight-test".to_owned())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(bounded_thread_refused_above_its_ceiling()))
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn bounded_thread_refused_above_its_ceiling() {
    {
        let (fixture, outcome, _project) = call_under(
            ryeos_state::objects::ThreadWorkloadCeiling::Bounded {
                max_effect_class: ryeos_state::objects::ThreadEffectCeiling::Recorded,
                workspace_access:
                    ryeos_state::objects::ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
            },
            THREAD,
        )
        .await;
        let error = outcome.expect_err("the tool is above the ceiling");
        assert_eq!(
            ceiling_code(&error),
            Some("thread_ceiling_effect_class_exceeded"),
            "{error:#}"
        );
        assert!(
            fixture.state.threads.get_thread(THREAD).unwrap().is_some(),
            "the caller's own thread is untouched"
        );
        let threads = fixture.state.state_store.list_threads(100).unwrap();
        assert_eq!(
            threads
                .iter()
                .map(|t| t.thread_id.as_str())
                .collect::<Vec<_>>(),
            [THREAD],
            "the refused launch created no child thread row"
        );
        // One test state at a time: this fixture drops before the next.
    }

    // Positive control: the same call under the node-root ceiling passes the
    // ceiling check; whatever it meets next is not the ceiling's refusal.
    let (_fixture, unbounded, _project) = call_under(
        ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
        "T-unbounded-preflight",
    )
    .await;
    // The control passes the ceiling and is stopped later, by a different
    // refusal: its parent has no admitted launch capsule to dispatch from.
    let error = unbounded.expect_err("the control stops at the missing launch capsule");
    assert!(
        format!("{error:#}").contains("has no authoritative admitted launch capsule"),
        "{error:#}"
    );
    assert_ne!(
        ceiling_code(&error),
        Some("thread_ceiling_effect_class_exceeded"),
        "{error:#}"
    );
}

/// A bounded worker child linked under a hosted session, a grandchild under it,
/// and a person-launched chain linked to nothing. Rows and links are real; no
/// process runs.
fn session_tree(fixture: &Fixture) {
    let state = &fixture.state;
    let bounded = ryeos_state::objects::ThreadWorkloadCeiling::Bounded {
        max_effect_class: ryeos_state::objects::ThreadEffectCeiling::Recorded,
        workspace_access: ryeos_state::objects::ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
    };
    for thread in ["T-session", "T-child", "T-grandchild", "T-person"] {
        state
            .threads
            .create_thread_for_test(&create_params(thread, state.threads.site_id()))
            .unwrap();
        let ceiling = if thread == "T-session" || thread == "T-person" {
            ryeos_state::objects::ThreadWorkloadCeiling::node_root()
        } else {
            bounded
        };
        state
            .state_store
            .seed_launch_metadata(
                thread,
                &ryeos_app::launch_metadata::RuntimeLaunchMetadata {
                    launch_driver: Some(
                        ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime,
                    ),
                    resume_context: Some(resume_context_under(state.threads.site_id(), ceiling)),
                    ..ryeos_app::launch_metadata::RuntimeLaunchMetadata::admitted("policy:test")
                },
            )
            .unwrap();
    }
    for (parent, child) in [("T-session", "T-child"), ("T-child", "T-grandchild")] {
        state
            .state_store
            .record_child_link(parent, child, "dispatch")
            .unwrap();
    }
}

/// An evaluator whose sealed capsule names a bounded worker child of the
/// session as its origin is refused by the same function `qualify_candidate`,
/// integration and publication call on the capsule's own origin chain.
#[test]
fn an_evaluator_launched_under_a_bounded_worker_child_of_the_session_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let fixture = Fixture::new().unwrap();
    session_tree(&fixture);
    let (mut capsule, _) = fixture.capsule("tool").unwrap();
    let refusal = |origin: Option<&str>,
                   capsule: &mut ryeos_state::objects::AdmittedLaunchCapsule| {
        capsule.evaluator_origin_chain = origin.map(str::to_owned);
        super::require_evaluator_outside_session_lineage(&fixture.state, capsule, "T-session")
    };
    for origin in ["T-child", "T-grandchild", "T-session"] {
        match refusal(Some(origin), &mut capsule) {
            Err(super::HandlerError::Conflict(message)) => assert!(
                message.starts_with("evaluator_lineage_reaches_source_session:"),
                "{message}"
            ),
            other => panic!("origin {origin} must be refused: {other:?}"),
        }
    }
    // Controls: a person-launched chain and a capsule with no origin pass.
    assert!(refusal(Some("T-person"), &mut capsule).is_ok());
    assert!(refusal(None, &mut capsule).is_ok());
}

/// A tool file a worker wrote into its own project carries no signature. The
/// trust floor refuses to launch it, typed, before any child thread row
/// exists. The same call for the signed fixture tool, from the same kind of
/// project, passes the trust floor.
#[test]
fn an_unsigned_tool_a_worker_wrote_is_refused_with_no_thread_row() {
    ryeos_engine::skip_without_live_bundles!();
    std::thread::Builder::new()
        .name("unsigned-worker-file-test".to_owned())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(unsigned_worker_file_refused()))
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn unsigned_worker_file_refused() {
    const UNSIGNED: &str = "tool:worker-notes/written";
    let written = r#"version: '1.0.0'
category: worker-notes
description: Written by the worker, never signed
executor_id: '@subprocess'
execution_protocol: protocol:ryeos/core/opaque
effects: live
filesystem_authority: node_policy
network_authority: node_policy
config: {command: /bin/true, args: [], timeout_secs: 1}
config_schema: {type: object, properties: {}, additionalProperties: false}
"#;
    let files = [(".ryeos/tools/worker-notes/written.yaml", written)];
    {
        let (fixture, outcome, _project) = call_item_under(
            ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            "T-unsigned-caller",
            UNSIGNED,
            &files,
        )
        .await;
        let error = outcome.expect_err("an unsigned worker file is never launched");
        eprintln!("unsigned worker file refusal: {error:#}");
        assert_eq!(
            ceiling_code(&error),
            Some("effective_trust_unsigned"),
            "{error:#}"
        );
        let threads = fixture.state.state_store.list_threads(100).unwrap();
        assert_eq!(
            threads
                .iter()
                .map(|t| t.thread_id.as_str())
                .collect::<Vec<_>>(),
            ["T-unsigned-caller"],
            "the refused launch created no child thread row"
        );
    }
    // Control: with the same worker file present, the signed fixture tool is
    // not stopped by the trust floor.
    let (_fixture, signed, _project) = call_item_under(
        ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
        "T-signed-caller",
        TOOL,
        &files,
    )
    .await;
    let error = signed.expect_err("the control stops at the missing launch capsule");
    assert_ne!(
        ceiling_code(&error),
        Some("effective_trust_unsigned"),
        "{error:#}"
    );
}
