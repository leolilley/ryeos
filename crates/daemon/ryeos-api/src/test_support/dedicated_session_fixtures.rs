//! Hosted dedicated-session fixtures shared by the daemon's approval and
//! terminal-replay tests: a stored session capsule, a root thread, a pending
//! turn with its command facts, and the approvals admitted on that turn.

use ryeos_app::process::{ExecutionProcessIdentity, PROCESS_IDENTITY_SCHEMA_VERSION};
use ryeos_app::runtime_db::{
    DedicatedCandidateDisposition, NewCredentialProfile, NewDedicatedSession,
    RuntimeWorkspaceBinding, WorkerProcessRecord, WorkerProcessState, WorkspaceBinding,
    WorkspaceState,
};
use ryeos_app::state_store::{NewDedicatedSessionCommand, NewEventRecord, NewThreadRecord};
use serde_json::{Value, json};

pub fn store_structured_session_capsule(
    state: &ryeos_app::state::AppState,
) -> (String, String, Value) {
    store_structured_session_capsule_with_schema(
        state,
        json!(ryeos_state::objects::PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION),
    )
}

pub fn store_structured_session_capsule_with_schema(
    state: &ryeos_app::state::AppState,
    schema: Value,
) -> (String, String, Value) {
    store_capsule_with_contract(state, schema, json!({}))
}

/// As above, with `extra` merged into the frozen profile contract.
pub fn store_capsule_with_contract(
    state: &ryeos_app::state::AppState,
    schema: Value,
    extra: Value,
) -> (String, String, Value) {
    use ryeos_state::objects::{
        AdmittedDirectCommandClosure, AdmittedExecutionClosure, AdmittedLaunchArtifactIdentity,
        AdmittedPersistentSessionCapsule, AdmittedStructuredSessionProfile,
        DirectExecutableIdentity, DirectRootSourceIdentity, DirectRuntimeIdentity,
        DirectRuntimeSourceSpace, PERSISTENT_SESSION_CAPSULE_KIND,
        PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION, PersistentSessionLifecycleContract,
        PersistentSessionWireContract,
    };

    let mut contract = json!({"fixture":"terminal-replay", "schema_version":ryeos_state::objects::STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION, "configuration_absence":{"absolute_paths":[],"startup_ancestor_paths":[],"route_ancestor_paths":[]}, "auxiliary_configs":[], "runtime_configs":[], "external_candidate":null, "workload_client":null});
    if let (Some(contract), Some(extra)) = (contract.as_object_mut(), extra.as_object()) {
        contract.extend(extra.clone());
    }
    let profile_hash = ryeos_state::objects::canonical_value_digest(&contract).unwrap();
    let schema_hashes =
        std::collections::BTreeMap::from([("request.json".to_owned(), "e".repeat(64))]);
    let exact_program = json!({"fixture":"terminal-replay"});
    let exact_program_hash = ryeos_state::objects::canonical_value_digest(&exact_program).unwrap();
    let executable_blob_hash = "9".repeat(64);
    let capsule = AdmittedPersistentSessionCapsule {
        workload_profile_id: None,
        external_candidate: None,
        schema: PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION,
        kind: PERSISTENT_SESSION_CAPSULE_KIND.to_owned(),
        exact_program,
        exact_program_hash,
        lifecycle: PersistentSessionLifecycleContract {
            max_processes: 1,
            max_inflight_per_process: 1,
            max_address_space_bytes: 64 * 1024 * 1024,
            max_cpu_seconds: 1,
            real_uid_process_limit: 1,
            ready_timeout_ms: 1,
            request_timeout_ms: 1,
            idle_timeout_ms: 1,
            max_lifetime_seconds_ceiling: 603_600,
        },
        wire: PersistentSessionWireContract {
            channel_env: "RYEOS_SESSION_FD".to_owned(),
            wire_protocol: "ryeos.structured-session".to_owned(),
            wire_version: 2,
            max_frame_bytes: 1024,
        },
        artifact_identity: AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            executor_ref: "native:fixture".to_owned(),
            root_subject_source_content_digest: "a".repeat(64),
            root_subject_signer_fingerprint: Some("f".repeat(64)),
            root_subject_source_identity: DirectRootSourceIdentity::Bundle {
                manifest_hash: "b".repeat(64),
                manifest_signer_fingerprint: "f".repeat(64),
            },
            protocol_ref: "protocol:fixture/session".to_owned(),
            protocol_content_hash: "c".repeat(64),
            protocol_signer_fingerprint: "f".repeat(64),
            execution_plan_hash: lillux::sha256_hex(
                lillux::canonical_json(&json!({})).unwrap().as_bytes(),
            ),
            executable_identity: DirectExecutableIdentity::CapturedContent {
                content_hash: executable_blob_hash.clone(),
            },
            runtime_identity: DirectRuntimeIdentity {
                runtime_ref: "runtime:fixture/session".to_owned(),
                runtime_source_space: DirectRuntimeSourceSpace::Bundle,
                runtime_content_hash: "6".repeat(64),
                runtime_signer_fingerprint: "f".repeat(64),
                runtime_bundle_manifest_hash: Some("7".repeat(64)),
                runtime_bundle_signer_fingerprint: Some("f".repeat(64)),
            },
        },
        execution_closure: AdmittedExecutionClosure::DirectItemExecutor {
            execution_plan: json!({}),
            protocol_descriptor_document: "fixture protocol".to_owned(),
            command: AdmittedDirectCommandClosure::ContentAddressed {
                executable_blob_hash: executable_blob_hash.clone(),
                execution_path: ryeos_state::objects::admitted_direct_command_execution_path(
                    &executable_blob_hash,
                    std::path::Path::new("fixture-session"),
                )
                .unwrap(),
                host_origin: None,
            },
            admitted_project_root: None,
            recording_depths: Vec::new(),
        },
        execution_realization_hash: "8".repeat(64),
        source_binding_hash: None,
        retained_product_selections: None,
        retained_external_runtime_qualification: None,
        retained_external_runtime_content_qualification: None,
        structured_session_profile: Some(AdmittedStructuredSessionProfile {
            profile_hash: profile_hash.clone(),
            contract,
            schema_hashes: schema_hashes.clone(),
            baseline_source: "baseline.toml".to_owned(),
            baseline_destination: "config.toml".to_owned(),
            configuration_absence: ryeos_state::objects::ConfigurationAbsence {
                absolute_paths: Vec::new(),
                startup_ancestor_paths: Vec::new(),
                route_ancestor_paths: Vec::new(),
            },
            auxiliary_configs: Vec::new(),
            runtime_configs: Vec::new(),
        }),
        executable_search: Vec::new(),
        process_environment: std::collections::BTreeMap::new(),
        runtime_ref: "runtime:fixture/session".to_owned(),
        executor_ref: "native:fixture".to_owned(),
    };
    let mut value = capsule.to_value().unwrap();
    value["schema"] = schema;
    if value["schema"] != json!(PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION) {
        // Deliberately opaque nested shape: classifying history must not decode
        // this predecessor as today's launch or protocol authority.
        value["structured_session_profile"] = json!({"obsolete_shape":true});
    }
    let hash = lillux::cas::CasStore::new(state.state_store.cas_root().unwrap())
        .store_object(&value)
        .unwrap();
    (
        hash,
        profile_hash,
        serde_json::to_value(schema_hashes).unwrap(),
    )
}

pub fn root_thread(thread_id: &str, owner: &str) -> NewThreadRecord {
    let hash = "a".repeat(64);
    NewThreadRecord {
        thread_id: thread_id.to_owned(),
        chain_root_id: thread_id.to_owned(),
        kind: "worker".to_owned(),
        item_ref: "worker:test/hosted".to_owned(),
        executor_ref: "runtime:test".to_owned(),
        launch_mode: "wait".to_owned(),
        current_site_id: "site:testhost".to_owned(),
        origin_site_id: "site:testhost".to_owned(),
        upstream_thread_id: None,
        requested_by: Some(owner.to_owned()),
        backend_kind: None,
        project_root: None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        base_project_snapshot_hash: None,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
            retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
            canonical_item_ref: "worker:test/hosted".to_owned(),
            item_content_hash: hash.clone(),
            item_signer_fingerprint: Some(hash.clone()),
            item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
            kind_schema_content_hash: hash,
            resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                node_policy: ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(
                ),
            },
        }),
        owner: Some(ryeos_app::state_store::fixture_owner()),
    }
}

pub fn command_fact(
    root: &str,
    event_type: &str,
    command_sequence: u64,
    request_digest: &str,
    worker_boot_epoch: u64,
    fields: Value,
) -> NewEventRecord {
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_command_fact.v1",
        "chain_root_id":root,
        "placement_thread_id":root,
        "command_sequence":command_sequence,
        "request_digest":request_digest,
        "event_type":event_type,
    }))
    .unwrap();
    let mut payload = fields.as_object().unwrap().clone();
    payload.insert("operation_id".to_owned(), Value::String(operation_id));
    payload.insert("chain_root_id".to_owned(), Value::String(root.to_owned()));
    payload.insert(
        "placement_thread_id".to_owned(),
        Value::String(root.to_owned()),
    );
    payload.insert(
        "command_sequence".to_owned(),
        Value::Number(command_sequence.into()),
    );
    payload.insert(
        "request_digest".to_owned(),
        Value::String(request_digest.to_owned()),
    );
    payload.insert(
        "worker_boot_epoch".to_owned(),
        Value::Number(worker_boot_epoch.into()),
    );
    NewEventRecord {
        event_type: event_type.to_owned(),
        storage_class: "indexed".to_owned(),
        payload: Value::Object(payload),
    }
}

pub fn turn_start_fact(
    root: &str,
    command_sequence: u64,
    request_digest: &str,
    worker_boot_epoch: u64,
    turn_id: &str,
) -> NewEventRecord {
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_turn_start.v1",
        "chain_root_id":root,
        "placement_thread_id":root,
        "worker_boot_epoch":worker_boot_epoch,
        "turn_id":turn_id,
    }))
    .unwrap();
    let batch_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_command_fact.v1",
        "chain_root_id":root,
        "placement_thread_id":root,
        "command_sequence":command_sequence,
        "request_digest":request_digest,
        "event_type":"hosted_worker_command_observation_batch",
    }))
    .unwrap();
    NewEventRecord {
        event_type: "hosted_session.turn_started".to_owned(),
        storage_class: "indexed".to_owned(),
        payload: json!({
            "schema":1,
            "operation_id":operation_id,
            "origin":"daemon_accepted_worker_observation",
            "chain_root_id":root,
            "placement_thread_id":root,
            "worker_boot_epoch":worker_boot_epoch,
            "turn_id":turn_id,
            "expected":"idle",
            "next":"turn_running",
            "command_sequence":command_sequence,
            "request_digest":request_digest,
            "source":{
                "kind":"command_response",
                "batch_operation_id":batch_operation_id,
                "command_sequence":command_sequence,
                "request_digest":request_digest,
            },
        }),
    }
}

pub struct PendingTurnFixture {
    pub worker_instance_id: String,
    pub command_payload: Value,
    pub request_digest: String,
    pub sequence: u64,
    pub turn_id: String,
    pub result: Value,
}

pub fn seed_pending_turn_fixture(
    state: &ryeos_app::state::AppState,
    root: &str,
    early_progress: bool,
) -> PendingTurnFixture {
    seed_pending_turn_fixture_with_schema(
        state,
        root,
        early_progress,
        json!(ryeos_state::objects::PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION),
    )
}

pub fn seed_pending_turn_fixture_with_schema(
    state: &ryeos_app::state::AppState,
    root: &str,
    early_progress: bool,
    schema: Value,
) -> PendingTurnFixture {
    seed_pending_turn_fixture_owned_by(state, root, early_progress, schema, "fp:test-operator")
}

/// As [`seed_pending_turn_fixture_with_schema`], with the session and its
/// credential profile owned by `owner`.
pub fn seed_pending_turn_fixture_owned_by(
    state: &ryeos_app::state::AppState,
    root: &str,
    early_progress: bool,
    schema: Value,
    owner: &str,
) -> PendingTurnFixture {
    let stamp = state
        .engine
        .trust_store
        .owner_for(owner)
        .ok()
        .map(|resolved| resolved.principal)
        .unwrap_or_else(ryeos_app::state_store::fixture_owner);
    seed_pending_turn_fixture_stamped(state, root, early_progress, schema, owner, Some(stamp))
}

/// As [`seed_pending_turn_fixture_owned_by`], with the root thread's birth
/// stamped with `stamp` instead of the identity `owner` acts for (`None`
/// leaves the session's thread unstamped).
pub fn seed_pending_turn_fixture_stamped(
    state: &ryeos_app::state::AppState,
    root: &str,
    early_progress: bool,
    schema: Value,
    owner: &str,
    stamp: Option<ryeos_state::principal_id::PrincipalId>,
) -> PendingTurnFixture {
    let (capsule_hash, protocol_profile_hash, protocol_schema_hashes) =
        store_structured_session_capsule_with_schema(state, schema);
    let launch_owner = format!("claim-{root}");
    let launch_claim = state
        .state_store
        .reserve_fresh_thread_launch_active(root, &launch_owner, "daemon-test")
        .unwrap()
        .unwrap();
    ryeos_app::state_store::with_legacy_unstamped_roots(|| {
        state
            .state_store
            .create_thread_for_test(&NewThreadRecord {
                owner: stamp,
                ..root_thread(root, owner)
            })
            .unwrap()
    });
    state.state_store.mark_thread_running(root, None).unwrap();
    let workspace_id = format!("W-{root}");
    state
        .state_store
        .reserve_execution_workspace(
            &workspace_id,
            &"f".repeat(64),
            &format!("/tmp/{workspace_id}"),
        )
        .unwrap();
    state
        .state_store
        .transition_execution_workspace(
            &workspace_id,
            &[WorkspaceState::Reserved],
            WorkspaceState::Constructing,
            None,
        )
        .unwrap();
    state
        .state_store
        .claim_execution_workspace_construction(&workspace_id, root, &launch_claim.claimed_by)
        .unwrap();
    state
        .state_store
        .prepare_execution_workspace_backend(
            &workspace_id,
            root,
            &launch_claim.claimed_by,
            "test-backend",
            "1",
        )
        .unwrap();
    state
        .state_store
        .bind_execution_workspace(WorkspaceBinding {
            workspace_id: &workspace_id,
            workspace_output_partition_identity: None,
            base_output_capture_hash: None,
            thread_id: root,
            launch_owner: Some(&launch_claim.claimed_by),
            backend_id: Some("test-backend"),
            backend_version: Some("1"),
            pinned_root_identities: Some("{}"),
            mount_identity: Some("test-mount"),
        })
        .unwrap();
    let profile_id = format!("P-{root}");
    state
        .state_store
        .bind_thread_workspace(
            root,
            &RuntimeWorkspaceBinding {
                workspace_id: workspace_id.clone(),
                view_identity: "test-mount".to_owned(),
                borrower_launch_owner: launch_claim.owner.clone(),
            },
        )
        .unwrap();
    state
        .state_store
        .create_credential_profile(NewCredentialProfile {
            activation: ryeos_app::runtime_db::CredentialActivation::Ceremony,
            profile_id: &profile_id,
            owner_principal: owner,
            owner_identity: &state
                .engine
                .trust_store
                .owner_for(owner)
                .map(|resolved| resolved.principal)
                .unwrap_or_else(|_| {
                    "pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
                        .parse()
                        .unwrap()
                }),
            home_id: &format!("home-{root}"),
        })
        .unwrap();
    let worker_instance_id = format!("worker-{root}");
    state
        .state_store
        .admit_dedicated_session(NewDedicatedSession {
            placement_thread_id: root,
            chain_root_id: root,
            owner_principal: owner,
            admitted_capsule_hash: &capsule_hash,
            workspace_id: &workspace_id,
            candidate_required: false,
            candidate_disposition: DedicatedCandidateDisposition::OwnerDecision,
            credential_profile_id: &profile_id,
            credential_generation: 1,
            credential_lock_owner: &worker_instance_id,
        })
        .unwrap();
    let now = lillux::time::timestamp_millis() as i64;
    state
        .state_store
        .attach_worker_process(&WorkerProcessRecord {
            worker_instance_id: worker_instance_id.clone(),
            boot_identity_hash: "c".repeat(64),
            session_capsule_hash: capsule_hash.clone(),
            boot_epoch: 1,
            lifecycle_generation: 1,
            process_identity: ExecutionProcessIdentity {
                schema_version: PROCESS_IDENTITY_SCHEMA_VERSION,
                process_scope: None,
                boot_id: format!("test-boot-{root}"),
                target_pid: 101,
                target_start_time_ticks: 10,
                group_leader_pid: 101,
                group_leader_start_time_ticks: 10,
                pid_namespace: lillux::current_pid_namespace().unwrap(),
                resource_selections: Vec::new(),
                resource_settlement_authority: None,
                resource_operations: Vec::new(),
                resource_allocation_limit: None,
                resource_occupancy_start: None,
                resource_occupancy_limit: None,
                resource_cleanup_allowance_ms: None,
            },
            control_channel_identity: format!("fd:{root}"),
            state: WorkerProcessState::Attached,
            daemon_generation_id: ryeos_app::runtime_db::daemon_generation_id().to_owned(),
            placement_thread_id: root.to_owned(),
            cleanup_state: "owned".to_owned(),
            created_at_ms: now,
            updated_at_ms: now,
        })
        .unwrap();
    state
        .state_store
        .complete_worker_binding(&worker_instance_id, root, 1)
        .unwrap();
    state
        .state_store
        .bind_dedicated_remote_thread(root, &worker_instance_id, 1, "upstream-thread")
        .unwrap();

    let command_payload = json!({"route_id":"test.route","payload":{"value":1}});
    let request_digest = ryeos_state::objects::canonical_value_digest(&json!({
        "command_kind":"route",
        "payload":command_payload,
    }))
    .unwrap();
    let command = state
        .state_store
        .reserve_dedicated_session_command(NewDedicatedSessionCommand {
            placement_thread_id: root,
            idempotency_key: &format!("settled-{root}"),
            worker_boot_epoch: 1,
            command_kind: "route",
            request_digest: &request_digest,
            payload: &command_payload,
        })
        .unwrap();
    let turn_id = format!("turn-{root}");
    let result = json!({
        "events":[],
        "session_observations":[{
            "kind":"state",
            "expected":"idle",
            "next":"turn_running",
            "turn_id":turn_id,
        }],
        "value":"retained",
    });
    let mut start = turn_start_fact(root, command.command_sequence, &request_digest, 1, &turn_id);
    let progress = early_progress.then(|| {
        let batch = json!({"events":[],"session_observations":result["session_observations"]});
        let progress = command_fact(
            root,
            "hosted_worker_command_progress",
            command.command_sequence,
            &request_digest,
            1,
            json!({"schema":1,"origin":"daemon_observed_io",
                "response_digest":ryeos_state::objects::canonical_value_digest(&batch).unwrap(),
                "canonical_batch":batch}),
        );
        start.payload["source"]["kind"] = json!("command_progress");
        start.payload["source"]["batch_operation_id"] = progress.payload["operation_id"].clone();
        progress
    });
    state
        .state_store
        .append_events(
            root,
            root,
            &[
                Some(command_fact(
                    root,
                    "hosted_command.committed",
                    command.command_sequence,
                    &request_digest,
                    1,
                    json!({
                        "schema":1,
                        "origin":"daemon_observed_io",
                        "command_kind":"route",
                        "route_id":"test.route",
                        "idempotency_key":format!("settled-{root}"),
                        "canonical_command":command_payload,
                        "admitted_session_capsule_hash":capsule_hash,
                        "protocol_profile_hash":protocol_profile_hash,
                        "protocol_schema_hashes":protocol_schema_hashes,
                    }),
                )),
                progress,
                Some(start),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>(),
        )
        .unwrap();
    state
        .state_store
        .mark_dedicated_command_contacted(root, command.command_sequence, 1)
        .unwrap();
    PendingTurnFixture {
        worker_instance_id,
        command_payload,
        request_digest,
        sequence: command.command_sequence,
        turn_id,
        result,
    }
}

pub fn project_turn_start(state: &ryeos_app::state::AppState, root: &str, turn_id: &str) {
    state
        .state_store
        .observe_dedicated_session_state(root, 1, "idle", "turn_running", None, Some(turn_id))
        .unwrap();
}

pub struct ReservedApproval {
    pub approval_id: String,
    pub upstream_request_id: Value,
    pub request_digest: String,
    pub reservation_token: String,
    pub decision_digest: String,
}

/// The worker's fixed replies for every fixture approval: a reply digest and
/// the worker's own label per choice.
pub fn fixture_approval_replies() -> Value {
    let digest = |decision: &str| {
        ryeos_state::objects::canonical_value_digest(&json!({"decision":decision})).unwrap()
    };
    json!({
        "accept":{
            "reply_digest":digest("accept"),
            "worker_option_label":"accept",
            "worker_option_scope":"once",
        },
        "decline":{
            "reply_digest":digest("decline"),
            "worker_option_label":"decline",
            "worker_option_scope":"once",
        },
        "expire":{
            "reply_digest":digest("decline"),
            "worker_option_label":"decline",
            "worker_option_scope":"once",
        },
    })
}

/// Admit one pending approval on the fixture's running turn and return its
/// projection.
pub fn create_pending_approval(
    state: &ryeos_app::state::AppState,
    root: &str,
    pending: &PendingTurnFixture,
    request: &str,
) -> ryeos_app::runtime_db::DedicatedSessionApprovalRecord {
    let upstream_request_id = json!(request);
    let request_digest =
        ryeos_state::objects::canonical_value_digest(&json!({"fixture_request":request})).unwrap();
    let replies = fixture_approval_replies();
    let approval_id = ryeos_state::objects::canonical_value_digest(&json!({
        "worker_boot_epoch":1,
        "upstream_request_id":upstream_request_id,
        "request_digest":request_digest,
    }))
    .unwrap();
    state
        .state_store
        .create_dedicated_session_approval(ryeos_app::state_store::NewDedicatedSessionApproval {
            placement_thread_id: root,
            approval_id: &approval_id,
            worker_instance_id: &pending.worker_instance_id,
            worker_boot_epoch: 1,
            request_digest: &request_digest,
            operation_class: "command_execution",
            requested_authority: &json!({"request_id":upstream_request_id}),
            replies: &replies,
            option_set_digest: &ryeos_app::dedicated_session_service::approval_option_set_digest(
                &replies,
            )
            .unwrap(),
            expires_at_ms: lillux::time::timestamp_millis() as i64 + 60_000,
        })
        .unwrap();
    state
        .state_store
        .dedicated_session_approval(root, &approval_id)
        .unwrap()
        .unwrap()
}

/// Reserve an owner decision on one pending approval of the fixture's running
/// turn, exactly as the resolver does before contacting the worker.
pub fn reserve_approval(
    state: &ryeos_app::state::AppState,
    root: &str,
    pending: &PendingTurnFixture,
    request: &str,
) -> ReservedApproval {
    let approval = create_pending_approval(state, root, pending, request);
    let reservation_token = format!("reservation-{request}");
    let decision = crate::handlers::dedicated_sessions::approval_decision_control(
        &approval,
        false,
        &reservation_token,
    )
    .unwrap();
    let decision_digest = ryeos_state::objects::canonical_value_digest(&decision).unwrap();
    state
        .state_store
        .reserve_dedicated_session_approval_decision(
            root,
            &approval.approval_id,
            1,
            &approval.request_digest,
            "fp:test-operator",
            &decision,
            &decision_digest,
            &reservation_token,
        )
        .unwrap();
    ReservedApproval {
        approval_id: approval.approval_id,
        upstream_request_id: json!(request),
        request_digest: approval.request_digest,
        reservation_token,
        decision_digest,
    }
}
